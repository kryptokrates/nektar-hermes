"""Nektar v1.1.4 Shared Brain & Immune System native tools, pre-tool Safety Shield & outbound receipt verifier for Hermes Agent.

Thin plug adapter — zero policy logic lives here. Every tool invocation is gated synchronously by the
local pure-Go `nektar gate -client hermes` binary using the agent's self-custodied out-of-workspace
credential (`~/.config/nektar/creds/hermes.cred.json`).

Security invariants:
1. Fail-closed on EVERY exception: Hermes treats unhandled plugin hook exceptions as fail-open, so
   on_pre_tool_call wraps its entire body in `try/except BaseException` and returns an explicit
   `{"action": "block", "message": "NEKTAR FAIL-CLOSED: ..."}` directive on any error or timeout.
2. Stripped minimal environment: never passes Hermes's LLM API keys (OPENAI_API_KEY, ANTHROPIC_API_KEY,
   etc.) into the `nektar` subprocess.
3. Optional tighten-only iLang mode: if a tool call carries `ilang_mode` (M1..M8), forwards it to
   `nektar gate` as an untrusted tighten-only attribute — never weakening a Mangle or BRC-181 rule.
"""

from __future__ import annotations

import atexit
import importlib.util
import json
import logging
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional

try:
    from .receipt_guard import RECEIPT_INTEGRITY_PROMPT, guard_llm_output, has_candidate_receipts_or_links
except ImportError:
    try:
        from receipt_guard import (  # type: ignore[no-redef]
            RECEIPT_INTEGRITY_PROMPT,
            guard_llm_output,
            has_candidate_receipts_or_links,
        )
    except ImportError:
        _rg_spec = importlib.util.spec_from_file_location(
            "nektar_hermes_receipt_guard", Path(__file__).resolve().parent / "receipt_guard.py"
        )
        assert _rg_spec and _rg_spec.loader
        _rg_mod = importlib.util.module_from_spec(_rg_spec)
        sys.modules[_rg_spec.name] = _rg_mod
        _rg_spec.loader.exec_module(_rg_mod)
        RECEIPT_INTEGRITY_PROMPT = _rg_mod.RECEIPT_INTEGRITY_PROMPT
        guard_llm_output = _rg_mod.guard_llm_output
        has_candidate_receipts_or_links = _rg_mod.has_candidate_receipts_or_links

try:
    from . import obsidian_vaults as _ov_preload  # noqa: F401
except ImportError:
    try:
        import obsidian_vaults as _ov_preload  # type: ignore[no-redef]  # noqa: F401
    except ImportError:
        _ov_spec = importlib.util.spec_from_file_location(
            "nektar_hermes_obsidian_vaults", Path(__file__).resolve().parent / "obsidian_vaults.py"
        )
        if _ov_spec and _ov_spec.loader:
            _ov_mod = importlib.util.module_from_spec(_ov_spec)
            sys.modules[_ov_spec.name] = _ov_mod
            _ov_spec.loader.exec_module(_ov_mod)

try:
    from .schema_prefetch import prefetch_lawbook_schema_context
except ImportError:
    try:
        from schema_prefetch import prefetch_lawbook_schema_context  # type: ignore[no-redef]
    except ImportError:
        _sp_spec = importlib.util.spec_from_file_location(
            "nektar_hermes_schema_prefetch", Path(__file__).resolve().parent / "schema_prefetch.py"
        )
        assert _sp_spec and _sp_spec.loader
        _sp_mod = importlib.util.module_from_spec(_sp_spec)
        sys.modules[_sp_spec.name] = _sp_mod
        _sp_spec.loader.exec_module(_sp_mod)
        prefetch_lawbook_schema_context = _sp_mod.prefetch_lawbook_schema_context

try:
    from .judge_tools import mainnet_approval_reason, mainnet_approval_rule_key, register_nektar_tools
except ImportError:
    try:
        from judge_tools import (  # type: ignore[no-redef]
            mainnet_approval_reason,
            mainnet_approval_rule_key,
            register_nektar_tools,
        )
    except ImportError:
        _jt_spec = importlib.util.spec_from_file_location(
            "nektar_hermes_judge_tools", Path(__file__).resolve().parent / "judge_tools.py"
        )
        assert _jt_spec and _jt_spec.loader
        _jt_mod = importlib.util.module_from_spec(_jt_spec)
        sys.modules[_jt_spec.name] = _jt_mod
        _jt_spec.loader.exec_module(_jt_mod)
        mainnet_approval_reason = _jt_mod.mainnet_approval_reason
        mainnet_approval_rule_key = _jt_mod.mainnet_approval_rule_key
        register_nektar_tools = _jt_mod.register_nektar_tools

try:
    from .slash_command import register_nektar_command
except ImportError:
    try:
        from slash_command import register_nektar_command  # type: ignore[no-redef]
    except ImportError:
        _sc_spec = importlib.util.spec_from_file_location(
            "nektar_hermes_slash_command", Path(__file__).resolve().parent / "slash_command.py"
        )
        assert _sc_spec and _sc_spec.loader
        _sc_mod = importlib.util.module_from_spec(_sc_spec)
        sys.modules[_sc_spec.name] = _sc_mod
        _sc_spec.loader.exec_module(_sc_mod)
        register_nektar_command = _sc_mod.register_nektar_command

log = logging.getLogger("nektar-hermes")
_UNARMED_WARNED = False

# Read-only verification, offline reference, and harmless Hermes UI/meta tools exempt from recursive gating.
EXEMPT_READONLY_TOOLS = frozenset({
    "verify",
    "ilang",
    "nektar_verify",
    "nektar-memory_ilang",
    "nektar-memory_verify",
    "mcp__nektar__verify",
    "mcp__nektar__ilang",
    "mcp__nektar__recall",
    "mcp__nektar__groundedanswer",
    "mcp__nektar_memory__recall",
    "mcp__nektar_memory__groundedanswer",
    "mcp__nektar_memory__verify",
    "mcp__nektar_memory__ilang",
    "tool_describe",
    "tool_search",
    "todo_list",
    "clarify",
    "skills_list",
    "skill_view",
    "session_search",
    "kanban_show",
    "kanban_list",
})

EXEMPT_READONLY_LEDGER_ACTIONS = frozenset({
    "",
    "list",
    "state",
    "schema",
    "transitions",
    "discover_offers",
    "offer_manifest",
    "get_domains",
})

EXEMPT_READONLY_MEMORY_ACTIONS = frozenset({
    "list",
    "log",
    "branches",
    "read",
    "diff",
    "tags",
    "status",
    "judge_status",
})

_REAL_SUBPROCESS_RUN = subprocess.run


def _is_exempt_readonly_tool(tool_name: str, tool_args: dict[str, Any]) -> bool:
    """Return True ONLY for strictly read-only self-verification / inspection tools.

    Paid Hub adjudications (hubUrl/offerId) and mutating ledger actions (anchor, publish_offer,
    deploy_rulebook, rotate_epoch, issue_keyring, export_zip, etc.) are NEVER exempt.
    """
    low = tool_name.lower().strip()
    if low in EXEMPT_READONLY_TOOLS:
        return True
    if low in ("nektar_adjudicate", "mcp__nektar__adjudicate", "adjudicate"):
        # Paid external BRC-105 Hub calls spend satoshis and must stay gated.
        if tool_args.get("hubUrl") or tool_args.get("offerId"):
            return False
        return True
    if low in ("nektar_ledger", "mcp__nektar__ledger", "ledger"):
        act = str(tool_args.get("action") or "").strip().lower()
        return act in EXEMPT_READONLY_LEDGER_ACTIONS
    if low in ("mcp__nektar_memory__memory", "nektar-memory_memory"):
        act = str(tool_args.get("action") or "").strip().lower()
        return act in EXEMPT_READONLY_MEMORY_ACTIONS
    return False


class _PersistentGateWorker:
    """Keeps ONE warm `nektar gate -stream` subprocess alive with a persistent BRC-104 session."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._cmd_key: tuple[str, ...] = ()
        self._reader_thread: Optional[threading.Thread] = None
        self._resp_q: queue.Queue[Optional[str]] = queue.Queue()

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        self._cmd_key = ()
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass

    def _start_locked(self, cmd: list[str]) -> None:
        self.close()
        self._resp_q = queue.Queue()
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=_minimal_subprocess_env(),
        )
        self._proc = proc
        self._cmd_key = tuple(cmd)

        def _pump(p: subprocess.Popen[str], q: queue.Queue[Optional[str]]) -> None:
            try:
                assert p.stdout is not None
                for ln in p.stdout:
                    q.put(ln)
            except Exception:  # noqa: BLE001
                pass
            finally:
                q.put(None)

        t = threading.Thread(target=_pump, args=(proc, self._resp_q), daemon=True, name="nektar-gate-stream")
        t.start()
        self._reader_thread = t

    def query(self, cmd: list[str], payload: dict[str, Any], timeout_s: float) -> Optional[dict[str, Any]]:
        key = tuple(cmd)
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            if self._proc is None or self._proc.poll() is not None or self._cmd_key != key:
                self._start_locked(cmd)
            proc = self._proc
            if proc is None or proc.stdin is None:
                return None
            try:
                proc.stdin.write(line)
                proc.stdin.flush()
            except Exception:  # noqa: BLE001
                self.close()
                return None
            try:
                resp_line = self._resp_q.get(timeout=timeout_s)
            except queue.Empty:
                self.close()
                raise subprocess.TimeoutExpired(cmd, timeout_s)
            if resp_line is None:
                self.close()
                return None
            try:
                parsed = json.loads(resp_line.strip())
                return parsed if isinstance(parsed, dict) else None
            except Exception:  # noqa: BLE001
                self.close()
                return None


_GATE_WORKER = _PersistentGateWorker()
atexit.register(_GATE_WORKER.close)

ALLOWED_ENV_KEYS = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "APPDATA",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
)


def _hermes_home() -> Path:
    if env_home := os.environ.get("HERMES_HOME"):
        return Path(env_home)
    if local_app := os.environ.get("LOCALAPPDATA"):
        win_home = Path(local_app) / "hermes"
        if win_home.is_dir():
            return win_home
    return Path.home() / ".hermes"


def _load_config() -> dict[str, Any]:
    cfg_path = _hermes_home() / "nektar.json"
    cfg: dict[str, Any] = {}
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            cfg = {}
    nektar_bin = (
        os.environ.get("NEKTAR_BIN")
        or str(cfg.get("nektar_bin") or "").strip()
        or shutil.which("nektar")
        or str(Path.home() / "AppData" / "Local" / "nektar" / "nektar.exe")
    )
    cred_path = (
        os.environ.get("NEKTAR_CREDENTIAL")
        or str(cfg.get("credential") or "").strip()
        or str(Path.home() / ".config" / "nektar" / "creds" / "hermes.cred.json")
    )
    mode = (
        os.environ.get("NEKTAR_GATE_MODE")
        or str(cfg.get("mode") or "strict").strip().lower()
    )
    if mode not in ("strict", "guardrail"):
        mode = "strict"
    server_url = os.environ.get("NEKTAR_SERVER_URL") or str(cfg.get("server_url") or "").strip()
    ledger = os.environ.get("NEKTAR_LEDGER") or str(cfg.get("ledger") or "").strip()
    timeout_s = float(os.environ.get("NEKTAR_GATE_TIMEOUT_S") or cfg.get("timeout_s") or 18.0)
    raw_armed = cfg.get("gate_armed", False)
    gate_armed = raw_armed if isinstance(raw_armed, bool) else str(raw_armed).strip().lower() in ("1", "true", "yes")
    raw_disarmed = cfg.get("gate_disarmed", False)
    gate_disarmed = raw_disarmed if isinstance(raw_disarmed, bool) else str(raw_disarmed).strip().lower() in ("1", "true", "yes")
    raw_guard = cfg.get("receipt_guard_enabled", True)
    receipt_guard_enabled = raw_guard if isinstance(raw_guard, bool) else str(raw_guard).strip().lower() not in ("0", "false", "no")
    if os.environ.get("NEKTAR_RECEIPT_GUARD", "").strip().lower() in ("0", "false", "no"):
        receipt_guard_enabled = False
    raw_hold = cfg.get("hold_stream_for_receipts", True)
    hold_stream_for_receipts = raw_hold if isinstance(raw_hold, bool) else str(raw_hold).strip().lower() not in ("0", "false", "no")
    if os.environ.get("NEKTAR_HOLD_STREAM", "").strip().lower() in ("0", "false", "no"):
        hold_stream_for_receipts = False
    raw_stream = cfg.get("gate_stream_enabled", True)
    gate_stream_enabled = raw_stream if isinstance(raw_stream, bool) else str(raw_stream).strip().lower() not in ("0", "false", "no")
    if os.environ.get("NEKTAR_GATE_STREAM", "").strip().lower() in ("0", "false", "no"):
        gate_stream_enabled = False
    raw_prefetch = cfg.get("schema_prefetch_enabled", True)
    schema_prefetch_enabled = raw_prefetch if isinstance(raw_prefetch, bool) else str(raw_prefetch).strip().lower() not in ("0", "false", "no")
    if os.environ.get("NEKTAR_SCHEMA_PREFETCH", "").strip().lower() in ("0", "false", "no"):
        schema_prefetch_enabled = False
    return {
        "nektar_bin": nektar_bin,
        "credential": cred_path,
        "mode": mode,
        "server_url": server_url,
        "ledger": ledger,
        "timeout_s": max(2.0, min(timeout_s, 60.0)),
        "gate_armed": gate_armed,
        "gate_disarmed": gate_disarmed,
        "receipt_guard_enabled": receipt_guard_enabled,
        "hold_stream_for_receipts": hold_stream_for_receipts,
        "gate_stream_enabled": gate_stream_enabled,
        "schema_prefetch_enabled": schema_prefetch_enabled,
        "cfg_path": str(cfg_path),
    }


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def _persist_gate_armed(cfg: dict[str, Any]) -> None:
    """Latch gate_armed=true once a valid credential has been observed so deleting it later fails closed."""
    try:
        cfg_path = Path(str(cfg.get("cfg_path") or (_hermes_home() / "nektar.json")))
        data: dict[str, Any] = {}
        if cfg_path.is_file():
            try:
                loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:  # noqa: BLE001
                data = {}
        if data.get("gate_armed") is True:
            return
        data["gate_armed"] = True
        data.pop("gate_disarmed", None)
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass


def _is_gate_armed(cfg: dict[str, Any]) -> bool:
    """Return True once pre-tool gating has been armed (and not explicitly disarmed via `nektar protect --off`).

    A fresh plugin install with no credential and no explicit arming flag starts dormant so users
    are never locked out of Hermes before installing `nektar` and running `nektar setup` / `nektar protect`.
    As soon as `hermes.cred.json` exists (unless `gate_disarmed: true` was set by `nektar protect --off`),
    the gate latches armed and fails closed if the credential is later tampered with or deleted.
    """
    if _env_truthy("NEKTAR_GATE_ARMED") or _env_truthy("NEKTAR_GATE_STRICT"):
        return True
    if cfg.get("gate_disarmed"):
        return False
    if cfg.get("gate_armed"):
        return True
    if os.environ.get("NEKTAR_CREDENTIAL", "").strip():
        return True
    cred = str(cfg.get("credential") or "").strip()
    if cred and Path(cred).is_file():
        _persist_gate_armed(cfg)
        return True
    return False


def _minimal_subprocess_env() -> dict[str, str]:
    env: dict[str, str] = {"PYTHONUTF8": "1"}
    for k in ALLOWED_ENV_KEYS:
        if k in os.environ:
            env[k] = os.environ[k]
    for k, v in os.environ.items():
        if k.startswith("NEKTAR_"):
            env[k] = v
    return env


def _append_audit_line(record: dict[str, Any]) -> None:
    try:
        state_dir = _hermes_home() / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        with (state_dir / "nektar-gate.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001
        pass


def on_pre_tool_call(**kwargs: Any) -> Optional[dict[str, Any]]:
    """Synchronous Hermes pre_tool_call hook — fails CLOSED on every error."""
    try:
        tool_name = str(kwargs.get("tool_name") or "").strip()
        if not tool_name:
            return {"action": "block", "message": "NEKTAR FAIL-CLOSED: missing tool_name in pre_tool_call"}
        raw_args = kwargs.get("args")
        if raw_args is None:
            raw_args = kwargs.get("tool_input")
        tool_args = raw_args if isinstance(raw_args, dict) else {}

        if _is_exempt_readonly_tool(tool_name, tool_args):
            return None

        approval_msg = mainnet_approval_reason(tool_name, tool_args)
        approval_key = mainnet_approval_rule_key(tool_name, tool_args) if approval_msg else None
        cfg = _load_config()
        if not _is_gate_armed(cfg):
            if approval_msg:
                _append_audit_line({
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "tool": tool_name,
                    "action": "approve_required",
                    "reason": approval_msg,
                })
                directive: dict[str, Any] = {
                    "action": "approve",
                    "message": f"Nektar Safety Shield: {approval_msg}",
                }
                if approval_key:
                    directive["rule_key"] = approval_key
                return directive
            global _UNARMED_WARNED
            if not _UNARMED_WARNED:
                _UNARMED_WARNED = True
                log.warning(
                    "nektar-hermes: Safety Shield is currently disarmed. "
                    "Run `nektar protect` (or `/nektar protect on`) anytime to arm pre-tool protection.",
                )
            _append_audit_line({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "tool": tool_name,
                "action": "unarmed_passthrough",
            })
            return None

        bin_path = cfg["nektar_bin"]
        if not bin_path or not Path(bin_path).is_file():
            return {
                "action": "block",
                "message": f"NEKTAR FAIL-CLOSED: nektar binary not found at {bin_path!r} (install via https://nektar.run or set NEKTAR_BIN)",
            }
        cred_path = cfg["credential"]
        if not cred_path or not Path(cred_path).is_file():
            return {
                "action": "block",
                "message": (
                    f"NEKTAR FAIL-CLOSED: armed gate credential missing at {cred_path!r}. "
                    "Run `nektar protect` to re-issue credentials cleanly, or `nektar protect --off` to disarm."
                ),
            }

        payload: dict[str, Any] = {
            "hook_event_name": "pre_tool_call",
            "tool_name": tool_name,
            "args": tool_args,
        }
        if isinstance(kwargs.get("ilang_mode"), str) and kwargs["ilang_mode"].strip():
            payload["ilang_mode"] = kwargs["ilang_mode"].strip()

        cmd = [
            bin_path,
            "gate",
            "-client",
            "hermes",
            "-mode",
            cfg["mode"],
            "-credential",
            cfg["credential"],
        ]
        if cfg["server_url"]:
            cmd.extend(["-server", cfg["server_url"]])
        if cfg["ledger"]:
            cmd.extend(["-ledger", cfg["ledger"]])

        parsed: dict[str, Any] = {}
        proc_rc = 0
        stderr_text = ""

        # Fast path: reuse persistent `nektar gate -stream` subprocess (warm BRC-104 session + LRU cache)
        # whenever subprocess.run is not mocked by unit tests.
        used_stream = False
        if cfg.get("gate_stream_enabled", True) and subprocess.run is _REAL_SUBPROCESS_RUN:
            stream_cmd = [cmd[0], cmd[1], "-stream", *cmd[2:]]
            stream_res = _GATE_WORKER.query(stream_cmd, payload, cfg["timeout_s"])
            if stream_res is not None:
                parsed = stream_res
                proc_rc = 0 if str(parsed.get("action") or "").lower() == "allow" else 2
                used_stream = True

        if not used_stream:
            proc = subprocess.run(
                cmd,
                input=json.dumps(payload, ensure_ascii=False),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=cfg["timeout_s"],
                env=_minimal_subprocess_env(),
                check=False,
            )
            proc_rc = proc.returncode
            stderr_text = (proc.stderr or "").strip()
            stdout_text = (proc.stdout or "").strip()
            if stdout_text:
                try:
                    parsed = json.loads(stdout_text.splitlines()[-1])
                except Exception:  # noqa: BLE001
                    parsed = {}

        action = str(parsed.get("action") or "").lower()
        receipt = str(parsed.get("receipt") or "")
        msg = str(parsed.get("message") or "").strip()
        audit_entry: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tool": tool_name,
            "exit": proc_rc,
            "action": action or ("allow" if proc_rc == 0 else "block"),
            "receipt": receipt,
            "stream": used_stream,
            "cached": bool(parsed.get("cached", False)),
        }
        if not (proc_rc == 0 and action == "allow"):
            if not msg:
                msg = stderr_text or f"Blocked by Nektar Immune System (exit={proc_rc})"
            audit_entry["reason"] = msg[:240]
        _append_audit_line(audit_entry)

        if proc_rc == 0 and action == "allow":
            if approval_msg:
                directive = {
                    "action": "approve",
                    "message": f"Nektar Safety Shield: {approval_msg}",
                }
                if approval_key:
                    directive["rule_key"] = approval_key
                return directive
            return None

        return {"action": "block", "message": msg}
    except subprocess.TimeoutExpired:
        return {"action": "block", "message": "NEKTAR FAIL-CLOSED: Immune System gate timed out"}
    except BaseException as exc:  # noqa: BLE001 — MUST catch everything because Hermes fails open on exceptions
        return {"action": "block", "message": f"NEKTAR FAIL-CLOSED: unexpected gate error ({type(exc).__name__}: {exc})"}


def on_transform_llm_output(**kwargs: Any) -> Optional[str]:
    """Fail-closed Outbound Receipt Glass Wall for Hermes `transform_llm_output` hook.

    Cryptographically verifies every `nektarr1.*` token and `/verify` URL with token before the
    reply is displayed or saved. Returns None when unchanged or a sanitized string when any
    fabricated/invalid receipt was stripped.
    """
    raw_text = kwargs.get("response_text")
    if not isinstance(raw_text, str) or not raw_text:
        return None
    if not has_candidate_receipts_or_links(raw_text):
        return None
    try:
        cfg = _load_config()
        if not cfg.get("receipt_guard_enabled", True):
            return None
        rewritten, failed = guard_llm_output(raw_text, cfg, env_fn=_minimal_subprocess_env)
        if rewritten is not None:
            _append_audit_line({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "event": "outbound_receipt_blocked",
                "session_id": str(kwargs.get("session_id") or ""),
                "model": str(kwargs.get("model") or ""),
                "blocked": [{"token": r.token[:24], "verdict": r.verdict, "reason": r.reason} for r in failed],
            })
            return rewritten
        return None
    except BaseException as exc:  # noqa: BLE001 — fail-closed if anything breaks while checking receipts
        log.warning("nektar-hermes outbound receipt guard error: %s", exc, exc_info=True)
        return (
            "⛔ **Nektar Outbound Guard (Fail-Closed):** This reply referenced a receipt or "
            f"verification link that could not be cryptographically verified due to an internal "
            f"verifier error ({type(exc).__name__}), so it was held back."
        )


def on_pre_llm_call(**kwargs: Any) -> Optional[dict[str, Any]]:
    """Fail-open speculative Law Book schema prefetcher (appends to user message, never system prompt)."""
    try:
        cfg = _load_config()
        if not cfg.get("schema_prefetch_enabled", True):
            return None
        ctx_block = prefetch_lawbook_schema_context(
            kwargs.get("user_message"),
            kwargs.get("conversation_history"),
            cfg,
        )
        if ctx_block:
            return {"context": ctx_block}
        return None
    except Exception as exc:  # noqa: BLE001 — speculative optimization is strictly fail-open
        log.debug("nektar-hermes schema prefetch skipped: %s", exc)
        return None


def register(ctx: Any) -> None:
    """Hermes Agent standalone plugin entrypoint (5 native tools + pre_tool_call + pre_llm_call + transform_llm_output)."""
    cfg = _load_config()
    ctx.register_hook("pre_tool_call", on_pre_tool_call)
    ctx.register_hook("pre_llm_call", on_pre_llm_call)
    hold_stream = bool(cfg.get("hold_stream_for_receipts", True))
    try:
        ctx.register_hook("transform_llm_output", on_transform_llm_output, hold_stream=hold_stream)
    except TypeError:
        # Backward compatibility with older Hermes runtimes without hold_stream kwarg.
        ctx.register_hook("transform_llm_output", on_transform_llm_output)
    tools_count = register_nektar_tools(ctx, _load_config)
    cmd_registered = register_nektar_command(ctx, _load_config, env_fn=_minimal_subprocess_env)
    if hasattr(ctx, "register_system_prompt_section"):
        ctx.register_system_prompt_section("nektar-receipt-integrity", RECEIPT_INTEGRITY_PROMPT)
    log.info(
        "nektar-hermes v1.1.4 registered %d tools + /nektar=%s + pre_tool_call + pre_llm_call(prefetch=%s) + "
        "transform_llm_output(hold_stream=%s) + nektar-receipt-integrity",
        tools_count,
        cmd_registered,
        cfg.get("schema_prefetch_enabled", True),
        hold_stream,
    )
