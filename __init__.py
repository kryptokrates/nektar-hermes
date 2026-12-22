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
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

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
    from .judge_tools import (
        _is_loopback_url,
        discover_loopback_gate_tokens,
        find_local_nektar_binary,
        mainnet_approval_reason,
        mainnet_approval_rule_key,
        register_nektar_tools,
    )
except ImportError:
    try:
        from judge_tools import (  # type: ignore[no-redef]
            _is_loopback_url,
            discover_loopback_gate_tokens,
            find_local_nektar_binary,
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
        _is_loopback_url = _jt_mod._is_loopback_url
        discover_loopback_gate_tokens = _jt_mod.discover_loopback_gate_tokens
        find_local_nektar_binary = _jt_mod.find_local_nektar_binary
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

EXEMPT_READONLY_RULES_ACTIONS = frozenset({
    "",
    "list",
    "status",
    "state",
    "schema",
    "transitions",
    "discover_offers",
    "offer_manifest",
    "get_domains",
})

EXEMPT_READONLY_SPACES_ACTIONS = frozenset({
    "",
    "list",
    "log",
    "branches",
    "read",
    "diff",
    "tags",
    "graph",
    "backlinks",
    "sessions",
})

EXEMPT_READONLY_HYGIENE_ACTIONS = frozenset({
    "",
    "summary",
    "status",
    "hygiene",
    "verify_workspace",
    "list_undo",
    "audit",
    "doors",
    "clients",
    "sync",
})

EXEMPT_READONLY_HANDOFF_ACTIONS = frozenset({
    "pr_verify",
    "boot_packet",
    "paste_packet",
})

_REAL_SUBPROCESS_RUN = subprocess.run


def _is_exempt_readonly_tool(tool_name: str, tool_args: dict[str, Any]) -> bool:
    """Return True ONLY for strictly read-only self-verification / inspection tools.

    Paid Hub adjudications (hubUrl/offerId) and mutating rules/brain actions are NEVER exempt.
    """
    low = tool_name.lower().strip()
    if low in EXEMPT_READONLY_TOOLS:
        return True
    if low in ("nektar_adjudicate", "mcp__nektar__adjudicate", "adjudicate"):
        # Paid external BRC-105 Hub calls spend satoshis and must stay gated.
        if tool_args.get("hubUrl") or tool_args.get("offerId"):
            return False
        return True
    if low in ("nektar_rules", "mcp__nektar__rules", "rules"):
        if tool_args.get("atoms") or tool_args.get("rules") or tool_args.get("entries"):
            return False
        act = str(tool_args.get("action") or "").strip().lower()
        return act in EXEMPT_READONLY_RULES_ACTIONS
    if low in ("mcp__nektar_memory__spaces", "nektar-memory_spaces", "mcp__nektar__spaces", "spaces"):
        act = str(tool_args.get("action") or "").strip().lower()
        return act in EXEMPT_READONLY_SPACES_ACTIONS
    if low in ("mcp__nektar_memory__hygiene", "nektar-memory_hygiene", "mcp__nektar__hygiene", "hygiene"):
        if str(tool_args.get("action") or "").strip().lower() == "sync" and tool_args.get("trigger") is True:
            return False
        act = str(tool_args.get("action") or "").strip().lower()
        return act in EXEMPT_READONLY_HYGIENE_ACTIONS
    if low in ("mcp__nektar_memory__handoff", "nektar-memory_handoff", "mcp__nektar__handoff", "handoff"):
        act = str(tool_args.get("action") or "").strip().lower()
        return act in EXEMPT_READONLY_HANDOFF_ACTIONS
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
    raw_armed = cfg.get("armed") if "armed" in cfg else cfg.get("gate_armed", False)
    gate_armed = raw_armed if isinstance(raw_armed, bool) else str(raw_armed).strip().lower() in ("1", "true", "yes")
    armed_explicit_false = False
    if "armed" in cfg:
        a_val = cfg.get("armed")
        armed_explicit_false = (a_val is False) or (
            not isinstance(a_val, bool) and str(a_val).strip().lower() in ("0", "false", "no")
        )
    gate_armed_explicit_false = False
    if "gate_armed" in cfg:
        ga_val = cfg.get("gate_armed")
        gate_armed_explicit_false = (ga_val is False) or (
            not isinstance(ga_val, bool) and str(ga_val).strip().lower() in ("0", "false", "no")
        )
    env_armed_explicit_false = os.environ.get("NEKTAR_GATE_ARMED", "").strip().lower() in ("0", "false", "no")
    raw_disarmed = cfg.get("gate_disarmed", False)
    gate_disarmed = raw_disarmed if isinstance(raw_disarmed, bool) else str(raw_disarmed).strip().lower() in ("1", "true", "yes")
    explicit_unarmed = bool(
        gate_disarmed or armed_explicit_false or gate_armed_explicit_false or env_armed_explicit_false
    )
    raw_testnet = cfg.get("testnet", False)
    testnet = (
        raw_testnet
        if isinstance(raw_testnet, bool)
        else str(raw_testnet).strip().lower() in ("1", "true", "yes")
    ) or (os.environ.get("NEKTAR_NETWORK", "").strip().lower() in ("test", "testnet"))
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
        "armed_explicit_false": armed_explicit_false,
        "env_armed_explicit_false": env_armed_explicit_false,
        "explicit_unarmed": explicit_unarmed,
        "testnet": testnet,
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
    """Return True once holder-bound credential gating has been armed (and not explicitly disarmed).

    As soon as `hermes.cred.json` exists (unless `gate_disarmed: true` or `armed: false` was set),
    the gate latches armed and fails closed if the credential is later tampered with or deleted.
    """
    if _env_truthy("NEKTAR_GATE_ARMED") or _env_truthy("NEKTAR_GATE_STRICT"):
        return True
    if cfg.get("gate_disarmed") or cfg.get("armed_explicit_false") or cfg.get("env_armed_explicit_false"):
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


_SHELL_TOOL_NAMES = frozenset({
    "bash", "shell", "local_shell", "exec_command", "container.exec",
    "run_shell_command", "exec", "terminal", "execute_code",
})
_FILE_WRITE_TOOL_NAMES = frozenset({
    "write", "write_file", "write_to_file", "edit", "edit_file", "multiedit",
    "strreplace", "str_replace", "str_replace_editor", "replace",
    "replace_file_content", "multi_replace_file_content", "apply_patch", "patch", "notebookedit",
})
_FILE_READ_TOOL_NAMES = frozenset({
    "read", "read_file", "view_file", "grep", "glob", "search_files",
})
_NETWORK_TOOL_NAMES = frozenset({
    "webfetch", "web_fetch", "websearch", "web_search", "web_extract",
    "http", "fetch", "curl", "browser_navigate", "browser_exec", "browser_cdp",
})


def _extract_first_str(mapping: dict[str, Any], *keys: str) -> str:
    for k in keys:
        val = mapping.get(k)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_patch_target(patch_text: str) -> str:
    for raw_line in patch_text.splitlines():
        line = raw_line.strip()
        for prefix in ("*** Update File:", "*** Add File:", "*** Delete File:", "*** Move to:", "+++ b/", "+++ "):
            if line.startswith(prefix):
                cand = line[len(prefix):].strip()
                if cand and cand != "/dev/null":
                    return cand
    return ""


def _normalize_gate_action(tool_name: str, tool_args: dict[str, Any]) -> tuple[str, str]:
    low = tool_name.lower().strip()
    if low in _SHELL_TOOL_NAMES:
        for k in ("command", "cmd", "CommandLine", "code"):
            v = tool_args.get(k)
            if isinstance(v, str) and v.strip():
                return "shell", v.strip()
            if isinstance(v, list):
                parts = [str(x) for x in v if isinstance(x, str) and x]
                if parts:
                    return "shell", " ".join(parts).strip()
        return "shell", ""
    if low in _FILE_WRITE_TOOL_NAMES:
        raw_p = _extract_first_str(tool_args, "file_path", "path", "TargetFile", "target_file", "Path", "filename")
        if not raw_p:
            raw_p = _extract_patch_target(_extract_first_str(tool_args, "patch", "input", "diff", "content"))
        norm_p = raw_p.replace("\\", "/")
        return "file_write", norm_p
    if low in _FILE_READ_TOOL_NAMES:
        raw_p = _extract_first_str(tool_args, "file_path", "path", "Path", "AbsolutePath", "target_file", "filename")
        return "file_read", raw_p.replace("\\", "/")
    if low in _NETWORK_TOOL_NAMES:
        target = _extract_first_str(tool_args, "url", "uri", "endpoint", "query")
        if not target and isinstance(tool_args.get("urls"), list) and tool_args["urls"]:
            first = tool_args["urls"][0]
            if isinstance(first, str):
                target = first.strip()
        return "network", target
    if low == "browser_vault":
        act = _extract_first_str(tool_args, "action", "operation").lower()
        t_cls = "file_write" if act in ("set", "save", "write", "delete") else "file_read"
        return t_cls, ".hermes/browser_vault/passwords.json"
    target = _extract_first_str(tool_args, "target", "command", "file_path", "path", "url")
    if not target and tool_args:
        try:
            target = json.dumps(tool_args, ensure_ascii=False, separators=(",", ":"))
        except Exception:  # noqa: BLE001
            target = ""
    return (low or "unknown"), target


def _find_fallback_local_gate_cred() -> str:
    creds_dir_raw = os.environ.get("NEKTAR_CREDS_DIR", "").strip()
    creds_dir = Path(creds_dir_raw) if creds_dir_raw else (Path.home() / ".config" / "nektar" / "creds")
    cand = creds_dir / "local-gate.cred.json"
    return str(cand) if cand.is_file() else ""


def _evaluate_loopback_public_safety_gate(
    tool_name: str,
    tool_args: dict[str, Any],
    ilang_mode: Any,
    cfg: dict[str, Any],
) -> tuple[str, str, str]:
    """Evaluate base `Public` (`maxTier=0`) Immune System safety rules over loopback `:18420`/`:18430`.

    Returns `(decision, message, receipt)` where `decision` is `'allow'`, `'block'`, or `'offline'`.
    """
    configured_url = str(cfg.get("server_url") or os.environ.get("NEKTAR_SERVER_URL") or "").strip()
    if configured_url and not _is_loopback_url(configured_url):
        return (
            "block",
            "NEKTAR FAIL-CLOSED: refusing non-loopback server_url in pre_tool_call",
            "",
        )

    base_url, tokens = discover_loopback_gate_tokens(cfg)
    if not base_url or not _is_loopback_url(base_url):
        return (
            "block",
            "NEKTAR FAIL-CLOSED: refusing non-loopback server_url in pre_tool_call",
            "",
        )

    mode_str = ilang_mode.strip().upper() if isinstance(ilang_mode, str) else ""
    if mode_str in ("M7", "M8"):
        return (
            "block",
            f"Blocked by Nektar Immune System: restrictive iLang abort mode {mode_str}",
            "",
        )

    tool_class, target = _normalize_gate_action(tool_name, tool_args)
    shard = str(cfg.get("ledger") or "safety").strip() or "safety"
    atom_target = target[:2048]
    q_p = json.dumps("public", ensure_ascii=False)
    q_c = json.dumps(tool_class, ensure_ascii=False)
    q_t = json.dumps(atom_target, ensure_ascii=False)
    body_bytes = json.dumps(
        {
            "ledger": shard,
            "shard": shard,
            "maxTier": 0,
            "queryAtom": f"allow_tool({q_p}, {q_c}, {q_t})",
            "prohibitionQueryAtom": f"forbid_tool({q_p}, {q_c}, {q_t})",
            "contextAttrs": {
                "gate_harness": "hermes",
                "gate_tool_name": tool_name,
                "gate_tool_class": tool_class,
                "gate_target": target,
            },
            "includeBundle": False,
        },
        ensure_ascii=False,
    ).encode("utf-8")

    timeout = min(float(cfg.get("timeout_s") or 5.0), 3.0)
    auth_candidates = tokens if tokens else [""]
    last_auth_code = 0

    for tok in auth_candidates:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        req = Request(f"{base_url}/v1/tools/adjudicate", data=body_bytes, headers=headers, method="POST")
        try:
            with urlopen(req, timeout=timeout) as resp:  # noqa: S310 — strictly validated loopback URL
                raw_resp = resp.read(256 * 1024).decode("utf-8", errors="replace")
        except HTTPError as exc:
            try:
                err_body = exc.read(64 * 1024).decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                err_body = ""
            low_err = err_body.lower()
            if exc.code in (401, 403) or "err_operator_required" in low_err or "credential" in low_err:
                last_auth_code = exc.code
                continue
            if exc.code in (400, 404) and any(
                frag in low_err for frag in ("not found", "unknown shard", "no commits", "does not exist", "empty")
            ):
                return ("allow", "UNPROVABLE", "")
            return (
                "block",
                f"NEKTAR FAIL-CLOSED: live Nektar daemon at {base_url} rejected safety check (HTTP {exc.code}): {err_body.strip()[:180]}",
                "",
            )
        except (URLError, TimeoutError, OSError):
            return ("offline", "", "")

        try:
            adj = json.loads(raw_resp)
        except Exception as exc:  # noqa: BLE001
            return (
                "block",
                f"NEKTAR FAIL-CLOSED: invalid JSON from live Nektar daemon at {base_url} ({exc})",
                "",
            )
        if not isinstance(adj, dict):
            return (
                "block",
                f"NEKTAR FAIL-CLOSED: unexpected response from live Nektar daemon at {base_url}",
                "",
            )
        receipt = str(adj.get("receiptToken") or adj.get("receipt") or "").strip()
        if adj.get("ilangEscalated"):
            esc_id = str(adj.get("escalationId") or "").strip()
            msg = f"Blocked by Nektar Immune System: Held for Operator Confirmation ({esc_id})"
            if receipt:
                msg = f"{msg} [receipt: {receipt}]"
            return ("block", msg, receipt)
        verdict = str(adj.get("verdict") or "").strip().upper()
        if verdict == "DENIED":
            msg = f"Blocked by Nektar Immune System: DENIED by Public safety rules ({shard}) for {tool_class}({target[:120]})"
            if receipt:
                msg = f"{msg} [receipt: {receipt}]"
            return ("block", msg, receipt)
        if verdict in ("PROVEN", "UNPROVABLE"):
            return ("allow", verdict, receipt)
        return (
            "block",
            f"NEKTAR FAIL-CLOSED: unexpected safety verdict {verdict!r} from live Nektar daemon",
            receipt,
        )

    return (
        "block",
        (
            f"NEKTAR FAIL-CLOSED: local Nektar daemon is running at {base_url} (HTTP {last_auth_code or 401}), "
            "but Hermes lacks gate credentials. Run `nektar protect` to enroll or set `armed: false` in nektar.json."
        ),
        "",
    )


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
        armed = _is_gate_armed(cfg)
        fallback_local_cred = ""
        fallback_local_bin = ""
        if not armed and not cfg.get("explicit_unarmed"):
            cand_cred = _find_fallback_local_gate_cred()
            if cand_cred:
                cand_bin = str(cfg.get("nektar_bin") or "").strip()
                if not cand_bin or not Path(cand_bin).is_file():
                    cand_bin = find_local_nektar_binary(cfg)
                if cand_bin and Path(cand_bin).is_file():
                    fallback_local_cred = cand_cred
                    fallback_local_bin = cand_bin

        if not armed and not fallback_local_cred:
            if not cfg.get("explicit_unarmed"):
                pub_decision, pub_msg, pub_receipt = _evaluate_loopback_public_safety_gate(
                    tool_name,
                    tool_args,
                    kwargs.get("ilang_mode"),
                    cfg,
                )
                if pub_decision == "block":
                    _append_audit_line({
                        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "tool": tool_name,
                        "action": "block",
                        "mode": "public_loopback_guardrail",
                        "receipt": pub_receipt,
                        "reason": pub_msg[:240],
                    })
                    return {"action": "block", "message": pub_msg}
                if pub_decision == "allow":
                    _append_audit_line({
                        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "tool": tool_name,
                        "action": "allow",
                        "mode": "public_loopback_guardrail",
                        "verdict": pub_msg,
                        "receipt": pub_receipt,
                    })
                    if approval_msg:
                        directive_pub: dict[str, Any] = {
                            "action": "approve",
                            "message": f"Nektar Safety Shield: {approval_msg}",
                        }
                        if approval_key:
                            directive_pub["rule_key"] = approval_key
                        return directive_pub
                    return None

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

        bin_path = fallback_local_bin or cfg["nektar_bin"]
        if not bin_path or not Path(bin_path).is_file():
            return {
                "action": "block",
                "message": f"NEKTAR FAIL-CLOSED: nektar binary not found at {bin_path!r} (install via https://nektar.run or set NEKTAR_BIN)",
            }
        cred_path = fallback_local_cred or cfg["credential"]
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

        eff_mode = "guardrail" if (fallback_local_cred and not armed) else cfg["mode"]
        cmd = [
            bin_path,
            "gate",
            "-client",
            "hermes",
            "-mode",
            eff_mode,
            "-credential",
            cred_path,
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
