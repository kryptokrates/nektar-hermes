"""Nektar v0.1.0 (experimental) Sovereign MemoryProvider for Hermes Agent (Mem-Forever + LightBSV Glass Wall).

Implements the 5 battle-tested production lifecycle patterns alongside Nektar's fail-closed
`on_pre_tool_call` Robot Judge gate:
1. Crash-recovery leftover save BEFORE pull (`initialize`, local-first) + cached `BRAIN.md` `system_prompt_block`.
2. SHA-256 delta-only `prefetch`: Turn 1 injects `CURRENT.md` + `soul.md` + `agent.md` + `MEMORY.md`;
   Turn 2+ injects `""` unless `handoff/CURRENT.md` changed on disk.
3. Owner-Only verbatim `sync_turn`: skips `is_bot`, NEVER writes `assistant_content` to `log/`
   (eliminating hallucination feedback loops), and masks key-shaped tokens (`{{UNHARVESTED ...}}`)
   before appending to `log/YYYY-MM-DD.md`.
4. `on_pre_compress`: flushes queued log appends, saves unsaved `soul/ memory/ handoff/ log/` changes,
   and returns the verbatim `::PROGRESS{...}` line so active handoff state survives context compaction.
5. Subagent / Cron Read-Only Fence (`_context != "primary"`): subagents and background cron tasks
   can read brain context, while all Git/log/tool writes are hard-blocked.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("nektar-hermes.memory")

try:
    from agent.memory_provider import MemoryProvider as _BaseMemoryProvider  # type: ignore[import-not-found]
except Exception:  # noqa: BLE001 — standalone fallback when Hermes runtime is not installed
    class _BaseMemoryProvider:  # type: ignore[no-redef]
        name: str = "nektar"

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
    "SSH_AUTH_SOCK",
)

BRAIN_SUBPATHS = ("soul/", "memory/", "handoff/", "log/")

_RE_PEM_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_RE_AGE_KEY = re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{50,}")
_RE_URL_CREDS = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^@\s\"'`>{}]{8,})(@[^\s\"'`]+)"
)
_VENDOR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("STRIPE_LIVE_KEY", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b")),
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("GITHUB_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("AWS_ACCESS_KEY_ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    ("CLOUDFLARE_API_TOKEN", re.compile(r"\bcfat_[A-Za-z0-9_-]{20,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)

_NO_HOOKS_DIR: Optional[str] = None
_NO_HOOKS_LOCK = threading.Lock()


def _empty_hooks_dir() -> str:
    global _NO_HOOKS_DIR  # noqa: PLW0603
    with _NO_HOOKS_LOCK:
        if _NO_HOOKS_DIR and Path(_NO_HOOKS_DIR).is_dir():
            return _NO_HOOKS_DIR
        d = Path(tempfile.gettempdir()) / "nektar-hermes-no-hooks"
        d.mkdir(parents=True, exist_ok=True)
        _NO_HOOKS_DIR = str(d)
        return _NO_HOOKS_DIR


def minimal_git_env() -> dict[str, str]:
    """Stripped subprocess environment with Git hooks quarantined to an empty directory."""
    no_hooks = _empty_hooks_dir()
    env: dict[str, str] = {
        "PYTHONUTF8": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.hooksPath",
        "GIT_CONFIG_VALUE_0": no_hooks,
    }
    for k in ALLOWED_ENV_KEYS:
        if k in os.environ:
            env[k] = os.environ[k]
    for k, v in os.environ.items():
        if k.startswith("NEKTAR_") and k not in (
            "NEKTAR_JUDGE_TOKEN",
            "NEKTAR_HTTP_TOKEN",
            "NEKTAR_OPERATOR_TOKEN",
        ):
            env[k] = v
    return env


def mask_key_tokens_for_log(text: str) -> tuple[str, int]:
    """Masks vendor/PEM/URL key-shaped tokens as `{{UNHARVESTED <KIND> <sha8>}}` before writing disk logs."""
    count = 0

    def _mask(kind: str, raw: str) -> str:
        nonlocal count
        count += 1
        sha8 = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
        return f"{{{{UNHARVESTED {kind} {sha8}}}}}"

    out = _RE_PEM_KEY.sub(lambda m: _mask("PRIVATE_KEY", m.group(0)), text)
    out = _RE_AGE_KEY.sub(lambda m: _mask("AGE_IDENTITY", m.group(0)), out)
    for kind, pat in _VENDOR_PATTERNS:
        out = pat.sub(lambda m, k=kind: _mask(k, m.group(0)), out)

    def _url_sub(m: re.Match[str]) -> str:
        pw = m.group(2)
        if "{{" in pw or "}}" in pw or len(pw) < 12:
            return m.group(0)
        return m.group(1) + _mask("URL_PASSWORD", pw) + m.group(3)

    out = _RE_URL_CREDS.sub(_url_sub, out)
    return out, count


def extract_progress_line(handoff_markdown: str) -> str:
    """Returns the latest verbatim `::PROGRESS{...}` declaration line from `handoff/CURRENT.md`."""
    latest = ""
    in_fence = False
    for raw_line in handoff_markdown.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence and stripped.startswith("::PROGRESS{") and stripped.endswith("}"):
            latest = stripped
    return latest


def classify_agent_context(kwargs: dict[str, Any]) -> str:
    """Classifies execution context into `'primary'` vs read-only `'subagent'` / `'cron'`."""
    if kwargs.get("is_subagent") or kwargs.get("subagent") or os.environ.get("NEKTAR_SUBAGENT") == "1":
        return "subagent"
    if kwargs.get("is_cron") or kwargs.get("cron"):
        return "cron"
    for key in ("agent_context", "context_type", "session_type", "role", "mode"):
        val = str(kwargs.get(key) or "").strip().lower()
        if val in ("subagent", "child", "worker", "delegate"):
            return "subagent"
        if val in ("cron", "scheduled", "background", "daemon"):
            return "cron"
    sid = str(kwargs.get("session_id") or "").strip().lower()
    if sid.startswith(("subagent-", "sub-", "cron-")):
        return "subagent" if not sid.startswith("cron-") else "cron"
    return "primary"


class NektarMemoryProvider(_BaseMemoryProvider):
    """Sovereign Nektar + Mem-Forever + LightBSV MemoryProvider for Hermes Agent."""

    name = "nektar"

    def __init__(
        self,
        brain_dir: Optional[Path | str] = None,
        remote: str = "",
        max_prefetch_chars: int = 8000,
        async_log: bool = False,
    ) -> None:
        self._explicit_dir = Path(brain_dir) if brain_dir is not None else None
        self._preferred_remote = remote.strip()
        self._max_prefetch_chars = max(1200, max_prefetch_chars)
        self._async_log = async_log
        self._context: str = "primary"
        self._session_id: str = ""
        self._turn_count: int = 0
        self._last_handoff_sig: str = ""
        self._log_lock = threading.Lock()
        self._pending_threads: list[threading.Thread] = []

    @property
    def context_mode(self) -> str:
        return self._context

    @property
    def is_read_only(self) -> bool:
        return self._context != "primary"

    def brain_root(self) -> Path:
        if self._explicit_dir is not None:
            return self._explicit_dir
        if env_dir := os.environ.get("NEKTAR_BRAIN_DIR"):
            return Path(env_dir)
        hermes_home = Path(os.environ.get("HERMES_HOME") or (Path.home() / ".hermes"))
        cfg_path = hermes_home / "nektar.json"
        if cfg_path.is_file():
            try:
                cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                if bdir := str(cfg.get("brain_dir") or "").strip():
                    return Path(bdir)
            except Exception:  # noqa: BLE001
                pass
        return hermes_home / "brain"

    def is_available(self) -> bool:
        root = self.brain_root()
        return (root / "BRAIN.md").is_file() or (root / "handoff" / "CURRENT.md").is_file()

    def _read_rel(self, rel_path: str) -> str:
        p = self.brain_root() / rel_path
        if not p.is_file():
            return ""
        try:
            return p.read_text(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return ""

    def _sig(self, rel_path: str) -> str:
        txt = self._read_rel(rel_path)
        if not txt:
            return ""
        return hashlib.sha256(txt.encode("utf-8", errors="replace")).hexdigest()

    def _run_git(self, args: list[str], timeout_s: float = 15.0) -> subprocess.CompletedProcess[str]:
        no_hooks = _empty_hooks_dir()
        cmd = ["git", "-c", f"core.hooksPath={no_hooks}", *args]
        return subprocess.run(
            cmd,
            cwd=str(self.brain_root()),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            env=minimal_git_env(),
            check=False,
        )

    def _has_git_repo(self) -> bool:
        return (self.brain_root() / ".git").exists() and shutil.which("git") is not None

    def _resolve_sync_remote(self) -> str:
        if self._preferred_remote:
            return self._preferred_remote
        res = self._run_git(["remote"])
        if res.returncode != 0:
            return ""
        remotes = [r.strip() for r in (res.stdout or "").splitlines() if r.strip()]
        if "nektar" in remotes:
            return "nektar"
        if "origin" in remotes:
            return "origin"
        return ""

    def _save_dirty_brain_paths(self, commit_message: str) -> bool:
        """Stages ONLY canonical brain paths (`soul/`, `memory/`, `handoff/`, `log/`) and commits if dirty."""
        if self.is_read_only or not self._has_git_repo():
            return False
        root = self.brain_root()
        existing = [sp for sp in BRAIN_SUBPATHS if (root / sp.rstrip("/")).exists()]
        if (root / "BRAIN.md").is_file():
            existing.append("BRAIN.md")
        if not existing:
            return False
        st = self._run_git(["status", "--porcelain", "--", *existing])
        if st.returncode != 0 or not (st.stdout or "").strip():
            return False
        add_res = self._run_git(["add", "--", *existing])
        if add_res.returncode != 0:
            return False
        commit_res = self._run_git(["commit", "-m", commit_message])
        return commit_res.returncode == 0

    def initialize(self, session_id: str = "", **kwargs: Any) -> None:
        """Pattern #1: Crash-recovery leftover save BEFORE pull (local-first) + subagent fence setup."""
        self._session_id = str(session_id or "")
        self._turn_count = 0
        self._last_handoff_sig = ""
        self._context = classify_agent_context({"session_id": session_id, **kwargs})

        if self.is_read_only or not self.is_available() or not self._has_git_repo():
            return

        # 1. Local-first crash protection: commit any dirty brain leftovers BEFORE pulling!
        self._save_dirty_brain_paths("nektar: save leftover session changes")

        # 2. Best-effort fast-forward / rebase pull from `nektar` (LightBSV Glass Wall) or `origin`.
        remote = self._resolve_sync_remote()
        if remote:
            self._run_git(["pull", "--rebase", "--autostash", remote], timeout_s=20.0)

    def system_prompt_block(self) -> str:
        """Static session-scoped `BRAIN.md` block so Hermes's prompt cache stays warm."""
        brain_md = self._read_rel("BRAIN.md").strip()
        if not brain_md:
            return ""
        ro_banner = (
            "\n> [NEKTAR READ-ONLY SUBAGENT FENCE ACTIVE: Do not modify soul/, memory/, handoff/, or log/.]\n"
            if self.is_read_only
            else ""
        )
        return f"<nektar-brain-protocol>{ro_banner}\n{brain_md}\n</nektar-brain-protocol>"

    def prefetch(self, query: str = "", *, session_id: str = "") -> str:
        """Pattern #2: Turn 1 injects core boot packet; Turn 2+ injects `""` unless `CURRENT.md` SHA-256 changed."""
        _ = (query, session_id)
        if not self.is_available():
            return ""
        cur_sig = self._sig("handoff/CURRENT.md")
        self._turn_count += 1

        if self._turn_count == 1:
            self._last_handoff_sig = cur_sig
            sections: list[str] = []
            for label, rel in (
                ("handoff/CURRENT.md", "handoff/CURRENT.md"),
                ("soul/soul.md", "soul/soul.md"),
                ("soul/agent.md", "soul/agent.md"),
                ("memory/MEMORY.md", "memory/MEMORY.md"),
            ):
                content = self._read_rel(rel).strip()
                if content:
                    sections.append(f"### {label}\n{content}")
            if not sections:
                return ""
            joined = "\n\n".join(sections)
            if len(joined) > self._max_prefetch_chars:
                joined = joined[: self._max_prefetch_chars - 24] + "\n...[truncated]..."
            return f"<nektar-brain-boot>\n{joined}\n</nektar-brain-boot>"

        # Turn 2+: zero-token silence unless `handoff/CURRENT.md` actually changed on disk!
        if cur_sig and cur_sig != self._last_handoff_sig:
            self._last_handoff_sig = cur_sig
            updated = self._read_rel("handoff/CURRENT.md").strip()
            if updated:
                return f"<nektar-handoff-delta>\n{updated}\n</nektar-handoff-delta>"
        return ""

    def sync_turn(
        self,
        user_content: str,
        assistant_content: str = "",
        *,
        session_id: str = "",
        is_bot: bool = False,
        **kwargs: Any,
    ) -> None:
        """Pattern #3: Owner-Only verbatim `log/YYYY-MM-DD.md` (ZERO assistant prose + key-token masking)."""
        # Explicitly discard `assistant_content` so model hallucinations NEVER enter the verbatim Owner log!
        del assistant_content
        if self.is_read_only or is_bot or kwargs.get("synthetic"):
            return
        raw_user = (user_content or "").strip()
        if not raw_user:
            return

        masked_user, _ = mask_key_tokens_for_log(raw_user)
        sid = str(session_id or self._session_id or "primary").strip()
        now = _dt.datetime.now(_dt.timezone.utc)
        day_str = now.strftime("%Y-%m-%d")
        time_str = now.strftime("%H:%M:%SZ")
        entry = f"\n## {time_str} [session:{sid}]\n\n{masked_user}\n"

        def _write_entry() -> None:
            with self._log_lock:
                log_dir = self.brain_root() / "log"
                log_dir.mkdir(parents=True, exist_ok=True)
                log_file = log_dir / f"{day_str}.md"
                if not log_file.exists():
                    header = f"# Verbatim Owner Log — {day_str}\n"
                    log_file.write_text(header + entry, encoding="utf-8")
                else:
                    with log_file.open("a", encoding="utf-8") as fh:
                        fh.write(entry)

        if self._async_log:
            t = threading.Thread(target=_write_entry, daemon=True)
            self._pending_threads.append(t)
            t.start()
        else:
            _write_entry()

    def _flush_pending_logs(self) -> None:
        threads = list(self._pending_threads)
        self._pending_threads.clear()
        for t in threads:
            t.join(timeout=3.0)

    def on_pre_compress(self, messages: Any = None) -> str:
        """Pattern #4: Flush log queue, commit dirty brain state, and return verbatim `::PROGRESS{...}`."""
        _ = messages
        self._flush_pending_logs()
        if not self.is_read_only:
            self._save_dirty_brain_paths("nektar: pre-compress checkpoint")
        handoff_md = self._read_rel("handoff/CURRENT.md")
        prog = extract_progress_line(handoff_md)
        if not prog:
            return ""
        return f"[NEKTAR_ACTIVE_PROGRESS_PRESERVE_VERBATIM]\n{prog}"

    def shutdown(self, session_id: str = "", **kwargs: Any) -> None:
        _ = (session_id, kwargs)
        self._flush_pending_logs()
        if not self.is_read_only:
            self._save_dirty_brain_paths("nektar: session shutdown checkpoint")

    def get_tool_schemas(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "nektar_brain",
                "description": (
                    "Read active Brain status/progress or checkpoint dirty Brain files. "
                    "Write actions ('save') are hard-blocked inside subagents and cron sessions."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["status", "progress", "save"],
                            "description": "Brain operation to run.",
                        },
                        "message": {
                            "type": "string",
                            "description": "Commit summary when action == 'save'.",
                        },
                    },
                    "required": ["action"],
                },
            }
        ]

    def handle_tool_call(self, tool_name: str, args: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        _ = kwargs
        if tool_name != "nektar_brain":
            return {"ok": False, "error": f"unsupported tool {tool_name!r}"}
        action = str((args or {}).get("action") or "").strip().lower()
        if action == "status":
            return {
                "ok": True,
                "available": self.is_available(),
                "brain_dir": str(self.brain_root()),
                "context": self._context,
                "read_only": self.is_read_only,
                "handoff_sha256": self._sig("handoff/CURRENT.md"),
            }
        if action == "progress":
            return {
                "ok": True,
                "progress": extract_progress_line(self._read_rel("handoff/CURRENT.md")),
            }
        if action == "save":
            if self.is_read_only:
                return {
                    "ok": False,
                    "code": "ERR_SUBAGENT_READ_ONLY_FENCE",
                    "error": f"Write action 'save' is blocked in {self._context!r} mode (read-only fence).",
                }
            msg = str((args or {}).get("message") or "nektar: agent checkpoint").strip()
            committed = self._save_dirty_brain_paths(msg)
            return {"ok": True, "committed": committed}
        return {"ok": False, "error": f"unknown action {action!r}"}
