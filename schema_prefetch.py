"""Speculative Law Book schema prefetcher for Hermes `pre_llm_call` hook.

Eliminates an entire 8-12 s LLM introspection round-trip (`ledger(action="schema")`) by matching
known local Law Book shard names in the incoming user message and fetching the compact,
GGM-bounded Working Memory schema from loopback Nektar in ~5 ms BEFORE API Call #1.

Invariants:
1. Strict GGM safety ceiling: automatic prefetch ALWAYS queries Working Memory (`Public` +
   `Working Memory`) so `Locked Vault` private secrets are NEVER injected automatically into LLM context.
2. Zero KV-cache busting: returns `{"context": ...}` which Hermes appends strictly to the
   user message (never mutating the static cached system prompt prefix).
3. Zero overhead on non-Nektar chats (< 0.2 ms): checks cached local shard names first; returns
   None immediately when no shard name appears in the prompt (or when already prefetched in
   recent conversation history).
4. Strictly fail-open & loopback-only: short 200 ms HTTP budget; if Nektar is down or slow,
   silently returns None and never delays or blocks the chat.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

_LOCK = threading.Lock()
_SHARDS_CACHE: dict[str, Any] = {"ts": 0.0, "url": "", "token": "", "shards": []}
_SCHEMA_CACHE: dict[tuple[str, str, int], tuple[float, str]] = {}

_SHARDS_TTL_S = 30.0
_SCHEMA_TTL_S = 10.0
_DEFAULT_PREFETCH_MAX_TIER = 25
_MAX_PREFETCH_SHARDS_PER_TURN = 2

_NEKTAR_CONTEXT_HINTS = re.compile(
    r"\b(nektar|regelbuch|law\s*book|lawbook|shard|ledger|adjudicate|quittung|receipt|mangle)\b",
    re.IGNORECASE,
)


def reset_caches() -> None:
    """Clear in-memory shard and schema caches (for unit tests)."""
    with _LOCK:
        _SHARDS_CACHE.update({"ts": 0.0, "url": "", "token": "", "shards": []})
        _SCHEMA_CACHE.clear()


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        return parsed.scheme in ("http", "https") and host in ("127.0.0.1", "localhost", "::1")
    except Exception:  # noqa: BLE001
        return False


try:
    from .judge_tools import discover_loopback_daemon as _jt_discover_loopback_daemon
except ImportError:
    try:
        from judge_tools import discover_loopback_daemon as _jt_discover_loopback_daemon  # type: ignore[no-redef]
    except ImportError:
        _jt_discover_loopback_daemon = None  # type: ignore[assignment]


def _discover_daemon_endpoint(cfg: dict[str, Any]) -> tuple[str, str]:
    """Return `(base_url, bearer_token)` for the local loopback Nektar daemon, or ("", "")."""
    if callable(_jt_discover_loopback_daemon):
        return _jt_discover_loopback_daemon(cfg)
    explicit_url = str((cfg or {}).get("server_url") or os.environ.get("NEKTAR_SERVER_URL") or "").strip().rstrip("/")
    if explicit_url and not _is_loopback_url(explicit_url):
        return "", ""
    raw_testnet = (cfg or {}).get("testnet")
    is_test = (
        raw_testnet is True
        or (isinstance(raw_testnet, str) and raw_testnet.strip().lower() in ("1", "true", "yes"))
        or str((cfg or {}).get("network") or os.environ.get("NEKTAR_NETWORK") or "").strip().lower() in ("test", "testnet")
        or ":18430" in explicit_url
    )
    target_net = "test" if is_test else "main"
    default_url = "http://127.0.0.1:18430" if is_test else "http://127.0.0.1:18420"
    home = Path.home()
    p = home / ".nektar" / target_net / "daemon.json"
    token = ""
    found_url = ""
    try:
        if p.is_file():
            info = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(info, dict):
                u = str(info.get("url") or "").strip().rstrip("/")
                tok = str(info.get("authToken") or info.get("token") or "").strip()
                if explicit_url:
                    if u == explicit_url:
                        found_url = u
                        token = tok
                elif u and _is_loopback_url(u):
                    found_url = u
                    token = tok
    except Exception:  # noqa: BLE001
        pass
    url = explicit_url or found_url or default_url
    if not _is_loopback_url(url):
        return "", ""
    if not token:
        tok_file = home / ".nektar" / target_net / "http-token"
        try:
            if tok_file.is_file():
                token = tok_file.read_text(encoding="utf-8").strip()
        except OSError:
            token = ""
    return url, token


def _http_get_json(url: str, token: str, timeout_s: float) -> Optional[dict[str, Any]]:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, headers=headers, method="GET")
    with urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 — strictly validated loopback URL
        if getattr(resp, "status", 200) != 200:
            return None
        raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else None


def _extract_user_text(user_message: Any) -> str:
    if isinstance(user_message, str):
        return user_message
    if isinstance(user_message, list):
        parts: list[str] = []
        for item in user_message:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return ""


def _history_already_has_schema(conversation_history: Any, shard: str) -> bool:
    if not isinstance(conversation_history, list):
        return False
    marker = f'[NEKTAR PREFETCHED SCHEMA (shard="{shard}"'
    for msg in conversation_history[-12:]:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if isinstance(content, str) and marker in content:
            return True
        if isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str) and marker in part["text"]:
                    return True
    return False


def _match_shards_in_text(text: str, shards: list[str]) -> list[str]:
    if not text or not shards:
        return []
    lowered = text.lower()
    has_nektar_hint = bool(_NEKTAR_CONTEXT_HINTS.search(text))
    matched: list[str] = []
    # Match longer shard names first so e.g. `semir-trail-v2` wins over `semir-trail`.
    for sh in sorted(shards, key=len, reverse=True):
        s = sh.strip()
        if not s or len(s) < 3:
            continue
        if s.lower() == "default" and not has_nektar_hint:
            continue
        if s.lower() not in lowered:
            continue
        # Require token boundaries around the shard slug so substrings don't misfire.
        pat = r"(?<![A-Za-z0-9_-])" + re.escape(s) + r"(?![A-Za-z0-9_-])"
        if re.search(pat, text, re.IGNORECASE):
            matched.append(s)
            if len(matched) >= _MAX_PREFETCH_SHARDS_PER_TURN:
                break
    return matched


def _format_compact_schema(shard: str, max_tier: int, data: dict[str, Any]) -> str:
    preds = [str(p) for p in (data.get("predicates") or []) if p]
    prohibs = [str(p) for p in (data.get("prohibitions") or []) if p]
    req_inputs = [str(p) for p in (data.get("requiredInputs") or []) if p]
    rules_by_tier = data.get("rulesByTier") or {}
    samples = [str(f) for f in (data.get("sampleFacts") or []) if f][:8]

    lines = [
        f'[NEKTAR PREFETCHED SCHEMA (shard="{shard}", Working Memory only; Locked Vault secrets hidden)]'
    ]
    if preds:
        lines.append("Predicates: " + ", ".join(preds))
    if prohibs:
        lines.append("Prohibitions (Public): " + ", ".join(prohibs))
    if req_inputs:
        lines.append("Required queryFacts: " + ", ".join(req_inputs))
    if isinstance(rules_by_tier, dict):
        for t_key in sorted(rules_by_tier.keys(), key=lambda x: int(x) if str(x).isdigit() else 999):
            t_int = int(t_key) if str(t_key).isdigit() else 999
            if t_int > max_tier:
                continue  # defense-in-depth: never render rules above maxTier
            clauses = rules_by_tier.get(t_key) or []
            if clauses:
                zone = "Public" if t_int == 0 else ("Working Memory" if t_int <= 25 else "Locked Vault")
                lines.append(f"Rules({zone}): " + " | ".join(str(c) for c in clauses[:12]))
    if samples:
        lines.append("Sample facts: " + "; ".join(samples))
    lines.append(
        "-> Schema is already loaded above: call nektar_adjudicate directly "
        "(batch >=2 cases via queries: [...]) without calling nektar_ledger(action='schema') first, "
        "unless Locked Vault access is explicitly needed."
    )
    return "\n".join(lines)


def prefetch_lawbook_schema_context(
    user_message: Any,
    conversation_history: Any,
    cfg: dict[str, Any],
    *,
    http_get_fn: Optional[Callable[[str, str, float], Optional[dict[str, Any]]]] = None,
    now_fn: Callable[[], float] = time.monotonic,
) -> Optional[str]:
    """Return a compact GGM-bounded schema context block if `user_message` names a local shard."""
    text = _extract_user_text(user_message).strip()
    if not text:
        return None
    fetcher = http_get_fn or _http_get_json
    now = now_fn()

    url, token = _discover_daemon_endpoint(cfg)
    if not url:
        return None

    with _LOCK:
        cache_valid = (
            _SHARDS_CACHE["url"] == url
            and (now - float(_SHARDS_CACHE["ts"])) < _SHARDS_TTL_S
        )
        shards: list[str] = list(_SHARDS_CACHE["shards"]) if cache_valid else []

    if not cache_valid:
        try:
            listed = fetcher(f"{url}/v1/lawbooks", token, 0.15)
            raw_shards = (listed or {}).get("shards") if isinstance(listed, dict) else None
            shards = [str(s).strip() for s in (raw_shards or []) if str(s).strip()]
        except Exception:  # noqa: BLE001
            shards = []
        with _LOCK:
            _SHARDS_CACHE.update({"ts": now, "url": url, "token": token, "shards": shards})

    matched = _match_shards_in_text(text, shards)
    if not matched:
        return None

    blocks: list[str] = []
    max_tier = _DEFAULT_PREFETCH_MAX_TIER
    for shard in matched:
        if _history_already_has_schema(conversation_history, shard):
            continue
        cache_key = (url, shard, max_tier)
        cached_block = ""
        with _LOCK:
            hit = _SCHEMA_CACHE.get(cache_key)
            if hit and (now - hit[0]) < _SCHEMA_TTL_S:
                cached_block = hit[1]
        if cached_block:
            blocks.append(cached_block)
            continue
        try:
            schema_url = f"{url}/v1/lawbook/{quote(shard, safe='')}/schema?maxTier={max_tier}"
            data = fetcher(schema_url, token, 0.25)
            if not isinstance(data, dict) or not (data.get("predicates") or data.get("rulesByTier")):
                continue
            block = _format_compact_schema(shard, max_tier, data)
            with _LOCK:
                if len(_SCHEMA_CACHE) > 64:
                    _SCHEMA_CACHE.clear()
                _SCHEMA_CACHE[cache_key] = (now, block)
            blocks.append(block)
        except Exception:  # noqa: BLE001
            continue

    return "\n\n".join(blocks) if blocks else None
