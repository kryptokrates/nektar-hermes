"""Nektar Epistemic Minimalism Outbound Guard for Hermes Agent (arXiv:2506.13246v1 §4).

Deterministically verifies every `nektarr1.*` Reconstructive Certificate token and every Nektar
verification URL (`/verify#<token>`, `/verify?r=<token>`, `/v1/verify/<token>`) referenced in an
LLM reply BEFORE the reply is shown to the user or persisted to SQLite (via Hermes's
`transform_llm_output` hook with `hold_stream=True`). Any token lacking a valid Merkle / signature
verification proof is discarded under §4 Epistemic Minimalism.

Security invariants:
1. Zero-trust against LLM hallucinations: never trusts a receipt string or verify link emitted by
   an LLM unless the local Nektar verifier cryptographically confirms `ok == true` AND
   `verdict in ("green", "amber")`.
2. Fail-closed on unreachable verifier, HTTP errors, malformed tokens, or exceptions: any unverified
   receipt token or verify link is stripped/neutralized and flagged with a clear Nektar Outbound
   Guard warning.
3. Fast path (< 0.1ms): normal replies without `nektarr1.` or `/verify` pass through untouched with
   zero network or subprocess calls.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Callable, NamedTuple, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlparse
from urllib.request import Request, urlopen

try:
    from .judge_tools import _is_loopback_url, discover_loopback_daemon, resolve_target_network
except ImportError:
    from judge_tools import (  # type: ignore[no-redef]
        _is_loopback_url,
        discover_loopback_daemon,
        resolve_target_network,
    )

# Bare nektarr1.<payload> tokens (at least 8 payload chars so generic docs like `nektarr1.*` are ignored).
_RE_BARE_TOKEN = re.compile(r"(?<![A-Za-z0-9_.-])(nektarr1\.[A-Za-z0-9_-]{8,})\b")

# Verification URLs that carry an explicit receipt token in fragment, query, or /v1/verify/<token> path.
# Bare docs links like `http://127.0.0.1:18420/verify` (with no token) are intentionally NOT matched.
_VERIFY_URL_BODY = (
    r"https?://(?:"
    r"(?:127\.0\.0\.1|localhost)(?::\d+)?/(?:verify(?:#|\?(?:[^\s)\"']*?&)?(?:r|token)=)|v1/verify/)"
    r"|(?:verify\.)?nektar\.run/(?:verify/?)?(?:#|\?(?:[^\s)\"']*?&)?(?:r|token)=)"
    r")([^\s)\"'>\]`]+)"
)
_RE_MD_VERIFY_LINK = re.compile(r"\[([^\]]*)\]\((" + _VERIFY_URL_BODY + r")\)")
_RE_RAW_VERIFY_URL = re.compile(_VERIFY_URL_BODY)

_VALID_TOKEN_FORMAT = re.compile(r"^nektarr1\.[A-Za-z0-9_-]{8,}$")

RECEIPT_INTEGRITY_PROMPT = (
    "NEKTAR GUIDELINES:\n"
    "1. PLAIN HUMAN LANGUAGE: Talk in clear, everyday language. Do not expose internal tool/JSON names "
    "(`nektar_rules`, `nektar_adjudicate`, `nektar_verify`, `verdictPriceSats`, `queryAtom`, `queryFacts`, "
    "`:le/:lt/:ge/:gt`) or crypto/Datalog jargon (`Mangle`, `Horn clauses`, `CLKA`, `GGM`, `PolicyDAG`, "
    "`ABox`, `RulesRoot`) unless the user asks for internals. NEVER claim Nektar uses 'zero-knowledge' or "
    "'ZK-SNARKs' — Nektar uses Access Lattice encryption and cryptographic selective disclosure.\n"
    "2. PROOF INTEGRITY: NEVER invent, guess, or alter any `nektarr1.*` proof token or `/v1/verify/` URL. "
    "Copy `receiptToken` and `verifyUrl` verbatim from tool results (outbound proofs are cryptographically "
    "verified before delivery). When reporting a check, show both the exact `nektarr1.*` token and `[Verify](verifyUrl)`.\n"
    "3. DISCOVERY & LISTING: Use `nektar_rules(action='list')` for local Rules and "
    "`nektar_rules(action='discover_offers')` (without `hubUrl`) for public expert Rules on Nektar Mainnet "
    "Hubs (`overlay.nektar.run`, `overlay2.nektar.run`).\n"
    "4. INTERNAL TOOL SYNTAX:\n"
    "   - `nektar_rules(action='add_facts')`: ground atoms WITHOUT trailing `.`; >=1 arg (never `foo()`), lowercase "
    "predicates, double-quoted strings (`atoms: ['max_budget(\"trip\", 150)', 'banned(\"casino\")']`).\n"
    "   - `nektar_rules(action='add_rules')`: every clause ends with `.`, >=1 arg, UPPERCASE vars, double-quoted "
    "strings, `:le/:lt/:ge/:gt` (never `<=`), `!pred(...)` (never `not`); hard bans (`forbid_*`/`prohibit_*`) "
    "MUST use `zone: 'public'`, permissions use `zone: 'context'`.\n"
    "   - `nektar_adjudicate`: concrete ground `queryAtom` (no vars, no trailing `.`), temporary inputs via "
    "`queryFacts: ['input_amount(60)']`. Whenever a Public-zone `forbid_*`/`prohibit_*` rule exists, ALWAYS pass "
    "`prohibitionQueryAtom` alongside `queryAtom` so prohibited cases return `DENIED` instead of `UNPROVABLE`. "
    "Batch >=2 checks in one call via `queries: [...]`.\n"
    "5. COMPACT VERDICTS: Present multi-case checks as a concise table (`Case | Verdict | Proof & Link`).\n"
    "6. ROUTING (MEMORY FRAGMENTS VS POLICY GRAPH): Use Nektar Memory tools (`remember`, `recall`, `groundedAnswer`, "
    "`spaces`, `hygiene`, `handoff`) for immutable, hash-addressed **Memory Fragments** (`space#seq`, `HDP`, "
    "`Refines`/`supersedes` DAG edges, Contextual Drift checks, Reconstructive Certificates, and Delegated Graph Instances). Use Nektar Policy Graph tools "
    "(`nektar_rules`, `nektar_adjudicate`) ONLY for binding rules, bans, budgets, or formal `PROVEN`/`DENIED` checks. "
    "Verify any `nektarr1.*` token via `nektar_verify`.\n"
    "7. IMMUTABLE FRAGMENTS & `[!LOCK]` PRIVACY: Always cite fragments by `space#seq` (never assume files on disk "
    "are truth); replace outdated knowledge via `supersedes` (append-only DAG edge). Keep `[!LOCK]` secrets sealed "
    "by default unless the user explicitly asks to unseal."
)


class ReceiptVerifyResult(NamedTuple):
    token: str
    ok: bool
    verdict: str
    reason: str
    source: str = "http"


def _clean_extracted_token(raw: str) -> str:
    cleaned = unquote(raw.strip()).rstrip(".,;!?)]>\"'`")
    # Strip trailing query/fragment glue if someone appended extra params after token
    for sep in ("&", "#"):
        if sep in cleaned:
            cleaned = cleaned.split(sep, 1)[0]
    return cleaned.strip()


def _short_token_label(tok: str) -> str:
    if len(tok) <= 20:
        return tok
    return f"{tok[:16]}…"


def _parse_verify_json(token: str, raw_text: str, source: str) -> ReceiptVerifyResult:
    try:
        data = json.loads(raw_text)
    except Exception as exc:  # noqa: BLE001
        return ReceiptVerifyResult(token=token, ok=False, verdict="red", reason=f"invalid verifier JSON ({exc})", source=source)
    if not isinstance(data, dict):
        return ReceiptVerifyResult(token=token, ok=False, verdict="red", reason="invalid verifier response", source=source)
    ok_val = data.get("ok") is True
    verdict = str(data.get("verdict") or ("red" if not ok_val else "")).strip().lower()
    reason = str(data.get("reason") or data.get("error") or "").strip()
    if ok_val and verdict in ("green", "amber"):
        return ReceiptVerifyResult(token=token, ok=True, verdict=verdict, reason=reason or "verified", source=source)
    if not reason:
        reason = f"verdict={verdict or 'red'}"
    return ReceiptVerifyResult(token=token, ok=False, verdict=verdict or "red", reason=reason, source=source)


def verify_receipt_via_cli(
    token: str,
    cfg: dict[str, Any],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> ReceiptVerifyResult:
    bin_path = str(cfg.get("nektar_bin") or "").strip()
    if not bin_path or not Path(bin_path).is_file():
        return ReceiptVerifyResult(token=token, ok=False, verdict="red", reason="Nektar verifier unreachable", source="cli")
    cmd = [bin_path, "verify", "-token", token, "--json"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=min(float(cfg.get("timeout_s") or 5.0), 8.0),
            env=env_fn() if callable(env_fn) else None,
            check=False,
        )
    except Exception as exc:  # noqa: BLE001
        return ReceiptVerifyResult(token=token, ok=False, verdict="red", reason=f"verifier CLI error ({exc})", source="cli")
    stdout = (proc.stdout or "").strip()
    if stdout:
        res = _parse_verify_json(token, stdout, "cli")
        if res.ok and proc.returncode == 0:
            return res
        return ReceiptVerifyResult(token=token, ok=False, verdict=res.verdict or "red", reason=res.reason, source="cli")
    err_msg = (proc.stderr or "").strip() or f"verifier exited {proc.returncode}"
    return ReceiptVerifyResult(token=token, ok=False, verdict="red", reason=err_msg, source="cli")


def discover_loopback_memory_daemon(cfg: dict[str, Any]) -> tuple[str, str]:
    """Return `(base_url, bearer_token)` for the local loopback `nektar-memory` companion, or ("", "").

    Strictly isolates `main` (:18422, `~/.nektar-memory/main/http-token`) and
    `test` (:18432, `~/.nektar-memory/test/http-token`) with zero cross-network fallback.
    """
    explicit = str((cfg or {}).get("memory_server_url") or os.environ.get("NEKTAR_MEMORY_URL") or "").strip().rstrip("/")
    judge_url = str((cfg or {}).get("server_url") or os.environ.get("NEKTAR_SERVER_URL") or "").strip().rstrip("/")
    if explicit and not _is_loopback_url(explicit):
        return "", ""
    if not explicit and judge_url and not _is_loopback_url(judge_url):
        return "", ""

    target_net = resolve_target_network(cfg, explicit, judge_url)
    url = explicit or ("http://127.0.0.1:18432" if target_net == "test" else "http://127.0.0.1:18422")
    if not _is_loopback_url(url):
        return "", ""

    token = str(os.environ.get("NEKTAR_MEMORY_TOKEN") or "").strip()
    if not token:
        tok_file = Path.home() / ".nektar-memory" / target_net / "http-token"
        try:
            if tok_file.is_file():
                token = tok_file.read_text(encoding="utf-8").strip()
        except OSError:
            token = ""
    return url, token


def _verify_receipt_via_memory_companion(
    tok: str,
    cfg: dict[str, Any],
    timeout: float,
) -> Optional[ReceiptVerifyResult]:
    mem_url, mem_token = discover_loopback_memory_daemon(cfg)
    if not mem_url or not _is_loopback_url(mem_url):
        return None
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Nektar-No-Companion-Forward": "1",
    }
    if mem_token:
        headers["Authorization"] = f"Bearer {mem_token}"
    req = Request(
        f"{mem_url}/v1/verify",
        data=json.dumps({"token": tok}).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(req, timeout=min(timeout, 2.5)) as resp:  # noqa: S310 — validated loopback URL
            body = resp.read(256 * 1024).decode("utf-8", errors="replace")
            res = _parse_verify_json(tok, body, "memory-http")
            if res.ok:
                return res
    except Exception:  # noqa: BLE001
        return None
    return None


def verify_receipt_token(
    token: str,
    cfg: dict[str, Any],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> ReceiptVerifyResult:
    tok = _clean_extracted_token(token)
    if not tok or not _VALID_TOKEN_FORMAT.match(tok):
        return ReceiptVerifyResult(token=tok or token, ok=False, verdict="red", reason="malformed proof token", source="format")

    base_url, bearer_token = discover_loopback_daemon(cfg)
    if not base_url or not _is_loopback_url(base_url):
        # Strictly refuse non-loopback HTTP verification endpoints — never leak receipt tokens
        # off-box or trust remote {"ok": true} responses; fall through strictly to local offline CLI.
        cli_res = verify_receipt_via_cli(tok, cfg, env_fn=env_fn)
        if cli_res.ok:
            return cli_res
        configured_url = str((cfg or {}).get("server_url") or os.environ.get("NEKTAR_SERVER_URL") or "").strip()
        if configured_url and not _is_loopback_url(configured_url):
            return ReceiptVerifyResult(
                token=tok,
                ok=False,
                verdict="red",
                reason="refusing non-loopback server_url for proof verification",
                source="loopback-guard",
            )
        return cli_res
    timeout = min(float(cfg.get("timeout_s") or 5.0), 5.0)

    def _with_companion_fallback(primary: ReceiptVerifyResult) -> ReceiptVerifyResult:
        if primary.ok:
            return primary
        comp = _verify_receipt_via_memory_companion(tok, cfg, timeout)
        if comp is not None and comp.ok:
            return comp
        return primary

    # Preferred authenticated loopback path: POST /v1/tools/verify verifies all local Access Levels
    # in the Access Lattice (Public / Context / Vault), cached paid Buyer receipts, and connected nektar-memory receipts.
    if bearer_token:
        post_url = f"{base_url}/v1/tools/verify"
        post_body = json.dumps({"action": "token", "token": tok}).encode("utf-8")
        post_req = Request(
            post_url,
            data=post_body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Bearer {bearer_token}",
            },
            method="POST",
        )
        try:
            with urlopen(post_req, timeout=timeout) as resp:  # noqa: S310 — validated loopback URL
                body = resp.read(256 * 1024).decode("utf-8", errors="replace")
                return _with_companion_fallback(_parse_verify_json(tok, body, "http"))
        except HTTPError as exc:
            if exc.code not in (404, 405, 501):
                try:
                    body = exc.read(64 * 1024).decode("utf-8", errors="replace")
                except Exception:  # noqa: BLE001
                    body = ""
                if body.strip().startswith("{"):
                    return _with_companion_fallback(_parse_verify_json(tok, body, "http"))
        except (URLError, TimeoutError, OSError):
            return _with_companion_fallback(verify_receipt_via_cli(tok, cfg, env_fn=env_fn))
        except Exception:  # noqa: BLE001
            pass

    url = f"{base_url}/v1/verify/{quote(tok, safe='')}"
    headers = {"Accept": "application/json"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    req = Request(url, headers=headers, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:  # noqa: S310 — operator-configured Nektar verifier endpoint
            body = resp.read(256 * 1024).decode("utf-8", errors="replace")
            return _with_companion_fallback(_parse_verify_json(tok, body, "http"))
    except HTTPError as exc:
        try:
            body = exc.read(64 * 1024).decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            body = ""
        if body.strip().startswith("{"):
            return _with_companion_fallback(_parse_verify_json(tok, body, "http"))
        return _with_companion_fallback(
            ReceiptVerifyResult(token=tok, ok=False, verdict="red", reason=f"HTTP {exc.code} from verifier", source="http")
        )
    except (URLError, TimeoutError, OSError):
        # Daemon unreachable over HTTP: try nektar-memory companion and local CLI verifier (still fail-closed).
        return _with_companion_fallback(verify_receipt_via_cli(tok, cfg, env_fn=env_fn))
    except Exception as exc:  # noqa: BLE001
        return _with_companion_fallback(
            ReceiptVerifyResult(token=tok, ok=False, verdict="red", reason=f"verifier error ({exc})", source="http")
        )


def has_candidate_receipts_or_links(text: str) -> bool:
    if not text:
        return False
    return ("nektarr1." in text) or ("/verify" in text)


def guard_llm_output(
    text: str,
    cfg: dict[str, Any],
    *,
    verifier: Optional[Callable[[str, dict[str, Any]], ReceiptVerifyResult]] = None,
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> tuple[Optional[str], list[ReceiptVerifyResult]]:
    """Inspect *text* for receipt tokens and verify URLs.

    Returns ``(None, [])`` when the text has no receipts/verify-links OR when every referenced
    receipt cryptographically verifies as ``ok=True`` with ``verdict in ("green", "amber")``.
    Returns ``(sanitized_text, failed_results)`` when one or more receipts/links fail verification.
    """
    if not has_candidate_receipts_or_links(text):
        return None, []

    verify_fn = verifier or (lambda t, c: verify_receipt_token(t, c, env_fn=env_fn))
    cache: dict[str, ReceiptVerifyResult] = {}
    failed_order: list[ReceiptVerifyResult] = []
    failed_seen: set[str] = set()

    def check(raw_tok: str) -> ReceiptVerifyResult:
        tok = _clean_extracted_token(raw_tok)
        key = tok or raw_tok.strip()
        if key not in cache:
            res = verify_fn(tok, cfg)
            cache[key] = res
            if not res.ok and key not in failed_seen:
                failed_seen.add(key)
                failed_order.append(res)
        return cache[key]

    # Use unique sentinel placeholders during the 3-stage rewrite so later regex passes never
    # re-match the short token preview embedded inside our own [BLOCKED: ...] marker.
    placeholders: dict[str, str] = {}

    def make_placeholder(res: ReceiptVerifyResult, kind: str) -> str:
        idx = len(placeholders)
        sentinel = f"\x00NEKTAR_BLOCKED_{idx}\x00"
        short = _short_token_label(res.token)
        if kind == "link":
            replacement = f"[BLOCKED: unverified proof link removed (`{short}` — {res.reason})]"
        else:
            replacement = f"[BLOCKED: unverified proof removed (`{short}` — {res.reason})]"
        placeholders[sentinel] = replacement
        return sentinel

    def repl_md_link(m: re.Match[str]) -> str:
        res = check(m.group(3))
        if res.ok:
            return m.group(0)
        return make_placeholder(res, "link")

    def repl_raw_url(m: re.Match[str]) -> str:
        res = check(m.group(1))
        if res.ok:
            return m.group(0)
        return make_placeholder(res, "link")

    def repl_bare_token(m: re.Match[str]) -> str:
        res = check(m.group(1))
        if res.ok:
            return m.group(0)
        return make_placeholder(res, "token")

    rewritten = _RE_MD_VERIFY_LINK.sub(repl_md_link, text)
    rewritten = _RE_RAW_VERIFY_URL.sub(repl_raw_url, rewritten)
    rewritten = _RE_BARE_TOKEN.sub(repl_bare_token, rewritten)

    if not failed_order:
        return None, []

    for sentinel, replacement in placeholders.items():
        rewritten = rewritten.replace(sentinel, replacement)

    bullet_lines = "\n".join(
        f"- `{_short_token_label(r.token)}` → **{r.verdict.upper()}** ({r.reason})"
        for r in failed_order
    )
    warning_banner = (
        "\n\n---\n"
        "> ⛔ **Nektar Outbound Guard — Unverified or fabricated proof blocked**\n"
        "> The model referenced a proof token or verification link that **failed** "
        "cryptographic verification against Nektar. Invalid proofs and links were stripped "
        "automatically before display:\n"
        f"{bullet_lines}\n"
    )
    return rewritten + warning_banner, failed_order
