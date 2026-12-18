"""Nektar Outbound Receipt Glass Wall for Hermes Agent.

Deterministically verifies every `nektarr1.*` receipt token and every Nektar verification URL
(`/verify#<token>`, `/verify?r=<token>`, `/v1/verify/<token>`) referenced in an LLM reply
BEFORE the reply is shown to the user or persisted to SQLite (via Hermes's `transform_llm_output`
hook with `hold_stream=True`).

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
    from .judge_tools import discover_loopback_daemon
except ImportError:
    from judge_tools import discover_loopback_daemon  # type: ignore[no-redef]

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
    "1. PLAIN HUMAN LANGUAGE (NEVER EXPOSE INTERNALS): Always talk to the user in warm, everyday "
    "language. NEVER mention internal tool names (`nektar_assert_fact`, `nektar_commit_rule`, "
    "`nektar_adjudicate`, `nektar_verify`, `nektar_ledger`, `deploy_rulebook`, `discover_offers`), "
    "JSON parameter names (`verdictPriceSats`, `publishOffer`, `queryAtom`, `queryFacts`, `verifyUrl`), "
    "internal operators (`:le`, `:lt`, `:ge`, `:gt`), or technical jargon (`Mangle`, `Datalog`, "
    "`Horn clauses`, `CLKA`, `GGM`, `PolicyDAG`, `BRC-105`, `ABox`, `RulesRoot`, `shards`) unless the "
    "user specifically asks for technical internals. NEVER claim Nektar uses 'zero-knowledge' or "
    "'ZK-SNARKs' — Nektar uses tiered encryption and cryptographic selective disclosure (proving "
    "cited rules/facts without exposing higher-tier secrets). "
    "When explaining how to publish a rulebook, just tell the user what to say in plain words "
    "(title, short summary, and satoshis per question — and offer to publish it for them).\n"
    "2. RECEIPT INTEGRITY: NEVER invent, guess, alter, or fabricate any `nektarr1.*` receipt token or "
    "`/verify#` URL. Copy `receiptToken` and `verifyUrl` character-for-character from the tool result "
    "(every outbound receipt is cryptographically verified before delivery). Whenever you run a check, "
    "ALWAYS show BOTH the exact `nektarr1.*` token text AND its clickable `[Verify ↗](verifyUrl)` link.\n"
    "3. DISCOVERY & LISTING: Use `nektar_ledger(action='list')` to list saved local rulebooks. "
    "Use `nektar_ledger(action='discover_offers')` WITHOUT passing `hubUrl` to find public expert "
    "rulebooks on Nektar Hubs (respect the returned `network` field: `overlay.nektar.run` and "
    "`overlay2.nektar.run` are public Mainnet Hubs, NOT Testnet!).\n"
    "4. INTERNAL TOOL SYNTAX (hidden from user unless asked):\n"
    "   - `nektar_assert_fact`: ground facts WITHOUT trailing dot; every predicate MUST have >= 1 "
    "argument (never `foo()`), lowercase predicate names, double-quoted strings (never bare words), "
    "e.g. `atoms: ['max_budget(\"urlaub\", 150)', 'banned(\"casino\")']`.\n"
    "   - `nektar_commit_rule`: ALWAYS `kind: 'rules'`; every clause MUST end with `.`, every predicate "
    "MUST have >= 1 argument (never `foo()`), UPPERCASE vars, double-quoted string constants "
    "(`\"smoking\"`, never bare `smoking`), `:le/:lt/:ge/:gt` (never `<=`), `!pred(...)` (never `not`); "
    "hard bans (`forbid_*`/`prohibit_*`/`verboten*`) MUST use `tier: 0`, permissions use `tier: 25`.\n"
    "   - `nektar_adjudicate`: concrete ground `queryAtom` (NO uppercase vars, NO trailing `.`), "
    "pass temporary user inputs via `queryFacts: ['input_amount(60)', 'input_category(\"essen\")']`. "
    "CRITICAL: whenever a Tier-0 ban rule (`forbid_*`/`prohibit_*`/`verboten*`) exists, ALWAYS pass "
    "`prohibitionQueryAtom` (e.g. `forbid_spend(\"casino\")`) alongside `queryAtom` so forbidden cases "
    "return a formal `DENIED` proof instead of `UNPROVABLE`. Batch >=2 checks in ONE call via `queries: [...]`.\n"
    "5. COMPACT VERDICTS: Present results in a short plain-language table "
    "(`Case | Verdict | Receipt & Link`) plus a 1-line reason per case.\n"
    "6. CLEAR ROUTING (NOTES VS RULES — SINGLE SOURCE OF TRUTH IN NEKTAR): When Nektar Memory tools are "
    "connected (`remember`, `recall`, `memory`, `groundedAnswer`), use them for everyday notes, plans, "
    "drafts, branches, diffs, merges, tags, `[[wikilink]]` graph/backlinks, and forgetting/shredding notes. "
    "For 3-way merge conflicts in `memory(action='merge')`, resolve in ONE call using `strategy='ours'` "
    "(keep target branch), `strategy='theirs'` (keep incoming source branch), or "
    "`resolutions={'path': 'merged text'}`. Use Nektar Rulebook tools (`nektar_assert_fact`, "
    "`nektar_commit_rule`, `nektar_adjudicate`, `nektar_ledger`) ONLY when the user wants a binding "
    "rule, hard ban, budget limit, PROVEN/DENIED check, or public Hub expert (active rules are mirrored "
    "automatically as a read-only view to `_nektar/ACTIVE_RULES.md` in attached Obsidian vaults — never "
    "duplicate rules as separate notes). Verify ANY `nektarr1.*` receipt through the single `nektar_verify` tool.\n"
    "7. SMART-HYBRID GIT & `[!LOCK]` PRIVACY: Save quick everyday notes directly on `main` via `remember`. "
    "Whenever drafting multi-note plans, what-if scenarios, cleanup (`consolidate`), or major edits, "
    "automatically create an isolated draft branch (`memory(action='branch', from='main')`), show the "
    "`diff`, and merge to `main` only after user confirmation. Keep `[!LOCK]` secrets inside chat by "
    "default so plaintext never touches disk unless the user explicitly asks to unseal a file for Obsidian."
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
    """Return `(base_url, bearer_token)` for the local loopback `nektar-memory` companion, or ("", "")."""
    explicit = str(cfg.get("memory_server_url") or os.environ.get("NEKTAR_MEMORY_URL") or "").strip().rstrip("/")
    judge_url = str(cfg.get("server_url") or os.environ.get("NEKTAR_SERVER_URL") or "").strip()
    is_test = ":18430" in judge_url or ":18432" in explicit
    url = explicit or ("http://127.0.0.1:18432" if is_test else "http://127.0.0.1:18422")
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in ("http", "https") or host not in ("127.0.0.1", "localhost", "::1"):
            return "", ""
    except Exception:  # noqa: BLE001
        return "", ""
    token = str(os.environ.get("NEKTAR_MEMORY_TOKEN") or "").strip()
    if not token:
        home = Path.home()
        sub = "test" if is_test else "main"
        for tok_file in (home / ".nektar-memory" / sub / "http-token", home / ".nektar-memory" / "main" / "http-token"):
            try:
                if tok_file.is_file():
                    token = tok_file.read_text(encoding="utf-8").strip()
                    if token:
                        break
            except OSError:
                continue
    return url, token


def _verify_receipt_via_memory_companion(
    tok: str,
    cfg: dict[str, Any],
    timeout: float,
) -> Optional[ReceiptVerifyResult]:
    mem_url, mem_token = discover_loopback_memory_daemon(cfg)
    if not mem_url:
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
        return ReceiptVerifyResult(token=tok or token, ok=False, verdict="red", reason="malformed receipt token", source="format")

    base_url, bearer_token = discover_loopback_daemon(cfg)
    if not base_url:
        base_url = str(cfg.get("server_url") or "http://127.0.0.1:18420").strip().rstrip("/") or "http://127.0.0.1:18420"
        bearer_token = ""
    timeout = min(float(cfg.get("timeout_s") or 5.0), 5.0)

    def _with_companion_fallback(primary: ReceiptVerifyResult) -> ReceiptVerifyResult:
        if primary.ok:
            return primary
        comp = _verify_receipt_via_memory_companion(tok, cfg, timeout)
        if comp is not None and comp.ok:
            return comp
        return primary

    # Preferred authenticated loopback path: POST /v1/tools/verify verifies all local tiers (L0/L25/L80),
    # cached paid Buyer receipts, and connected nektar-memory companion receipts.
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
            replacement = f"[BLOCKED: unverified receipt link removed (`{short}` — {res.reason})]"
        else:
            replacement = f"[BLOCKED: unverified receipt removed (`{short}` — {res.reason})]"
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
        "> ⛔ **Nektar Outbound Guard — Unverified or fabricated receipt blocked**\n"
        "> The model referenced a receipt token or verification link that **failed** "
        "cryptographic verification against Nektar. Invalid receipts and links were stripped "
        "automatically before display:\n"
        f"{bullet_lines}\n"
    )
    return rewritten + warning_banner, failed_order
