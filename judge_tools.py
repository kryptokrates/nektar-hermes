"""Native Hermes tool registrations for the local Nektar Robot Judge daemon (v0.1.0 experimental).

Exposes the 5 Glass Wall Robot Judge tools directly via `ctx.register_tool(...)` so users install
a single Hermes plugin (`nektar`) with zero manual MCP wiring:
  - nektar_assert_fact
  - nektar_commit_rule
  - nektar_adjudicate
  - nektar_verify
  - nektar_ledger

Security invariants:
1. Strict loopback-only transport: refuses any non-loopback `server_url` (never sends tool calls
   or auth tokens to remote hosts directly from Python).
2. Explicit human-approval helper (`mainnet_approval_reason`): paid Hub adjudications, direct BSV
   anchoring, public Hub offer publish/revoke, and epoch key rotations return Hermes's native
   `{"action": "approve", "message": ...}` directive in `pre_tool_call` so the user approves
   every potentially spend-bearing Mainnet action (and unattended/cron runs fail closed).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

_PAID_OR_CHAIN_LEDGER_ACTIONS = frozenset({
    "anchor",
    "publish_offer",
    "revoke_offer",
    "rotate_epoch",
})

NEKTAR_TOOL_NAMES: tuple[str, ...] = (
    "nektar_assert_fact",
    "nektar_commit_rule",
    "nektar_adjudicate",
    "nektar_verify",
    "nektar_ledger",
)


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        return parsed.scheme in ("http", "https") and host in ("127.0.0.1", "localhost", "::1")
    except Exception:  # noqa: BLE001
        return False


def _read_http_token_near(daemon_json_path: Path) -> str:
    tok_path = daemon_json_path.parent / "http-token"
    try:
        if tok_path.is_file():
            return tok_path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    return ""


def discover_loopback_daemon(cfg: dict[str, Any]) -> tuple[str, str]:
    """Return `(base_url, bearer_token)` for the local loopback Nektar daemon, or ("", "")."""
    explicit_url = str(cfg.get("server_url") or os.environ.get("NEKTAR_SERVER_URL") or "").strip().rstrip("/")
    home = Path.home()
    candidates = [
        home / ".nektar" / "active-daemon.json",
        home / ".nektar" / "main" / "daemon.json",
        home / ".nektar" / "test" / "daemon.json",
    ]
    found_url = ""
    token = ""
    for p in candidates:
        try:
            if not p.is_file():
                continue
            info = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(info, dict):
                continue
            u = str(info.get("url") or "").strip().rstrip("/")
            tok = str(info.get("authToken") or info.get("token") or "").strip()
            if not tok:
                tok = _read_http_token_near(p)
            if explicit_url:
                if u == explicit_url:
                    found_url = u
                    token = tok
                    break
            elif u and _is_loopback_url(u):
                found_url = u
                token = tok
                break
        except Exception:  # noqa: BLE001
            continue

    url = explicit_url or found_url or "http://127.0.0.1:18420"
    if not _is_loopback_url(url):
        return "", ""
    if not token:
        for tok_file in (home / ".nektar" / "main" / "http-token", home / ".nektar" / "test" / "http-token"):
            try:
                if tok_file.is_file():
                    token = tok_file.read_text(encoding="utf-8").strip()
                    if token:
                        break
            except OSError:
                continue
    return url, token


def mainnet_approval_reason(tool_name: str, tool_args: dict[str, Any]) -> Optional[str]:
    """Return a human-readable approval reason if *tool_name*/*tool_args* can spend BSV or mutate Hub/chain state.

    Returns ``None`` for purely local/read-only operations.
    """
    low = (tool_name or "").lower().strip()
    args = tool_args if isinstance(tool_args, dict) else {}

    if low in ("nektar_adjudicate", "adjudicate", "mcp__nektar__adjudicate"):
        hub_url = str(args.get("hubUrl") or "").strip()
        offer_id = str(args.get("offerId") or "").strip()
        if hub_url or offer_id:
            cap = args.get("maxPriceSats")
            cap_str = f"up to {cap} sats" if cap is not None else "up to default cap (100 sats)"
            target = offer_id or hub_url
            return (
                f"Paid external Nektar Hub query ({target}, {cap_str}). "
                "On the main network this spends real BSV satoshis via BRC-105 HTTP 402."
            )
        return None

    if low in ("nektar_assert_fact", "assert_fact", "mcp__nektar__assert_fact"):
        if args.get("anchor") is True:
            ledger = str(args.get("ledger") or "default")
            return (
                f"Anchor Nektar Law Book '{ledger}' on BSV. "
                "Direct on-chain anchoring spends real BSV satoshis on the main network when funded."
            )
        return None

    if low in ("nektar_commit_rule", "commit_rule", "mcp__nektar__commit_rule"):
        if args.get("anchor") is True:
            ledger = str(args.get("ledger") or "default")
            return (
                f"Anchor Nektar Law Book rules '{ledger}' on BSV. "
                "Direct on-chain anchoring spends real BSV satoshis on the main network when funded."
            )
        return None

    if low in ("nektar_ledger", "ledger", "mcp__nektar__ledger"):
        action = str(args.get("action") or "").strip().lower()
        ledger = str(args.get("ledger") or "default")
        if action in _PAID_OR_CHAIN_LEDGER_ACTIONS:
            return (
                f"Nektar ledger action '{action}' on '{ledger}'. "
                "On the main network this anchors on BSV, mutates public Hub offers, or rotates keys."
            )
        if action == "deploy_rulebook" and (args.get("anchorAfter") is True or args.get("publishOffer") is True):
            return (
                f"Deploy Nektar rulebook '{ledger}' with on-chain anchoring or public Hub publishing. "
                "On the main network this can spend real BSV satoshis or expose a public Hub offer."
            )
        return None

    return None


def call_nektar_tool(
    endpoint_tool: str,
    args: dict[str, Any],
    cfg: dict[str, Any],
    *,
    timeout_s: float = 30.0,
) -> str:
    """Invoke `POST <loopback>/v1/tools/<endpoint_tool>` on the local Nektar daemon and return JSON text."""
    base_url, token = discover_loopback_daemon(cfg)
    if not base_url:
        return json.dumps({
            "ok": False,
            "error": "Refusing non-loopback Nektar server_url; Nektar tools only talk to local 127.0.0.1/localhost.",
        })
    url = f"{base_url}/v1/tools/{endpoint_tool}"
    payload = json.dumps(args or {}, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, data=payload, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 — strictly validated loopback URL
            return resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
    except HTTPError as exc:
        try:
            body = exc.read(256 * 1024).decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            body = ""
        if body.strip().startswith("{"):
            return body
        return json.dumps({
            "ok": False,
            "error": f"Local Nektar daemon returned HTTP {exc.code}: {body.strip() or exc.reason}",
        })
    except (URLError, TimeoutError, OSError) as exc:
        return json.dumps({
            "ok": False,
            "error": (
                f"Local Nektar daemon unreachable at {base_url} ({exc}). "
                "Install Nektar from https://github.com/kryptokrates/nektar/releases and start it with `nektar serve`."
            ),
        })


TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "nektar_assert_fact",
        "endpoint": "assert_fact",
        "timeout_s": 20.0,
        "description": (
            "Commit strictly typed ground Mangle facts (no prose) into a local Nektar Law Book shard "
            "with CLKA tier encryption (0=public/prohibitions, 25=standard, 80=private). Supports batching via entries[]."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "ledger": {"type": "string", "description": "Law Book shard name (default: default)"},
                "tier": {"type": "integer", "description": "CLKA tier: 0=public/prohibitions, 25=standard, 80=private"},
                "domain": {"type": "string", "description": "Optional domain scope (default: general)"},
                "atoms": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": 'Strict ground Mangle atoms, e.g. ["allergy(\\"maya\\",\\"penicillin\\")"]',
                },
                "annotation": {"type": "string", "description": "Optional display note"},
                "entries": {
                    "type": "array",
                    "description": "Batch multiple tier fact groups in 1 call",
                    "items": {
                        "type": "object",
                        "properties": {
                            "tier": {"type": "integer"},
                            "domain": {"type": "string"},
                            "atoms": {"type": "array", "items": {"type": "string"}},
                            "annotation": {"type": "string"},
                        },
                    },
                },
                "anchor": {"type": "boolean", "description": "Anchor immediately on BSV (asks user approval)"},
            },
        },
    },
    {
        "name": "nektar_commit_rule",
        "endpoint": "commit_rule",
        "timeout_s": 20.0,
        "description": (
            "Commit stratified Google Mangle Horn clauses or PolicyDAG hard stops into a local Nektar Law Book. "
            "Prohibitions (forbid*/prohibit*/revoked) must be committed at Tier 0."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "ledger": {"type": "string", "description": "Law Book shard name"},
                "kind": {"type": "string", "description": "rules (default) | policy"},
                "tier": {"type": "integer", "description": "CLKA tier (0..100; prohibitions must be 0)"},
                "domain": {"type": "string", "description": "Optional domain scope"},
                "rules": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Stratified Mangle Horn clauses (:le/:lt/:ge/:gt, !negation)",
                },
                "entries": {
                    "type": "array",
                    "description": "Batch multiple tier rule groups in 1 call",
                    "items": {
                        "type": "object",
                        "properties": {
                            "kind": {"type": "string"},
                            "tier": {"type": "integer"},
                            "domain": {"type": "string"},
                            "rules": {"type": "array", "items": {"type": "string"}},
                        },
                    },
                },
                "anchor": {"type": "boolean", "description": "Anchor immediately on BSV (asks user approval)"},
            },
        },
    },
    {
        "name": "nektar_adjudicate",
        "endpoint": "adjudicate",
        "timeout_s": 45.0,
        "description": (
            "Run deterministic keyless CLKA/GGM Robot Judge adjudication returning strictly PROVEN, DENIED, or "
            "UNPROVABLE with inline receiptToken and verifyUrl. Supports queries[] batching (1..32 checks in 1 call), "
            "ephemeral input_*/req_*/case_* queryFacts, maxTier isolation, historical atAnchor replay, and paid "
            "external Hub offers (hubUrl + offerId + maxPriceSats; prompts user approval on Mainnet)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "ledger": {"type": "string", "description": "Law Book shard name"},
                "queryAtom": {"type": "string", "description": "Ground Mangle atom to prove/refute (omit when using queries[])"},
                "prohibitionQueryAtom": {"type": "string", "description": "Optional prohibition atom producing DENIED"},
                "queryFacts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Ephemeral input_*/req_*/case_* ground facts (not persisted)",
                },
                "queries": {
                    "type": "array",
                    "description": "Batch 1..32 ground queries against the same ledger in ONE call",
                    "items": {
                        "type": "object",
                        "required": ["queryAtom"],
                        "properties": {
                            "queryAtom": {"type": "string"},
                            "prohibitionQueryAtom": {"type": "string"},
                            "queryFacts": {"type": "array", "items": {"type": "string"}},
                        },
                    },
                },
                "maxTier": {"type": "integer", "description": "CLKA tier ceiling (e.g. 25 hides Tier 80 via GGM KeyRing)"},
                "atAnchor": {"type": "integer", "description": "Historical anchor batch N for time-travel replay"},
                "hubUrl": {"type": "string", "description": "Paid Hub mode: Hub URL hosting the offer"},
                "offerId": {"type": "string", "description": "Paid Hub mode: Offer ID (BRC-105 HTTP 402)"},
                "maxPriceSats": {"type": "integer", "description": "Paid Hub mode: max sats cap (default: 100)"},
                "keyRing": {"type": "object", "description": "Optional explicit signed GGM KeyRing JSON"},
                "includeBundle": {"type": "boolean", "description": "Include full AuditBundle JSON (omit for normal checks)"},
            },
        },
    },
    {
        "name": "nektar_verify",
        "endpoint": "verify",
        "timeout_s": 20.0,
        "description": (
            "Cryptographically verify one or more nektarr1.* receipt tokens, standalone .receipt.json AuditBundles, "
            "or offline signed Law Book .zip archives (via lawBookZipPath or lawBookZipBase64)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "token|bundle|lawbook|instance_dag (auto-detected)"},
                "token": {"type": "string", "description": "Single nektarr1.* receipt token"},
                "tokens": {"type": "array", "items": {"type": "string"}, "description": "Batch up to 32 nektarr1.* tokens"},
                "bundle": {"type": "object", "description": "Standalone .receipt.json AuditBundle"},
                "lawBookZipBase64": {"type": "string", "description": "Base64 signed .zip Law Book archive"},
                "lawBookZipPath": {"type": "string", "description": "Local file path to signed .zip Law Book archive"},
                "queryAtom": {"type": "string", "description": "Optional queryAtom for offline .zip UNPROVABLE replay"},
            },
        },
    },
    {
        "name": "nektar_ledger",
        "endpoint": "ledger",
        "timeout_s": 45.0,
        "description": (
            "Inspect Law Book schema/state/transitions, discover external Hub offers, export signed .zip snapshots, "
            "anchor on BSV, publish/revoke Hub offers, or deploy a full rulebook in one call."
        ),
        "parameters": {
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "description": (
                        "schema|state|transitions|anchor|export_zip|rotate_epoch|publish_offer|"
                        "discover_offers|offer_manifest|revoke_offer|deploy_rulebook|instance_dag"
                    ),
                },
                "ledger": {"type": "string", "description": "Law Book shard name"},
                "maxTier": {"type": "integer", "description": "For action=schema: CLKA tier ceiling (e.g. 25 hides Tier 80)"},
                "includeRules": {"type": "boolean", "description": "For action=state: inline visible predicates & rules"},
                "includeTransitions": {"type": "boolean", "description": "For action=state|anchor: include transition history"},
                "async": {"type": "boolean", "description": "For action=anchor|deploy_rulebook: queue anchor asynchronously"},
                "hubUrl": {"type": "string", "description": "Hub URL for offer/deploy actions"},
                "offerId": {"type": "string", "description": "Offer ID for publish/manifest/revoke"},
                "title": {"type": "string", "description": "Offer title"},
                "summary": {"type": "string", "description": "Offer summary"},
                "tunnel": {"type": "boolean", "description": "Enable outbound Hub reverse-tunnel (no public port)"},
                "maxPublicTier": {"type": "integer", "description": "Highest public tier exposed on Hub (default: 25)"},
                "verdictPriceSats": {"type": "integer", "description": "BRC-105 sats per paid verdict"},
                "factEntries": {"type": "array", "items": {"type": "object"}, "description": "For deploy_rulebook: multi-tier fact groups"},
                "ruleEntries": {"type": "array", "items": {"type": "object"}, "description": "For deploy_rulebook: multi-tier rule groups"},
                "publishOffer": {"type": "boolean", "description": "For deploy_rulebook: also publish Hub offer"},
                "anchorAfter": {"type": "boolean", "description": "For deploy_rulebook: anchor on BSV after commit"},
            },
        },
    },
]


def register_nektar_tools(
    ctx: Any,
    load_config_fn: Callable[[], dict[str, Any]],
) -> int:
    """Register all 5 native Nektar Robot Judge tools on Hermes `PluginContext`."""
    if not hasattr(ctx, "register_tool"):
        return 0
    count = 0
    for spec in TOOL_SPECS:
        endpoint = spec["endpoint"]
        timeout_s = float(spec["timeout_s"])

        def _make_handler(ep: str, t_s: float) -> Callable[..., str]:
            def _handler(args: Optional[dict[str, Any]] = None, **kwargs: Any) -> str:
                merged: dict[str, Any] = {}
                if isinstance(args, dict):
                    merged.update(args)
                merged.update(kwargs)
                return call_nektar_tool(ep, merged, load_config_fn(), timeout_s=t_s)

            return _handler

        schema = {
            "name": spec["name"],
            "description": spec["description"],
            "parameters": spec["parameters"],
        }
        ctx.register_tool(
            name=spec["name"],
            toolset="nektar",
            schema=schema,
            handler=_make_handler(endpoint, timeout_s),
            description=spec["description"],
        )
        count += 1
    return count
