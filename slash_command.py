"""Native `/nektar` slash command for Hermes Agent (v0.1.0 experimental).

Registers a single top-level slash command (`/nektar`) across every Hermes surface
(Desktop App, CLI, Ink TUI, Telegram, Discord, Slack) via `ctx.register_command(...)`.

Security & UX invariants:
1. Strictly read-only & loopback-only (`127.0.0.1` / `localhost`): never spends satoshis,
   never mutates rulebooks, never exposes Tier-80 private secrets (`show` caps `maxTier=25`).
2. Zero LLM latency & zero token cost for instant lookups (`status`, `list`, `hubs`, `show`,
   `verify`, `examples`, `help`).
3. Interactive native picker (`ctx.ask_choice`) when invoked bare (`/nektar`), degrading
   cleanly to the compact text reference on non-interactive surfaces.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Optional
from urllib.parse import quote

try:
    from .judge_tools import call_nektar_get, discover_loopback_daemon
    from .receipt_guard import verify_receipt_token
except ImportError:
    from judge_tools import call_nektar_get, discover_loopback_daemon  # type: ignore[no-redef]
    from receipt_guard import verify_receipt_token  # type: ignore[no-redef]

_VALID_SHARD_RE = re.compile(r"^[A-Za-z0-9._/-]{1,80}$")
_TOKEN_PREFIX = "nektarr1."

_MENU_CHOICES: list[dict[str, str]] = [
    {"value": "status", "label": "Status & Dashboard", "description": "Local daemon, network, wallet & console URL"},
    {"value": "list", "label": "My rulebooks", "description": "List saved local rulebooks"},
    {"value": "hubs", "label": "Find public experts", "description": "Discover rulebooks on public Nektar Hubs"},
    {"value": "examples", "label": "How to add or check rules", "description": "Quick everyday chat prompts"},
    {"value": "help", "label": "All /nektar commands", "description": "Show subcommands including receipt verification"},
]


def _parse_json_dict(raw: str) -> Optional[dict[str, Any]]:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _offline_notice(base_url: str, err: str = "") -> str:
    detail = f"\nDetail: {err}" if err else ""
    return (
        f"Nektar daemon is not reachable at {base_url or 'http://127.0.0.1:18420'}.{detail}\n"
        "Start it locally with `nektar serve` (install: https://github.com/kryptokrates/nektar/releases)."
    )


def _format_help() -> str:
    return (
        "**Nektar (`/nektar`) — Instant read-only commands:**\n"
        "- `/nektar` — Open interactive menu\n"
        "- `/nektar status` — Daemon health, network, wallet & local dashboard URL\n"
        "- `/nektar list` *(alias: `bücher`)* — List your saved local rulebooks\n"
        "- `/nektar hubs` *(alias: `experten`)* — Discover public expert rulebooks on Nektar Hubs\n"
        "- `/nektar show <name>` *(alias: `regeln`)* — Inspect public rules & inputs of a rulebook (Tier ≤ 25)\n"
        "- `/nektar verify <nektarr1...>` *(or `/nektar nektarr1...`)* — Verify a receipt token\n"
        "- `/nektar examples` — Everyday chat prompts for adding/checking rules\n\n"
        "To create rules, check actions with receipts, consult a paid expert, or publish a rulebook, "
        "just ask directly in normal chat."
    )


def _format_examples() -> str:
    return (
        "**Everyday Nektar chat examples** *(just type these normally in chat — no `/nektar` prefix needed):*\n"
        '1. **Save a rule:** *"Save a vacation rule in Nektar: max 150 Euro per day, and gambling is strictly forbidden."*\n'
        '2. **Check with receipt:** *"Can I pay 60 Euro for dinner today, and what about 20 Euro at a casino? Check with Nektar."*\n'
        '3. **Consult a public expert:** *"Find medical or outdoor experts on Nektar Hubs and check my case."*\n'
        '4. **Share your own rulebook:** *"Publish my vacation rulebook on Nektar for 10 sats per question."*\n\n'
        "Tip: Run `/nektar verify <nektarr1...>` anytime to verify a receipt instantly."
    )


def _cmd_status(cfg: dict[str, Any]) -> str:
    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."

    health = _parse_json_dict(call_nektar_get("/healthz", cfg, timeout_s=5.0))
    if not health or health.get("ok") is False:
        err = str((health or {}).get("error") or "")
        return _offline_notice(base_url, err)

    status = _parse_json_dict(call_nektar_get("/v1/status", cfg, timeout_s=5.0)) or {}
    lawbooks = _parse_json_dict(call_nektar_get("/v1/lawbooks", cfg, timeout_s=5.0)) or {}
    shards = [
        str(s) for s in (lawbooks.get("shards") or [])
        if isinstance(s, str) and not s.startswith("__")
    ]

    raw_net = str(health.get("network") or "main").strip().lower()
    net_label = "Mainnet" if raw_net in ("main", "mainnet") else ("Testnet" if "test" in raw_net else raw_net)
    version = str(health.get("version") or "unknown")
    height = status.get("height")
    bal = status.get("balanceSats")
    confirmed = status.get("confirmedSats")
    fund_addr = str(status.get("fundAddress") or "").strip()
    gate_mode = "armed (strict pre-tool gate)" if cfg.get("gate_armed") else "on-demand (approval gate for spend/chain actions)"

    lines = [
        f"**Nektar Status** (`{base_url}`)",
        f"- **Daemon:** Online (`v{version}`)",
        f"- **Network:** {net_label}" + (f" (block height {height})" if isinstance(height, int) and height > 0 else ""),
        f"- **Local rulebooks:** {len(shards)} *(run `/nektar list` to view)*",
    ]
    if isinstance(bal, int):
        bal_str = f"{bal:,} sats"
        if isinstance(confirmed, int) and confirmed != bal:
            bal_str += f" ({confirmed:,} confirmed)"
        lines.append(f"- **Wallet:** {bal_str}" + (f" · `{fund_addr}`" if fund_addr else ""))
    lines.append(f"- **Tool gate:** {gate_mode}")
    lines.append(f"- **Local console:** {base_url}")
    return "\n".join(lines)


def _cmd_list(cfg: dict[str, Any]) -> str:
    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."
    data = _parse_json_dict(call_nektar_get("/v1/lawbooks", cfg, timeout_s=8.0))
    if not data or data.get("ok") is False or not isinstance(data.get("shards"), list):
        return _offline_notice(base_url, str((data or {}).get("error") or ""))

    user_shards = sorted(str(s) for s in data["shards"] if isinstance(s, str) and not s.startswith("__"))
    if not user_shards:
        return (
            "**Local Nektar Rulebooks (0)**\n"
            "No rulebooks saved yet. Just describe a rule in normal chat and I'll save it for you."
        )

    max_show = 40
    shown = user_shards[:max_show]
    items = ", ".join(f"`{name}`" for name in shown)
    extra = f"\n… and {len(user_shards) - max_show} more." if len(user_shards) > max_show else ""
    return (
        f"**Local Nektar Rulebooks ({len(user_shards)}):**\n"
        f"{items}{extra}\n\n"
        "Inspect public rules of any rulebook with `/nektar show <name>`."
    )


def _cmd_hubs(cfg: dict[str, Any]) -> str:
    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."
    data = _parse_json_dict(call_nektar_get("/v1/offers/discover", cfg, timeout_s=15.0))
    if not data or data.get("ok") is False:
        return _offline_notice(base_url, str((data or {}).get("error") or ""))

    hubs = [str(h) for h in (data.get("hubs") or []) if isinstance(h, str)]
    net_label = "Testnet" if any("testnet" in h.lower() for h in hubs) else "Mainnet"
    offers = data.get("offers") or []
    if not isinstance(offers, list) or not offers:
        hub_text = ", ".join(hubs) if hubs else "default Nektar Hubs"
        return f"**Public Nektar Hub Offers ({net_label})**\nNo active offers found on {hub_text} right now."

    lines = [f"**Public Expert Rulebooks on Nektar {net_label} Hubs ({len(offers)} found):**"]
    for idx, entry in enumerate(offers[:20], start=1):
        if not isinstance(entry, dict):
            continue
        off = entry.get("offer") if isinstance(entry.get("offer"), dict) else {}
        oid = str(off.get("id") or "unknown")
        title = str(off.get("title") or oid)
        summary = str(off.get("summary") or "").strip()
        cat = str(off.get("category") or "").strip()
        price = off.get("verdictPriceSats")
        price_str = f"{price} sats/check" if isinstance(price, int) else "free"
        cat_str = f" · {cat}" if cat else ""
        lines.append(f"{idx}. **{title}** (`{oid}`{cat_str} · {price_str})")
        if summary:
            short = summary if len(summary) <= 180 else summary[:177].rstrip() + "…"
            lines.append(f"   {short}")
    lines.append("")
    lines.append("To ask one of these experts, just describe your question in normal chat (you'll be asked to approve before any sats are spent).")
    return "\n".join(lines)


def _cmd_show(name: str, cfg: dict[str, Any]) -> str:
    clean = (name or "").strip().strip("`'\"")
    if not clean:
        return "Usage: `/nektar show <rulebook-name>` (run `/nektar list` to see available names)."
    if clean.startswith("__") or ".." in clean or not _VALID_SHARD_RE.match(clean):
        return f"Invalid rulebook name `{clean}`."

    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."

    path = f"/v1/lawbook/{quote(clean, safe='')}/schema?maxTier=25"
    data = _parse_json_dict(call_nektar_get(path, cfg, timeout_s=8.0))
    if not data or data.get("ok") is False or data.get("error"):
        err = str((data or {}).get("error") or "could not load rulebook")
        return f"Could not inspect `{clean}`: {err}"

    fact_count = data.get("factCount", 0)
    rule_count = data.get("ruleCount", 0)
    prohibitions = [str(p) for p in (data.get("prohibitions") or []) if isinstance(p, str)]
    req_inputs = [str(p) for p in (data.get("requiredInputs") or []) if isinstance(p, str)]
    rules_by_tier = data.get("rulesByTier") if isinstance(data.get("rulesByTier"), dict) else {}

    lines = [
        f"**Rulebook `{clean}`** *(public view, Tier ≤ 25; private Tier-80 secrets stay hidden)*",
        f"- **Saved:** {fact_count} facts · {rule_count} rules",
    ]
    if prohibitions:
        lines.append("- **Hard bans (Tier 0):** " + ", ".join(f"`{p}`" for p in prohibitions[:8]))
    if req_inputs:
        lines.append("- **Per-check inputs:** " + ", ".join(f"`{p}`" for p in req_inputs[:8]))
    if rules_by_tier:
        lines.append("- **Visible rules:**")
        shown = 0
        seen_clauses: set[tuple[str, str]] = set()
        for tier_key in sorted(rules_by_tier.keys(), key=lambda k: int(k) if str(k).isdigit() else 999):
            clauses = rules_by_tier.get(tier_key)
            if not isinstance(clauses, list):
                continue
            for clause in clauses:
                norm_clause = str(clause).strip()
                dedup_key = (str(tier_key), norm_clause)
                if not norm_clause or dedup_key in seen_clauses:
                    continue
                seen_clauses.add(dedup_key)
                if shown >= 12:
                    break
                lines.append(f"  - `[Tier {tier_key}]` `{norm_clause}`")
                shown += 1
        if len(seen_clauses) > shown:
            lines.append(f"  *(showing {shown} of {len(seen_clauses)} unique visible rules)*")
    else:
        lines.append("- **Visible rules:** *(none at Tier ≤ 25)*")
    return "\n".join(lines)


def _cmd_verify(token_arg: str, cfg: dict[str, Any], env_fn: Optional[Callable[[], dict[str, str]]] = None) -> str:
    tok = (token_arg or "").strip().strip("`'\"")
    if not tok:
        return "Usage: `/nektar verify <nektarr1...>`"
    # Accept full verify URLs pasted directly after `/nektar verify `
    for marker in ("#nektarr1.", "?r=nektarr1.", "token=nektarr1.", "/v1/verify/nektarr1."):
        if marker in tok:
            tok = "nektarr1." + tok.split(marker, 1)[1]
            break
    res = verify_receipt_token(tok, cfg, env_fn=env_fn)
    if res.ok:
        badge = "VALID (ANCHORED GREEN)" if res.verdict == "green" else "VALID (LOCAL SIGNED AMBER)"
        return (
            f"**Receipt Verification: {badge}**\n"
            f"- **Token:** `{res.token}`\n"
            f"- **Reason:** {res.reason}\n"
            f"- **Verify online/offline:** https://nektar.run/verify#{res.token}\n"
            "_Note: Proofs show a record was committed, unaltered, and derivable from the locked rulebook — not that external facts are objectively true._"
        )
    return (
        f"**Receipt Verification: INVALID ({res.verdict.upper()})**\n"
        f"- **Token:** `{res.token}`\n"
        f"- **Reason:** {res.reason}"
    )


def handle_nektar_command(
    raw_args: str,
    *,
    ctx: Any = None,
    load_config_fn: Callable[[], dict[str, Any]],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> str:
    """Execute `/nektar [subcommand] [args]` synchronously (read-only, loopback-only)."""
    cfg = load_config_fn()
    text = (raw_args or "").strip()

    if not text:
        ask_fn = getattr(ctx, "ask_choice", None) if ctx is not None else None
        picked: Optional[str] = None
        if callable(ask_fn):
            try:
                picked = ask_fn("What would you like to do with Nektar?", _MENU_CHOICES)
            except Exception:  # noqa: BLE001
                picked = None
        if not picked:
            return _format_help()
        text = str(picked).strip()

    parts = text.split(None, 1)
    cmd = parts[0].strip().lower()
    rest = parts[1].strip() if len(parts) > 1 else ""

    if parts[0].strip().startswith(_TOKEN_PREFIX) or "/verify#nektarr1." in parts[0]:
        return _cmd_verify(parts[0].strip(), cfg, env_fn=env_fn)
    if cmd in ("status", "info", "health", "dashboard"):
        return _cmd_status(cfg)
    if cmd in ("list", "ls", "rulebooks", "books", "buecher", "bücher", "regelbuecher", "regelbücher"):
        return _cmd_list(cfg)
    if cmd in ("hubs", "hub", "experts", "expert", "offers", "experten", "discover"):
        return _cmd_hubs(cfg)
    if cmd in ("show", "inspect", "rules", "regeln", "schema"):
        return _cmd_show(rest, cfg)
    if cmd in ("verify", "check-receipt", "pruefen", "prüfen"):
        return _cmd_verify(rest, cfg, env_fn=env_fn)
    if cmd in ("examples", "example", "beispiele"):
        return _format_examples()
    if cmd in ("help", "hilfe", "-h", "--help", "?"):
        return _format_help()

    return (
        f"`/nektar` runs instant read-only commands (`status`, `list`, `hubs`, `show <name>`, `verify <token>`).\n"
        f"To have Hermes create or check rules with Nektar, just send your request directly in normal chat without `/nektar`:\n"
        f"> {text}"
    )


def register_nektar_command(
    ctx: Any,
    load_config_fn: Callable[[], dict[str, Any]],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> bool:
    """Register the single `/nektar` slash command on Hermes `PluginContext`."""
    reg = getattr(ctx, "register_command", None)
    if not callable(reg):
        return False

    def _handler(raw_args: str = "") -> str:
        return handle_nektar_command(
            raw_args,
            ctx=ctx,
            load_config_fn=load_config_fn,
            env_fn=env_fn,
        )

    reg(
        "nektar",
        _handler,
        description="Nektar rules, public Hubs & receipt verifier (status | list | hubs | show | verify)",
        args_hint="[status|list|hubs|show <name>|verify <nektarr1...>]",
        argument_mode="mixed",
    )
    return True
