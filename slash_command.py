"""Native `/nektar` slash command for Hermes Agent (v1.1.4).

Registers a single top-level slash command (`/nektar`) across every Hermes surface
(Desktop App, CLI, Ink TUI, Telegram, Discord, Slack) via `ctx.register_command(...)`.

Security & UX invariants:
1. Strictly read-only & loopback-only (`127.0.0.1` / `localhost`): never spends satoshis,
   never mutates rulebooks, never exposes Locked Vault private secrets (`show` caps at Working Memory).
2. Zero LLM latency & zero token cost for instant lookups (`status`, `list`, `hubs`, `show`,
   `verify`, `examples`, `help`).
3. Interactive native picker (`ctx.ask_choice`) when invoked bare (`/nektar`), degrading
   cleanly to the compact text reference on non-interactive surfaces.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable, Optional
from urllib.parse import quote
from urllib.request import Request, urlopen

def _load_sibling_module(short_name: str, reg_name: str) -> Any:
    cached = sys.modules.get(reg_name) or sys.modules.get(short_name)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(reg_name, Path(__file__).resolve().parent / f"{short_name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[reg_name] = mod
    spec.loader.exec_module(mod)
    return mod


try:
    from .judge_tools import (
        call_nektar_get,
        call_nektar_post,
        discover_loopback_daemon,
        ensure_local_daemon_running,
        find_local_nektar_binary,
        install_command_for_os,
    )
    from .receipt_guard import discover_loopback_memory_daemon, verify_receipt_token
    from .obsidian_vaults import (
        attach_obsidian_vault,
        discover_obsidian_vaults,
        list_attached_vaults,
    )
except ImportError:
    try:
        from judge_tools import (  # type: ignore[no-redef]
            call_nektar_get,
            call_nektar_post,
            discover_loopback_daemon,
            ensure_local_daemon_running,
            find_local_nektar_binary,
            install_command_for_os,
        )
        from receipt_guard import discover_loopback_memory_daemon, verify_receipt_token  # type: ignore[no-redef]
        from obsidian_vaults import (  # type: ignore[no-redef]
            attach_obsidian_vault,
            discover_obsidian_vaults,
            list_attached_vaults,
        )
    except ImportError:
        _jt = _load_sibling_module("judge_tools", "nektar_hermes_judge_tools")
        _rg = _load_sibling_module("receipt_guard", "nektar_hermes_receipt_guard")
        _ov = _load_sibling_module("obsidian_vaults", "nektar_hermes_obsidian_vaults")
        call_nektar_get = _jt.call_nektar_get
        call_nektar_post = _jt.call_nektar_post
        discover_loopback_daemon = _jt.discover_loopback_daemon
        ensure_local_daemon_running = _jt.ensure_local_daemon_running
        find_local_nektar_binary = _jt.find_local_nektar_binary
        install_command_for_os = _jt.install_command_for_os
        discover_loopback_memory_daemon = _rg.discover_loopback_memory_daemon
        verify_receipt_token = _rg.verify_receipt_token
        attach_obsidian_vault = _ov.attach_obsidian_vault
        discover_obsidian_vaults = _ov.discover_obsidian_vaults
        list_attached_vaults = _ov.list_attached_vaults

_VALID_SHARD_RE = re.compile(r"^[A-Za-z0-9._/-]{1,80}$")
_TOKEN_PREFIX = "nektarr1."
_SYNC_TOKEN_PREFIX = "nektarsync1."

_MENU_CHOICES: list[dict[str, str]] = [
    {"value": "status", "label": "Status & Safety Shield", "description": "Nektar engine, Safety Shield, Memory Brain & wallet"},
    {"value": "rules", "label": "Active Safety Rules", "description": "Inspect active pre-tool safety rules in plain English"},
    {"value": "ask", "label": "Search Memory", "description": "Search verified agent fixes & notes (~10 ms, 0 LLM tokens)"},
    {"value": "proof", "label": "1-Click Proof Card", "description": "Export a self-verifying offline .proof.html Proof Card"},
    {"value": "handoff", "label": "Agent Handoff Packet", "description": "Build a compact secret-safe context packet to switch agents"},
    {"value": "list", "label": "Rulebooks & Spaces", "description": "List local Rulebooks & connected Memory Spaces"},
    {"value": "sync", "label": "Multi-device sync", "description": "Sync across laptops (0 sats, E2E encrypted)"},
    {"value": "hubs", "label": "Find public experts", "description": "Optional paid expert rulebooks on Nektar Hubs"},
    {"value": "help", "label": "All /nektar commands", "description": "Show subcommands including protect, undo, verify & sync"},
]


def _parse_json_dict(raw: str) -> Optional[dict[str, Any]]:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _fmt_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.2f} MB"


def _offline_notice(base_url: str, err: str = "", cfg: Optional[dict[str, Any]] = None) -> str:
    detail = f"\nDetail: {err}" if err else ""
    exe = find_local_nektar_binary(cfg or {})
    if exe:
        action = f"Run `/nektar start` (or `nektar up` in terminal) to launch your local Nektar engine (`{exe}`)."
    else:
        action = f"Install Nektar in one line:\n`{install_command_for_os()}`\n*(or see https://nektar.run)*"
    return (
        f"Nektar daemon is not reachable at {base_url or 'http://127.0.0.1:18420'}.{detail}\n"
        f"{action}"
    )


def _format_help() -> str:
    return (
        "**Nektar (`/nektar`) — Instant local commands (0 LLM tokens):**\n"
        "- `/nektar` — Open interactive menu\n"
        "- `/nektar status` — Engine health (Judge + Memory), Safety Shield, network & wallet\n"
        "- `/nektar rules` — Read active Safety Shield rules in plain English (`/nektar show <name>` for a specific rulebook)\n"
        "- `/nektar protect [status|on|off|strict|freeze <dir>|unfreeze]` — Inspect or control pre-tool Safety Shield\n"
        "- `/nektar ask <query>` — Search verified agent fixes & notes (~10 ms)\n"
        "- `/nektar proof` — Export your latest self-verifying offline `.proof.html` Proof Card\n"
        "- `/nektar handoff` — Generate a compact, secret-safe context packet to switch agents mid-task\n"
        "- `/nektar undo` — Cancel a recent auto-saved memory inside the 5-minute pre-anchor window\n"
        "- `/nektar list` *(alias: `bücher`)* — List your saved local rulebooks & connected Memory Spaces\n"
        "- `/nektar verify <nektarr1...>` *(or `/nektar nektarr1...`)* — Verify a receipt token offline\n"
        "- `/nektar share [nektarr1...]` — Save an offline `.proof.html` Proof Card or standalone `.receipt.json` file\n"
        "- `/nektar connect` — Link local `nektar-memory` MCP (`:18422`) with zero duplicate tools\n"
        "- `/nektar sync` — Multi-device real-time sync (`sync pair`, `sync join <code...>`, `sync now`, `sync revoke <device>`)\n"
        "- `/nektar hubs` *(alias: `experten`)* — Discover public expert rulebooks on Nektar Hubs\n"
        "- `/nektar start` · `/nektar doctor` — Start the local daemon or run a full health check\n"
        "- `/nektar examples` — Everyday chat prompts for notes, `[!LOCK]` secrets, and hard rules\n\n"
        "To create rules, check actions with receipts, or save notes, just ask directly in normal chat."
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
    companion = _probe_companion_status(cfg, timeout_s=3.0)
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
    if cfg.get("gate_disarmed"):
        gate_mode = "disarmed (run `/nektar protect on` to arm Safety Shield)"
    elif cfg.get("gate_armed"):
        gate_mode = f"armed ({cfg.get('mode', 'guardrail')} pre-tool gate · shard `{cfg.get('ledger') or 'safety'}`)"
    else:
        gate_mode = "on-demand (approval gate for spend/chain actions)"

    lines = [
        f"**Nektar Status** (`{base_url}`)",
        f"- **Immune System:** Online (`v{version}`)",
        f"- **Network:** {net_label}" + (f" (block height {height})" if isinstance(height, int) and height > 0 else ""),
        f"- **Local rulebooks:** {len(shards)} *(run `/nektar list` to view)*",
    ]
    if companion.get("connected"):
        comp_ver = str(companion.get("version") or "1.1.4")
        comp_url = str(companion.get("baseUrl") or "http://127.0.0.1:18422")
        judge_link = companion.get("judge") if isinstance(companion.get("judge"), dict) else {}
        bridge_note = " · Judge bridge OK" if judge_link.get("connected") else ""
        lines.append(f"- **Memory Companion:** Connected (`v{comp_ver}` · `{comp_url}`{bridge_note})")
        attached = list_attached_vaults(cfg)
        if attached:
            v_str = ", ".join(f"`{v.get('space', '?')}` (`{v.get('path', '')}`)" for v in attached[:5])
            lines.append(f"- **Obsidian Vaults ({len(attached)}):** {v_str} *(live sync + `_nektar/ACTIVE_RULES.md` mirror)*")
    else:
        lines.append("- **Memory Companion:** Offline *(run `/nektar connect` to start & link automatically)*")
    if isinstance(bal, int):
        bal_str = f"{bal:,} sats"
        if isinstance(confirmed, int) and confirmed != bal:
            bal_str += f" ({confirmed:,} confirmed)"
        lines.append(f"- **Wallet:** {bal_str}" + (f" · `{fund_addr}`" if fund_addr else ""))
    lines.append(f"- **Tool gate:** {gate_mode}")
    lines.append(f"- **Local daemon:** {base_url}")
    return "\n".join(lines)


def _cmd_list(cfg: dict[str, Any]) -> str:
    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."
    data = _parse_json_dict(call_nektar_get("/v1/lawbooks", cfg, timeout_s=8.0))
    if not data or data.get("ok") is False or not isinstance(data.get("shards"), list):
        return _offline_notice(base_url, str((data or {}).get("error") or ""))

    user_shards = sorted(str(s) for s in data["shards"] if isinstance(s, str) and not s.startswith("__"))
    sections: list[str] = []
    if not user_shards:
        sections.append(
            "**Local Nektar Rulebooks (0)**\n"
            "No rulebooks saved yet. Just describe a rule in normal chat and I'll save it for you."
        )
    else:
        max_show = 40
        shown = user_shards[:max_show]
        items = ", ".join(f"`{name}`" for name in shown)
        extra = f"\n… and {len(user_shards) - max_show} more." if len(user_shards) > max_show else ""
        sections.append(
            f"**Local Nektar Rulebooks ({len(user_shards)}):**\n"
            f"{items}{extra}\n"
            "Inspect public rules of any rulebook with `/nektar show <name>`."
        )

    comp_spaces = _parse_json_dict(call_nektar_get("/v1/companion/memory/spaces", cfg, timeout_s=3.0))
    if not comp_spaces or not isinstance(comp_spaces.get("spaces"), list):
        comp_spaces = _call_memory_get("/v1/spaces", cfg, timeout_s=2.5)
    if comp_spaces and isinstance(comp_spaces.get("spaces"), list):
        space_names = sorted(
            str(sp.get("repo") or sp.get("name") or "")
            for sp in comp_spaces["spaces"]
            if isinstance(sp, dict) and str(sp.get("repo") or sp.get("name") or "").strip()
        )
        if space_names:
            shown_sp = space_names[:30]
            sp_items = ", ".join(f"`{name}`" for name in shown_sp)
            sp_extra = f"\n… and {len(space_names) - 30} more." if len(space_names) > 30 else ""
            sections.append(f"**Connected Memory Spaces ({len(space_names)}):**\n{sp_items}{sp_extra}")
    return "\n\n".join(sections)


def _probe_companion_status(cfg: dict[str, Any], timeout_s: float = 3.0) -> dict[str, Any]:
    """Detect connected `nektar-memory` companion via Judge proxy OR direct loopback `/v1/health`."""
    companion = _parse_json_dict(call_nektar_get("/v1/companion/status", cfg, timeout_s=timeout_s)) or {}
    if companion.get("connected"):
        return companion
    mem_url, _ = discover_loopback_memory_daemon(cfg)
    if not mem_url:
        return {}
    health = _call_memory_get("/v1/health", cfg, timeout_s=timeout_s)
    if not health or health.get("ok") is not True:
        return {}
    return {
        "connected": True,
        "version": str(health.get("version") or "unknown"),
        "baseUrl": mem_url,
        "network": str(health.get("network") or "main"),
        "judge": health.get("judge") if isinstance(health.get("judge"), dict) else {},
    }


def _call_memory_get(path: str, cfg: dict[str, Any], timeout_s: float = 2.5) -> Optional[dict[str, Any]]:
    mem_url, mem_tok = discover_loopback_memory_daemon(cfg)
    if not mem_url:
        return None
    headers = {"Accept": "application/json"}
    if mem_tok:
        headers["Authorization"] = f"Bearer {mem_tok}"
    req = Request(f"{mem_url}{path}", headers=headers, method="GET")
    try:
        with urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 — validated loopback URL
            return _parse_json_dict(resp.read(256 * 1024).decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        return None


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


def _access_zone_badge(tier_key: Any) -> str:
    try:
        t = int(str(tier_key))
    except ValueError:
        return f"Zone {tier_key}"
    if t <= 0:
        return "Public"
    if t < 80:
        return "Working Memory"
    return "Locked Vault"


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
        f"**Rulebook `{clean}`** *(Public & Working Memory view; Locked Vault secrets stay hidden)*",
        f"- **Saved:** {fact_count} facts · {rule_count} rules",
    ]
    if prohibitions:
        lines.append("- **Hard bans (Public):** " + ", ".join(f"`{p}`" for p in prohibitions[:8]))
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
                lines.append(f"  - `[{_access_zone_badge(tier_key)}]` `{norm_clause}`")
                shown += 1
        if len(seen_clauses) > shown:
            lines.append(f"  *(showing {shown} of {len(seen_clauses)} unique visible rules)*")
    else:
        lines.append("- **Visible rules:** *(none in Public or Working Memory)*")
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
            f"- **Inspect locally:** http://127.0.0.1:18420/v1/verify/{res.token}\n"
            f"- **Share offline:** run `/nektar share {res.token}` to export a standalone `.receipt.json` file\n"
            "_Note: Proofs show a record was committed, unaltered, and derivable from the locked rulebook — not that external facts are objectively true._"
        )
    return (
        f"**Receipt Verification: INVALID ({res.verdict.upper()})**\n"
        f"- **Token:** `{res.token}`\n"
        f"- **Reason:** {res.reason}"
    )


def _run_local_nektar_cli(
    cli_args: list[str],
    cfg: dict[str, Any],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
    *,
    timeout_s: float = 15.0,
) -> tuple[bool, str]:
    exe = find_local_nektar_binary(cfg)
    if not exe:
        return False, f"Local `nektar` CLI binary not found. Install from `{install_command_for_os()}`."
    env = env_fn() if callable(env_fn) else None
    try:
        proc = subprocess.run(
            [exe, *cli_args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            env=env,
            check=False,
        )
    except Exception as exc:  # noqa: BLE001
        return False, f"Failed to run `nektar {' '.join(cli_args)}`: {exc}"
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    combined = out if out else err
    return proc.returncode == 0, combined or f"nektar exited with code {proc.returncode}"


def _cmd_rules(
    rest: str,
    cfg: dict[str, Any],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> str:
    target = (rest or "").strip()
    if target and not target.startswith("-"):
        return _cmd_show(target, cfg)
    ok, out = _run_local_nektar_cli(["rules"], cfg, env_fn=env_fn, timeout_s=10.0)
    if ok and out:
        return f"```text\n{out}\n```"
    shard = str(cfg.get("ledger") or "safety").strip() or "safety"
    return _cmd_show(shard, cfg)


def _cmd_protect(
    rest: str,
    cfg: dict[str, Any],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> str:
    raw = (rest or "").strip()
    parts = raw.split(None, 1) if raw else ["status"]
    sub = parts[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if sub in ("status", "info"):
        ok, out = _run_local_nektar_cli(["protect", "--status"], cfg, env_fn=env_fn, timeout_s=10.0)
        return f"```text\n{out}\n```" if ok else out
    if sub in ("on", "arm", "guardrail"):
        ok, out = _run_local_nektar_cli(["protect"], cfg, env_fn=env_fn, timeout_s=20.0)
        return f"```text\n{out}\n```" if ok else out
    if sub == "strict":
        ok, out = _run_local_nektar_cli(["protect", "--strict"], cfg, env_fn=env_fn, timeout_s=20.0)
        return f"```text\n{out}\n```" if ok else out
    if sub in ("off", "disarm", "disable"):
        ok, out = _run_local_nektar_cli(["protect", "--off"], cfg, env_fn=env_fn, timeout_s=10.0)
        return f"```text\n{out}\n```" if ok else out
    if sub == "freeze":
        if not arg:
            return "Usage: `/nektar protect freeze <dir-or-glob>` (example: `/nektar protect freeze internal/pay`)"
        ok, out = _run_local_nektar_cli(["protect", "--freeze", arg], cfg, env_fn=env_fn, timeout_s=20.0)
        return f"```text\n{out}\n```" if ok else out
    if sub == "unfreeze":
        ok, out = _run_local_nektar_cli(["protect", "--unfreeze"], cfg, env_fn=env_fn, timeout_s=10.0)
        return f"```text\n{out}\n```" if ok else out
    if sub == "autopilot":
        ok, out = _run_local_nektar_cli(["protect", "--autopilot"], cfg, env_fn=env_fn, timeout_s=20.0)
        return f"```text\n{out}\n```" if ok else out
    if sub in ("web-shield", "webshield"):
        ok, out = _run_local_nektar_cli(["protect", "--web-shield"], cfg, env_fn=env_fn, timeout_s=20.0)
        return f"```text\n{out}\n```" if ok else out
    return "Usage: `/nektar protect [status | on | off | strict | autopilot | web-shield | freeze <dir> | unfreeze]`"


def _cmd_ask_cli(
    query: str,
    cfg: dict[str, Any],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> str:
    q = (query or "").strip()
    if not q:
        return "Usage: `/nektar ask <search query>` — searches verified local Nektar memories in ~10 ms (0 LLM tokens)."
    ok, out = _run_local_nektar_cli(["ask", q], cfg, env_fn=env_fn, timeout_s=10.0)
    return f"```text\n{out}\n```" if ok and out else out


def _cmd_proof_cli(
    cfg: dict[str, Any],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> str:
    out_dir = Path.home() / ".nektar" / "proofs"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "latest.proof.html"
    ok, out = _run_local_nektar_cli(["share", "-out", str(out_file)], cfg, env_fn=env_fn, timeout_s=15.0)
    if ok:
        return (
            f"**Self-Verifying Offline Proof Card Ready:** `{out_file}`\n"
            f"- Anyone can open `{out_file}` in a browser or run `nektar verify \"{out_file}\"` 100% offline.\n"
            + (f"\n```text\n{out}\n```" if out else "")
        )
    return out


def _cmd_handoff_cli(
    cfg: dict[str, Any],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> str:
    ok, out = _run_local_nektar_cli(["handoff"], cfg, env_fn=env_fn, timeout_s=12.0)
    return out if out else ("No recent handoff context yet." if ok else "Could not build handoff packet.")


def _cmd_undo_cli(
    cfg: dict[str, Any],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> str:
    ok, out = _run_local_nektar_cli(["undo"], cfg, env_fn=env_fn, timeout_s=10.0)
    return f"```text\n{out}\n```" if ok and out else out


def _cmd_share(
    token_arg: str,
    cfg: dict[str, Any],
    env_fn: Optional[Callable[[], dict[str, str]]] = None,
) -> str:
    tok = (token_arg or "").strip().strip("`'\"")
    if not tok:
        return _cmd_proof_cli(cfg, env_fn=env_fn)
    for marker in ("#nektarr1.", "?r=nektarr1.", "token=nektarr1.", "/v1/verify/nektarr1."):
        if marker in tok:
            tok = "nektarr1." + tok.split(marker, 1)[1]
            break
    if not tok.startswith(_TOKEN_PREFIX):
        return "Usage: `/nektar share` (for latest `.proof.html` Proof Card) or `/nektar share <nektarr1...>` (to export a standalone offline `.receipt.json` file)."
    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."
    raw = call_nektar_get(f"/v1/verify/{quote(tok, safe='')}?format=bundle", cfg, timeout_s=10.0)
    data = _parse_json_dict(raw)
    if not data or data.get("ok") is False or data.get("error"):
        return f"Could not export shareable proof for `{tok}`: {(data or {}).get('error') or 'receipt not found locally'}"
    formatted = json.dumps(data, indent=2, ensure_ascii=False)
    safe_slug = re.sub(r"[^A-Za-z0-9_-]", "", tok[len(_TOKEN_PREFIX):])[:20] or "receipt"
    out_dir = Path.home() / ".nektar" / "shared"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{safe_slug}.receipt.json"
    out_path.write_text(formatted + "\n", encoding="utf-8")
    return (
        "**Standalone Offline Proof Bundle Exported (zero server upload):**\n"
        f"- **File:** `{out_path}` ({_fmt_bytes(len(formatted.encode('utf-8')))})\n"
        f"- **Verify 100% offline:** `nektar verify \"{out_path}\"`\n"
        f"- **Inspect locally:** `{base_url}/v1/verify/{tok}`\n\n"
        "*(Public/redacted proof only — Locked Vault secrets are never included.)*"
    )


def _cmd_start(cfg: dict[str, Any]) -> str:
    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."
    health = _parse_json_dict(call_nektar_get("/healthz", cfg, timeout_s=2.5))
    if health and health.get("ok") is True:
        return f"**Nektar is already running** at `{base_url}` (`v{health.get('version', '1.1.4')}` · {health.get('network', 'main')})."
    ok, info = ensure_local_daemon_running(cfg, base_url, force=True, wait_s=8.0)
    if ok:
        return f"**Nektar started cleanly!** Local daemon: {base_url} (`{info}`). Run `/nektar status` to inspect."
    return f"Could not start Nektar automatically: {info}"


def _cmd_doctor(cfg: dict[str, Any]) -> str:
    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."
    health = _parse_json_dict(call_nektar_get("/healthz", cfg, timeout_s=4.0))
    if not health or health.get("ok") is False:
        return "**Nektar Doctor — Daemon Offline**\n" + _offline_notice(base_url, str((health or {}).get("error") or ""), cfg)

    status = _parse_json_dict(call_nektar_get("/v1/status", cfg, timeout_s=5.0)) or {}
    sync_raw = _parse_json_dict(call_nektar_get("/v1/sync/status", cfg, timeout_s=5.0)) or {}
    companion = _probe_companion_status(cfg, timeout_s=3.0)
    sync_st = sync_raw.get("status") if isinstance(sync_raw.get("status"), dict) else {}
    bal = status.get("balanceSats")
    fund_addr = str(status.get("fundAddress") or "").strip()

    lines = [
        f"**Nektar Doctor** (`{base_url}`)",
        f"- **Immune System:** OK (`v{health.get('version', '1.1.4')}` · {health.get('network', 'main')})",
    ]
    if companion.get("connected"):
        lines.append(
            f"- **Memory Companion:** OK (`v{companion.get('version', '1.1.4')}` · `{companion.get('baseUrl', 'http://127.0.0.1:18422')}`)"
        )
    else:
        lines.append("- **Memory Companion:** Offline *(optional — start `nektar-memory` then run `/nektar connect`)*")
    if isinstance(bal, int):
        if bal > 0:
            lines.append(f"- **Wallet:** OK ({bal:,} sats ready for paid Hub experts & direct anchors)")
        else:
            tip = f" — optional: `nektar wallet address --qr` ({fund_addr})" if fund_addr else ""
            lines.append(f"- **Wallet:** 0 sats *(local rules, free sponsored timestamps & sync work at 0 sats{tip})*")
    if sync_st.get("paired"):
        p2p = sync_st.get("p2p") if isinstance(sync_st.get("p2p"), dict) else {}
        direct_cnt = int(p2p.get("connectedDirect") or 0)
        conflicts = len(sync_st.get("conflicts") or [])
        last_err = sync_st.get("lastError")
        if conflicts == 0 and not last_err:
            lines.append(f"- **Multi-Device Sync:** OK ({direct_cnt} direct P2P peer(s) · {sync_st.get('syncedShards', 0)} rulebooks · 0 conflicts)")
        else:
            lines.append(f"- **Multi-Device Sync:** Attention ({conflicts} conflict(s), notice: `{last_err or 'none'}`)")
    else:
        lines.append("- **Multi-Device Sync:** Not paired *(optional — run `/nektar sync pair` to link a 2nd laptop)*")
    lines.append(f"- **Local daemon:** {base_url}")
    return "\n".join(lines)


def _hermes_home_dir() -> Path:
    raw = str(os.environ.get("HERMES_HOME") or "").strip()
    if raw:
        return Path(raw).expanduser()
    local_app = str(os.environ.get("LOCALAPPDATA") or "").strip()
    if local_app:
        cand = Path(local_app) / "hermes"
        if cand.is_dir():
            return cand
    return Path.home() / ".hermes"


def _merge_memory_mcp_server_entry(existing: Any, entry: dict[str, Any]) -> dict[str, Any]:
    """Preserve an existing stdio `nektar-memory` command entry (with `verify` excluded), else write HTTP entry."""
    if isinstance(existing, dict) and str(existing.get("command") or "").strip():
        merged = dict(existing)
        tools_cfg = merged.get("tools")
        tools_dict = dict(tools_cfg) if isinstance(tools_cfg, dict) else {}
        excl = tools_dict.get("exclude")
        excl_list = list(excl) if isinstance(excl, list) else []
        if "verify" not in excl_list:
            excl_list.append("verify")
        tools_dict["exclude"] = excl_list
        merged["tools"] = tools_dict
        merged.setdefault("enabled", True)
        return merged
    return entry


def _upsert_env_key(env_path: Path, key: str, value: str) -> None:
    lines: list[str] = []
    if env_path.is_file():
        lines = env_path.read_text(encoding="utf-8").splitlines()
    prefix = f"{key}="
    replaced = False
    out: list[str] = []
    for line in lines:
        if line.startswith(prefix):
            out.append(f"{prefix}{value}")
            replaced = True
        else:
            out.append(line)
    if not replaced:
        out.append(f"{prefix}{value}")
    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text("\n".join(out) + "\n", encoding="utf-8")


def _upsert_minimal_yaml_fallback(cfg_path: Path, mem_url: str, env_key: str) -> bool:
    """Zero-dependency YAML fallback when neither ruamel.yaml nor PyYAML is installed."""
    http_block = [
        "  nektar-memory:",
        f"    url: {mem_url}/mcp",
        "    headers:",
        f"      Authorization: Bearer ${{{env_key}}}",
        "    tools:",
        "      exclude:",
        "        - verify",
    ]
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    if not cfg_path.is_file():
        cfg_path.write_text("mcp_servers:\n" + "\n".join(http_block) + "\n", encoding="utf-8")
        return True
    raw = cfg_path.read_text(encoding="utf-8")
    lines = raw.splitlines()
    mcp_idx = next((i for i, ln in enumerate(lines) if ln.strip() == "mcp_servers:" and not ln.startswith(" ")), -1)
    if mcp_idx < 0:
        sep = "" if (not raw or raw.endswith("\n")) else "\n"
        cfg_path.write_text(raw + sep + "mcp_servers:\n" + "\n".join(http_block) + "\n", encoding="utf-8")
        return True
    nm_idx = -1
    for i in range(mcp_idx + 1, len(lines)):
        ln = lines[i]
        stripped = ln.strip()
        if stripped and not stripped.startswith("#") and not ln.startswith(" "):
            break
        if ln.startswith("  nektar-memory:") and (len(ln) == len("  nektar-memory:") or ln[len("  nektar-memory:") :].strip().startswith("#") or not ln[len("  nektar-memory:") :].strip()):
            nm_idx = i
            break
    if nm_idx < 0:
        updated = lines[: mcp_idx + 1] + http_block + lines[mcp_idx + 1 :]
        cfg_path.write_text("\n".join(updated) + "\n", encoding="utf-8")
        return True
    end_idx = nm_idx + 1
    while end_idx < len(lines):
        ln = lines[end_idx]
        stripped = ln.strip()
        if stripped and not stripped.startswith("#") and (len(ln) - len(ln.lstrip(" "))) <= 2:
            break
        end_idx += 1
    block = lines[nm_idx:end_idx]
    has_stdio_cmd = any(ln.strip().startswith("command:") for ln in block)
    if has_stdio_cmd:
        has_verify_excl = any(ln.strip() in ("- verify", "- 'verify'", '- "verify"') or ("exclude:" in ln and "verify" in ln) for ln in block)
        if not has_verify_excl:
            block = block + [
                "    tools:",
                "      exclude:",
                "        - verify",
            ]
        updated = lines[:nm_idx] + block + lines[end_idx:]
    else:
        updated = lines[:nm_idx] + http_block + lines[end_idx:]
    cfg_path.write_text("\n".join(updated) + "\n", encoding="utf-8")
    return True


def _cmd_connect(cfg: dict[str, Any], rest: str = "", ctx: Any = None) -> str:
    """Start Nektar (Judge + Memory), register Hermes MCP cleanly, and optionally attach an Obsidian vault."""
    base_url, _ = discover_loopback_daemon(cfg)
    mem_url, mem_token = discover_loopback_memory_daemon(cfg)
    if not mem_url:
        return "Refusing non-loopback `memory_server_url`. Nektar only connects to local `127.0.0.1` / `localhost`."

    companion = _probe_companion_status(cfg, timeout_s=2.5)
    if not companion.get("connected") and base_url:
        ensure_local_daemon_running(cfg, base_url, force=True, wait_s=7.0)
        mem_url, mem_token = discover_loopback_memory_daemon(cfg)
        companion = _probe_companion_status(cfg, timeout_s=3.0)

    if not companion.get("connected"):
        return (
            f"Local Nektar memory engine was not detected at `{mem_url}`.\n"
            "Run `nektar up` in terminal (starts both Judge & Memory automatically), then run `/nektar connect` again."
        )
    if not mem_token:
        expected_net = "test" if ":18432" in mem_url else "main"
        return (
            f"Found Nektar memory engine at `{mem_url}`, but could not read its local bearer token "
            f"(`~/.nektar-memory/{expected_net}/http-token`)."
        )
    home_dir = _hermes_home_dir()
    env_key = "MCP_NEKTAR_MEMORY_API_KEY"
    _upsert_env_key(home_dir / ".env", env_key, mem_token)
    cfg_path = home_dir / "config.yaml"
    entry = {
        "url": f"{mem_url}/mcp",
        "headers": {"Authorization": f"Bearer ${{{env_key}}}"},
        "tools": {"exclude": ["verify"]},
    }
    saved = False
    try:
        from ruamel.yaml import YAML  # type: ignore[import-untyped]

        ry = YAML()
        ry.preserve_quotes = True
        raw_cfg = ry.load(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
        if not isinstance(raw_cfg, dict):
            raw_cfg = {}
        servers = raw_cfg.get("mcp_servers")
        if not isinstance(servers, dict):
            servers = {}
        servers["nektar-memory"] = _merge_memory_mcp_server_entry(servers.get("nektar-memory"), entry)
        raw_cfg["mcp_servers"] = servers
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        with cfg_path.open("w", encoding="utf-8") as fh:
            ry.dump(raw_cfg, fh)
        saved = True
    except Exception:  # noqa: BLE001
        pass
    if not saved:
        try:
            import yaml  # type: ignore[import-untyped]

            raw_cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
            if not isinstance(raw_cfg, dict):
                raw_cfg = {}
            servers = raw_cfg.get("mcp_servers")
            if not isinstance(servers, dict):
                servers = {}
            servers["nektar-memory"] = _merge_memory_mcp_server_entry(servers.get("nektar-memory"), entry)
            raw_cfg["mcp_servers"] = servers
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(yaml.safe_dump(raw_cfg, sort_keys=False, allow_unicode=True), encoding="utf-8")
            saved = True
        except Exception:  # noqa: BLE001
            saved = False
    if not saved:
        saved = _upsert_minimal_yaml_fallback(cfg_path, mem_url, env_key)
    if not saved:
        return (
            f"Detected `nektar-memory` at `{mem_url}`.\n"
            "To register it in Hermes MCP with zero duplicate `verify` tool, run `hermes mcp add nektar-memory "
            f"--url {mem_url}/mcp --auth header` and exclude `verify`."
        )
    try:
        (home_dir / "cache" / "mcp_schema_cache.json").unlink(missing_ok=True)
    except OSError:
        pass

    lines = [
        f"**Connected Hermes to Nektar (`{mem_url}/mcp` + Immune System)!**",
        "- Exposed Shared Brain tools: `remember`, `recall`, `groundedAnswer`, `spaces`, `hygiene`, `handoff`",
        "- Unified `nektar_verify` handles both Immune System Law Books and Shared Brain Spaces.",
    ]
    vault_note = _maybe_attach_or_suggest_obsidian_vault(cfg, rest=rest, ctx=ctx)
    if vault_note:
        lines.append(vault_note)
    return "\n".join(lines)


def _maybe_attach_or_suggest_obsidian_vault(cfg: dict[str, Any], rest: str = "", ctx: Any = None) -> str:
    explicit_path = (rest or "").strip().strip("'\"`")
    selected_path = ""
    if explicit_path:
        selected_path = explicit_path
    else:
        attached = list_attached_vaults(cfg)
        attached_norm = {
            (str(Path(str(v.get("path") or "")).resolve()).lower() if os.name == "nt" else str(Path(str(v.get("path") or "")).resolve()))
            for v in attached if v.get("path")
        }
        discovered = discover_obsidian_vaults()
        unattached = [
            v for v in discovered
            if (str(Path(v["path"]).resolve()).lower() if os.name == "nt" else str(Path(v["path"]).resolve())) not in attached_norm
        ]
        ask_fn = getattr(ctx, "ask_choice", None) if ctx is not None else None
        if unattached and callable(ask_fn):
            choices = [
                {
                    "value": v["path"],
                    "label": f"Connect Obsidian vault '{v['name']}'",
                    "description": f"{v['path']} (0 Obsidian plugins · live sync + read-only ACTIVE_RULES.md)",
                }
                for v in unattached[:6]
            ]
            choices.append({
                "value": "__skip__",
                "label": "Skip folder sync for now",
                "description": "Use Nektar in chat-only mode (can connect any folder later)",
            })
            try:
                picked = ask_fn("Found Obsidian vault(s) on this computer. Connect one to Nektar?", choices)
                if picked and str(picked) != "__skip__":
                    selected_path = str(picked)
            except Exception:  # noqa: BLE001
                selected_path = ""
        elif unattached:
            suggestions = "\n".join(
                f"  - **{v['name']}**: `/nektar connect \"{v['path']}\"`" for v in unattached[:4]
            )
            return f"- **Detected Obsidian Vault(s) (0 plugins needed):**\n{suggestions}"
        elif attached:
            names = ", ".join(f"`{v.get('space', '?')}` (`{v.get('path', '')}`)" for v in attached[:4])
            return f"- **Active Obsidian Vault Sync:** {names}"

    if not selected_path:
        return ""
    res = attach_obsidian_vault(selected_path, cfg)
    if not res.get("ok"):
        return f"- **Vault attach notice:** {res.get('error') or 'could not attach folder'}"
    detail = res.get("result") if isinstance(res.get("result"), dict) else {}
    vinfo = detail.get("vault") if isinstance(detail.get("vault"), dict) else {}
    mirror = str(detail.get("rulesMirror") or "_nektar/ACTIVE_RULES.md")
    vpath = str(vinfo.get("path") or selected_path)
    out_lines = [
        f"- **Obsidian Vault Connected (0 plugins needed):** `{vpath}` → Space `{vinfo.get('space') or 'default'}`",
        f"  - Fragment-first Markdown & `> [!LOCK]` encryption active; read-only active rules view written to `{mirror}`.",
    ]
    if detail.get("pluginInstalled"):
        out_lines.append(
            f"  - Native Obsidian plugin installed & enabled in `{detail.get('pluginDir')}` (reload Obsidian to activate in-RAM Locked Vault cards & sidebar)."
        )
    else:
        out_lines.append(
            f'  - Optional native Obsidian UI plugin (in-RAM `[!LOCKED]` reveal & sidebar): `npx --yes github:kryptokrates/nektar-obsidian "{vpath}"`'
        )
    return "\n".join(out_lines)


def _cmd_sync(rest: str, cfg: dict[str, Any]) -> str:
    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."

    text = (rest or "").strip()
    parts = text.split(None, 1) if text else ["status"]
    sub = parts[0].strip().lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    # Convenience: `/nektar sync nektarsync1...` behaves like `/nektar sync join nektarsync1...`.
    if sub.startswith(_SYNC_TOKEN_PREFIX):
        arg = parts[0].strip()
        sub = "join"

    if sub in ("status", "devices", "info"):
        data = _parse_json_dict(call_nektar_get("/v1/sync/status", cfg, timeout_s=8.0))
        if not data or data.get("ok") is False:
            return _offline_notice(base_url, str((data or {}).get("error") or ""))
        st = data.get("status") if isinstance(data.get("status"), dict) else data
        if not st.get("paired"):
            return (
                "**Nektar Multi-Device Sync (Not Paired Yet)**\n"
                "Sync all your rulebooks automatically between laptops in real time (**0 sats**, end-to-end encrypted):\n"
                "1. Run `/nektar sync pair` on this laptop to get a 10-minute pairing code.\n"
                "2. Paste `/nektar sync join <code...>` on your second laptop."
            )
        p2p = st.get("p2p") if isinstance(st.get("p2p"), dict) else {}
        direct_cnt = int(p2p.get("connectedDirect") or 0)
        if direct_cnt > 0:
            live = f"Direct P2P GASP ({direct_cnt} peer{'s' if direct_cnt != 1 else ''} · 0 sats)"
        elif st.get("sseConnected"):
            live = "Live (SSE)"
        else:
            live = "Connecting…"
        hub_url = str(st.get("activeHub") or ((st.get("hubUrls") or [""])[0]))
        devices = st.get("devices") if isinstance(st.get("devices"), list) else []
        direct_sent = int(p2p.get("directBytesSent") or 0)
        direct_recv = int(p2p.get("directBytesRecv") or 0)
        hub_sent = int(st.get("hubBytesSent") or 0)
        lines = [
            "**Nektar Multi-Device Sync**",
            f"- **State:** {live} · Epoch `{st.get('epoch', 1)}` · Mode `{st.get('transport', 'auto')}`",
            f"- **Traffic:** Direct P2P `{_fmt_bytes(direct_sent)}` sent / `{_fmt_bytes(direct_recv)}` recv · Hub fallback `{_fmt_bytes(hub_sent)}` sent",
            f"- **Rendezvous Hub:** `{hub_url or 'LAN-only (no Hub)'}`",
            f"- **Synced rulebooks:** {st.get('syncedShards', 0)} · **Devices:** {len(devices)}",
        ]
        p2p_peers_by_dev = {}
        p2p_peers_by_pub = {}
        for p in (p2p.get("peers") or []):
            if isinstance(p, dict):
                if p.get("deviceId"):
                    p2p_peers_by_dev[str(p.get("deviceId")).lower()] = p
                if p.get("pubHex"):
                    p2p_peers_by_pub[str(p.get("pubHex")).lower()] = p
        local_id = str(st.get("localDeviceId") or "")
        for d in devices[:10]:
            if not isinstance(d, dict):
                continue
            did = str(d.get("deviceId") or "")
            lbl = str(d.get("label") or did or "device")
            pub = str(d.get("pubHex") or "").lower()
            pinfo = p2p_peers_by_dev.get(did.lower()) or p2p_peers_by_pub.get(pub)
            if d.get("revokedAt"):
                badge = "REVOKED"
            elif did == local_id:
                badge = "this laptop"
            elif pinfo and pinfo.get("connected"):
                path_lbl = str(pinfo.get("path") or "direct-p2p")
                lat = pinfo.get("latencyMs")
                lat_str = f" · {lat} ms" if lat else ""
                badge = f"{path_lbl}{lat_str}"
            else:
                badge = "offline / Hub fallback"
            lines.append(f"  - **{lbl}** (`{did}`) — *{badge}*")
        conflicts = st.get("conflicts") if isinstance(st.get("conflicts"), list) else []
        if conflicts:
            lines.append(f"- **Conflicts ({len(conflicts)}):** " + "; ".join(str(c.get("reason") or "") for c in conflicts[:3]))
        if st.get("lastError"):
            lines.append(f"- **Last notice:** {st.get('lastError')}")
        lines.append("\nCommands: `/nektar sync pair` · `/nektar sync now` · `/nektar sync mode <auto|p2p|ring>` · `/nektar sync revoke <device-id>`")
        return "\n".join(lines)

    if sub in ("pair", "koppeln"):
        body: dict[str, Any] = {}
        if arg:
            body["label"] = arg
        data = _parse_json_dict(call_nektar_post("/v1/sync/pair", body, cfg, timeout_s=25.0))
        if not data or data.get("ok") is False:
            return f"Could not create sync pairing code: {(data or {}).get('error') or 'daemon error'}"
        tok = str(data.get("token") or "")
        return (
            "**Multi-Device Pairing Code (valid 10 minutes · 0 sats · E2E encrypted):**\n"
            f"`{tok}`\n\n"
            "On your second laptop, run in Hermes chat:\n"
            f"`/nektar sync join {tok}`\n"
            "*(Or in terminal: `nektar sync join <code...>`. Both laptops keep separate wallets and sync automatically.)*"
        )

    if sub in ("join", "beitreten"):
        tok = arg.strip().strip("`'\"")
        if not tok:
            return "Usage: `/nektar sync join <nektarsync1...>`"
        data = _parse_json_dict(call_nektar_post("/v1/sync/join", {"token": tok}, cfg, timeout_s=30.0))
        if not data or data.get("ok") is False:
            return f"Could not join sync group: {(data or {}).get('error') or 'daemon error'}"
        res = data.get("result") if isinstance(data.get("result"), dict) else {}
        applied = res.get("appliedShards") if isinstance(res.get("appliedShards"), list) else []
        st = data.get("status") if isinstance(data.get("status"), dict) else {}
        hub_url = str(res.get("activeHub") or st.get("activeHub") or "")
        shard_list = ", ".join(f"`{s}`" for s in applied) if applied else "*(none yet — live sync active)*"
        return (
            "**Paired & Live Multi-Device Sync Active!**\n"
            f"- **Hub:** `{hub_url or 'default'}` (0 sats, E2E encrypted)\n"
            f"- **Synced rulebooks ({len(applied)}):** {shard_list}\n"
            "Any new rule or fact saved on either laptop now syncs automatically in real time."
        )

    if sub in ("now", "pull", "push", "jetzt"):
        data = _parse_json_dict(call_nektar_post("/v1/sync/now", {}, cfg, timeout_s=30.0))
        if not data or data.get("ok") is False:
            return f"Sync failed: {(data or {}).get('error') or 'daemon error'}"
        res = data.get("result") if isinstance(data.get("result"), dict) else {}
        pushed = int(res.get("pushedShards") or 0)
        pulled = int(res.get("pulledFrames") or 0)
        applied = res.get("appliedShards") if isinstance(res.get("appliedShards"), list) else []
        return (
            f"**Sync Complete** (`{res.get('activeHub') or 'Hub'}`)\n"
            f"- Pushed **{pushed}** rulebook update(s) · Pulled **{pulled}** frame(s) · Applied **{len(applied)}** rulebook(s)."
        )

    if sub in ("revoke", "sperren"):
        target = arg.strip().strip("`'\"")
        if not target:
            return "Usage: `/nektar sync revoke <device-id>` (run `/nektar sync` to list device IDs)."
        data = _parse_json_dict(call_nektar_post("/v1/sync/revoke", {"target": target}, cfg, timeout_s=20.0))
        if not data or data.get("ok") is False:
            return f"Could not revoke device `{target}`: {(data or {}).get('error') or 'daemon error'}"
        rot = data.get("rotation") if isinstance(data.get("rotation"), dict) else {}
        return (
            f"**Device Revoked:** `{rot.get('revokedDeviceId') or target}`\n"
            f"- Sync key rotated to **epoch {rot.get('newEpoch', '?')}** — the revoked device can no longer decrypt future updates."
        )

    if sub in ("mode", "modus"):
        mode_val = arg.strip().lower()
        if mode_val not in ("auto", "p2p", "ring"):
            return "Usage: `/nektar sync mode <auto | p2p | ring>` (`auto` = direct P2P first + Hub fallback; `p2p` = strictly zero-Hub direct; `ring` = Hub mailbox only)."
        data = _parse_json_dict(call_nektar_post("/v1/sync/config", {"transport": mode_val}, cfg, timeout_s=15.0))
        if not data or data.get("ok") is False:
            return f"Could not change sync mode: {(data or {}).get('error') or 'daemon error'}"
        return f"**Sync mode updated to `{mode_val}`.** Run `/nektar sync` to view live peer paths."

    return (
        "Usage: `/nektar sync [status | pair | join <nektarsync1...> | now | mode <auto|p2p|ring> | revoke <device-id>]`"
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
    if parts[0].strip().startswith(_SYNC_TOKEN_PREFIX):
        return _cmd_sync("join " + parts[0].strip(), cfg)
    if cmd in ("status", "info", "health", "dashboard"):
        return _cmd_status(cfg)
    if cmd in ("list", "ls", "rulebooks", "books", "buecher", "bücher", "regelbuecher", "regelbücher"):
        return _cmd_list(cfg)
    if cmd in ("sync", "pair", "devices", "geraete", "geräte"):
        if cmd == "pair":
            return _cmd_sync("pair " + rest, cfg)
        return _cmd_sync(rest, cfg)
    if cmd in ("hubs", "hub", "experts", "expert", "offers", "experten", "discover"):
        return _cmd_hubs(cfg)
    if cmd in ("rules", "regeln"):
        return _cmd_rules(rest, cfg, env_fn=env_fn)
    if cmd in ("protect", "shield", "schutz"):
        return _cmd_protect(rest, cfg, env_fn=env_fn)
    if cmd in ("ask", "search", "suche"):
        return _cmd_ask_cli(rest, cfg, env_fn=env_fn)
    if cmd in ("proof", "proof-card"):
        return _cmd_proof_cli(cfg, env_fn=env_fn)
    if cmd in ("handoff",):
        return _cmd_handoff_cli(cfg, env_fn=env_fn)
    if cmd in ("undo",):
        return _cmd_undo_cli(cfg, env_fn=env_fn)
    if cmd in ("show", "inspect", "schema"):
        return _cmd_show(rest, cfg)
    if cmd in ("verify", "check-receipt", "pruefen", "prüfen"):
        return _cmd_verify(rest, cfg, env_fn=env_fn)
    if cmd in ("share", "teilen", "link"):
        return _cmd_share(rest, cfg, env_fn=env_fn)
    if cmd in ("start", "up", "boot"):
        return _cmd_start(cfg)
    if cmd in ("connect", "link-memory", "verbinden", "vault", "obsidian"):
        return _cmd_connect(cfg, rest=rest, ctx=ctx)
    if cmd in ("doctor", "diagnose", "checkup"):
        return _cmd_doctor(cfg)
    if cmd in ("examples", "example", "beispiele"):
        return _format_examples()
    if cmd in ("help", "hilfe", "-h", "--help", "?"):
        return _format_help()

    return (
        f"`/nektar` runs instant local commands (`status`, `rules`, `protect`, `ask <query>`, `proof`, `handoff`, `undo`, `list`, `verify <token>`).\n"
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
        description="Nektar Safety Shield, Memory, Proof Cards, Sync & Receipts (status | rules | protect | ask | proof | handoff | list | verify)",
        args_hint="[status|rules|protect|ask <query>|proof|handoff|undo|list|sync|verify <nektarr1...>]",
        argument_mode="mixed",
    )
    return True
