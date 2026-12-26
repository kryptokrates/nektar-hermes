"""Native `/nektar` slash command for Hermes Agent (v1.1.4).

Registers a single top-level slash command (`/nektar`) across every Hermes surface
(Desktop App, CLI, Ink TUI, Telegram, Discord, Slack) via `ctx.register_command(...)`.

Security & UX invariants:
1. Strictly loopback-only (`127.0.0.1` / `localhost`): never spends satoshis,
   never mutates Rules, never exposes Vault secret values (`show` caps at Context; `vault` lists secret-free handles only).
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
    except ImportError:
        _jt = _load_sibling_module("judge_tools", "nektar_hermes_judge_tools")
        _rg = _load_sibling_module("receipt_guard", "nektar_hermes_receipt_guard")
        call_nektar_get = _jt.call_nektar_get
        call_nektar_post = _jt.call_nektar_post
        discover_loopback_daemon = _jt.discover_loopback_daemon
        ensure_local_daemon_running = _jt.ensure_local_daemon_running
        find_local_nektar_binary = _jt.find_local_nektar_binary
        install_command_for_os = _jt.install_command_for_os
        discover_loopback_memory_daemon = _rg.discover_loopback_memory_daemon
        verify_receipt_token = _rg.verify_receipt_token

_VALID_SHARD_RE = re.compile(r"^[A-Za-z0-9._/-]{1,80}$")
_TOKEN_PREFIX = "nektarr1."
_SYNC_TOKEN_PREFIX = "nektarsync1."

_MENU_CHOICES: list[dict[str, str]] = [
    {"value": "status", "label": "Status & Rules", "description": "Nektar engine, Rules, Memory & wallet"},
    {"value": "memory", "label": "All-Spaces Memory", "description": "Browse Context & Public cards across all Spaces (Vault excluded)"},
    {"value": "vault", "label": "Vault Handles", "description": "List separated Vault secret handles & [!LOCK] refs (values hidden)"},
    {"value": "rules", "label": "Active Rules", "description": "Inspect active pre-tool rules in plain English"},
    {"value": "ask", "label": "Search Memory", "description": "Search verified agent fixes & notes (~10 ms, 0 LLM tokens)"},
    {"value": "proof", "label": "Delegated Graph Instance", "description": "Export a signed MemoryPacket JSON subgraph (verify offline)"},
    {"value": "handoff", "label": "Agent Handoff Packet", "description": "Build a compact secret-safe context packet to switch agents"},
    {"value": "list", "label": "Rules & Spaces", "description": "List local Rules & connected Memory Spaces"},
    {"value": "sync", "label": "Multi-device sync", "description": "Sync across laptops (0 sats, E2E encrypted)"},
    {"value": "hubs", "label": "Find public experts", "description": "Optional paid expert Rules on Nektar Hubs"},
    {"value": "help", "label": "All /nektar commands", "description": "Show subcommands including memory, edit, vault, protect, undo, verify & sync"},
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
        "- `/nektar status` — Engine health (Rules + Memory), network & wallet\n"
        "- `/nektar memory [space]` — Unified All-Spaces `Context` & `Public` card feed (`POST /v1/rpc`)\n"
        "- `/nektar history <space#seq>` — Read-only `v1..vN` version history, who said each version, and diffs\n"
        "- `/nektar edit <space#seq> <new text>` — Edit a memory inline & pin as Protected Human Truth\n"
        "- `/nektar vault [space]` — List separated `Vault` secret handles (`bsecret://`) & `[!LOCK]` refs (values never shown)\n"
        "- `/nektar rules` — Read active Rules in plain English (`/nektar show <name>` for a specific Space)\n"
        "- `/nektar protect [status|on|off|strict|freeze <dir>|unfreeze]` — Inspect or control pre-tool Rules\n"
        "- `/nektar ask <query>` — Search verified agent fixes & notes (~10 ms)\n"
        "- `/nektar fragment|lineage|backlinks <space#seq>` — Inspect a Memory Fragment, its epistemic lineage, or backlinks\n"
        "- `/nektar proof` — Export your latest signed Delegated Graph Instance (`MemoryPacket` JSON, verify offline)\n"
        "- `/nektar handoff` — Generate a compact, secret-safe context packet to switch agents mid-task\n"
        "- `/nektar undo` — Cancel a recent auto-saved memory inside the 5-minute pre-anchor window\n"
        "- `/nektar list` *(alias: `bücher`)* — List your saved local Rules & connected Memory Spaces\n"
        "- `/nektar verify <nektarr1...>` *(or `/nektar nektarr1...`)* — Verify a Reconstructive Certificate offline\n"
        "- `/nektar share [nektarr1...]` — Export a signed `MemoryPacket` JSON subgraph or standalone `.receipt.json` Reconstructive Certificate\n"
        "- `/nektar connect` — Link local `nektar-memory` MCP (`:18422`) with zero duplicate tools\n"
        "- `/nektar sync` — Multi-device real-time sync (`sync pair`, `sync join <code...>`, `sync now`, `sync revoke <device>`)\n"
        "- `/nektar hubs` *(alias: `experten`)* — Discover public expert Rules on Nektar Hubs\n"
        "- `/nektar start` · `/nektar doctor` — Start the local daemon or run a full health check\n"
        "- `/nektar examples` — Everyday chat prompts for notes, `[!LOCK]` secrets, and Rules\n\n"
        "To create rules, check actions with proofs, or save notes, just ask directly in normal chat."
    )


def _format_examples() -> str:
    return (
        "**Everyday Nektar chat examples** *(just type these normally in chat — no `/nektar` prefix needed):*\n"
        '1. **Save a rule:** *"Save a vacation rule in Nektar: max 150 Euro per day, and gambling is strictly forbidden."*\n'
        '2. **Check with proof:** *"Can I pay 60 Euro for dinner today, and what about 20 Euro at a casino? Check with Nektar."*\n'
        '3. **Consult a public expert:** *"Find medical or outdoor experts on Nektar Hubs and check my case."*\n'
        '4. **Share your own Rules:** *"Publish my vacation rules on Nektar for 10 sats per question."*\n\n'
        "Tip: Run `/nektar verify <nektarr1...>` anytime to verify a proof instantly."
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
        gate_mode = "disarmed (run `/nektar protect on` to arm Rules)"
    elif cfg.get("gate_armed"):
        gate_mode = f"armed ({cfg.get('mode', 'guardrail')} pre-tool gate · shard `{cfg.get('ledger') or 'safety'}`)"
    else:
        gate_mode = "on-demand (approval gate for spend/chain actions)"

    lines = [
        f"**Nektar Status** (`{base_url}`)",
        f"- **Rules:** Online (`v{version}`)",
        f"- **Network:** {net_label}" + (f" (block height {height})" if isinstance(height, int) and height > 0 else ""),
        f"- **Local Rules:** {len(shards)} *(run `/nektar list` to view)*",
    ]
    if companion.get("connected"):
        comp_ver = str(companion.get("version") or "1.1.4")
        comp_url = str(companion.get("baseUrl") or "http://127.0.0.1:18422")
        judge_link = companion.get("judge") if isinstance(companion.get("judge"), dict) else {}
        bridge_note = " · Judge bridge OK" if judge_link.get("connected") else ""
        lines.append(f"- **Memory Companion:** Connected (`v{comp_ver}` · `{comp_url}`{bridge_note})")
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
            "**Local Nektar Rules (0)**\n"
            "No Rules saved yet. Just describe a rule in normal chat and I'll save it for you."
        )
    else:
        max_show = 40
        shown = user_shards[:max_show]
        items = ", ".join(f"`{name}`" for name in shown)
        extra = f"\n… and {len(user_shards) - max_show} more." if len(user_shards) > max_show else ""
        sections.append(
            f"**Local Nektar Rules ({len(user_shards)}):**\n"
            f"{items}{extra}\n"
            "Inspect public rules of any Space with `/nektar show <name>`."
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


def _call_memory_rpc(payload: dict[str, Any], cfg: dict[str, Any], timeout_s: float = 4.0) -> Optional[dict[str, Any]]:
    mem_url, mem_tok = discover_loopback_memory_daemon(cfg)
    if not mem_url:
        return None
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Nektar-CSRF": "1",
        "X-Nektar-Client": "owner:hermes",
    }
    if mem_tok:
        headers["Authorization"] = f"Bearer {mem_tok}"
    raw_body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
    req = Request(f"{mem_url}/v1/rpc", data=raw_body, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 — validated loopback URL
            parsed = _parse_json_dict(resp.read(512 * 1024).decode("utf-8", errors="replace"))
            if isinstance(parsed, dict) and parsed.get("ok") is not False and isinstance(parsed.get("result"), dict):
                return parsed["result"]
            return parsed
    except Exception:  # noqa: BLE001
        return None


def _cmd_memory(space_arg: str, cfg: dict[str, Any]) -> str:
    clean_sp = (space_arg or "").strip().strip("`'\"")
    if clean_sp.lower() == "all":
        clean_sp = ""
    if clean_sp and (clean_sp.startswith("__") or ".." in clean_sp or not _VALID_SHARD_RE.match(clean_sp)):
        return f"Invalid Space name `{clean_sp}`."
    res = _call_memory_rpc(
        {
            "op": "memory.feed",
            "spaces": [clean_sp] if clean_sp else [],
            "zones": ["context", "public"],
            "limit": 15,
        },
        cfg,
    )
    if not res or res.get("ok") is False:
        mem_url, _ = discover_loopback_memory_daemon(cfg)
        return f"Could not load Memory feed from `{mem_url or 'http://127.0.0.1:18422'}` (run `/nektar connect` or `nektar up`)."
    items = res.get("items") if isinstance(res.get("items"), list) else []
    scope_lbl = f"Space `{clean_sp}`" if clean_sp else "All Spaces"
    ctx_tot = int(res.get("contextTotal") or 0)
    pub_tot = int(res.get("publicTotal") or 0)
    vlt_tot = int(res.get("vaultTotal") or 0)
    lines = [
        f"**Nektar Memory ({scope_lbl})** — Context `{ctx_tot}` · Public `{pub_tot}` *(Vault `{vlt_tot}` separated)*"
    ]
    if not items:
        lines.append("No active `Context` or `Public` memories yet.")
        return "\n".join(lines)
    for card in items[:15]:
        if not isinstance(card, dict):
            continue
        ref = f"{card.get('space')}#{card.get('seq')}"
        zone_lbl = format_one_word_zone(card.get("zone") or card.get("zoneLabel"))
        ver = int(card.get("version") or 1)
        author_lbl = str(card.get("authorLabel") or card.get("author") or "").strip()
        auth_str = f" · `{author_lbl}`" if author_lbl else ""
        ver_str = f" `v{ver}`" if ver >= 1 else ""
        hum_str = " `[Human]`" if card.get("isHumanTruth") else ""
        snip = _fmt_fragment_snippet(card.get("text"), max_len=140)
        lines.append(f"- `{ref}` `[{zone_lbl}]`{auth_str}{hum_str}{ver_str} — {snip}")
    lines.append("History: `/nektar history <space#seq>` · Edit inline: `/nektar edit <space#seq> <new text>` · Vault: `/nektar vault`")
    return "\n".join(lines)


def _cmd_history(raw_ref: str, cfg: dict[str, Any]) -> str:
    parsed = _parse_fragment_ref((raw_ref or "").strip().split()[0] if (raw_ref or "").strip() else "")
    if parsed is None:
        return "Usage: `/nektar history <space#seq>` (example: `/nektar history personal#3`)."
    space, seq = parsed
    res = _call_memory_rpc(
        {"op": "memory.history", "space": space, "seq": seq},
        cfg,
        timeout_s=6.0,
    )
    if not res or res.get("ok") is False:
        err = str((res or {}).get("error") or "could not load version history")
        return f"History lookup failed for `{space}#{seq}`: {err}"
    nodes = res.get("versions") if isinstance(res.get("versions"), list) else res.get("history")
    if not isinstance(nodes, list) or not nodes:
        return f"No version history found for `{space}#{seq}`."
    lines = [f"**Read-only History · `{space}#{seq}`** ({len(nodes)} version(s))"]
    for vn in nodes:
        if not isinstance(vn, dict):
            continue
        ver = int(vn.get("version") or 1)
        vseq = int(vn.get("seq") or seq)
        who = str(vn.get("authorLabel") or vn.get("author") or "Local").strip()
        z_lbl = format_one_word_zone(vn.get("zone") or vn.get("zoneLabel"))
        tag = "current" if vn.get("isActive") else "past · read-only"
        diff_sum = str(vn.get("diffSummary") or "").strip()
        diff_note = f" · _{diff_sum}_" if diff_sum else ""
        lines.append(f"- **v{ver}** (`#{vseq}` · `{z_lbl}` · Who said it: **{who}** · {tag}){diff_note}")
        lines.append(f"  > {_fmt_fragment_snippet(vn.get('text'), max_len=240)}")
        diff_lines = vn.get("diffLines")
        if isinstance(diff_lines, list) and diff_lines:
            preview = " | ".join(str(x) for x in diff_lines[:4])
            lines.append(f"  `diff`: {preview}")
    return "\n".join(lines)


def _cmd_edit(raw_rest: str, cfg: dict[str, Any]) -> str:
    parts = (raw_rest or "").strip().split(None, 1)
    if len(parts) < 2:
        return "Usage: `/nektar edit <space#seq> <new text>` (example: `/nektar edit personal#3 Always use pnpm`)."
    parsed = _parse_fragment_ref(parts[0])
    if parsed is None:
        return "Usage: `/nektar edit <space#seq> <new text>` (invalid `<space#seq>` reference)."
    space, seq = parsed
    new_text = parts[1].strip()
    if not new_text:
        return "Updated memory text cannot be empty."
    res = _call_memory_rpc(
        {
            "op": "memory.edit",
            "space": space,
            "seq": seq,
            "text": new_text,
        },
        cfg,
        timeout_s=6.0,
    )
    if not res or res.get("ok") is False:
        err = str((res or {}).get("error") or "could not edit memory")
        return f"Edit failed for `{space}#{seq}`: {err}"
    item = res.get("item") if isinstance(res.get("item"), dict) else {}
    new_seq = item.get("seq") or res.get("seq") or seq
    ver = int(item.get("version") or 2)
    return (
        f"**Updated `{space}#{new_seq}`** (`v{ver}` · `[Human]`)\n"
        f"- Pinned as **Protected Human Truth** (superseding `{space}#{seq}`)."
    )


def _cmd_vault(space_arg: str, cfg: dict[str, Any]) -> str:
    clean_sp = (space_arg or "").strip().strip("`'\"")
    if clean_sp.lower() == "all":
        clean_sp = ""
    res = _call_memory_rpc({"op": "vault.list", "space": clean_sp}, cfg)
    if not res or res.get("ok") is False:
        mem_url, _ = discover_loopback_memory_daemon(cfg)
        return f"Could not load Vault summary from `{mem_url or 'http://127.0.0.1:18422'}`."
    items = res.get("items") if isinstance(res.get("items"), list) else []
    scope_lbl = f"Space `{clean_sp}`" if clean_sp else "All Spaces"
    lines = [
        f"**Separated Vault ({scope_lbl} · {len(items)} sealed)** — *secret values are never sent to chat*"
    ]
    if not items:
        lines.append("No `bsecret://` Doors or `[!LOCK]` items stored yet.")
        return "\n".join(lines)
    for it in items[:20]:
        if not isinstance(it, dict):
            continue
        kind = str(it.get("kind") or "")
        name = str(it.get("name") or "secret")
        sp = str(it.get("space") or "")
        if kind == "door":
            handle = str(it.get("handle") or f"bsecret://{name}")
            lines.append(f"- **{name}** (`{sp}`) · handle `{handle}`")
        else:
            lines.append(f"- **{name}** (`{sp}#{it.get('seq', 0)}`) · `[!LOCK]`")
    lines.append("*(Reveal or rotate secrets strictly in RAM inside the local Nektar app or Obsidian sidebar.)*")
    return "\n".join(lines)


def format_one_word_zone(raw: Any) -> str:
    low = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    if low in ("public", "0"):
        return "Public"
    if low in ("vault", "locked_vault", "locked", "secret", "80"):
        return "Vault"
    return "Context"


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

    lines = [f"**Public Expert Rules on Nektar {net_label} Hubs ({len(offers)} found):**"]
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


def _access_level_badge(tier_key: Any) -> str:
    try:
        t = int(str(tier_key))
    except ValueError:
        return f"Level {tier_key}"
    if t <= 0:
        return "Public"
    if t < 80:
        return "Context"
    return "Vault"


_access_zone_badge = _access_level_badge


def _cmd_show(name: str, cfg: dict[str, Any]) -> str:
    clean = (name or "").strip().strip("`'\"")
    if not clean:
        return "Usage: `/nektar show <space-name>` (run `/nektar list` to see available names)."
    if clean.startswith("__") or ".." in clean or not _VALID_SHARD_RE.match(clean):
        return f"Invalid Rules name `{clean}`."

    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."

    path = f"/v1/lawbook/{quote(clean, safe='')}/schema?maxTier=25"
    data = _parse_json_dict(call_nektar_get(path, cfg, timeout_s=8.0))
    if not data or data.get("ok") is False or data.get("error"):
        err = str((data or {}).get("error") or "could not load Rules")
        return f"Could not inspect `{clean}`: {err}"

    fact_count = data.get("factCount", 0)
    rule_count = data.get("ruleCount", 0)
    prohibitions = [str(p) for p in (data.get("prohibitions") or []) if isinstance(p, str)]
    req_inputs = [str(p) for p in (data.get("requiredInputs") or []) if isinstance(p, str)]
    rules_by_tier = data.get("rulesByTier") if isinstance(data.get("rulesByTier"), dict) else {}

    lines = [
        f"**Rules `{clean}`** *(Public & Context view; Vault secrets stay hidden)*",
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
        lines.append("- **Visible rules:** *(none in Public or Context)*")
    return "\n".join(lines)


def _parse_fragment_ref(raw: str) -> Optional[tuple[str, int]]:
    clean = (raw or "").strip().strip("`'\"")
    if "#" not in clean:
        return None
    space_part, seq_part = clean.rsplit("#", 1)
    space = space_part.strip()
    seq_str = seq_part.strip()
    if not space or space.startswith("__") or ".." in space or not _VALID_SHARD_RE.match(space):
        return None
    if not seq_str or not seq_str.isascii() or not seq_str.isdigit():
        return None
    return space, int(seq_str)


def _fragment_zone_label(node: dict[str, Any]) -> str:
    level = node.get("level")
    if level is not None and not isinstance(level, bool):
        return _access_zone_badge(level)
    raw_zone = str(node.get("zone") or "").strip().lower().replace("-", "_")
    if raw_zone in ("public", "0"):
        return "Public"
    if raw_zone in ("context", "working_memory", "working memory", "working", "private", "25"):
        return "Context"
    if raw_zone in ("vault", "locked_vault", "locked vault", "locked", "secret", "80"):
        return "Vault"
    if raw_zone:
        return _access_zone_badge(raw_zone)
    return "Unknown"


def _fmt_fragment_snippet(text: Any, max_len: int = 120) -> str:
    collapsed = " ".join(str(text or "").split())
    if not collapsed:
        return ""
    return collapsed if len(collapsed) <= max_len else collapsed[: max_len - 1].rstrip() + "…"


def _fmt_fragment_node(node: Any, fallback_space: str = "", *, snippet_len: int = 100) -> str:
    if not isinstance(node, dict):
        return f"`{str(node).strip()}`"
    sp = str(node.get("space") or fallback_space or "").strip()
    sq = node.get("seq")
    ref = f"{sp}#{sq}" if sp and sq is not None else (f"#{sq}" if sq is not None else sp or "unknown")
    zone = _fragment_zone_label(node)
    meta: list[str] = []
    cls = str(node.get("class") or "").strip()
    if cls:
        meta.append(cls)
    hdp = str(node.get("hdp") or "").strip()
    if hdp:
        meta.append(f"hdp `{hdp[:12]}`")
    if node.get("dangling"):
        meta.append("dangling")
    if node.get("forgotten"):
        meta.append("forgotten")
    line = f"`{ref}` `[{zone}]`"
    if meta:
        line += " (" + " · ".join(meta) + ")"
    if zone == "Vault":
        line += " — *(Vault — content hidden)*"
    elif node.get("forgotten"):
        line += " — *(forgotten)*"
    else:
        snip = _fmt_fragment_snippet(node.get("text"), max_len=snippet_len)
        if snip:
            line += f" — {snip}"
    return line


def _fmt_edge_entry(edge: Any, fallback_space: str = "") -> str:
    if not isinstance(edge, dict):
        return f"`{str(edge).strip()}`"
    src = edge.get("from") or edge.get("src") or edge.get("source")
    dst = edge.get("to") or edge.get("dst") or edge.get("target")
    kind = str(edge.get("kind") or edge.get("type") or edge.get("relation") or edge.get("label") or "edge").strip()
    if src is not None or dst is not None:
        src_s = str(src if src is not None else "?")
        dst_s = str(dst if dst is not None else "?")
        if src_s.isdigit() and fallback_space:
            src_s = f"{fallback_space}#{src_s}"
        if dst_s.isdigit() and fallback_space:
            dst_s = f"{fallback_space}#{dst_s}"
        return f"`{src_s}` → `{dst_s}` *({kind})*"
    return f"`{json.dumps(edge, ensure_ascii=False)}`"


def _fmt_receipt_entry(entry: Any) -> str:
    if isinstance(entry, dict):
        tok = str(entry.get("receiptToken") or entry.get("token") or entry.get("id") or "").strip()
        verdict = str(entry.get("verdict") or "").strip().upper()
        if tok and verdict:
            return f"`{tok}` ({verdict})"
        if tok:
            return f"`{tok}`"
        return f"`{json.dumps(entry, ensure_ascii=False)}`"
    return f"`{str(entry).strip()}`"


def _fetch_fragment_explore(
    space: str,
    seq: int,
    cfg: dict[str, Any],
) -> tuple[Optional[dict[str, Any]], str, str]:
    mem_url, _ = discover_loopback_memory_daemon(cfg)
    if not mem_url:
        return (
            None,
            "",
            "Refusing non-loopback `memory_server_url`. Nektar only talks to local `127.0.0.1` / `localhost`.",
        )
    quoted_space = quote(space, safe="")
    explore_path = f"/v1/spaces/{quoted_space}/fragments/{seq}/explore"
    lineage_path = f"/v1/spaces/{quoted_space}/fragments/{seq}/lineage"
    data = _call_memory_get(explore_path, cfg, timeout_s=5.0)
    if not data or data.get("ok") is False or data.get("error"):
        data = _call_memory_get(lineage_path, cfg, timeout_s=5.0)
    if not data or data.get("ok") is False or data.get("error"):
        err = str((data or {}).get("error") or "").strip()
        if err:
            return None, mem_url, f"Could not inspect fragment `{space}#{seq}`: {err}"
        return (
            None,
            mem_url,
            (
                f"Could not load fragment `{space}#{seq}` from Nektar Memory at {mem_url}.\n"
                "Check that `nektar-memory` is running (run `/nektar connect` or `nektar up`) and that the fragment exists."
            ),
        )
    return data, mem_url, ""


def _extract_explore_parts(
    data: dict[str, Any],
    req_space: str,
    req_seq: int,
) -> tuple[dict[str, Any], str, Any, list[Any], list[Any], list[Any], list[Any], list[Any]]:
    root = data.get("root") if isinstance(data.get("root"), dict) else {}
    space = str(root.get("space") or data.get("space") or req_space).strip() or req_space
    seq = root.get("seq") if root.get("seq") is not None else data.get("seq", req_seq)
    ancestors = data.get("ancestors") if isinstance(data.get("ancestors"), list) else []
    descendants = data.get("descendants") if isinstance(data.get("descendants"), list) else []
    edges = data.get("edges") if isinstance(data.get("edges"), list) else []
    receipts = data.get("receipts") if isinstance(data.get("receipts"), list) else []
    backlinks = data.get("backlinks") if isinstance(data.get("backlinks"), list) else []
    return root, space, seq, ancestors, descendants, edges, receipts, backlinks


def _cmd_fragment(ref_arg: str, cfg: dict[str, Any]) -> str:
    parsed = _parse_fragment_ref(ref_arg)
    if parsed is None:
        return "Usage: `/nektar fragment <space#seq>` (example: `/nektar fragment teambrain#12`)."
    space, seq = parsed
    data, _mem_url, err = _fetch_fragment_explore(space, seq, cfg)
    if err or data is None:
        return err

    root, root_space, root_seq, ancestors, descendants, edges, receipts, backlinks = _extract_explore_parts(
        data, space, seq
    )
    zone = _fragment_zone_label(root)
    flags: list[str] = []
    if root.get("dangling"):
        flags.append("dangling")
    if root.get("forgotten"):
        flags.append("forgotten")
    flag_suffix = f" *({' · '.join(flags)})*" if flags else ""
    lines = [
        f"**Fragment `{root_space}#{root_seq}`**{flag_suffix}",
        f"- **Access Level:** {zone}",
    ]
    meta_bits: list[str] = []
    if root.get("domain"):
        meta_bits.append(f"domain `{root['domain']}`")
    if root.get("epoch") is not None:
        meta_bits.append(f"epoch `{root['epoch']}`")
    if root.get("class"):
        meta_bits.append(f"class `{root['class']}`")
    if meta_bits:
        lines.append("- **Metadata:** " + " · ".join(meta_bits))
    if root.get("hdp"):
        lines.append(f"- **HDP:** `{root['hdp']}`")
    if root.get("leaf"):
        lines.append(f"- **Leaf:** `{root['leaf']}`")
    if root.get("path"):
        lines.append(f"- **Path:** `{root['path']}`")
    if root.get("commitHash"):
        commit_line = f"- **Commit:** `{root['commitHash']}`"
        if root.get("transitionHash"):
            commit_line += f" · transition `{root['transitionHash']}`"
        lines.append(commit_line)
    elif root.get("transitionHash"):
        lines.append(f"- **Transition:** `{root['transitionHash']}`")
    if root.get("batchN") is not None:
        lines.append(f"- **Batch:** `{root['batchN']}`")
    if root.get("anchorTxid"):
        lines.append(f"- **Anchor TX:** `{root['anchorTxid']}`")
    if zone == "Vault":
        lines.append("- **Content:** *(Vault — content hidden)*")
    elif root.get("forgotten"):
        lines.append("- **Content:** *(forgotten)*")
    elif root.get("text"):
        lines.append(f"- **Content:** {_fmt_fragment_snippet(root.get('text'), max_len=400)}")
    lines.append(
        f"- **Links:** {len(ancestors)} ancestor(s) · {len(descendants)} descendant(s) · "
        f"{len(edges)} edge(s) · {len(receipts)} proof(s) · {len(backlinks)} backlink(s)"
    )
    if receipts:
        shown_receipts = ", ".join(_fmt_receipt_entry(r) for r in receipts[:5])
        extra = f" *(+{len(receipts) - 5} more)*" if len(receipts) > 5 else ""
        lines.append(f"- **Proofs:** {shown_receipts}{extra}")
    lines.append(f"Inspect more: `/nektar lineage {root_space}#{root_seq}` · `/nektar backlinks {root_space}#{root_seq}`")
    return "\n".join(lines)


def _cmd_lineage(ref_arg: str, cfg: dict[str, Any]) -> str:
    parsed = _parse_fragment_ref(ref_arg)
    if parsed is None:
        return "Usage: `/nektar lineage <space#seq>` (example: `/nektar lineage teambrain#12`)."
    space, seq = parsed
    data, _mem_url, err = _fetch_fragment_explore(space, seq, cfg)
    if err or data is None:
        return err

    root, root_space, root_seq, ancestors, descendants, edges, receipts, _backlinks = _extract_explore_parts(
        data, space, seq
    )
    zone = _fragment_zone_label(root)
    lines = [
        f"**Lineage for `{root_space}#{root_seq}`** `[{zone}]`",
        f"- **Root:** {_fmt_fragment_node(root if root else {'space': root_space, 'seq': root_seq}, fallback_space=root_space, snippet_len=120)}",
    ]
    max_nodes = 15
    lines.append(f"- **Ancestors ({len(ancestors)}):**")
    if ancestors:
        for item in ancestors[:max_nodes]:
            lines.append(f"  - {_fmt_fragment_node(item, fallback_space=root_space)}")
        if len(ancestors) > max_nodes:
            lines.append(f"  *(… and {len(ancestors) - max_nodes} more)*")
    else:
        lines.append("  *(none)*")

    lines.append(f"- **Descendants ({len(descendants)}):**")
    if descendants:
        for item in descendants[:max_nodes]:
            lines.append(f"  - {_fmt_fragment_node(item, fallback_space=root_space)}")
        if len(descendants) > max_nodes:
            lines.append(f"  *(… and {len(descendants) - max_nodes} more)*")
    else:
        lines.append("  *(none)*")

    if edges:
        lines.append(f"- **Edges ({len(edges)}):**")
        for edge in edges[:max_nodes]:
            lines.append(f"  - {_fmt_edge_entry(edge, fallback_space=root_space)}")
        if len(edges) > max_nodes:
            lines.append(f"  *(… and {len(edges) - max_nodes} more)*")
    if receipts:
        max_receipts = 10
        lines.append(f"- **Proofs ({len(receipts)}):** " + ", ".join(_fmt_receipt_entry(r) for r in receipts[:max_receipts]))
        if len(receipts) > max_receipts:
            lines.append(f"  *(… and {len(receipts) - max_receipts} more)*")
    return "\n".join(lines)


def _cmd_backlinks(ref_arg: str, cfg: dict[str, Any]) -> str:
    parsed = _parse_fragment_ref(ref_arg)
    if parsed is None:
        return "Usage: `/nektar backlinks <space#seq>` (example: `/nektar backlinks teambrain#12`)."
    space, seq = parsed
    data, _mem_url, err = _fetch_fragment_explore(space, seq, cfg)
    if err or data is None:
        return err

    _root, root_space, root_seq, _ancestors, _descendants, _edges, _receipts, backlinks = _extract_explore_parts(
        data, space, seq
    )
    if not backlinks:
        return f"**Backlinks to `{root_space}#{root_seq}` (0)**\nNo fragments link to `{root_space}#{root_seq}` yet."
    max_links = 20
    lines = [f"**Backlinks to `{root_space}#{root_seq}` ({len(backlinks)})**"]
    for item in backlinks[:max_links]:
        lines.append(f"- {_fmt_fragment_node(item, fallback_space=root_space)}")
    if len(backlinks) > max_links:
        lines.append(f"*(… and {len(backlinks) - max_links} more)*")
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
        base_url, _ = discover_loopback_daemon(cfg)
        inspect_line = f"- **Inspect locally:** {base_url}/v1/verify/{res.token}\n" if base_url else ""
        return (
            f"**Proof Verification: {badge}**\n"
            f"- **Token:** `{res.token}`\n"
            f"- **Reason:** {res.reason}\n"
            f"{inspect_line}"
            f"- **Share offline:** run `/nektar share {res.token}` to export a standalone `.receipt.json` file\n"
            "_Note: Proofs show a record was committed, unaltered, and derivable from the locked Rules — not that external facts are objectively true._"
        )
    return (
        f"**Proof Verification: INVALID ({res.verdict.upper()})**\n"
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
    out_file = out_dir / "latest.packet.json"
    ok, out = _run_local_nektar_cli(["share", "-out", str(out_file)], cfg, env_fn=env_fn, timeout_s=15.0)
    if ok:
        return (
            f"**Signed Delegated Graph Instance (`MemoryPacket`) Ready:** `{out_file}`\n"
            f"- Open `{out_file}` in the local Nektar app or run `nektar verify \"{out_file}\"` 100% offline.\n"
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
        return "Usage: `/nektar share` (for latest signed `MemoryPacket` JSON) or `/nektar share <nektarr1...>` (to export a standalone offline `.receipt.json` Reconstructive Certificate)."
    base_url, _ = discover_loopback_daemon(cfg)
    if not base_url:
        return "Refusing non-loopback `server_url`. Nektar only talks to local `127.0.0.1` / `localhost`."
    raw = call_nektar_get(f"/v1/verify/{quote(tok, safe='')}?format=bundle", cfg, timeout_s=10.0)
    data = _parse_json_dict(raw)
    if not data or data.get("ok") is False or data.get("error"):
        return f"Could not export shareable proof for `{tok}`: {(data or {}).get('error') or 'proof not found locally'}"
    formatted = json.dumps(data, indent=2, ensure_ascii=False)
    safe_slug = re.sub(r"[^A-Za-z0-9_-]", "", tok[len(_TOKEN_PREFIX):])[:20] or "receipt"
    out_dir = Path.home() / ".nektar" / "shared"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{safe_slug}.receipt.json"
    out_path.write_text(formatted + "\n", encoding="utf-8")
    return (
        "**Standalone Reconstructive Certificate Exported (zero server upload):**\n"
        f"- **File:** `{out_path}` ({_fmt_bytes(len(formatted.encode('utf-8')))})\n"
        f"- **Verify 100% offline:** `nektar verify \"{out_path}\"`\n"
        f"- **Inspect locally:** `{base_url}/v1/verify/{tok}`\n\n"
        "*(Public/redacted proof only — Vault secrets are never included.)*"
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
        f"- **Rules:** OK (`v{health.get('version', '1.1.4')}` · {health.get('network', 'main')})",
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
            lines.append(f"- **Wallet:** 0 sats *(local rules, free sponsored Clock Anchoring & sync work at 0 sats{tip})*")
    if sync_st.get("paired"):
        p2p = sync_st.get("p2p") if isinstance(sync_st.get("p2p"), dict) else {}
        direct_cnt = int(p2p.get("connectedDirect") or 0)
        conflicts = len(sync_st.get("conflicts") or [])
        last_err = sync_st.get("lastError")
        if conflicts == 0 and not last_err:
            lines.append(f"- **Multi-Device Sync:** OK ({direct_cnt} direct P2P peer(s) · {sync_st.get('syncedShards', 0)} synced Space(s) · 0 conflicts)")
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
    """Start Nektar (Judge + Memory) and register Hermes MCP cleanly."""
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
        f"**Connected Hermes to Nektar (`{mem_url}/mcp` + Rules)!**",
        "- Exposed Memory tools: `remember`, `recall`, `groundedAnswer`, `spaces`, `hygiene`, `handoff`",
        "- Unified `nektar_verify` handles both Rules and Memory Spaces.",
    ]
    return "\n".join(lines)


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
                "Sync all your Rules automatically between laptops in real time (**0 sats**, end-to-end encrypted):\n"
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
            f"- **Synced Spaces:** {st.get('syncedShards', 0)} · **Devices:** {len(devices)}",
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
            f"- **Synced Spaces ({len(applied)}):** {shard_list}\n"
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
            f"- Pushed **{pushed}** update(s) · Pulled **{pulled}** frame(s) · Applied **{len(applied)}** Space(s)."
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
    if cmd in ("memory", "mem", "feed", "cards"):
        return _cmd_memory(rest, cfg)
    if cmd in ("history", "hist", "versions"):
        return _cmd_history(rest, cfg)
    if cmd in ("edit", "update"):
        return _cmd_edit(rest, cfg)
    if cmd in ("vault", "secrets", "doors"):
        return _cmd_vault(rest, cfg)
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
    if cmd in ("fragment", "frag"):
        return _cmd_fragment(rest, cfg)
    if cmd == "lineage":
        return _cmd_lineage(rest, cfg)
    if cmd == "backlinks":
        return _cmd_backlinks(rest, cfg)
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
    if cmd in ("connect", "link-memory", "verbinden"):
        return _cmd_connect(cfg, rest=rest, ctx=ctx)
    if cmd in ("doctor", "diagnose", "checkup"):
        return _cmd_doctor(cfg)
    if cmd in ("examples", "example", "beispiele"):
        return _format_examples()
    if cmd in ("help", "hilfe", "-h", "--help", "?"):
        return _format_help()

    return (
        f"`/nektar` runs instant local commands (`status`, `rules`, `protect`, `ask <query>`, `fragment <space#seq>`, `lineage <space#seq>`, `backlinks <space#seq>`, `proof`, `handoff`, `undo`, `list`, `verify <token>`).\n"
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
        description="Nektar Rules, Memory, Sync & Proofs (status | rules | protect | ask | fragment | lineage | backlinks | proof | handoff | list | verify)",
        args_hint="[status|rules|protect|ask <query>|fragment <space#seq>|lineage <space#seq>|backlinks <space#seq>|proof|handoff|undo|list|sync|verify <nektarr1...>]",
        argument_mode="mixed",
    )
    return True
