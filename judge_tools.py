"""Native Hermes tool registrations for the local Nektar Immune System daemon.

Exposes the 3 Brain-first Immune System tools directly via `ctx.register_tool(...)` so users install
a single Hermes plugin (`nektar`) with zero manual MCP wiring:
  - nektar_rules
  - nektar_adjudicate
  - nektar_verify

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
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

_LAST_AUTOSTART_ATTEMPT: float = 0.0
_AUTOSTART_COOLDOWN_S: float = 15.0

_PAID_OR_CHAIN_LEDGER_ACTIONS = frozenset({
    "anchor",
    "publish_offer",
    "revoke_offer",
    "rotate_epoch",
})

NEKTAR_TOOL_NAMES: tuple[str, ...] = (
    "nektar_rules",
    "nektar_adjudicate",
    "nektar_verify",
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


def resolve_target_network(cfg: Optional[dict[str, Any]], *urls: str) -> str:
    """Determine target Nektar network (`'test'` or `'main'`) without cross-network fallback."""
    c = cfg or {}
    raw_testnet = c.get("testnet")
    if raw_testnet is True or (
        isinstance(raw_testnet, str) and raw_testnet.strip().lower() in ("1", "true", "yes")
    ):
        return "test"
    raw_net = str(c.get("network") or os.environ.get("NEKTAR_NETWORK") or "").strip().lower()
    if raw_net in ("test", "testnet"):
        return "test"

    all_urls = [
        *urls,
        str(c.get("server_url") or ""),
        str(os.environ.get("NEKTAR_SERVER_URL") or ""),
        str(c.get("memory_server_url") or ""),
        str(os.environ.get("NEKTAR_MEMORY_URL") or ""),
    ]
    for raw_u in all_urls:
        u = (raw_u or "").strip()
        if not u:
            continue
        try:
            port = urlparse(u).port
        except Exception:  # noqa: BLE001
            port = None
        if port in (18430, 18432):
            return "test"
        if port in (18420, 18422):
            return "main"
    return "main"


def _daemon_info_network(info: dict[str, Any], url: str) -> str:
    raw_net = str(info.get("network") or "").strip().lower()
    if raw_net in ("test", "testnet"):
        return "test"
    if raw_net in ("main", "mainnet"):
        return "main"
    try:
        port = urlparse(url).port
    except Exception:  # noqa: BLE001
        port = None
    if port in (18430, 18432):
        return "test"
    if port in (18420, 18422):
        return "main"
    return ""


def discover_loopback_daemon(cfg: dict[str, Any]) -> tuple[str, str]:
    """Return `(base_url, bearer_token)` for the local loopback Nektar daemon, or ("", "").

    Strictly isolates `main` (:18420, `~/.nektar/main/*`) and `test` (:18430, `~/.nektar/test/*`)
    so Mainnet bearer tokens are never sent to Testnet daemons or vice versa.
    """
    explicit_url = str((cfg or {}).get("server_url") or os.environ.get("NEKTAR_SERVER_URL") or "").strip().rstrip("/")
    if explicit_url and not _is_loopback_url(explicit_url):
        return "", ""

    target_net = resolve_target_network(cfg, explicit_url)
    default_url = "http://127.0.0.1:18430" if target_net == "test" else "http://127.0.0.1:18420"
    home = Path.home()
    candidates = [
        (home / ".nektar" / "active-daemon.json", True),
        (home / ".nektar" / target_net / "daemon.json", False),
    ]
    found_url = ""
    token = ""
    for p, is_active_ptr in candidates:
        try:
            if not p.is_file():
                continue
            info = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(info, dict):
                continue
            u = str(info.get("url") or "").strip().rstrip("/")
            if is_active_ptr:
                info_net = _daemon_info_network(info, u)
                if info_net and info_net != target_net:
                    continue
            tok = str(info.get("authToken") or info.get("token") or "").strip()
            if not tok and not is_active_ptr:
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


def discover_loopback_gate_tokens(cfg: dict[str, Any]) -> tuple[str, list[str]]:
    """Return `(base_url, tokens)` for base `Public` safety checks on the active network only."""
    base_url, primary_tok = discover_loopback_daemon(cfg)
    if not base_url or not _is_loopback_url(base_url):
        return "", []
    target_net = resolve_target_network(cfg, base_url)
    net_dir = Path.home() / ".nektar" / target_net
    tokens: list[str] = []

    def _add(val: str) -> None:
        v = (val or "").strip()
        if v and v not in tokens:
            tokens.append(v)

    for fname in ("operator-token", "dock-token", "http-token"):
        p = net_dir / fname
        try:
            if p.is_file():
                _add(p.read_text(encoding="utf-8"))
        except OSError:
            continue

    daemon_json = net_dir / "daemon.json"
    try:
        if daemon_json.is_file():
            info = json.loads(daemon_json.read_text(encoding="utf-8"))
            if isinstance(info, dict):
                _add(str(info.get("dockToken") or ""))
                _add(str(info.get("authToken") or info.get("token") or ""))
    except Exception:  # noqa: BLE001
        pass

    _add(primary_tok)
    return base_url, tokens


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

    if low in ("nektar_rules", "rules", "mcp__nektar__rules"):
        action = str(args.get("action") or "").strip().lower()
        space = str(args.get("space") or args.get("ledger") or "default")
        if args.get("anchor") is True:
            return (
                f"Anchor Nektar Law Book in space '{space}' on BSV. "
                "Direct on-chain anchoring spends real BSV satoshis on the main network when funded."
            )
        if action in _PAID_OR_CHAIN_LEDGER_ACTIONS:
            return (
                f"Nektar rules action '{action}' on space '{space}'. "
                "On the main network this anchors on BSV, mutates public Hub offers, or rotates keys."
            )
        if action == "deploy_rulebook" and (args.get("anchorAfter") is True or args.get("publishOffer") is True):
            return (
                f"Deploy Nektar Law Book in space '{space}' with on-chain anchoring or public Hub publishing. "
                "On the main network this can spend real BSV satoshis or expose a public Hub offer."
            )
        return None

    return None


def mainnet_approval_rule_key(tool_name: str, tool_args: dict[str, Any]) -> Optional[str]:
    """Return a fine-grained Hermes approval ``rule_key`` (per offer/action) for spend/chain actions."""
    low = (tool_name or "").lower().strip()
    args = tool_args if isinstance(tool_args, dict) else {}
    if low in ("nektar_adjudicate", "adjudicate", "mcp__nektar__adjudicate"):
        offer_id = str(args.get("offerId") or "").strip().lower()
        hub_url = str(args.get("hubUrl") or "").strip().lower()
        if offer_id:
            return f"nektar:paid:{offer_id}"
        if hub_url:
            return f"nektar:paid:{hub_url}"
        return None
    if low in ("nektar_rules", "rules", "mcp__nektar__rules"):
        action = str(args.get("action") or "").strip().lower()
        space = str(args.get("space") or args.get("ledger") or "default").strip().lower()
        if args.get("anchor") is True:
            return f"nektar:anchor:{space}"
        if action in _PAID_OR_CHAIN_LEDGER_ACTIONS:
            return f"nektar:rules:{action}:{space}"
        if action == "deploy_rulebook" and (args.get("anchorAfter") is True or args.get("publishOffer") is True):
            return f"nektar:rules:deploy_rulebook:{space}"
    return None


def install_command_for_os() -> str:
    """Return the official verified download/install URL for Nektar."""
    return "https://nektar.run (or https://github.com/kryptokrates/nektar/releases)"


def find_local_nektar_binary(cfg: dict[str, Any]) -> str:
    """Locate an installed local `nektar` binary without running anything."""
    candidates: list[str] = []
    explicit = str((cfg or {}).get("nektar_bin") or os.environ.get("NEKTAR_BIN") or "").strip()
    if explicit:
        candidates.append(explicit)
    ext = ".exe" if sys.platform == "win32" else ""
    home = Path.home()
    local_app = os.environ.get("LOCALAPPDATA") or ""
    if local_app:
        candidates.append(str(Path(local_app) / "nektar" / f"nektar{ext}"))
    candidates.extend([
        str(home / ".local" / "bin" / f"nektar{ext}"),
        f"/usr/local/bin/nektar{ext}",
    ])
    for cand in candidates:
        if cand and Path(cand).is_file():
            return cand
    found = shutil.which("nektar")
    return found or ""


def ensure_local_daemon_running(
    cfg: dict[str, Any],
    base_url: str = "",
    *,
    force: bool = False,
    wait_s: float = 5.0,
) -> tuple[bool, str]:
    """Best-effort detached auto-start of a locally installed `nektar` daemon on default loopback ports.

    Never downloads binaries, never passes Hermes LLM API keys into the child process, and honors a
    15-second cooldown unless `force=True` (e.g. explicit `/nektar start`).
    """
    global _LAST_AUTOSTART_ATTEMPT
    if not force:
        if os.environ.get("NEKTAR_NO_AUTOSTART") == "1" or (cfg or {}).get("auto_start_daemon") is False:
            return False, "auto-start disabled"
        parsed = urlparse(base_url or "http://127.0.0.1:18420")
        if parsed.port not in (None, 18420, 18430):
            return False, "custom server_url port"
        now = time.monotonic()
        if _LAST_AUTOSTART_ATTEMPT and (now - _LAST_AUTOSTART_ATTEMPT) < _AUTOSTART_COOLDOWN_S:
            return False, "cooldown active"
        _LAST_AUTOSTART_ATTEMPT = now

    exe = find_local_nektar_binary(cfg)
    if not exe:
        return False, f"nektar binary not installed — install with `{install_command_for_os()}`"

    # Minimal environment: strictly exclude LLM API keys / provider secrets.
    safe_keys = (
        "PATH", "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "SYSTEMROOT",
        "TEMP", "TMP", "NEKTAR_NETWORK", "NEKTAR_WALLET", "NEKTAR_DATA_DIR", "NEKTAR_ALLOWED_ORIGINS",
    )
    child_env = {k: v for k, v in os.environ.items() if k in safe_keys}
    cmd = [exe, "up", "--no-open"]
    try:
        kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "env": child_env,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0x00000008) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen(cmd, **kwargs)  # noqa: S603 — validated local nektar binary, no shell
    except OSError as exc:
        return False, f"failed to launch {exe}: {exc}"

    check_url = (base_url or "http://127.0.0.1:18420").rstrip("/") + "/healthz"
    deadline = time.monotonic() + max(1.0, wait_s)
    while time.monotonic() < deadline:
        try:
            with urlopen(Request(check_url, headers={"Accept": "application/json"}), timeout=1.0) as resp:  # noqa: S310
                if resp.status == 200:
                    return True, exe
        except Exception:  # noqa: BLE001
            time.sleep(0.2)
    return False, f"started `{exe} up`, still warming up — retry in a moment"


def _offline_error_json(base_url: str, exc: Exception, cfg: dict[str, Any]) -> str:
    exe = find_local_nektar_binary(cfg)
    if exe:
        hint = f"Start it with `/nektar start` or `nektar up` (binary found at {exe})."
    else:
        hint = f"Install Nektar in 1 line: `{install_command_for_os()}` (or https://nektar.run)."
    return json.dumps({
        "ok": False,
        "error": f"Local Nektar daemon unreachable at {base_url} ({exc}). {hint}",
    })


def _enrich_insufficient_funds_error(raw: str, cfg: dict[str, Any]) -> str:
    """Attach plain-English top-up guidance (address + BSV Desktop option) when a paid query lacks sats."""
    low = (raw or "").lower()
    if not any(m in low for m in ("insufficient", "not enough", "balance", "payment required", "402", "no spendable")):
        return raw
    try:
        obj = json.loads(raw)
    except Exception:  # noqa: BLE001
        return raw
    if not isinstance(obj, dict) or obj.get("ok") is True or not obj.get("error"):
        return raw
    base_url, _ = discover_loopback_daemon(cfg)
    st_raw = call_nektar_get("/v1/status", cfg, timeout_s=4.0) if base_url else ""
    fund_addr = ""
    bal_sats: Optional[int] = None
    try:
        st = json.loads(st_raw)
        if isinstance(st, dict):
            fund_addr = str(st.get("fundAddress") or "").strip()
            if isinstance(st.get("balanceSats"), int):
                bal_sats = st["balanceSats"]
    except Exception:  # noqa: BLE001
        pass
    parts = [f"Your Nektar wallet currently has {bal_sats if bal_sats is not None else 0} sats."]
    if fund_addr:
        parts.append(f"Send even $0.10 of BSV (~200,000 sats) to `{fund_addr}` to fund thousands of paid expert checks.")
    parts.append(f"Or run `nektar wallet address --qr` / `nektar wallet sync` (local endpoint: {base_url or 'http://127.0.0.1:18420'}). Local rules, Shared Brain, and multi-device sync are always 0 sats.")
    obj["fundingHint"] = " ".join(parts)
    if fund_addr:
        obj["fundAddress"] = fund_addr
    if bal_sats is not None:
        obj["balanceSats"] = bal_sats
    return json.dumps(obj)


def call_nektar_get(
    path: str,
    cfg: dict[str, Any],
    *,
    timeout_s: float = 15.0,
) -> str:
    """Invoke `GET <loopback><path>` on the local Nektar daemon and return JSON text."""
    base_url, token = discover_loopback_daemon(cfg)
    if not base_url:
        return json.dumps({
            "ok": False,
            "error": "Refusing non-loopback Nektar server_url; Nektar tools only talk to local 127.0.0.1/localhost.",
        })
    url = f"{base_url}{path}"
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, headers=headers, method="GET")
    for attempt in range(2):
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
            if attempt == 0:
                started, _ = ensure_local_daemon_running(cfg, base_url)
                if started:
                    base_url, token = discover_loopback_daemon(cfg)
                    url = f"{base_url}{path}"
                    headers = {"Accept": "application/json"}
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                    req = Request(url, headers=headers, method="GET")
                    continue
            return _offline_error_json(base_url, exc, cfg)
    return json.dumps({"ok": False, "error": f"Local Nektar daemon unreachable at {base_url}."})


def call_nektar_post(
    path: str,
    body: dict[str, Any],
    cfg: dict[str, Any],
    *,
    timeout_s: float = 25.0,
) -> str:
    """Invoke `POST <loopback><path>` with JSON body on the local Nektar daemon."""
    base_url, token = discover_loopback_daemon(cfg)
    if not base_url:
        return json.dumps({
            "ok": False,
            "error": "Refusing non-loopback Nektar server_url; Nektar tools only talk to local 127.0.0.1/localhost.",
        })
    url = f"{base_url}{path}"
    data = json.dumps(body or {}).encode("utf-8")
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, data=data, headers=headers, method="POST")
    for attempt in range(2):
        try:
            with urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 — strictly validated loopback URL
                return resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
        except HTTPError as exc:
            try:
                err_body = exc.read(256 * 1024).decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                err_body = ""
            if err_body.strip().startswith("{"):
                return err_body
            return json.dumps({
                "ok": False,
                "error": f"Local Nektar daemon returned HTTP {exc.code}: {err_body.strip() or exc.reason}",
            })
        except (URLError, TimeoutError, OSError) as exc:
            if attempt == 0:
                started, _ = ensure_local_daemon_running(cfg, base_url)
                if started:
                    base_url, token = discover_loopback_daemon(cfg)
                    url = f"{base_url}{path}"
                    headers = {"Accept": "application/json", "Content-Type": "application/json"}
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                    req = Request(url, data=data, headers=headers, method="POST")
                    continue
            return _offline_error_json(base_url, exc, cfg)
    return json.dumps({"ok": False, "error": f"Local Nektar daemon unreachable at {base_url}."})


def _resolve_offer_hub_url(offer_id: str, cfg: dict[str, Any]) -> str:
    """Best-effort lookup of the Hub URL hosting *offer_id* via local `/v1/offers/discover`."""
    want = (offer_id or "").strip().lower()
    if not want:
        return ""
    raw = call_nektar_get("/v1/offers/discover", cfg, timeout_s=10.0)
    try:
        data = json.loads(raw)
    except Exception:  # noqa: BLE001
        return ""
    if not isinstance(data, dict):
        return ""
    offers = data.get("offers")
    if isinstance(offers, list):
        for off in offers:
            if not isinstance(off, dict):
                continue
            inner = off.get("offer")
            oid = str(inner.get("id") or "").strip().lower() if isinstance(inner, dict) else ""
            if oid == want:
                hub = str(off.get("hubUrl") or "").strip()
                if hub:
                    return hub
    hubs = data.get("hubs")
    if isinstance(hubs, list) and hubs and isinstance(hubs[0], str):
        return hubs[0].strip()
    return ""


def _handle_nektar_rules(args: dict[str, Any], cfg: dict[str, Any], timeout_s: float) -> str:
    action = str((args or {}).get("action") or "").strip().lower()
    if not action and not (args or {}).get("atoms") and not (args or {}).get("rules") and not (args or {}).get("entries"):
        action = "list"
    if action == "list":
        raw = call_nektar_get("/v1/lawbooks", cfg, timeout_s=min(timeout_s, 15.0))
        try:
            data = json.loads(raw)
        except Exception:  # noqa: BLE001
            return raw
        if isinstance(data, dict) and isinstance(data.get("shards"), list):
            user_shards = sorted(
                str(s) for s in data["shards"] if isinstance(s, str) and not s.startswith("__")
            )
            return json.dumps(
                {
                    "ok": True,
                    "count": len(user_shards),
                    "rulebooks": user_shards,
                    "shards": user_shards,
                },
                ensure_ascii=False,
            )
        return raw

    if action == "discover_offers":
        hub_url = str((args or {}).get("hubUrl") or "").strip()
        path = "/v1/offers/discover"
        if hub_url:
            path = f"{path}?hubUrl={quote(hub_url, safe='')}"
        raw = call_nektar_get(path, cfg, timeout_s=min(timeout_s, 20.0))
        try:
            data = json.loads(raw)
        except Exception:  # noqa: BLE001
            return raw
        if isinstance(data, dict):
            hubs = data.get("hubs")
            if isinstance(hubs, list) and "network" not in data:
                hub_strs = [str(h).lower() for h in hubs if isinstance(h, str)]
                if any("testnet" in h for h in hub_strs):
                    data["network"] = "testnet"
                elif any("overlay" in h and "nektar.run" in h for h in hub_strs):
                    data["network"] = "mainnet"
            want_id = str((args or {}).get("offerId") or "").strip().lower()
            if want_id and isinstance(data.get("offers"), list):
                filtered = [
                    off
                    for off in data["offers"]
                    if isinstance(off, dict)
                    and str(
                        (off.get("offer") or {}).get("id") if isinstance(off.get("offer"), dict) else ""
                    ).strip().lower()
                    == want_id
                ]
                data["offers"] = filtered
                data["count"] = len(filtered)
            return json.dumps(data, ensure_ascii=False)
        return raw

    return call_nektar_tool("rules", args, cfg, timeout_s=timeout_s)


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
    for attempt in range(2):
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
            if attempt == 0:
                started, _ = ensure_local_daemon_running(cfg, base_url)
                if started:
                    base_url, token = discover_loopback_daemon(cfg)
                    url = f"{base_url}/v1/tools/{endpoint_tool}"
                    headers = {"Content-Type": "application/json", "Accept": "application/json"}
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                    req = Request(url, data=payload, headers=headers, method="POST")
                    continue
            return _offline_error_json(base_url, exc, cfg)
    return json.dumps({"ok": False, "error": f"Local Nektar daemon unreachable at {base_url}."})


TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "nektar_rules",
        "endpoint": "rules",
        "timeout_s": 45.0,
        "description": (
            "List and inspect local Nektar Immune System Law Books by space (action=list|schema|state|transitions|export_zip), "
            "or save structured facts and deterministic rules (action=add_facts|add_rules) across plain-English Access Zones: "
            'zone="public" (safe to share & base bans), zone="working_memory" (private across local agents), or zone="locked_vault".'
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "status", "schema", "state", "transitions", "add_facts", "add_rules", "export_zip", "discover_offers"],
                    "description": "Law Book operation (default: list, or add_facts/add_rules when atoms/rules are provided)",
                },
                "space": {"type": "string", "description": "Space name (holds the Law Book rules; default: default)"},
                "zone": {
                    "type": "string",
                    "enum": ["public", "working_memory", "locked_vault"],
                    "description": "Access Zone for add_facts or add_rules (base bans always live in public)",
                },
                "maxZone": {
                    "type": "string",
                    "enum": ["public", "working_memory", "locked_vault"],
                    "description": "Access Zone ceiling for schema or state (working_memory hides Locked Vault secrets)",
                },
                "domain": {"type": "string", "description": "Optional topic group"},
                "atoms": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": 'Ground facts WITHOUT trailing dot for action=add_facts, e.g. ["max_budget(\\"urlaub\\", 150)"]',
                },
                "rules": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        'Clauses ending with "." for action=add_rules, UPPERCASE vars, :le/:lt/:ge/:gt, !negation. '
                        'Base bans (forbid_*/prohibit_*) must use zone="public".'
                    ),
                },
                "annotation": {"type": "string"},
                "entries": {
                    "type": "array",
                    "description": "Batch multiple zone fact or rule groups in 1 call",
                    "items": {
                        "type": "object",
                        "properties": {
                            "zone": {"type": "string", "enum": ["public", "working_memory", "locked_vault"]},
                            "domain": {"type": "string"},
                            "atoms": {"type": "array", "items": {"type": "string"}},
                            "rules": {"type": "array", "items": {"type": "string"}},
                            "annotation": {"type": "string"},
                        },
                    },
                },
                "includeRules": {"type": "boolean"},
                "includeTransitions": {"type": "boolean"},
            },
        },
    },
    {
        "name": "nektar_adjudicate",
        "endpoint": "adjudicate",
        "timeout_s": 45.0,
        "description": (
            "Check 1..32 questions against a Space's Nektar Law Book returning strictly PROVEN, DENIED, or UNPROVABLE "
            "with an offline-verifiable receiptToken and verifyUrl. Supports queries[] batching, temporary per-check "
            "queryFacts (input_*/req_*/case_*), prohibitionQueryAtom, and maxZone caps."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "space": {"type": "string", "description": "Space name (holds the Law Book rules; default: default)"},
                "queryAtom": {"type": "string", "description": 'Ground query WITHOUT variables or trailing dot (omit when using queries[])'},
                "prohibitionQueryAtom": {"type": "string", "description": "Optional ground ban check returning DENIED when triggered"},
                "queryFacts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Temporary input_*/req_*/case_* ground facts for this check only",
                },
                "queries": {
                    "type": "array",
                    "description": "Batch 1..32 checks against the same Law Book in ONE call",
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
                "maxZone": {"type": "string", "enum": ["public", "working_memory", "locked_vault"]},
                "atAnchor": {"type": "integer", "description": "Past timestamp batch N for replay"},
                "keyRing": {"type": "object", "description": "Optional scoped Handoff Key JSON"},
            },
        },
    },
    {
        "name": "nektar_verify",
        "endpoint": "verify",
        "timeout_s": 20.0,
        "description": (
            "Verify single or batched nektarr1.* / nektarp1.* receipt tokens (across Shared Brain spaces and Law Books), "
            "PR proof markdown blocks, standalone .receipt.json files, or offline signed .zip snapshots."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["token", "pr_proof", "bundle", "lawbook", "instance_dag"]},
                "token": {"type": "string", "description": "Single nektarr1.* or nektarp1.* receipt token"},
                "tokens": {"type": "array", "items": {"type": "string"}, "description": "Batch up to 32 tokens"},
                "markdown": {"type": "string", "description": "PR / handoff Markdown containing embedded nektarr1.* tokens"},
                "bundle": {"type": "object", "description": "Standalone .receipt.json AuditBundle"},
                "zipBase64": {"type": "string", "description": "Base64 signed .zip Law Book archive"},
                "queryAtom": {"type": "string", "description": "Optional queryAtom for offline .zip replay"},
            },
        },
    },
]


def _best_effort_refresh_vault_mirrors(cfg: dict[str, Any]) -> None:
    try:
        _ov_mod = sys.modules.get("nektar_hermes_obsidian_vaults")
        if _ov_mod is None:
            try:
                from . import obsidian_vaults as _ov_mod  # type: ignore[no-redef]
            except ImportError:
                try:
                    import obsidian_vaults as _ov_mod  # type: ignore[no-redef]
                except ImportError:
                    import importlib.util as _ilu
                    _ov_spec = _ilu.spec_from_file_location(
                        "nektar_hermes_obsidian_vaults",
                        Path(__file__).resolve().parent / "obsidian_vaults.py",
                    )
                    if _ov_spec and _ov_spec.loader:
                        _ov_mod = _ilu.module_from_spec(_ov_spec)
                        sys.modules[_ov_spec.name] = _ov_mod
                        _ov_spec.loader.exec_module(_ov_mod)
        if _ov_mod is not None and hasattr(_ov_mod, "refresh_vault_rule_mirrors"):
            _ov_mod.refresh_vault_rule_mirrors(cfg)
    except Exception:  # noqa: BLE001
        pass


def register_nektar_tools(
    ctx: Any,
    load_config_fn: Callable[[], dict[str, Any]],
) -> int:
    """Register all 3 native Nektar Immune System tools on Hermes `PluginContext`."""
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
                cfg = load_config_fn()
                if ep == "rules":
                    res_rules = _handle_nektar_rules(merged, cfg, t_s)
                    act = str(merged.get("action") or "").strip().lower()
                    if act in ("add_facts", "add_rules", "deploy_rulebook", "setup_rulebook", "import_zip", "rotate_epoch", "set_domains") or (
                        not act and (merged.get("atoms") or merged.get("rules") or merged.get("entries"))
                    ):
                        _best_effort_refresh_vault_mirrors(cfg)
                    return res_rules
                if ep == "adjudicate" and merged.get("offerId") and not str(merged.get("hubUrl") or "").strip():
                    resolved_hub = _resolve_offer_hub_url(str(merged.get("offerId") or ""), cfg)
                    if resolved_hub:
                        merged["hubUrl"] = resolved_hub
                res = call_nektar_tool(ep, merged, cfg, timeout_s=t_s)
                if ep == "adjudicate" and (merged.get("offerId") or merged.get("hubUrl")):
                    res = _enrich_insufficient_funds_error(res, cfg)
                return res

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
