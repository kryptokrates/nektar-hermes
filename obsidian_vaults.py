"""Zero-plugin Obsidian vault auto-discovery and loopback Nektar vault helpers.

Reads Obsidian's local `obsidian.json` registry (read-only) to discover existing
Obsidian vaults without requiring the user to type folder paths or install any
Obsidian plugin, and talks strictly over `127.0.0.1` / `localhost` to the local
Nektar memory engine (`/v1/spaces`, `/v1/ingest`, `/v1/materialize`).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any, Optional
from urllib.parse import urlparse
from urllib.request import Request, urlopen

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _discover_loopback_memory_daemon(cfg: dict[str, Any]) -> tuple[str, str]:
    """Self-contained loopback discovery for the local Nektar Memory daemon (:18422/:18432)."""
    raw_url = str(
        (cfg or {}).get("memory_server_url")
        or os.environ.get("NEKTAR_MEMORY_URL")
        or "http://127.0.0.1:18422"
    ).strip().rstrip("/")
    parsed = urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or host not in _LOOPBACK_HOSTS:
        return "", ""

    token = str(
        (cfg or {}).get("memory_token")
        or os.environ.get("NEKTAR_MEMORY_TOKEN")
        or os.environ.get("MCP_NEKTAR_MEMORY_API_KEY")
        or ""
    ).strip()
    if not token:
        home = Path.home()
        net_sub = "test" if parsed.port == 18432 else "main"
        for cand in (
            home / ".nektar-memory" / net_sub / "http-token",
            home / ".nektar-memory" / "main" / "http-token",
        ):
            if cand.is_file():
                try:
                    t = cand.read_text(encoding="utf-8").strip()
                    if t:
                        token = t
                        break
                except OSError:
                    pass
    return raw_url, token


def candidate_obsidian_registry_paths() -> list[Path]:
    """Return standard per-OS locations of Obsidian's `obsidian.json` vault registry."""
    out: list[Path] = []
    explicit = str(os.environ.get("NEKTAR_OBSIDIAN_JSON") or "").strip()
    if explicit:
        out.append(Path(explicit).expanduser())

    appdata = str(os.environ.get("APPDATA") or "").strip()
    if appdata:
        out.append(Path(appdata) / "obsidian" / "obsidian.json")

    home = Path.home()
    if sys.platform == "darwin":
        out.append(home / "Library" / "Application Support" / "obsidian" / "obsidian.json")
    else:
        xdg = str(os.environ.get("XDG_CONFIG_HOME") or "").strip()
        if xdg:
            out.append(Path(xdg).expanduser() / "obsidian" / "obsidian.json")
        out.append(home / ".config" / "obsidian" / "obsidian.json")
        out.append(home / ".var" / "app" / "md.obsidian.Obsidian" / "config" / "obsidian" / "obsidian.json")
        out.append(home / "Library" / "Application Support" / "obsidian" / "obsidian.json")
    return out


def discover_obsidian_vaults(registry_path: Optional[Path] = None) -> list[dict[str, Any]]:
    """Read `obsidian.json` and return existing vault folders sorted by open-first, most-recent."""
    paths = [registry_path] if registry_path is not None else candidate_obsidian_registry_paths()
    seen_dirs: set[str] = set()
    vaults: list[dict[str, Any]] = []

    for reg in paths:
        if reg is None or not reg.is_file():
            continue
        try:
            doc = json.loads(reg.read_text(encoding="utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            continue
        raw_vaults = doc.get("vaults") if isinstance(doc, dict) else None
        if not isinstance(raw_vaults, dict):
            continue
        for vid, meta in raw_vaults.items():
            if not isinstance(meta, dict):
                continue
            raw_p = str(meta.get("path") or "").strip()
            if not raw_p:
                continue
            p = Path(raw_p).expanduser()
            if not p.is_dir():
                continue
            norm_key = str(p.resolve()).lower() if os.name == "nt" else str(p.resolve())
            if norm_key in seen_dirs:
                continue
            seen_dirs.add(norm_key)
            ts_raw = meta.get("ts")
            ts_val = int(ts_raw) if isinstance(ts_raw, (int, float)) else 0
            vaults.append({
                "id": str(vid),
                "name": p.name or str(vid),
                "path": str(p),
                "open": bool(meta.get("open")),
                "ts": ts_val,
            })

    vaults.sort(key=lambda v: (0 if v["open"] else 1, -int(v["ts"]), str(v["name"]).lower()))
    return vaults


def _parse_dict(raw: bytes) -> Optional[dict[str, Any]]:
    try:
        obj = json.loads(raw.decode("utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else None
    except Exception:  # noqa: BLE001
        return None


def call_memory_json(
    method: str,
    path: str,
    cfg: dict[str, Any],
    payload: Optional[dict[str, Any]] = None,
    timeout_s: float = 5.0,
) -> Optional[dict[str, Any]]:
    """Loopback-only HTTP helper for the local Nektar Memory daemon."""
    mem_url, mem_tok = _discover_loopback_memory_daemon(cfg)
    if not mem_url:
        return None
    headers = {"Accept": "application/json"}
    if mem_tok:
        headers["Authorization"] = f"Bearer {mem_tok}"
    body_bytes: Optional[bytes] = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body_bytes = json.dumps(payload).encode("utf-8")
    req = Request(f"{mem_url}{path}", data=body_bytes, headers=headers, method=method)
    try:
        with urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 — validated loopback URL
            return _parse_dict(resp.read(256 * 1024))
    except Exception:  # noqa: BLE001
        return None


def _derive_space_slug(vault_path: str) -> str:
    base = Path(vault_path).name.strip().lower()
    cleaned = "".join(ch if (ch.isalnum() or ch in "._-") else "-" for ch in base).strip("-")
    return cleaned or "personal"


def list_attached_vaults(cfg: dict[str, Any], registry_path: Optional[Path] = None) -> list[dict[str, Any]]:
    """Return discovered local vaults carrying `.nektar-materialize.json` backed by active `/v1/spaces`."""
    spaces_resp = call_memory_json("GET", "/v1/spaces", cfg, timeout_s=2.5)
    active_spaces: set[str] = set()
    if spaces_resp and isinstance(spaces_resp.get("spaces"), list):
        for item in spaces_resp["spaces"]:
            if isinstance(item, dict) and item.get("repo"):
                active_spaces.add(str(item["repo"]).strip().lower())
    out: list[dict[str, Any]] = []
    for v in discover_obsidian_vaults(registry_path=registry_path):
        vdir = Path(v["path"])
        manifest = vdir / ".nektar-materialize.json"
        if not manifest.is_file():
            continue
        try:
            doc = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            continue
        sp = str((doc or {}).get("space") or "").strip()
        if not sp:
            continue
        if active_spaces and sp.lower() not in active_spaces:
            continue
        out.append({"path": str(vdir), "space": sp})
    return out


def attach_obsidian_vault(vault_path: str, cfg: dict[str, Any], space: str = "") -> dict[str, Any]:
    """Ingest `vault_path` into Nektar fragments and materialize safe `[!LOCKED]` + `_nektar/ACTIVE_RULES.md`."""
    clean = str(Path(vault_path.strip().strip("'\"`")).expanduser())
    target_space = space.strip() or _derive_space_slug(clean)
    ing = call_memory_json(
        "POST",
        "/v1/ingest",
        cfg,
        payload={"source": clean, "repo": target_space},
        timeout_s=30.0,
    )
    if not ing or ing.get("ok") is False:
        err_msg = str((ing or {}).get("error") or "Local Nektar memory engine did not respond on loopback.")
        return {"ok": False, "error": err_msg}
    resolved_space = str(ing.get("repo") or target_space)
    siphoned = int(ing.get("siphonedLocks") or 0)
    call_memory_json(
        "POST",
        "/v1/materialize",
        cfg,
        payload={
            "space": resolved_space,
            "outPath": clean,
            "format": "obsidian",
            "force": siphoned > 0,
        },
        timeout_s=20.0,
    )
    mirror_rel = "_nektar/ACTIVE_RULES.md"
    return {
        "ok": True,
        "result": {
            "vault": {"path": clean, "space": resolved_space},
            "rulesMirror": mirror_rel,
            "ingestedFiles": int(ing.get("committedFiles") or 0),
            "siphonedLocks": siphoned,
        },
    }


def refresh_vault_rule_mirrors(cfg: dict[str, Any], registry_path: Optional[Path] = None) -> bool:
    """Best-effort refresh of `<vault>/_nektar/ACTIVE_RULES.md` via `POST /v1/materialize`."""
    vaults = list_attached_vaults(cfg, registry_path=registry_path)
    if not vaults:
        return False
    refreshed = False
    for v in vaults:
        res = call_memory_json(
            "POST",
            "/v1/materialize",
            cfg,
            payload={"space": v["space"], "outPath": v["path"], "format": "obsidian"},
            timeout_s=8.0,
        )
        if res and res.get("ok") is not False:
            refreshed = True
    return refreshed


def find_local_obsidian_plugin_bundle(explicit_dir: Optional[Path] = None) -> Optional[Path]:
    """Locate a locally built `nektar-obsidian` bundle (`manifest.json` + `main.js` + `styles.css`)."""
    candidates: list[Path] = []
    if explicit_dir is not None:
        candidates.append(explicit_dir)
    env_dir = str(os.environ.get("NEKTAR_OBSIDIAN_PLUGIN_DIR") or "").strip()
    if env_dir:
        candidates.append(Path(env_dir).expanduser())
    local_app = str(os.environ.get("LOCALAPPDATA") or "").strip()
    if local_app:
        candidates.append(Path(local_app) / "nektar" / "obsidian-plugin")
    home = Path.home()
    candidates.extend([
        home / ".nektar" / "obsidian-plugin",
        home / ".local" / "share" / "nektar" / "obsidian-plugin",
        Path(__file__).resolve().parent.parent / "nektar-obsidian",
    ])
    for cand in candidates:
        if (cand / "manifest.json").is_file() and (cand / "main.js").is_file():
            return cand
    return None


def install_obsidian_plugin_into_vault(
    vault_path: str,
    *,
    source_dir: Optional[Path] = None,
) -> tuple[bool, str]:
    """Install the native `nektar` Obsidian plugin into `<vault>/.obsidian/plugins/nektar/` and enable it."""
    bundle = find_local_obsidian_plugin_bundle(source_dir)
    if bundle is None:
        return False, "local nektar-obsidian bundle not found"
    vdir = Path(vault_path).expanduser()
    if not vdir.is_dir():
        return False, f"vault folder not found: {vdir}"
    obs_dir = vdir / ".obsidian"
    dst_dir = obs_dir / "plugins" / "nektar"
    try:
        dst_dir.mkdir(parents=True, exist_ok=True)
        for fname in ("manifest.json", "main.js", "styles.css"):
            src = bundle / fname
            if src.is_file():
                shutil.copy2(src, dst_dir / fname)
        cp_file = obs_dir / "community-plugins.json"
        enabled: list[str] = []
        if cp_file.is_file():
            try:
                loaded = json.loads(cp_file.read_text(encoding="utf-8", errors="replace"))
                if isinstance(loaded, list):
                    enabled = [str(x) for x in loaded if isinstance(x, str)]
            except Exception:  # noqa: BLE001
                enabled = []
        if "nektar" not in enabled:
            enabled.append("nektar")
            cp_file.write_text(json.dumps(enabled, indent=2) + "\n", encoding="utf-8")
        return True, str(dst_dir)
    except OSError as exc:
        return False, str(exc)
