"""Tests for zero-plugin Obsidian vault discovery, `/nektar connect` picker, and live rule-mirror refresh."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

import judge_tools as jt
import obsidian_vaults as ov
import slash_command as sc


class ObsidianVaultDiscoveryTests(unittest.TestCase):
    def test_discover_obsidian_vaults_orders_open_and_recent_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v_old = root / "ArchiveVault"
            v_recent = root / "WorkBrain"
            v_open = root / "MainBrain"
            for d in (v_old, v_recent, v_open):
                d.mkdir(parents=True)

            reg = root / "obsidian.json"
            reg.write_text(
                json.dumps({
                    "vaults": {
                        "111": {"path": str(v_old), "ts": 1000},
                        "222": {"path": str(v_recent), "ts": 9000},
                        "333": {"path": str(v_open), "ts": 5000, "open": True},
                        "444": {"path": str(root / "MissingFolder"), "ts": 99999, "open": True},
                    }
                }),
                encoding="utf-8",
            )

            found = ov.discover_obsidian_vaults(registry_path=reg)
            self.assertEqual([v["name"] for v in found], ["MainBrain", "WorkBrain", "ArchiveVault"])
            self.assertTrue(found[0]["open"])

    def test_memory_daemon_strict_network_token_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            main_mem = fake_home / ".nektar-memory" / "main"
            test_mem = fake_home / ".nektar-memory" / "test"
            main_mem.mkdir(parents=True)
            test_mem.mkdir(parents=True)
            (main_mem / "http-token").write_text("main-vault-tok", encoding="utf-8")

            env_clean = {
                "NEKTAR_MEMORY_URL": "",
                "NEKTAR_SERVER_URL": "",
                "NEKTAR_MEMORY_TOKEN": "",
                "MCP_NEKTAR_MEMORY_API_KEY": "",
                "NEKTAR_NETWORK": "",
            }
            with (
                mock.patch.object(Path, "home", return_value=fake_home),
                mock.patch.dict(os.environ, env_clean, clear=False),
            ):
                # Targeting Testnet (:18432 or testnet=True) must never read main/http-token
                u_t, tok_t = ov._discover_loopback_memory_daemon({"memory_server_url": "http://127.0.0.1:18432"})
                self.assertEqual(u_t, "http://127.0.0.1:18432")
                self.assertEqual(tok_t, "")

                u_t_flag, tok_t_flag = ov._discover_loopback_memory_daemon({"testnet": True})
                self.assertEqual(u_t_flag, "http://127.0.0.1:18432")
                self.assertEqual(tok_t_flag, "")

                # Targeting Mainnet (:18422) must never read test/http-token
                (test_mem / "http-token").write_text("test-vault-tok", encoding="utf-8")
                (main_mem / "http-token").unlink()
                u_m, tok_m = ov._discover_loopback_memory_daemon({"memory_server_url": "http://127.0.0.1:18422"})
                self.assertEqual(u_m, "http://127.0.0.1:18422")
                self.assertEqual(tok_m, "")

                _, tok_t_ok = ov._discover_loopback_memory_daemon({"memory_server_url": "http://127.0.0.1:18432"})
                self.assertEqual(tok_t_ok, "test-vault-tok")

    def test_connect_interactive_picker_attaches_selected_obsidian_vault(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home_dir = Path(tmp) / "hermes-home"
            vault_dir = Path(tmp) / "MeinGehirn"
            vault_dir.mkdir(parents=True)

            class FakeCtx:
                def __init__(self) -> None:
                    self.prompts: list[str] = []

                def ask_choice(self, prompt: str, choices: list[dict[str, str]]) -> str:
                    self.prompts.append(prompt)
                    return choices[0]["value"]

            fake_ctx = FakeCtx()
            attached_calls: list[str] = []

            def fake_attach(path: str, _cfg: dict, space: str = "") -> dict:
                attached_calls.append(path)
                return {
                    "ok": True,
                    "result": {
                        "vault": {"path": path, "space": "meingehirn"},
                        "rulesMirror": str(Path(path) / "_nektar" / "ACTIVE_RULES.md"),
                    },
                }

            with (
                mock.patch.object(sc, "discover_loopback_daemon", return_value=("http://127.0.0.1:18420", "jtok")),
                mock.patch.object(sc, "discover_loopback_memory_daemon", return_value=("http://127.0.0.1:18422", "mtok")),
                mock.patch.object(sc, "call_nektar_get", return_value=json.dumps({"connected": True, "version": "0.1.0"})),
                mock.patch.object(sc, "_hermes_home_dir", return_value=home_dir),
                mock.patch.object(sc, "list_attached_vaults", return_value=[]),
                mock.patch.object(
                    sc,
                    "discover_obsidian_vaults",
                    return_value=[{"id": "v1", "name": "MeinGehirn", "path": str(vault_dir), "open": True, "ts": 100}],
                ),
                mock.patch.object(sc, "attach_obsidian_vault", side_effect=fake_attach),
            ):
                out = sc.handle_nektar_command("connect", ctx=fake_ctx, load_config_fn=lambda: {})

            self.assertEqual(len(fake_ctx.prompts), 1)
            self.assertEqual(attached_calls, [str(vault_dir)])
            self.assertIn("Obsidian Vault Connected", out)
            self.assertIn("ACTIVE_RULES.md", out)
            self.assertIn("spaces", out)
            self.assertIn("npx --yes github:kryptokrates/nektar-obsidian", out)

    def test_install_obsidian_plugin_into_vault_copies_bundle_and_merges_community_plugins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = root / "bundle"
            bundle.mkdir()
            (bundle / "manifest.json").write_text('{"id":"nektar","version":"1.3.0"}\n', encoding="utf-8")
            (bundle / "main.js").write_text("module.exports = {};\n", encoding="utf-8")
            (bundle / "styles.css").write_text(".nektar {}\n", encoding="utf-8")

            vault = root / "MyVault"
            (vault / ".obsidian").mkdir(parents=True)
            (vault / ".obsidian" / "community-plugins.json").write_text('["dataview"]\n', encoding="utf-8")

            res = ov.install_obsidian_plugin_into_vault(str(vault), {"obsidian_plugin_dir": str(bundle)})
            self.assertTrue(res.get("installed"), res)
            pdir = vault / ".obsidian" / "plugins" / "nektar"
            for fn in ("manifest.json", "main.js", "styles.css"):
                self.assertTrue((pdir / fn).is_file(), fn)
            enabled = json.loads((vault / ".obsidian" / "community-plugins.json").read_text(encoding="utf-8"))
            self.assertEqual(enabled, ["dataview", "nektar"])

            # Idempotent re-run must not duplicate "nektar".
            ov.install_obsidian_plugin_into_vault(str(vault), {"obsidian_plugin_dir": str(bundle)})
            enabled2 = json.loads((vault / ".obsidian" / "community-plugins.json").read_text(encoding="utf-8"))
            self.assertEqual(enabled2, ["dataview", "nektar"])

            # Missing bundle gracefully returns installed=False without failing.
            missing = ov.install_obsidian_plugin_into_vault(str(vault), {"obsidian_plugin_dir": str(root / "none")})
            self.assertFalse(missing.get("installed"))

    def test_assert_fact_and_commit_rule_refresh_vault_rule_mirrors(self) -> None:
        class FakeCtx:
            def __init__(self) -> None:
                self.handlers: dict[str, object] = {}

            def register_tool(self, **kwargs: object) -> None:
                self.handlers[str(kwargs["name"])] = kwargs["handler"]

        ctx = FakeCtx()
        jt.register_nektar_tools(ctx, load_config_fn=lambda: {})

        with (
            mock.patch.object(jt, "call_nektar_tool", return_value='{"ok":true}'),
            mock.patch.object(jt, "_handle_nektar_rules", return_value='{"ok":true}'),
            mock.patch.object(ov, "refresh_vault_rule_mirrors", return_value=True) as refresh_mock,
        ):
            rules_fn = ctx.handlers["nektar_rules"]
            adj_fn = ctx.handlers["nektar_adjudicate"]

            rules_fn({"action": "add_rules", "shard": "finanzen", "rules": ['allow(X) :- ok(X).']})  # type: ignore[operator]
            rules_fn({"action": "add_facts", "shard": "finanzen", "atoms": ['ok("yes")']})  # type: ignore[operator]
            rules_fn({"action": "setup_rulebook", "shard": "finanzen"})  # type: ignore[operator]
            rules_fn({"action": "list"})  # type: ignore[operator]
            adj_fn({"shard": "finanzen", "queryAtom": 'allow("yes")'})  # type: ignore[operator]

            self.assertEqual(refresh_mock.call_count, 3)

    def test_attach_list_and_refresh_use_v102_spaces_ingest_materialize_routes(self) -> None:
        recorded_calls: list[tuple[str, str, dict]] = []

        class MemoryContractHandler(BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path.startswith("/v1/vaults"):
                    self.send_response(404)
                    self.end_headers()
                    return
                if self.path == "/v1/spaces":
                    recorded_calls.append(("GET", self.path, {}))
                    body = json.dumps({"spaces": [{"repo": "myvault", "state": "active"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                if self.path.startswith("/v1/vaults"):
                    self.send_response(404)
                    self.end_headers()
                    return
                raw_len = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(raw_len).decode("utf-8") or "{}")
                recorded_calls.append(("POST", self.path, payload))
                if self.path == "/v1/ingest":
                    resp = {"ok": True, "repo": payload.get("repo", "myvault"), "siphonedLocks": 1}
                elif self.path == "/v1/materialize":
                    out_dir = Path(str(payload["outPath"]))
                    (out_dir / "_nektar").mkdir(parents=True, exist_ok=True)
                    (out_dir / "_nektar" / "ACTIVE_RULES.md").write_text("# Active Rules\n", encoding="utf-8")
                    sp = str(payload.get("space") or "myvault")
                    (out_dir / ".nektar-materialize.json").write_text(
                        json.dumps({"space": sp, "format": "obsidian"}), encoding="utf-8"
                    )
                    resp = {
                        "ok": True,
                        "space": sp,
                        "rulesMirror": str(out_dir / "_nektar" / "ACTIVE_RULES.md"),
                    }
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MemoryContractHandler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                vault_dir = Path(tmp) / "MyVault"
                vault_dir.mkdir(parents=True)
                reg = Path(tmp) / "obsidian.json"
                reg.write_text(
                    json.dumps({"vaults": {"v1": {"path": str(vault_dir), "open": True, "ts": 100}}}),
                    encoding="utf-8",
                )
                with (
                    mock.patch.object(
                        ov, "_discover_loopback_memory_daemon", return_value=(f"http://127.0.0.1:{port}", "test-tok")
                    ),
                    mock.patch.object(ov, "candidate_obsidian_registry_paths", return_value=[reg]),
                ):
                    attach_res = ov.attach_obsidian_vault(str(vault_dir), {})
                    self.assertTrue(attach_res.get("ok"), attach_res)
                    self.assertTrue((vault_dir / "_nektar" / "ACTIVE_RULES.md").is_file())

                    spaces = ov.list_attached_vaults({})
                    self.assertEqual(len(spaces), 1)
                    self.assertEqual(spaces[0]["space"], "myvault")

                    refreshed = ov.refresh_vault_rule_mirrors({})
                    self.assertTrue(refreshed)

            paths = [p for (_m, p, _b) in recorded_calls]
            self.assertEqual(
                paths,
                ["/v1/ingest", "/v1/materialize", "/v1/spaces", "/v1/spaces", "/v1/materialize"],
            )
            mat_body = recorded_calls[1][2]
            self.assertEqual(mat_body.get("format"), "obsidian")
            self.assertTrue(mat_body.get("force"))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
