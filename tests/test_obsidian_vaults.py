"""Tests for zero-plugin Obsidian vault discovery, `/nektar connect` picker, and live rule-mirror refresh."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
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
            self.assertIn("Obsidian Vault Connected:", out)
            self.assertIn("ACTIVE_RULES.md", out)

    def test_install_obsidian_plugin_into_vault_preserves_existing_plugins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = root / "bundle"
            bundle.mkdir()
            (bundle / "manifest.json").write_text('{"id":"nektar","version":"0.1.0"}', encoding="utf-8")
            (bundle / "main.js").write_text("module.exports = {};", encoding="utf-8")
            (bundle / "styles.css").write_text(".nektar-lock-card{}", encoding="utf-8")

            vault = root / "MyVault"
            (vault / ".obsidian").mkdir(parents=True)
            (vault / ".obsidian" / "community-plugins.json").write_text('["dataview"]', encoding="utf-8")

            ok, dst = ov.install_obsidian_plugin_into_vault(str(vault), source_dir=bundle)
            self.assertTrue(ok, dst)
            self.assertTrue((vault / ".obsidian" / "plugins" / "nektar" / "main.js").is_file())
            self.assertTrue((vault / ".obsidian" / "plugins" / "nektar" / "manifest.json").is_file())
            self.assertTrue((vault / ".obsidian" / "plugins" / "nektar" / "styles.css").is_file())
            enabled = json.loads((vault / ".obsidian" / "community-plugins.json").read_text(encoding="utf-8"))
            self.assertEqual(enabled, ["dataview", "nektar"])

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
            mock.patch.object(jt, "_handle_nektar_ledger", return_value='{"ok":true}'),
            mock.patch.object(ov, "refresh_vault_rule_mirrors", return_value=True) as refresh_mock,
        ):
            rule_fn = ctx.handlers["nektar_commit_rule"]
            fact_fn = ctx.handlers["nektar_assert_fact"]
            adj_fn = ctx.handlers["nektar_adjudicate"]
            led_fn = ctx.handlers["nektar_ledger"]

            rule_fn({"shard": "finanzen", "kind": "rules", "rules": ['allow(X) :- ok(X).']})  # type: ignore[operator]
            fact_fn({"shard": "finanzen", "atoms": ['ok("yes")']})  # type: ignore[operator]
            led_fn({"action": "setup_rulebook", "shard": "finanzen"})  # type: ignore[operator]
            led_fn({"action": "list"})  # type: ignore[operator]
            adj_fn({"shard": "finanzen", "queryAtom": 'allow("yes")'})  # type: ignore[operator]

            self.assertEqual(refresh_mock.call_count, 3)


if __name__ == "__main__":
    unittest.main()
