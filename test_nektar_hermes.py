import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_DIR = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("nektar_hermes", PLUGIN_DIR / "__init__.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestNektarHermesPlugin(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.fake_bin = Path(self.tmp.name) / "nektar.exe"
        self.fake_bin.write_text("stub", encoding="utf-8")
        self.fake_cred = Path(self.tmp.name) / "hermes.cred.json"
        self.fake_cred.write_text('{"version":1}', encoding="utf-8")
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "HERMES_HOME": self.tmp.name,
                "NEKTAR_BIN": str(self.fake_bin),
                "NEKTAR_CREDENTIAL": str(self.fake_cred),
                "NEKTAR_GATE_MODE": "strict",
                "OPENAI_API_KEY": "sk-secret-must-not-leak",
                "ANTHROPIC_API_KEY": "sk-ant-must-not-leak",
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self) -> None:
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_minimal_env_strips_llm_api_keys(self) -> None:
        env = MOD._minimal_subprocess_env()
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertNotIn("ANTHROPIC_API_KEY", env)
        self.assertIn("NEKTAR_BIN", env)
        self.assertEqual(env.get("PYTHONUTF8"), "1")

    def test_proven_allows_tool_and_logs_receipt(self) -> None:
        fake_res = mock.Mock(
            returncode=0,
            stdout=json.dumps({"action": "allow", "verdict": "PROVEN", "receipt": "nektarr1.TEST_RECEIPT_123456"}),
            stderr="",
        )
        with mock.patch.object(MOD.subprocess, "run", return_value=fake_res) as run_mock:
            verdict = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "git status"})
        self.assertIsNone(verdict)
        called_env = run_mock.call_args.kwargs["env"]
        self.assertNotIn("OPENAI_API_KEY", called_env)
        log_path = Path(self.tmp.name) / "state" / "nektar-gate.jsonl"
        self.assertTrue(log_path.is_file())
        self.assertIn("nektarr1.TEST_RECEIPT_123456", log_path.read_text(encoding="utf-8"))

    def test_denied_blocks_synchronously_with_receipt(self) -> None:
        fake_res = mock.Mock(
            returncode=2,
            stdout=json.dumps({
                "action": "block",
                "message": "Blocked by Nektar Robot Judge: DENIED [receipt: nektarr1.DENY_TOKEN_99999]",
                "receipt": "nektarr1.DENY_TOKEN_99999",
            }),
            stderr="NEKTAR GATE BLOCKED",
        )
        with mock.patch.object(MOD.subprocess, "run", return_value=fake_res):
            verdict = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "rm -rf /"}, ilang_mode="M8")
        self.assertIsNotNone(verdict)
        assert verdict is not None
        self.assertEqual(verdict["action"], "block")
        self.assertIn("nektarr1.DENY_TOKEN_99999", verdict["message"])

    def test_missing_binary_and_unexpected_exception_fail_closed(self) -> None:
        with mock.patch.dict(os.environ, {"NEKTAR_BIN": str(Path(self.tmp.name) / "does-not-exist.exe")}):
            v1 = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "echo hi"})
        self.assertEqual(v1["action"], "block")
        self.assertIn("FAIL-CLOSED", v1["message"])

        with mock.patch.object(MOD.subprocess, "run", side_effect=RuntimeError("boom")):
            v2 = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "echo hi"})
        self.assertEqual(v2["action"], "block")
        self.assertIn("FAIL-CLOSED", v2["message"])

    def test_exempt_readonly_tools_pass_without_recursion(self) -> None:
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="ilang", args={"action": "runtime"}))
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="verify", args={"token": "nektarr1.abc"}))
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="mcp__nektar__verify", args={"token": "nektarr1.abc"}))
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="mcp__nektar__adjudicate", args={"ledger": "demo", "queryAtom": 'ok("a")'}))
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="mcp__nektar__ledger", args={"action": "schema", "ledger": "demo"}))
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="tool_describe", args={"name": "mcp__nektar__adjudicate"}))
        # Paid Hub adjudicate and mutating ledger actions MUST NOT be exempt!
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar__adjudicate", {"hubUrl": "https://overlay.nektar.run", "offerId": "demo"}))
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar__ledger", {"action": "publish_offer", "ledger": "demo"}))
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar__ledger", {"action": "anchor", "ledger": "demo"}))
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar__assert_fact", {"ledger": "demo"}))

    def test_fresh_unarmed_install_does_not_brick_hermes(self) -> None:
        with tempfile.TemporaryDirectory() as fresh_home:
            missing_cred = Path(fresh_home) / "never-enrolled.cred.json"
            (Path(fresh_home) / "nektar.json").write_text(
                json.dumps({"nektar_bin": str(self.fake_bin), "credential": str(missing_cred), "gate_armed": False}),
                encoding="utf-8",
            )
            env_clean = {k: v for k, v in os.environ.items() if k not in ("NEKTAR_CREDENTIAL", "NEKTAR_GATE_ARMED", "NEKTAR_GATE_STRICT")}
            env_clean["HERMES_HOME"] = fresh_home
            with mock.patch.dict(os.environ, env_clean, clear=True):
                verdict = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "echo hi"})
            self.assertIsNone(verdict)

    def test_armed_gate_fails_closed_even_if_credential_deleted(self) -> None:
        with tempfile.TemporaryDirectory() as armed_home:
            deleted_cred = Path(armed_home) / "deleted.cred.json"
            (Path(armed_home) / "nektar.json").write_text(
                json.dumps({"nektar_bin": str(self.fake_bin), "credential": str(deleted_cred), "gate_armed": True}),
                encoding="utf-8",
            )
            env_clean = {k: v for k, v in os.environ.items() if k not in ("NEKTAR_CREDENTIAL", "NEKTAR_GATE_ARMED", "NEKTAR_GATE_STRICT")}
            env_clean["HERMES_HOME"] = armed_home
            with mock.patch.dict(os.environ, env_clean, clear=True):
                verdict = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "echo hi"})
            self.assertIsNotNone(verdict)
            assert verdict is not None
            self.assertEqual(verdict["action"], "block")
            self.assertIn("FAIL-CLOSED", verdict["message"])

    def test_existing_credential_auto_arms_and_persists_latch(self) -> None:
        with tempfile.TemporaryDirectory() as latch_home:
            cred = Path(latch_home) / "hermes.cred.json"
            cred.write_text('{"version":1}', encoding="utf-8")
            cfg_path = Path(latch_home) / "nektar.json"
            cfg_path.write_text(
                json.dumps({"nektar_bin": str(self.fake_bin), "credential": str(cred), "gate_armed": False}),
                encoding="utf-8",
            )
            env_clean = {k: v for k, v in os.environ.items() if k not in ("NEKTAR_CREDENTIAL", "NEKTAR_GATE_ARMED", "NEKTAR_GATE_STRICT")}
            env_clean["HERMES_HOME"] = latch_home
            fake_res = mock.Mock(returncode=0, stdout=json.dumps({"action": "allow"}), stderr="")
            with mock.patch.dict(os.environ, env_clean, clear=True):
                with mock.patch.object(MOD.subprocess, "run", return_value=fake_res):
                    self.assertIsNone(MOD.on_pre_tool_call(tool_name="terminal", args={"command": "git status"}))
                # Latch must now be persisted as gate_armed=true
                self.assertTrue(json.loads(cfg_path.read_text(encoding="utf-8")).get("gate_armed"))
                # Deleting the credential afterward MUST fail closed!
                cred.unlink()
                verdict = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "git status"})
            self.assertIsNotNone(verdict)
            assert verdict is not None
            self.assertEqual(verdict["action"], "block")
            self.assertIn("FAIL-CLOSED", verdict["message"])

    def test_config_reload_takes_effect_immediately_without_gateway_restart(self) -> None:
        with tempfile.TemporaryDirectory() as dyn_home:
            missing_cred = Path(dyn_home) / "hermes.cred.json"
            cfg_path = Path(dyn_home) / "nektar.json"
            cfg_path.write_text(
                json.dumps({"nektar_bin": str(self.fake_bin), "credential": str(missing_cred), "gate_armed": True}),
                encoding="utf-8",
            )
            env_clean = {k: v for k, v in os.environ.items() if k not in ("NEKTAR_CREDENTIAL", "NEKTAR_GATE_ARMED", "NEKTAR_GATE_STRICT")}
            env_clean["HERMES_HOME"] = dyn_home
            with mock.patch.dict(os.environ, env_clean, clear=True):
                v_armed = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "echo 1"})
                self.assertIsNotNone(v_armed)
                assert v_armed is not None
                self.assertEqual(v_armed["action"], "block")
                # Operator explicitly disarms in nektar.json -> takes effect immediately on next call
                cfg_path.write_text(
                    json.dumps({"nektar_bin": str(self.fake_bin), "credential": str(missing_cred), "gate_armed": False}),
                    encoding="utf-8",
                )
                v_disarmed = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "echo 1"})
                self.assertIsNone(v_disarmed)

    def test_plugin_yaml_declares_kind_standalone_without_memory_provider_hijack(self) -> None:
        """Keep `nektar` a pure standalone plugin so `hermes plugins install nektar --enable`
        adds it directly to `plugins.enabled` without hijacking the user's `memory.provider` slot."""
        manifest = (PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8")
        init_src = (PLUGIN_DIR / "__init__.py").read_text(encoding="utf-8")
        self.assertIn("kind: standalone", manifest)
        self.assertNotIn("setup:", manifest)
        self.assertNotIn("register_memory_provider", init_src)
        self.assertNotIn("MemoryProvider", init_src)


if __name__ == "__main__":
    unittest.main()
