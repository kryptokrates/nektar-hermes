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
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "HERMES_HOME": self.tmp.name,
                "NEKTAR_BIN": str(self.fake_bin),
                "NEKTAR_CREDENTIAL": str(Path(self.tmp.name) / "hermes.cred.json"),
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


if __name__ == "__main__":
    unittest.main()
