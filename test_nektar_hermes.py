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
                "OPENAI_API_KEY": "sk-" + "secret-must-not-leak",
                "ANTHROPIC_API_KEY": "sk-" + "ant-must-not-leak",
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
                "message": "Blocked by Nektar Rules: DENIED [receipt: nektarr1.DENY_TOKEN_99999]",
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
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="mcp__nektar__rules", args={"action": "schema", "ledger": "demo"}))
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="tool_describe", args={"name": "mcp__nektar__adjudicate"}))
        # Paid Hub adjudicate and mutating rules actions MUST NOT be exempt!
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar__adjudicate", {"hubUrl": "https://overlay.nektar.run", "offerId": "demo"}))
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar__rules", {"action": "publish_offer", "ledger": "demo"}))
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar__rules", {"action": "anchor", "ledger": "demo"}))
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar__rules", {"action": "add_facts", "ledger": "demo"}))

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

    def test_gate_disarmed_flag_prevents_auto_relatch_even_with_existing_cred(self) -> None:
        with tempfile.TemporaryDirectory() as off_home:
            cred = Path(off_home) / "hermes.cred.json"
            cred.write_text('{"version":1}', encoding="utf-8")
            cfg_path = Path(off_home) / "nektar.json"
            cfg_path.write_text(
                json.dumps({
                    "nektar_bin": str(self.fake_bin),
                    "credential": str(cred),
                    "gate_armed": False,
                    "gate_disarmed": True,
                }),
                encoding="utf-8",
            )
            env_clean = {k: v for k, v in os.environ.items() if k not in ("NEKTAR_CREDENTIAL", "NEKTAR_GATE_ARMED", "NEKTAR_GATE_STRICT")}
            env_clean["HERMES_HOME"] = off_home
            with mock.patch.dict(os.environ, env_clean, clear=True):
                self.assertIsNone(MOD.on_pre_tool_call(tool_name="terminal", args={"command": "echo hi"}))
                self.assertFalse(json.loads(cfg_path.read_text(encoding="utf-8")).get("gate_armed"))

    def test_missing_cred_with_live_loopback_daemon_evaluates_public_safety_rules(self) -> None:
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading

        seen_requests: list[tuple[str, dict]] = []

        class _SafetyDaemonHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                body = json.loads((self.rfile.read(length) if length > 0 else b"{}").decode("utf-8"))
                auth = self.headers.get("Authorization") or ""
                seen_requests.append((auth, body))
                if auth != "Bearer local-dock-tok-777":
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"error":"unauthorized"}')
                    return
                target = str((body.get("contextAttrs") or {}).get("gate_target") or "")
                if "rm -rf" in target or ".env" in target:
                    resp = {"verdict": "DENIED", "receiptToken": "nektarr1.PUBLIC_DENY_RECEIPT_88888"}
                else:
                    resp = {"verdict": "UNPROVABLE", "receiptToken": "nektarr1.PUBLIC_GUARDRAIL_11111"}
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, _fmt: str, *_args: object) -> None:
                return

        srv = HTTPServer(("127.0.0.1", 0), _SafetyDaemonHandler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp_root:
                fake_home = Path(tmp_root) / "user_home"
                hermes_home = Path(tmp_root) / "hermes_home"
                (fake_home / ".nektar" / "main").mkdir(parents=True)
                hermes_home.mkdir(parents=True)
                (fake_home / ".nektar" / "main" / "dock-token").write_text("local-dock-tok-777", encoding="utf-8")
                # Config has NO explicit armed=false / gate_armed=false, and hermes.cred.json is absent!
                (hermes_home / "nektar.json").write_text(
                    json.dumps({
                        "server_url": f"http://127.0.0.1:{port}",
                        "credential": str(Path(tmp_root) / "absent-hermes.cred.json"),
                        "nektar_bin": str(Path(tmp_root) / "absent-nektar.exe"),
                    }),
                    encoding="utf-8",
                )
                env_clean = {
                    k: v
                    for k, v in os.environ.items()
                    if k not in ("NEKTAR_CREDENTIAL", "NEKTAR_GATE_ARMED", "NEKTAR_GATE_STRICT", "NEKTAR_BIN")
                }
                env_clean["HERMES_HOME"] = str(hermes_home)

                with (
                    mock.patch.object(Path, "home", return_value=fake_home),
                    mock.patch.dict(os.environ, env_clean, clear=True),
                ):
                    # 1. Dangerous shell command MUST be blocked by base Public safety rules!
                    blocked = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "rm -rf /"})
                    self.assertIsNotNone(blocked)
                    assert blocked is not None
                    self.assertEqual(blocked["action"], "block")
                    self.assertIn("DENIED", blocked["message"])
                    self.assertIn("nektarr1.PUBLIC_DENY_RECEIPT_88888", blocked["message"])

                    # 2. Sensitive file write MUST also be checked and blocked!
                    blocked_write = MOD.on_pre_tool_call(tool_name="write_file", args={"path": "prod/.env"})
                    self.assertIsNotNone(blocked_write)
                    assert blocked_write is not None
                    self.assertEqual(blocked_write["action"], "block")

                    # 3. Benign command passes base Public guardrail check (maxTier=0)
                    allowed = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "git status"})
                    self.assertIsNone(allowed)
                    self.assertEqual(len(seen_requests), 3)
                    self.assertEqual(seen_requests[0][1]["maxTier"], 0)

                    # 4. Explicit `armed: false` in config bypasses the live daemon check cleanly
                    (hermes_home / "nektar.json").write_text(
                        json.dumps({
                            "server_url": f"http://127.0.0.1:{port}",
                            "armed": False,
                            "credential": str(Path(tmp_root) / "absent-hermes.cred.json"),
                        }),
                        encoding="utf-8",
                    )
                    passthru = MOD.on_pre_tool_call(tool_name="terminal", args={"command": "rm -rf /"})
                    self.assertIsNone(passthru)
                    self.assertEqual(len(seen_requests), 3)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_plugin_yaml_declares_kind_standalone_without_memory_provider_hijack(self) -> None:
        """Keep `nektar` a pure standalone plugin so `hermes plugins install nektar --enable`
        adds it directly to `plugins.enabled` without hijacking the user's `memory.provider` slot."""
        manifest = (PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8")
        init_src = (PLUGIN_DIR / "__init__.py").read_text(encoding="utf-8")
        self.assertIn("kind: standalone", manifest)
        self.assertNotIn("setup:", manifest)
        self.assertNotIn("register_memory_provider", init_src)
        self.assertNotIn("MemoryProvider", init_src)

    def test_memory_mcp_readonly_exemptions_and_mutating_gating(self) -> None:
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__recall", {"query": "budget"}))
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__groundedAnswer", {"claims": []}))
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__spaces", {"action": "diff"}))
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__spaces", {"action": "read"}))
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__spaces", {"action": "branches"}))
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__spaces", {"action": "fragments"}))
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__spaces", {"action": "lineage"}))
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__spaces", {"action": "explore"}))
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__spaces", {"action": "backlinks"}))
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__hygiene", {"action": "summary"}))
        self.assertTrue(MOD._is_exempt_readonly_tool("mcp__nektar_memory__handoff", {"action": "boot_packet"}))
        # Mutating / spend actions stay gated!
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar_memory__remember", {"text": "note"}))
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar_memory__hygiene", {"action": "forget"}))
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar_memory__hygiene", {"action": "sync", "trigger": True}))
        self.assertFalse(MOD._is_exempt_readonly_tool("mcp__nektar_memory__spaces", {"action": "merge"}))

    def test_receipt_guard_falls_back_to_memory_companion_and_blocks_forgeries(self) -> None:
        import receipt_guard as rg

        class _FakeResp:
            def __init__(self, payload: dict) -> None:
                self._raw = json.dumps(payload).encode("utf-8")

            def read(self, _n: int = -1) -> bytes:
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        def fake_urlopen(req, timeout=5.0):
            url = req.full_url
            if ":18420" in url:
                return _FakeResp({"ok": False, "verdict": "red", "reason": "receipt not found"})
            if ":18422/v1/verify" in url:
                body = json.loads(req.data.decode("utf-8"))
                self.assertEqual(req.headers.get("X-nektar-no-companion-forward"), "1")
                if body["token"] == "nektarr1.VALID_MEM_RECEIPT_1234":
                    return _FakeResp({"ok": True, "verdict": "amber", "reason": "verified in nektar-memory"})
                return _FakeResp({"ok": False, "verdict": "red", "reason": "receipt not found"})
            raise AssertionError(f"unexpected url: {url}")

        cfg = {"server_url": "http://127.0.0.1:18420", "memory_server_url": "http://127.0.0.1:18422"}
        with (
            mock.patch.object(rg, "discover_loopback_daemon", return_value=("http://127.0.0.1:18420", "tok-judge")),
            mock.patch.object(rg, "discover_loopback_memory_daemon", return_value=("http://127.0.0.1:18422", "tok-mem")),
            mock.patch.object(rg, "urlopen", side_effect=fake_urlopen),
        ):
            ok_res = rg.verify_receipt_token("nektarr1.VALID_MEM_RECEIPT_1234", cfg)
            self.assertTrue(ok_res.ok)
            self.assertEqual(ok_res.verdict, "amber")
            self.assertEqual(ok_res.source, "memory-http")

            bad_res = rg.verify_receipt_token("nektarr1.FORGED_TOKEN_999999", cfg)
            self.assertFalse(bad_res.ok)
            self.assertEqual(bad_res.verdict, "red")

    def test_slash_status_and_list_surface_connected_memory_companion(self) -> None:
        import slash_command as sc

        def fake_get(path: str, _cfg: dict, timeout_s: float = 5.0) -> str:
            if path == "/healthz":
                return json.dumps({"ok": True, "version": "0.7.0", "network": "main"})
            if path == "/v1/status":
                return json.dumps({"height": 900000, "balanceSats": 5000})
            if path == "/v1/lawbooks":
                return json.dumps({"ok": True, "shards": ["finance"]})
            if path == "/v1/companion/status":
                return json.dumps({
                    "connected": True,
                    "version": "0.1.0",
                    "baseUrl": "http://127.0.0.1:18422",
                    "judge": {"connected": True},
                })
            if path == "/v1/companion/memory/spaces":
                return json.dumps({"spaces": [{"repo": "trip-notes"}, {"repo": "personal"}]})
            return "{}"

        with (
            mock.patch.object(sc, "discover_loopback_daemon", return_value=("http://127.0.0.1:18420", "tok")),
            mock.patch.object(sc, "call_nektar_get", side_effect=fake_get),
        ):
            st_out = sc._cmd_status({})
            self.assertIn("Memory Companion", st_out)
            self.assertIn("Judge bridge OK", st_out)
            ls_out = sc._cmd_list({})
            self.assertIn("`finance`", ls_out)
            self.assertIn("Connected Memory Spaces (2)", ls_out)
            self.assertIn("`trip-notes`", ls_out)

    def test_slash_status_doctor_and_connect_fallback_to_direct_memory_health(self) -> None:
        import slash_command as sc

        def fake_judge_get(path: str, _cfg: dict, timeout_s: float = 5.0) -> str:
            if path == "/healthz":
                return json.dumps({"ok": True, "version": "1.2.2", "network": "main"})
            if path == "/v1/status":
                return json.dumps({"height": 980851, "balanceSats": 0})
            if path == "/v1/lawbooks":
                return json.dumps({"ok": True, "shards": ["safety"]})
            if path == "/v1/companion/status":
                return "404 page not found"
            return "{}"

        def fake_mem_get(path: str, _cfg: dict, timeout_s: float = 2.5):
            if path == "/v1/health":
                return {"ok": True, "version": "1.2.2", "network": "main", "judge": {"connected": True}}
            if path == "/v1/spaces":
                return {"spaces": [{"repo": "teambrain"}]}
            return None

        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(sc, "discover_loopback_daemon", return_value=("http://127.0.0.1:18420", "jtok")),
            mock.patch.object(sc, "discover_loopback_memory_daemon", return_value=("http://127.0.0.1:18422", "mtok")),
            mock.patch.object(sc, "call_nektar_get", side_effect=fake_judge_get),
            mock.patch.object(sc, "_call_memory_get", side_effect=fake_mem_get),
            mock.patch.object(sc, "_hermes_home_dir", return_value=Path(tmp)),
        ):
            cfg_file = Path(tmp) / "config.yaml"
            cfg_file.write_text(
                "mcp_servers:\n  nektar-memory:\n    command: nektar-memory\n    args: [mcp, --client, hermes]\n    enabled: true\n",
                encoding="utf-8",
            )
            st_out = sc._cmd_status({})
            self.assertIn("Memory Companion:** Connected (`v1.2.2`", st_out)
            doc_out = sc._cmd_doctor({})
            self.assertIn("Memory Companion:** OK (`v1.2.2`", doc_out)
            conn_out = sc._cmd_connect({})
            self.assertIn("Connected Hermes to Nektar", conn_out)
            updated_yaml = cfg_file.read_text(encoding="utf-8")
            self.assertIn("command: nektar-memory", updated_yaml)
            self.assertIn("verify", updated_yaml)


if __name__ == "__main__":
    unittest.main()
