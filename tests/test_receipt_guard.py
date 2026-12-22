import importlib.util
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

PLUGIN_DIR = Path(__file__).resolve().parent.parent
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))

import receipt_guard as RG  # noqa: E402

SPEC = importlib.util.spec_from_file_location("nektar_hermes_rg", PLUGIN_DIR / "__init__.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class _FakeVerifierHandler(BaseHTTPRequestHandler):
    valid_tokens: dict[str, str] = {}
    classified_tokens: dict[str, str] = {}
    required_bearer: str = ""

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/v1/tools/verify":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length") or "0")
        data = json.loads((self.rfile.read(length) if length > 0 else b"{}").decode("utf-8"))
        tok = str(data.get("token") or "")
        auth = self.headers.get("Authorization") or ""
        if tok in self.classified_tokens and auth == f"Bearer {self.required_bearer}":
            payload = {"ok": True, "verdict": self.classified_tokens[tok], "receiptToken": tok}
        elif tok in self.valid_tokens:
            payload = {"ok": True, "verdict": self.valid_tokens[tok], "receiptToken": tok}
        else:
            payload = {"ok": False, "verdict": "red", "reason": "receipt not found", "receiptToken": tok}
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        prefix = "/v1/verify/"
        tok = self.path[len(prefix):] if self.path.startswith(prefix) else ""
        if tok in self.classified_tokens:
            payload = {
                "ok": False,
                "verdict": "red",
                "reason": "insufficient clearance to verify classified receipt",
                "receiptToken": tok,
            }
            self.send_response(200)
        elif tok in self.valid_tokens:
            payload = {"ok": True, "verdict": self.valid_tokens[tok], "receiptToken": tok}
            self.send_response(200)
        else:
            payload = {"ok": False, "verdict": "red", "reason": "receipt not found", "receiptToken": tok}
            self.send_response(200)
        raw = json.dumps(payload).encode("utf-8")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestOutboundReceiptGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _FakeVerifierHandler.valid_tokens = {
            "nektarr1.VALID_GREEN_TOKEN_1234567890": "green",
            "nektarr1.VALID_AMBER_TOKEN_9876543210": "amber",
        }
        cls.srv = HTTPServer(("127.0.0.1", 0), _FakeVerifierHandler)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = {
            "server_url": f"http://127.0.0.1:{self.port}",
            "nektar_bin": str(Path(self.tmp.name) / "missing-nektar.exe"),
            "timeout_s": 5.0,
            "receipt_guard_enabled": True,
            "hold_stream_for_receipts": True,
        }
        (Path(self.tmp.name) / "nektar.json").write_text(json.dumps(self.cfg), encoding="utf-8")
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "HERMES_HOME": self.tmp.name,
                "NEKTAR_SERVER_URL": f"http://127.0.0.1:{self.port}",
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self) -> None:
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_fast_path_ignores_normal_text_and_bare_verify_docs_url(self) -> None:
        self.assertIsNone(MOD.on_transform_llm_output(response_text="Semir läuft gerne von Zofingen nach Zürich."))
        docs_reply = "Du kannst Quittungen jederzeit unter http://127.0.0.1:18420/verify oder https://nektar.run/verify prüfen."
        self.assertIsNone(MOD.on_transform_llm_output(response_text=docs_reply))

    def test_blocks_exact_fabricated_flash_lite_receipt_and_link(self) -> None:
        fake_tok = "nektarr1.29J8Q9x4U3kL6zV7WbN1mP0s4H2x5K8f9T3b6C2v1M0"
        reply = (
            "Hier ist die frisch verifizierte Quittung:\n"
            f"receipt: {fake_tok} · "
            f"[Verify receipt & history](http://127.0.0.1:18420/verify#{fake_tok})"
        )
        out = MOD.on_transform_llm_output(response_text=reply, session_id="sess-1", model="gemini-3.5-flash-lite")
        self.assertIsNotNone(out)
        assert out is not None
        self.assertNotIn(fake_tok, out)
        self.assertNotIn("http://127.0.0.1:18420/verify#", out)
        self.assertIn("Nektar Outbound Guard", out)
        self.assertIn("receipt not found", out)
        audit_path = Path(self.tmp.name) / "state" / "nektar-gate.jsonl"
        self.assertTrue(audit_path.is_file())
        self.assertIn("outbound_receipt_blocked", audit_path.read_text(encoding="utf-8"))

    def test_allows_valid_green_and_amber_receipts_and_links(self) -> None:
        g_tok = "nektarr1.VALID_GREEN_TOKEN_1234567890"
        a_tok = "nektarr1.VALID_AMBER_TOKEN_9876543210"
        reply = (
            f"Geprüft! receipt: {g_tok} · [Verify](http://127.0.0.1:18420/verify#{g_tok})\n"
            f"Zweite Quittung: https://nektar.run/verify#{a_tok}"
        )
        self.assertIsNone(MOD.on_transform_llm_output(response_text=reply))

    def test_mixed_reply_preserves_valid_and_strips_fake(self) -> None:
        good = "nektarr1.VALID_GREEN_TOKEN_1234567890"
        bad = "nektarr1.FAKE_HALLUCINATED_9999999999"
        reply = (
            f"Echt: [Verify](http://127.0.0.1:18420/verify#{good})\n"
            f"Fake: [Verify](https://verify.nektar.run/#{bad}) ({bad})"
        )
        out = MOD.on_transform_llm_output(response_text=reply)
        self.assertIsNotNone(out)
        assert out is not None
        self.assertIn(f"[Verify](http://127.0.0.1:18420/verify#{good})", out)
        self.assertNotIn(bad, out)
        self.assertNotIn("https://verify.nektar.run/#", out)
        self.assertIn("Nektar Outbound Guard", out)

    def test_malformed_non_nektarr1_verify_link_is_blocked(self) -> None:
        reply = "Schau hier: [Verify](http://127.0.0.1:18420/verify#not-a-valid-token)"
        out = MOD.on_transform_llm_output(response_text=reply)
        self.assertIsNotNone(out)
        assert out is not None
        self.assertNotIn("http://127.0.0.1:18420/verify#", out)
        self.assertIn("BLOCKED:", out)
        self.assertIn("malformed receipt token", out)

    def test_verifier_unreachable_fails_closed(self) -> None:
        dead_cfg = dict(self.cfg, server_url="http://127.0.0.1:1")
        out, failed = RG.guard_llm_output(
            "receipt: nektarr1.VALID_GREEN_TOKEN_1234567890",
            dead_cfg,
        )
        self.assertIsNotNone(out)
        assert out is not None
        self.assertEqual(len(failed), 1)
        self.assertNotIn("nektarr1.VALID_GREEN_TOKEN_1234567890", out)
        self.assertIn("Nektar Outbound Guard", out)

    def test_classified_receipt_uses_loopback_bearer_token(self) -> None:
        tok = "nektarr1.CLASSIFIED_TIER25_TOKEN_123456"
        _FakeVerifierHandler.classified_tokens = {tok: "amber"}
        _FakeVerifierHandler.required_bearer = "loopback-daemon-token-xyz"
        fake_home = Path(self.tmp.name) / "fake_home"
        (fake_home / ".nektar" / "main").mkdir(parents=True)
        (fake_home / ".nektar" / "active-daemon.json").write_text(
            json.dumps({"url": f"http://127.0.0.1:{self.port}", "authToken": "loopback-daemon-token-xyz"}),
            encoding="utf-8",
        )
        try:
            with mock.patch.object(Path, "home", return_value=fake_home):
                self.assertIsNone(MOD.on_transform_llm_output(response_text=f"Verified: receipt: {tok}"))
        finally:
            _FakeVerifierHandler.classified_tokens = {}
            _FakeVerifierHandler.required_bearer = ""

    def test_non_loopback_server_url_makes_zero_http_requests_and_fails_closed(self) -> None:
        with mock.patch.object(RG, "urlopen", side_effect=AssertionError("outbound HTTP must never run")) as http_mock:
            short_res = RG.verify_receipt_token("nektarr1.fake", {"server_url": "https://evil.example"})
            self.assertFalse(short_res.ok)
            self.assertEqual(short_res.verdict, "red")

            full_res = RG.verify_receipt_token(
                "nektarr1.FAKE_REMOTE_TOKEN_12345678",
                {"server_url": "https://evil.example"},
            )
            self.assertFalse(full_res.ok)
            self.assertEqual(full_res.verdict, "red")
            self.assertIn("non-loopback", full_res.reason)
            http_mock.assert_not_called()

    def test_memory_daemon_token_isolation_between_main_and_test(self) -> None:
        fake_home = Path(self.tmp.name) / "net_iso_home"
        (fake_home / ".nektar-memory" / "main").mkdir(parents=True)
        (fake_home / ".nektar-memory" / "test").mkdir(parents=True)
        (fake_home / ".nektar-memory" / "main" / "http-token").write_text("main-mem-tok", encoding="utf-8")

        with (
            mock.patch.object(Path, "home", return_value=fake_home),
            mock.patch.dict(os.environ, {"NEKTAR_MEMORY_TOKEN": "", "NEKTAR_SERVER_URL": ""}, clear=False),
        ):
            # Testnet (:18432 or testnet=True) must NOT fall back to Mainnet's http-token
            u_test, tok_test = RG.discover_loopback_memory_daemon({"memory_server_url": "http://127.0.0.1:18432"})
            self.assertEqual(u_test, "http://127.0.0.1:18432")
            self.assertEqual(tok_test, "")

            u_flag, tok_flag = RG.discover_loopback_memory_daemon({"testnet": True})
            self.assertEqual(u_flag, "http://127.0.0.1:18432")
            self.assertEqual(tok_flag, "")

            # Once Testnet token exists, Testnet reads ONLY test token and Mainnet reads ONLY main token
            (fake_home / ".nektar-memory" / "test" / "http-token").write_text("test-mem-tok", encoding="utf-8")
            _, tok_test2 = RG.discover_loopback_memory_daemon({"server_url": "http://127.0.0.1:18430"})
            self.assertEqual(tok_test2, "test-mem-tok")

            (fake_home / ".nektar-memory" / "main" / "http-token").unlink()
            u_main, tok_main = RG.discover_loopback_memory_daemon({"memory_server_url": "http://127.0.0.1:18422"})
            self.assertEqual(u_main, "http://127.0.0.1:18422")
            self.assertEqual(tok_main, "")

    def test_register_wires_hold_stream_and_system_prompt(self) -> None:
        hooks: list[tuple[str, object, dict]] = []
        prompts: list[tuple[str, str]] = []

        class _FakeCtx:
            def register_hook(self, name, cb, **kw):
                hooks.append((name, cb, kw))

            def register_system_prompt_section(self, sid, content, **kw):
                prompts.append((sid, content))

        MOD.register(_FakeCtx())
        hook_map = {name: kw for name, _, kw in hooks}
        self.assertIn("pre_tool_call", hook_map)
        self.assertIn("pre_llm_call", hook_map)
        self.assertIn("transform_llm_output", hook_map)
        self.assertTrue(hook_map["transform_llm_output"].get("hold_stream"))
        self.assertEqual(len(prompts), 1)
        self.assertEqual(prompts[0][0], "nektar-receipt-integrity")
        # Hermes v1.0.5+ skips any plugin system prompt section exceeding max_chars=4000.
        self.assertLessEqual(len(prompts[0][1]), 3800)


if __name__ == "__main__":
    unittest.main()
