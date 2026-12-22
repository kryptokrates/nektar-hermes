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

import judge_tools as JT  # noqa: E402

SPEC = importlib.util.spec_from_file_location("nektar_hermes_jt", PLUGIN_DIR / "__init__.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class _FakeNektarToolHandler(BaseHTTPRequestHandler):
    last_path: str = ""
    last_auth: str = ""
    last_body: dict = {}

    def do_GET(self) -> None:  # noqa: N802
        _FakeNektarToolHandler.last_path = self.path
        _FakeNektarToolHandler.last_auth = self.headers.get("Authorization") or ""
        if self.path == "/v1/lawbooks":
            payload = {
                "count": 4,
                "shards": ["__access__", "__receipts__", "semir-trail", "urlaub"],
            }
        elif self.path.startswith("/v1/offers/discover"):
            payload = {
                "ok": True,
                "hubs": ["https://overlay.nektar.run"],
                "count": 2,
                "offers": [
                    {
                        "hubUrl": "https://overlay.nektar.run",
                        "offer": {"id": "berset-generikum", "title": "Bersetol", "verdictPriceSats": 25},
                    },
                    {
                        "hubUrl": "https://overlay.nektar.run",
                        "offer": {"id": "semir-trail", "title": "Semir Trail", "verdictPriceSats": 25},
                    },
                ],
            }
        else:
            payload = {"ok": False, "error": f"unexpected GET {self.path}"}
        resp = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        _FakeNektarToolHandler.last_path = self.path
        _FakeNektarToolHandler.last_auth = self.headers.get("Authorization") or ""
        _FakeNektarToolHandler.last_body = json.loads(raw.decode("utf-8"))
        resp = json.dumps({
            "ok": True,
            "endpoint": self.path,
            "verdict": "PROVEN",
            "echo": _FakeNektarToolHandler.last_body,
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestNektarNativeToolsAndApprovalGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.srv = HTTPServer(("127.0.0.1", 0), _FakeNektarToolHandler)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir()
        self.nektar_main = self.home / ".nektar" / "main"
        self.nektar_main.mkdir(parents=True)
        (self.nektar_main / "daemon.json").write_text(
            json.dumps({"url": f"http://127.0.0.1:{self.port}", "authToken": "tok-secret-123"}),
            encoding="utf-8",
        )
        self.hermes_home = Path(self.tmp.name) / "hermes"
        self.hermes_home.mkdir()
        (self.hermes_home / "nektar.json").write_text(
            json.dumps({
                "server_url": f"http://127.0.0.1:{self.port}",
                "gate_armed": False,
                "credential": str(Path(self.tmp.name) / "missing.cred.json"),
                "nektar_bin": str(Path(self.tmp.name) / "missing-nektar.exe"),
            }),
            encoding="utf-8",
        )
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "HERMES_HOME": str(self.hermes_home),
                "NEKTAR_SERVER_URL": f"http://127.0.0.1:{self.port}",
            },
            clear=False,
        )
        self.env_patch.start()
        self.home_patch = mock.patch.object(Path, "home", return_value=self.home)
        self.home_patch.start()

    def tearDown(self) -> None:
        self.home_patch.stop()
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_register_wires_all_5_native_tools_and_executes_loopback_call(self) -> None:
        registered_tools: dict[str, dict] = {}

        class _FakeCtx:
            def register_hook(self, *a, **kw):
                return None

            def register_tool(self, *, name, toolset, schema, handler, description="", **kw):
                registered_tools[name] = {
                    "toolset": toolset,
                    "schema": schema,
                    "handler": handler,
                    "description": description,
                }

            def register_system_prompt_section(self, *a, **kw):
                return None

            def register_memory_provider(self, *a, **kw):
                return None

        MOD.register(_FakeCtx())
        self.assertEqual(set(registered_tools.keys()), set(JT.NEKTAR_TOOL_NAMES))
        for name, entry in registered_tools.items():
            self.assertEqual(entry["toolset"], "nektar")
            self.assertEqual(entry["schema"]["name"], name)
            self.assertIsInstance(entry["schema"]["parameters"], dict)
            self.assertTrue(entry["description"])

        out_raw = registered_tools["nektar_adjudicate"]["handler"](
            {"ledger": "demo", "queryAtom": 'ok("alice")'}
        )
        out = json.loads(out_raw)
        self.assertTrue(out["ok"])
        self.assertEqual(_FakeNektarToolHandler.last_path, "/v1/tools/adjudicate")
        self.assertEqual(_FakeNektarToolHandler.last_auth, "Bearer tok-secret-123")
        self.assertEqual(_FakeNektarToolHandler.last_body["ledger"], "demo")

    def test_refuses_non_loopback_server_url(self) -> None:
        out_raw = JT.call_nektar_tool("verify", {"token": "nektarr1.abc"}, {"server_url": "https://evil.example"})
        out = json.loads(out_raw)
        self.assertFalse(out["ok"])
        self.assertIn("non-loopback", out["error"])

    def test_cross_network_bearer_token_isolation_main_vs_test(self) -> None:
        iso_home = Path(self.tmp.name) / "iso_home"
        main_dir = iso_home / ".nektar" / "main"
        test_dir = iso_home / ".nektar" / "test"
        main_dir.mkdir(parents=True)
        test_dir.mkdir(parents=True)
        (main_dir / "http-token").write_text("mainnet-only-token", encoding="utf-8")
        (iso_home / ".nektar" / "active-daemon.json").write_text(
            json.dumps({"url": "http://127.0.0.1:18420", "network": "main", "authToken": "mainnet-active-token"}),
            encoding="utf-8",
        )

        with (
            mock.patch.object(Path, "home", return_value=iso_home),
            mock.patch.dict(os.environ, {"NEKTAR_SERVER_URL": ""}, clear=False),
        ):
            # Targeting Testnet (:18430 or testnet=True) must NEVER load Mainnet tokens
            url_t1, tok_t1 = JT.discover_loopback_daemon({"server_url": "http://127.0.0.1:18430"})
            self.assertEqual(url_t1, "http://127.0.0.1:18430")
            self.assertEqual(tok_t1, "")

            url_t2, tok_t2 = JT.discover_loopback_daemon({"testnet": True})
            self.assertEqual(url_t2, "http://127.0.0.1:18430")
            self.assertEqual(tok_t2, "")

            # Now populate Testnet token and remove Mainnet tokens: Mainnet (:18420) must NEVER load Testnet token
            (test_dir / "http-token").write_text("testnet-only-token", encoding="utf-8")
            (main_dir / "http-token").unlink()
            (iso_home / ".nektar" / "active-daemon.json").write_text(
                json.dumps({"url": "http://127.0.0.1:18430", "network": "test", "authToken": "testnet-active-token"}),
                encoding="utf-8",
            )
            url_m, tok_m = JT.discover_loopback_daemon({"server_url": "http://127.0.0.1:18420"})
            self.assertEqual(url_m, "http://127.0.0.1:18420")
            self.assertEqual(tok_m, "")

            url_t3, tok_t3 = JT.discover_loopback_daemon({"server_url": "http://127.0.0.1:18430"})
            self.assertEqual(url_t3, "http://127.0.0.1:18430")
            self.assertEqual(tok_t3, "testnet-active-token")

    def test_mainnet_paid_hub_and_anchor_calls_require_human_approval_even_when_unarmed(self) -> None:
        # 1. Paid Hub adjudication -> approve directive
        res_paid = MOD.on_pre_tool_call(
            tool_name="nektar_adjudicate",
            args={
                "hubUrl": "https://overlay.nektar.run",
                "offerId": "berset-generikum",
                "queryAtom": 'erlaubt("a","Bersetol")',
                "maxPriceSats": 25,
            },
        )
        self.assertIsNotNone(res_paid)
        assert res_paid is not None
        self.assertEqual(res_paid["action"], "approve")
        self.assertEqual(res_paid["rule_key"], "nektar:paid:berset-generikum")
        self.assertIn("real BSV", res_paid["message"])
        self.assertIn("25 sats", res_paid["message"])

        # 2. Rules anchor / publish_offer / deploy_rulebook(anchorAfter=True) -> approve directive
        for args in (
            {"action": "anchor", "ledger": "finance"},
            {"action": "publish_offer", "ledger": "finance", "hubUrl": "https://overlay.nektar.run"},
            {"action": "revoke_offer", "offerId": "finance"},
            {"action": "rotate_epoch", "ledger": "finance"},
            {"action": "deploy_rulebook", "ledger": "finance", "anchorAfter": True},
        ):
            r = MOD.on_pre_tool_call(tool_name="nektar_rules", args=args)
            self.assertIsNotNone(r, f"expected approve for {args}")
            assert r is not None
            self.assertEqual(r["action"], "approve")

        # 3. Direct anchor flag on nektar_rules(add_facts) -> approve directive
        r_fact = MOD.on_pre_tool_call(
            tool_name="nektar_rules",
            args={"action": "add_facts", "ledger": "ops", "atoms": ['a("1")'], "anchor": True},
        )
        self.assertIsNotNone(r_fact)
        assert r_fact is not None
        self.assertEqual(r_fact["action"], "approve")

        # 4. Read-only / local-only Nektar calls pass cleanly without prompting
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="nektar_verify", args={"token": "nektarr1.abc"}))
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="nektar_rules", args={"action": "schema", "ledger": "ops"}))
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="nektar_rules", args={"action": "discover_offers"}))
        self.assertIsNone(MOD.on_pre_tool_call(tool_name="nektar_adjudicate", args={"ledger": "ops", "queryAtom": 'ok("1")'}))

    def test_armed_gate_block_takes_precedence_over_approve(self) -> None:
        fake_bin = Path(self.tmp.name) / "nektar.exe"
        fake_bin.write_text("stub", encoding="utf-8")
        fake_cred = Path(self.tmp.name) / "hermes.cred.json"
        fake_cred.write_text("{}", encoding="utf-8")
        (self.hermes_home / "nektar.json").write_text(
            json.dumps({
                "server_url": f"http://127.0.0.1:{self.port}",
                "gate_armed": True,
                "credential": str(fake_cred),
                "nektar_bin": str(fake_bin),
            }),
            encoding="utf-8",
        )
        fake_proc = mock.Mock(returncode=2, stdout='{"action":"block","message":"DENIED by L0 rule"}', stderr="")
        with mock.patch.object(MOD.subprocess, "run", return_value=fake_proc):
            res = MOD.on_pre_tool_call(
                tool_name="nektar_adjudicate",
                args={"hubUrl": "https://overlay.nektar.run", "offerId": "blocked-offer", "queryAtom": 'x("1")'},
            )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res["action"], "block")
        self.assertIn("DENIED", res["message"])

    def test_ledger_list_and_discover_offers_route_to_get_endpoints_and_filter(self) -> None:
        registered_tools: dict[str, dict] = {}
        registered_skills: list[tuple[str, Path, str]] = []

        class _FakeCtx:
            def register_hook(self, *a, **kw):
                return None

            def register_tool(self, *, name, toolset, schema, handler, description="", **kw):
                registered_tools[name] = {"handler": handler, "schema": schema}

            def register_system_prompt_section(self, *a, **kw):
                return None

            def register_skill(self, name, path, description="", **kw):
                registered_skills.append((name, Path(path), description))

        MOD.register(_FakeCtx())
        self.assertEqual(len(registered_skills), 0)

        # 1. action=list filters out internal __* shards cleanly
        list_out = json.loads(registered_tools["nektar_rules"]["handler"]({"action": "list"}))
        self.assertTrue(list_out["ok"])
        self.assertEqual(_FakeNektarToolHandler.last_path, "/v1/lawbooks")
        self.assertEqual(_FakeNektarToolHandler.last_auth, "Bearer tok-secret-123")
        self.assertEqual(list_out["rulebooks"], ["semir-trail", "urlaub"])
        self.assertEqual(list_out["count"], 2)

        # 2. action=discover_offers without hubUrl hits GET /v1/offers/discover and tags network=mainnet
        disc_all = json.loads(registered_tools["nektar_rules"]["handler"]({"action": "discover_offers"}))
        self.assertEqual(_FakeNektarToolHandler.last_path, "/v1/offers/discover")
        self.assertEqual(disc_all["count"], 2)
        self.assertEqual(disc_all["network"], "mainnet")

        # 3. action=discover_offers with offerId filters cleanly
        disc_one = json.loads(
            registered_tools["nektar_rules"]["handler"]({"action": "discover_offers", "offerId": "berset-generikum"})
        )
        self.assertEqual(disc_one["count"], 1)
        self.assertEqual(disc_one["offers"][0]["offer"]["id"], "berset-generikum")

        # 4. nektar_adjudicate with offerId and omitted hubUrl auto-resolves hubUrl
        adj_out = json.loads(
            registered_tools["nektar_adjudicate"]["handler"]({
                "offerId": "berset-generikum",
                "queryAtom": 'erlaubt("p1","Bersetol")',
            })
        )
        self.assertTrue(adj_out["ok"])
        self.assertEqual(_FakeNektarToolHandler.last_path, "/v1/tools/adjudicate")
        self.assertEqual(_FakeNektarToolHandler.last_body["hubUrl"], "https://overlay.nektar.run")


if __name__ == "__main__":
    unittest.main()
