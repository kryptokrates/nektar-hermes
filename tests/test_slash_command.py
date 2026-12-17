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

SPEC = importlib.util.spec_from_file_location("nektar_hermes_sc", PLUGIN_DIR / "__init__.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class _FakeNektarSlashHandler(BaseHTTPRequestHandler):
    last_get_path: str = ""
    last_post_path: str = ""
    last_auth: str = ""

    def do_GET(self) -> None:  # noqa: N802
        _FakeNektarSlashHandler.last_get_path = self.path
        _FakeNektarSlashHandler.last_auth = self.headers.get("Authorization") or ""
        if self.path == "/healthz":
            payload = {"ok": True, "network": "main", "version": "0.6.1"}
        elif self.path == "/v1/status":
            payload = {"height": 980235, "balanceSats": 1250, "confirmedSats": 1250, "fundAddress": "1NektarAddrTest"}
        elif self.path == "/v1/lawbooks":
            payload = {"count": 4, "shards": ["__access__", "__receipts__", "semir-trail", "urlaub"]}
        elif self.path.startswith("/v1/offers/discover"):
            payload = {
                "ok": True,
                "hubs": ["https://overlay.nektar.run", "https://overlay2.nektar.run"],
                "count": 2,
                "offers": [
                    {
                        "hubUrl": "https://overlay.nektar.run",
                        "offer": {
                            "id": "berset-generikum",
                            "title": "Bersetol Einnahme-Regelbuch (Dr. Berset)",
                            "category": "healthcare",
                            "summary": "Checks Bersetol eligibility and hard bans.",
                            "verdictPriceSats": 25,
                        },
                    },
                    {
                        "hubUrl": "https://overlay.nektar.run",
                        "offer": {
                            "id": "semir-trail",
                            "title": "Semir Trail & Alpine-Hub",
                            "category": "outdoor",
                            "summary": "Validates ultra trail routes & shop rules.",
                            "verdictPriceSats": 25,
                        },
                    },
                ],
            }
        elif self.path == "/v1/lawbook/semir-trail/schema?maxTier=25":
            payload = {
                "shard": "semir-trail",
                "maxTier": 25,
                "factCount": 13,
                "ruleCount": 2,
                "prohibitions": ["prohibit_buy/2"],
                "requiredInputs": ["input_thunderstorm/1"],
                "rulesByTier": {
                    "0": ['prohibit_buy(B, I) :- buyer(B), banned_item(I).'],
                    "25": ['can_run(R, A, B) :- ultrarunner(R), reachable(A, B), !thunderstorm_active("global").'],
                },
            }
        elif self.path == "/v1/verify/nektarr1.ValidToken1234567890?format=bundle":
            payload = {
                "version": "1",
                "receiptToken": "nektarr1.ValidToken1234567890",
                "verdict": "PROVEN",
                "answer": "Allowed by rulebook.",
            }
        elif self.path == "/v1/sync/status":
            payload = {
                "ok": True,
                "status": {
                    "paired": True,
                    "sseConnected": True,
                    "activeHub": "https://overlay.nektar.run",
                    "groupId": "grp1234",
                    "localDeviceId": "dev-win",
                    "epoch": 1,
                    "transport": "ring",
                    "syncedShards": 2,
                    "devices": [
                        {"deviceId": "dev-win", "label": "windows-laptop", "pubHex": "02aaaa"},
                        {"deviceId": "dev-ubu", "label": "ubuntu-laptop", "pubHex": "02bbbb"},
                    ],
                },
            }
        else:
            self.send_response(404)
            body = json.dumps({"ok": False, "error": f"not found: {self.path}"}).encode("utf-8")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        resp = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        _FakeNektarSlashHandler.last_post_path = self.path
        _FakeNektarSlashHandler.last_auth = self.headers.get("Authorization") or ""
        body = json.loads(raw.decode("utf-8"))
        if self.path == "/v1/sync/pair":
            payload = {
                "ok": True,
                "token": "nektarsync1.TestPairTokenXYZ",
                "status": {"paired": True, "epoch": 1},
            }
        elif self.path == "/v1/sync/join":
            payload = {
                "ok": True,
                "result": {"activeHub": "https://overlay.nektar.run", "appliedShards": ["semir-trail", "urlaub"]},
                "status": {"paired": True, "sseConnected": True, "activeHub": "https://overlay.nektar.run"},
            }
        elif self.path == "/v1/sync/now":
            payload = {
                "ok": True,
                "result": {"activeHub": "https://overlay.nektar.run", "pushedShards": 1, "pulledFrames": 2, "appliedShards": ["semir-trail"]},
            }
        elif self.path == "/v1/sync/revoke":
            payload = {
                "ok": True,
                "rotation": {"revokedDeviceId": body.get("target"), "newEpoch": 2},
            }
        elif self.path == "/v1/sync/config":
            payload = {
                "ok": True,
                "status": {"paired": True, "transport": body.get("transport", "auto")},
            }
        else:
            tok = str(body.get("token") or "")
            if tok == "nektarr1.ValidToken1234567890":
                payload = {"ok": True, "verdict": "green", "reason": "SPV anchored"}
            else:
                payload = {"ok": False, "verdict": "red", "reason": "receipt not found"}
        resp = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestNektarSlashCommand(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.srv = HTTPServer(("127.0.0.1", 0), _FakeNektarSlashHandler)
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
            json.dumps({"url": f"http://127.0.0.1:{self.port}", "authToken": "slash-tok-999"}),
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

    def _register_and_get_command(self, ask_choice_ret=None):
        commands: dict[str, dict] = {}
        skills: list[str] = []
        ask_calls: list[tuple[str, list]] = []

        class _FakeCtx:
            def register_hook(self, *a, **kw):
                return None

            def register_tool(self, *a, **kw):
                return None

            def register_system_prompt_section(self, *a, **kw):
                return None

            def register_skill(self, name, *a, **kw):
                skills.append(name)

            def register_command(self, name, handler, **kw):
                commands[name] = {"handler": handler, **kw}

            def ask_choice(self, question, choices):
                ask_calls.append((question, choices))
                return ask_choice_ret

        MOD.register(_FakeCtx())
        return commands, skills, ask_calls

    def test_registers_only_nektar_command_and_no_skill(self) -> None:
        commands, skills, _ = self._register_and_get_command()
        self.assertEqual(list(commands.keys()), ["nektar"])
        self.assertEqual(commands["nektar"]["argument_mode"], "mixed")
        self.assertEqual(skills, [])

    def test_bare_nektar_uses_ask_choice_and_falls_back_to_help(self) -> None:
        commands, _, ask_calls = self._register_and_get_command(ask_choice_ret="list")
        out = commands["nektar"]["handler"]("")
        self.assertEqual(len(ask_calls), 1)
        self.assertIn("semir-trail", out)
        self.assertNotIn("__access__", out)

        commands_none, _, _ = self._register_and_get_command(ask_choice_ret=None)
        help_out = commands_none["nektar"]["handler"]("")
        self.assertIn("/nektar status", help_out)
        self.assertIn("/nektar hubs", help_out)

    def test_status_list_hubs_and_german_aliases(self) -> None:
        commands, _, _ = self._register_and_get_command()
        h = commands["nektar"]["handler"]

        st = h("status")
        self.assertIn("Mainnet", st)
        self.assertIn("980235", st)
        self.assertIn("1,250 sats", st)
        self.assertIn("Local rulebooks:** 2", st)

        lst = h("bücher")
        self.assertIn("semir-trail", lst)
        self.assertIn("urlaub", lst)
        self.assertNotIn("__receipts__", lst)

        hubs = h("experten")
        self.assertIn("Mainnet", hubs)
        self.assertIn("berset-generikum", hubs)
        self.assertIn("25 sats/check", hubs)
        self.assertEqual(_FakeNektarSlashHandler.last_auth, "Bearer slash-tok-999")

    def test_show_caps_at_tier_25_and_rejects_invalid_names(self) -> None:
        commands, _, _ = self._register_and_get_command()
        h = commands["nektar"]["handler"]

        shown = h("show semir-trail")
        self.assertEqual(_FakeNektarSlashHandler.last_get_path, "/v1/lawbook/semir-trail/schema?maxTier=25")
        self.assertIn("prohibit_buy/2", shown)
        self.assertIn("input_thunderstorm/1", shown)

        bad1 = h("show ../secret")
        self.assertIn("Invalid rulebook name", bad1)
        bad2 = h("show __access__")
        self.assertIn("Invalid rulebook name", bad2)

    def test_sync_subcommands_pair_join_now_revoke(self) -> None:
        commands, _, _ = self._register_and_get_command()
        h = commands["nektar"]["handler"]

        st = h("sync")
        self.assertIn("Live (SSE)", st)
        self.assertIn("windows-laptop", st)
        self.assertIn("ubuntu-laptop", st)

        paired = h("sync pair")
        self.assertIn("nektarsync1.TestPairTokenXYZ", paired)
        self.assertIn("/nektar sync join", paired)

        joined = h("sync join nektarsync1.TestPairTokenXYZ")
        self.assertIn("semir-trail", joined)
        self.assertIn("Paired & Live", joined)

        joined_bare = h("nektarsync1.TestPairTokenXYZ")
        self.assertIn("Paired & Live", joined_bare)

        now_out = h("sync now")
        self.assertIn("Pushed **1**", now_out)

        rev = h("sync revoke dev-ubu")
        self.assertIn("epoch 2", rev)
        self.assertIn("dev-ubu", rev)

        mode_out = h("sync mode p2p")
        self.assertIn("`p2p`", mode_out)
        self.assertEqual(_FakeNektarSlashHandler.last_post_path, "/v1/sync/config")

    def test_verify_explicit_and_bare_token_and_free_text_hint(self) -> None:
        commands, _, _ = self._register_and_get_command()
        h = commands["nektar"]["handler"]

        ok_explicit = h("verify nektarr1.ValidToken1234567890")
        self.assertIn("VALID (ANCHORED GREEN)", ok_explicit)
        self.assertEqual(_FakeNektarSlashHandler.last_post_path, "/v1/tools/verify")

        ok_bare = h("nektarr1.ValidToken1234567890")
        self.assertIn("VALID (ANCHORED GREEN)", ok_bare)

        bad_tok = h("verify nektarr1.FakeToken999999999")
        self.assertIn("INVALID (RED)", bad_tok)
        self.assertIn("receipt not found", bad_tok)

        hint = h("merke mir 150 euro urlaubsbudget")
        self.assertIn("normal chat without `/nektar`", hint)
        self.assertIn("merke mir 150 euro urlaubsbudget", hint)

    def test_share_and_doctor_subcommands(self) -> None:
        import base64
        import zlib

        commands, _, _ = self._register_and_get_command()
        h = commands["nektar"]["handler"]

        shared = h("share nektarr1.ValidToken1234567890")
        self.assertIn("https://nektar.run/verify#bundle=", shared)
        b64 = shared.split("https://nektar.run/verify#bundle=", 1)[1].splitlines()[0].strip()
        pad = "=" * ((4 - len(b64) % 4) % 4)
        decoded = json.loads(zlib.decompress(base64.urlsafe_b64decode(b64 + pad), -15).decode("utf-8"))
        self.assertEqual(decoded["receiptToken"], "nektarr1.ValidToken1234567890")

        doc = h("doctor")
        self.assertIn("Nektar Doctor", doc)
        self.assertIn("Multi-Device Sync", doc)


if __name__ == "__main__":
    unittest.main()
