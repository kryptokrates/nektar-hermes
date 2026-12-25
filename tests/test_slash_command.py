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
                "answer": "Allowed by Rules.",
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
        self.assertIn("Local Rules:** 2", st)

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
        self.assertIn("Invalid Rules name", bad1)
        bad2 = h("show __access__")
        self.assertIn("Invalid Rules name", bad2)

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
        self.assertIn(f"http://127.0.0.1:{self.port}/v1/verify/nektarr1.ValidToken1234567890", ok_explicit)
        self.assertEqual(_FakeNektarSlashHandler.last_post_path, "/v1/tools/verify")

        ok_bare = h("nektarr1.ValidToken1234567890")
        self.assertIn("VALID (ANCHORED GREEN)", ok_bare)

        bad_tok = h("verify nektarr1.FakeToken999999999")
        self.assertIn("INVALID (RED)", bad_tok)
        self.assertIn("receipt not found", bad_tok)

        hint = h("merke mir 150 euro urlaubsbudget")
        self.assertIn("normal chat without `/nektar`", hint)
        self.assertIn("merke mir 150 euro urlaubsbudget", hint)

    def test_verify_uses_dynamic_mainnet_testnet_and_non_loopback_urls(self) -> None:
        import slash_command as sc
        from receipt_guard import ReceiptVerifyResult

        valid = ReceiptVerifyResult(
            token="nektarr1.ValidToken1234567890",
            ok=True,
            verdict="green",
            reason="SPV anchored",
            source="http",
        )
        clean_env = {k: v for k, v in os.environ.items() if k not in ("NEKTAR_SERVER_URL", "NEKTAR_NETWORK")}
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(sc, "verify_receipt_token", return_value=valid),
        ):
            # Active mainnet daemon.json in setUp is discovered dynamically
            discovered_out = sc._cmd_verify("nektarr1.ValidToken1234567890", {})
            self.assertIn(f"http://127.0.0.1:{self.port}/v1/verify/nektarr1.ValidToken1234567890", discovered_out)

            # Without daemon.json, defaults derive from network (main -> :18420, test -> :18430)
            empty_home = Path(self.tmp.name) / "empty-home"
            empty_home.mkdir(exist_ok=True)
            with mock.patch.object(Path, "home", return_value=empty_home):
                main_out = sc._cmd_verify("nektarr1.ValidToken1234567890", {})
                self.assertIn("http://127.0.0.1:18420/v1/verify/nektarr1.ValidToken1234567890", main_out)

                test_out = sc._cmd_verify("nektarr1.ValidToken1234567890", {"testnet": True})
                self.assertIn("http://127.0.0.1:18430/v1/verify/nektarr1.ValidToken1234567890", test_out)
                self.assertNotIn(":18420", test_out)

            custom_out = sc._cmd_verify(
                "nektarr1.ValidToken1234567890",
                {"server_url": "http://127.0.0.1:19430"},
            )
            self.assertIn("http://127.0.0.1:19430/v1/verify/nektarr1.ValidToken1234567890", custom_out)

            remote_out = sc._cmd_verify(
                "nektarr1.ValidToken1234567890",
                {"server_url": "https://remote.example.com"},
            )
            self.assertNotIn("Inspect locally:", remote_out)
            self.assertNotIn(":18420", remote_out)
            self.assertNotIn("remote.example.com", remote_out)

    def test_fragment_lineage_and_backlinks_explore_and_fallback(self) -> None:
        import slash_command as sc

        explore_payload = {
            "space": "teambrain",
            "seq": 12,
            "root": {
                "space": "teambrain",
                "seq": 12,
                "hdp": "abcdef0123456789deadbeef",
                "leaf": "leafhash9999",
                "zone": "working_memory",
                "level": 25,
                "domain": "auth",
                "epoch": 3,
                "class": "decision",
                "path": "notes/auth.md",
                "commitHash": "commit1111",
                "transitionHash": "trans2222",
                "batchN": 7,
                "anchorTxid": "txid3333",
                "text": "Rotate session tokens on logout.",
                "dangling": False,
                "forgotten": False,
            },
            "ancestors": [
                {
                    "space": "teambrain",
                    "seq": 10,
                    "hdp": "1111222233334444",
                    "zone": "public",
                    "level": 0,
                    "class": "note",
                    "text": "Initial session spec.",
                    "dangling": False,
                    "forgotten": False,
                }
            ],
            "descendants": [
                {
                    "space": "teambrain",
                    "seq": 15,
                    "hdp": "5555666677778888",
                    "zone": "locked_vault",
                    "level": 80,
                    "class": "secret",
                    "text": "SUPER_SECRET_MUST_NOT_LEAK",
                    "dangling": False,
                    "forgotten": False,
                }
            ],
            "edges": [{"from": 10, "to": 12, "kind": "refines"}],
            "receipts": [{"receiptToken": "nektarr1.FragRcpt123456", "verdict": "green"}],
            "backlinks": [
                {
                    "space": "ops",
                    "seq": 4,
                    "hdp": "99990000aaaabbbb",
                    "zone": "working_memory",
                    "level": 25,
                    "class": "runbook",
                    "text": "Logout checklist links to auth decision.",
                    "dangling": False,
                    "forgotten": False,
                }
            ],
        }

        requested_paths: list[str] = []

        def fake_mem_explore(path: str, _cfg: dict, timeout_s: float = 2.5):
            requested_paths.append(path)
            if path == "/v1/spaces/teambrain/fragments/12/explore":
                return explore_payload
            return None

        commands, _, _ = self._register_and_get_command()
        h = commands["nektar"]["handler"]

        with (
            mock.patch.object(sc, "discover_loopback_memory_daemon", return_value=("http://127.0.0.1:18422", "mtok")),
            mock.patch.object(sc, "_call_memory_get", side_effect=fake_mem_explore),
        ):
            frag_out = h("fragment teambrain#12")
            self.assertIn("teambrain#12", frag_out)
            self.assertIn("Context", frag_out)
            self.assertNotIn("Level 25", frag_out)
            self.assertIn("abcdef0123456789deadbeef", frag_out)
            self.assertIn("leafhash9999", frag_out)
            self.assertIn("auth", frag_out)
            self.assertIn("commit1111", frag_out)
            self.assertIn("trans2222", frag_out)
            self.assertIn("txid3333", frag_out)
            self.assertIn("Rotate session tokens on logout.", frag_out)
            self.assertIn("1 ancestor(s) · 1 descendant(s) · 1 edge(s) · 1 proof(s) · 1 backlink(s)", frag_out)
            self.assertIn("nektarr1.FragRcpt123456", frag_out)

            lin_out = h("lineage teambrain#12")
            self.assertIn("Lineage for `teambrain#12`", lin_out)
            self.assertIn("teambrain#10", lin_out)
            self.assertIn("Public", lin_out)
            self.assertIn("teambrain#15", lin_out)
            self.assertIn("Vault", lin_out)
            self.assertNotIn("SUPER_SECRET_MUST_NOT_LEAK", lin_out)
            self.assertNotIn("Level 80", lin_out)
            self.assertIn("refines", lin_out)

            bl_out = h("backlinks teambrain#12")
            self.assertIn("Backlinks to `teambrain#12` (1)", bl_out)
            self.assertIn("ops#4", bl_out)
            self.assertIn("Logout checklist links to auth decision.", bl_out)

        self.assertEqual(
            requested_paths,
            [
                "/v1/spaces/teambrain/fragments/12/explore",
                "/v1/spaces/teambrain/fragments/12/explore",
                "/v1/spaces/teambrain/fragments/12/explore",
            ],
        )

        # Fallback from /explore -> /lineage when /explore returns None
        fallback_paths: list[str] = []

        def fake_mem_fallback(path: str, _cfg: dict, timeout_s: float = 2.5):
            fallback_paths.append(path)
            if path.endswith("/explore"):
                return None
            if path.endswith("/lineage"):
                return {
                    "space": "teambrain",
                    "seq": 12,
                    "root": {
                        "space": "teambrain",
                        "seq": 12,
                        "zone": "locked_vault",
                        "level": 80,
                        "text": "ROOT_SECRET_MUST_NOT_LEAK",
                        "dangling": True,
                        "forgotten": False,
                    },
                    "ancestors": [],
                    "descendants": [],
                    "edges": [],
                    "receipts": [],
                    "backlinks": [],
                }
            return None

        with (
            mock.patch.object(sc, "discover_loopback_memory_daemon", return_value=("http://127.0.0.1:18422", "mtok")),
            mock.patch.object(sc, "_call_memory_get", side_effect=fake_mem_fallback),
        ):
            fb_frag = h("fragment teambrain#12")
            self.assertIn("Vault", fb_frag)
            self.assertIn("dangling", fb_frag)
            self.assertNotIn("ROOT_SECRET_MUST_NOT_LEAK", fb_frag)
            fb_bl = h("backlinks teambrain#12")
            self.assertIn("No fragments link to `teambrain#12` yet.", fb_bl)

        # Parameterless POST /v1/rpc commands: /nektar memory, /nektar edit, /nektar vault
        rpc_calls: list[dict] = []

        def fake_rpc(payload: dict, _cfg: dict, timeout_s: float = 4.0):
            rpc_calls.append(payload)
            op = payload.get("op")
            if op == "memory.feed":
                return {
                    "ok": True,
                    "contextTotal": 1,
                    "publicTotal": 1,
                    "vaultTotal": 2,
                    "items": [
                        {"space": "personal", "seq": 3, "zone": "context", "version": 2, "isHumanTruth": True, "text": "Use pnpm in monorepos"},
                        {"space": "project/nektar", "seq": 8, "zone": "public", "version": 1, "isHumanTruth": False, "text": "Zero CGO pure Go"},
                    ],
                }
            if op == "memory.edit":
                return {
                    "ok": True,
                    "item": {"space": payload["space"], "seq": 9, "version": 3, "isHumanTruth": True},
                }
            if op == "vault.list":
                return {
                    "ok": True,
                    "items": [
                        {"kind": "door", "space": "brain", "name": "STRIPE_KEY", "handle": "bsecret://STRIPE_KEY"},
                        {"kind": "lock", "space": "personal", "seq": 4, "name": "Locked secret #4"},
                    ],
                }
            return {"ok": False}

        with mock.patch.object(sc, "_call_memory_rpc", side_effect=fake_rpc):
            mem_out = h("memory")
            self.assertIn("All Spaces", mem_out)
            self.assertIn("`personal#3` `[Context]` `[Human]` `v2`", mem_out)
            self.assertIn("`project/nektar#8` `[Public]`", mem_out)

            edit_out = h("edit personal#3 Always use pnpm workspaces")
            self.assertIn("Updated `personal#9`", edit_out)
            self.assertIn("Protected Human Truth", edit_out)

            vlt_out = h("vault")
            self.assertIn("bsecret://STRIPE_KEY", vlt_out)
            self.assertIn("personal#4", vlt_out)

        self.assertEqual([c["op"] for c in rpc_calls], ["memory.feed", "memory.edit", "vault.list"])

        self.assertEqual(
            fallback_paths,
            [
                "/v1/spaces/teambrain/fragments/12/explore",
                "/v1/spaces/teambrain/fragments/12/lineage",
                "/v1/spaces/teambrain/fragments/12/explore",
                "/v1/spaces/teambrain/fragments/12/lineage",
            ],
        )

        # Validation & non-loopback rejection
        self.assertIn("Usage: `/nektar fragment <space#seq>`", h("fragment"))
        self.assertIn("Usage: `/nektar fragment <space#seq>`", h("fragment teambrain"))
        self.assertIn("Usage: `/nektar lineage <space#seq>`", h("lineage ../bad#1"))
        self.assertIn("Usage: `/nektar backlinks <space#seq>`", h("backlinks teambrain#abc"))
        self.assertIn("Usage: `/nektar backlinks <space#seq>`", h("backlinks __access__#1"))

        with mock.patch.object(sc, "discover_loopback_memory_daemon", return_value=("", "")):
            self.assertIn("Refusing non-loopback", h("fragment teambrain#12"))

    def test_parse_fragment_ref(self) -> None:
        import slash_command as sc

        self.assertEqual(sc._parse_fragment_ref("teambrain#12"), ("teambrain", 12))
        self.assertEqual(sc._parse_fragment_ref("`my-org/repo.v1#0`"), ("my-org/repo.v1", 0))
        self.assertIsNone(sc._parse_fragment_ref(""))
        self.assertIsNone(sc._parse_fragment_ref("no-seq"))
        self.assertIsNone(sc._parse_fragment_ref("teambrain#-1"))
        self.assertIsNone(sc._parse_fragment_ref("teambrain#1.5"))
        self.assertIsNone(sc._parse_fragment_ref("__access__#2"))
        self.assertIsNone(sc._parse_fragment_ref("../escape#2"))
        self.assertIsNone(sc._parse_fragment_ref("#5"))

    def test_share_and_doctor_subcommands(self) -> None:
        commands, _, _ = self._register_and_get_command()
        h = commands["nektar"]["handler"]

        shared = h("share nektarr1.ValidToken1234567890")
        self.assertNotIn("https://nektar.run" + "/verify", shared)
        self.assertIn(".receipt.json", shared)
        exported_files = list((self.home / ".nektar" / "shared").glob("*.receipt.json"))
        self.assertEqual(len(exported_files), 1)
        decoded = json.loads(exported_files[0].read_text(encoding="utf-8"))
        self.assertEqual(decoded["receiptToken"], "nektarr1.ValidToken1234567890")

        doc = h("doctor")
        self.assertIn("Nektar Doctor", doc)
        self.assertIn("Multi-Device Sync", doc)


if __name__ == "__main__":
    unittest.main()
