import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import slash_command as sc  # noqa: E402


class TestNektarHistoryAndAuthorCommands(unittest.TestCase):
    def test_memory_feed_shows_author_and_version_and_history_command_formats_diffs(self):
        calls = []

        def fake_rpc(payload, cfg, timeout_s=4.0):
            calls.append(payload)
            op = payload.get("op")
            if op == "memory.feed":
                return {
                    "ok": True,
                    "contextTotal": 1,
                    "publicTotal": 0,
                    "vaultTotal": 0,
                    "items": [
                        {
                            "space": "alpen",
                            "seq": 3,
                            "zone": "context",
                            "zoneLabel": "Context",
                            "version": 3,
                            "author": "owner:obsidian",
                            "authorLabel": "You (Obsidian)",
                            "isHumanTruth": True,
                            "text": "Settlement SLA is 2 hours.",
                        }
                    ],
                }
            if op == "memory.history":
                return {
                    "ok": True,
                    "space": "alpen",
                    "tipSeq": 3,
                    "readOnly": True,
                    "versions": [
                        {
                            "version": 1,
                            "seq": 1,
                            "zone": "context",
                            "zoneLabel": "Context",
                            "author": "hermes",
                            "authorLabel": "Hermes",
                            "text": "Settlement SLA is 24 hours.",
                            "diffSummary": "Initial version",
                            "isActive": False,
                        },
                        {
                            "version": 2,
                            "seq": 3,
                            "zone": "context",
                            "zoneLabel": "Context",
                            "author": "owner:obsidian",
                            "authorLabel": "You (Obsidian)",
                            "text": "Settlement SLA is 2 hours.",
                            "diffSummary": "+1 / -1 lines",
                            "diffLines": ["- Settlement SLA is 24 hours.", "+ Settlement SLA is 2 hours."],
                            "isActive": True,
                        },
                    ],
                }
            return {"ok": False, "error": f"unexpected op {op}"}

        with mock.patch.object(sc, "_call_memory_rpc", side_effect=fake_rpc):
            mem_out = sc.handle_nektar_command("memory alpen", load_config_fn=lambda: {})
            self.assertIn("alpen#3", mem_out)
            self.assertIn("You (Obsidian)", mem_out)
            self.assertIn("v3", mem_out)
            self.assertIn("/nektar history <space#seq>", mem_out)

            hist_out = sc.handle_nektar_command("history alpen#3", load_config_fn=lambda: {})
            self.assertIn("Read-only History · `alpen#3`", hist_out)
            self.assertIn("Hermes", hist_out)
            self.assertIn("You (Obsidian)", hist_out)
            self.assertIn("Settlement SLA is 24 hours.", hist_out)
            self.assertIn("Settlement SLA is 2 hours.", hist_out)
            self.assertIn("- Settlement SLA is 24 hours.", hist_out)

            bad_out = sc.handle_nektar_command("history", load_config_fn=lambda: {})
            self.assertIn("Usage: `/nektar history <space#seq>`", bad_out)

    def test_call_memory_rpc_unwraps_live_v1_rpc_result_envelope(self):
        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _n=-1):
                return (
                    b'{"ok":true,"result":{"ok":true,"contextTotal":1,"publicTotal":0,"vaultTotal":0,'
                    b'"items":[{"space":"alpen","seq":4,"zone":"context","zoneLabel":"Context","version":3,'
                    b'"authorLabel":"You (Obsidian)","isHumanTruth":true,"text":"Live wrapped card"}]}}'
                )

        with (
            mock.patch.object(sc, "discover_loopback_memory_daemon", return_value=("http://127.0.0.1:18422", "tok")),
            mock.patch.object(sc, "urlopen", return_value=_FakeResp()),
        ):
            out = sc.handle_nektar_command("memory alpen", load_config_fn=lambda: {})
            self.assertIn("alpen#4", out)
            self.assertIn("You (Obsidian)", out)
            self.assertIn("v3", out)


if __name__ == "__main__":
    unittest.main()
