from __future__ import annotations

import unittest

import schema_prefetch as sp


class SchemaPrefetchTests(unittest.TestCase):
    def setUp(self) -> None:
        sp.reset_caches()

    def test_fast_path_skips_unrelated_prompt(self) -> None:
        calls: list[str] = []

        def fake_get(url: str, token: str, timeout_s: float):
            calls.append(url)
            if url.endswith("/v1/lawbooks"):
                return {"count": 2, "shards": ["berset-generikum", "default"]}
            raise AssertionError(f"unexpected schema fetch for unrelated prompt: {url}")

        res = sp.prefetch_lawbook_schema_context(
            "What is the weather in Zurich today? Use default units.",
            [],
            {"server_url": "http://127.0.0.1:18420"},
            http_get_fn=fake_get,
        )
        self.assertIsNone(res)
        self.assertEqual(len(calls), 1)  # only cached /v1/lawbooks lookup

    def test_prefetch_matches_shard_and_caps_at_tier_25(self) -> None:
        calls: list[str] = []

        def fake_get(url: str, token: str, timeout_s: float):
            calls.append(url)
            if url.endswith("/v1/lawbooks"):
                return {"count": 1, "shards": ["berset-generikum"]}
            if "/v1/lawbook/berset-generikum/schema?maxTier=25" in url:
                return {
                    "shard": "berset-generikum",
                    "maxTier": 25,
                    "predicates": ["erlaubt/2", "verboten/2"],
                    "prohibitions": ["verboten/2"],
                    "requiredInputs": ["input_alter/2", "input_symptom/2"],
                    "rulesByTier": {
                        "0": ['verboten(P, "Bersetol") :- input_alter(P, A), :lt(A, 18).'],
                        "25": ['erlaubt(P, "Bersetol") :- input_alter(P, A), :ge(A, 18), !verboten(P, "Bersetol").'],
                        "80": ['secret_rule(P) :- secret_margin(P).'],  # defense-in-depth must hide!
                    },
                }
            return None

        block = sp.prefetch_lawbook_schema_context(
            'Prüfe im Regelbuch "berset-generikum" ob anna_34 Bersetol einnehmen darf.',
            [],
            {"server_url": "http://127.0.0.1:18420"},
            http_get_fn=fake_get,
        )
        self.assertIsNotNone(block)
        assert block is not None
        self.assertIn(
            '[NEKTAR PREFETCHED SCHEMA (shard="berset-generikum", Working Memory only; Locked Vault secrets hidden)]',
            block,
        )
        self.assertIn("unless Locked Vault access is explicitly needed.", block)
        self.assertNotIn("maxTier=", block)
        self.assertNotIn("Tier >", block)
        self.assertIn("nektar_adjudicate", block)
        self.assertNotIn("mcp__nektar__adjudicate", block)
        self.assertIn("input_alter/2", block)
        self.assertIn("verboten/2", block)
        self.assertNotIn("secret_rule", block)
        self.assertNotIn("secret_margin", block)

        # Follow-up turn where history already contains the prefetched block MUST skip re-injecting.
        follow_up = sp.prefetch_lawbook_schema_context(
            'Prüfe jetzt 4 weitere Patienten im Regelbuch "berset-generikum".',
            [{"role": "user", "content": "prev\n\n" + block}],
            {"server_url": "http://127.0.0.1:18420"},
            http_get_fn=fake_get,
        )
        self.assertIsNone(follow_up)

    def test_fail_open_on_unreachable_daemon(self) -> None:
        def boom(url: str, token: str, timeout_s: float):
            raise ConnectionRefusedError("daemon offline")

        res = sp.prefetch_lawbook_schema_context(
            'Prüfe "berset-generikum"',
            [],
            {"server_url": "http://127.0.0.1:18420"},
            http_get_fn=boom,
        )
        self.assertIsNone(res)

    def test_refuses_non_loopback_server_url(self) -> None:
        def should_not_call(url: str, token: str, timeout_s: float):
            raise AssertionError("must not call non-loopback URL")

        res = sp.prefetch_lawbook_schema_context(
            'Prüfe "berset-generikum"',
            [],
            {"server_url": "https://evil.example.com"},
            http_get_fn=should_not_call,
        )
        self.assertIsNone(res)


if __name__ == "__main__":
    unittest.main()
