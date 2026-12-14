"""Unit tests for NektarMemoryProvider (5 Mem-Forever + Glass Wall lifecycle invariants)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from memory_provider import (  # noqa: E402
    NektarMemoryProvider,
    extract_progress_line,
    mask_key_tokens_for_log,
    minimal_git_env,
)


class TestNektarMemoryProvider(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        for sub in ("soul", "memory", "handoff", "log"):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
        (self.root / "BRAIN.md").write_text("# Brain Protocol\nUse ::PROGRESS.\n", encoding="utf-8")
        (self.root / "soul" / "soul.md").write_text("::BOUNDARY{what:never push to public repo|by:owner_confirmed}\n", encoding="utf-8")
        (self.root / "soul" / "agent.md").write_text("# Agent\nDeterministic helper.\n", encoding="utf-8")
        (self.root / "memory" / "MEMORY.md").write_text("# Index\n- deploy.md\n", encoding="utf-8")
        (self.root / "handoff" / "CURRENT.md").write_text(
            "# Current Handoff\n\n::PROGRESS{date:2026-12-14|done:step1|next:migrate @PROD_DB|handoff_seq:3|by:owner_confirmed}\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _init_git(self) -> None:
        env = minimal_git_env()
        for cmd in (
            ["git", "init", "-b", "main"],
            ["git", "config", "user.email", "test@nektar.local"],
            ["git", "config", "user.name", "Test"],
            ["git", "add", "-A"],
            ["git", "commit", "-m", "init brain"],
        ):
            subprocess.run(cmd, cwd=str(self.root), env=env, check=True, capture_output=True)

    def test_prefetch_delta_only_on_handoff_change(self) -> None:
        prov = NektarMemoryProvider(brain_dir=self.root)
        prov.initialize(session_id="sess-1")

        # Turn 1 returns full boot packet.
        t1 = prov.prefetch("hello")
        self.assertIn("<nektar-brain-boot>", t1)
        self.assertIn("::PROGRESS{date:2026-12-14", t1)

        # Turn 2 with unchanged CURRENT.md returns empty string (zero token waste!).
        t2 = prov.prefetch("next question")
        self.assertEqual(t2, "")

        # Modify CURRENT.md on disk -> Turn 3 emits delta!
        (self.root / "handoff" / "CURRENT.md").write_text(
            "# Current Handoff\n\n::PROGRESS{date:2026-12-14|done:step2|next:ship|handoff_seq:4|by:owner_confirmed}\n",
            encoding="utf-8",
        )
        t3 = prov.prefetch("after external sign-handoff")
        self.assertIn("<nektar-handoff-delta>", t3)
        self.assertIn("handoff_seq:4", t3)

        # Turn 4 returns silence again.
        self.assertEqual(prov.prefetch("steady"), "")

    def test_sync_turn_owner_only_masks_keys_and_drops_assistant_prose(self) -> None:
        prov = NektarMemoryProvider(brain_dir=self.root)
        prov.initialize(session_id="sess-owner")

        raw_key = "sk-ant-api03-secretKeyShouldNeverHitDisk0123456789"
        prov.sync_turn(
            user_content=f"Check why {raw_key} failed on staging.",
            assistant_content="HALLUCINATED_ASSISTANT_PROSE_MUST_NEVER_BE_LOGGED",
            session_id="sess-owner",
        )
        # Bot messages must be skipped completely.
        prov.sync_turn(user_content="BOT_PING_IGNORE", assistant_content="pong", is_bot=True)

        log_files = list((self.root / "log").glob("*.md"))
        self.assertEqual(len(log_files), 1)
        logged = log_files[0].read_text(encoding="utf-8")

        self.assertNotIn("HALLUCINATED_ASSISTANT_PROSE_MUST_NEVER_BE_LOGGED", logged)
        self.assertNotIn("BOT_PING_IGNORE", logged)
        self.assertNotIn(raw_key, logged)
        self.assertIn("{{UNHARVESTED ANTHROPIC_API_KEY ", logged)

    def test_on_pre_compress_preserves_verbatim_progress_and_checkpoints_dirty_git(self) -> None:
        self._init_git()
        prov = NektarMemoryProvider(brain_dir=self.root)
        prov.initialize(session_id="sess-compact")

        (self.root / "memory" / "new_note.md").write_text("::FACT{@DB}{what:WAL enabled}\n", encoding="utf-8")
        preserved = prov.on_pre_compress([])
        self.assertIn("[NEKTAR_ACTIVE_PROGRESS_PRESERVE_VERBATIM]", preserved)
        self.assertIn("::PROGRESS{date:2026-12-14|done:step1|next:migrate @PROD_DB|handoff_seq:3|by:owner_confirmed}", preserved)

        # Dirty memory/new_note.md must now be committed cleanly!
        st = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(self.root),
            env=minimal_git_env(),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(st.stdout.strip(), "")

    def test_subagent_and_cron_read_only_fence(self) -> None:
        prov = NektarMemoryProvider(brain_dir=self.root)
        prov.initialize(session_id="subagent-worker-7", is_subagent=True)
        self.assertTrue(prov.is_read_only)
        self.assertIn("READ-ONLY SUBAGENT FENCE ACTIVE", prov.system_prompt_block())

        # Subagent can read boot packet, but sync_turn and save tool are hard-blocked!
        self.assertIn("<nektar-brain-boot>", prov.prefetch("read context"))
        prov.sync_turn(user_content="SUBAGENT_PROMPT_SHOULD_NOT_WRITE_LOG", assistant_content="reply")
        self.assertEqual(list((self.root / "log").glob("*.md")), [])

        res = prov.handle_tool_call("nektar_brain", {"action": "save", "message": "try write"})
        self.assertFalse(res["ok"])
        self.assertEqual(res.get("code"), "ERR_SUBAGENT_READ_ONLY_FENCE")

    def test_helpers_mask_and_progress(self) -> None:
        masked, n = mask_key_tokens_for_log("url postgres://u:MyVeryLongSecretPass123@db.internal/app")
        self.assertEqual(n, 1)
        self.assertNotIn("MyVeryLongSecretPass123", masked)
        self.assertEqual(
            extract_progress_line("```md\n::PROGRESS{fake:1}\n```\n::PROGRESS{real:1}"),
            "::PROGRESS{real:1}",
        )


if __name__ == "__main__":
    unittest.main()
