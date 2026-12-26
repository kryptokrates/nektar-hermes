# nektar-hermes — Cockpit Checklist & Guardrails

**North Star ([`../nektar/docs/specs/00-product-thesis.md`](../nektar/docs/specs/00-product-thesis.md)):** Thin Python Hermes Agent adapter for Nektar's **Immutable Memory & Policy Graph** (`arXiv:2506.13246v1`, `127.0.0.1:18420` + `:18422`). Zero policy derivation or cryptographic verification logic lives in Python — all adjudication, gating, and Reconstructive Certificate (`nektarr1.*`) verification delegate strictly over loopback to the local pure-Go `nektar` Merkle Automaton engine.

## 1. Security & Honesty Invariants

- **Access Lattice & Access Levels (`arXiv:2506.13246v1` §§6–7, App E):** Always use the three one-word Access Levels **`Public`** (wire `0`), **`Context`** (wire `25`; wire parser still accepts `working_memory`), and **`Vault`** (wire `80`; wire parser still accepts `locked_vault`) in tool descriptions, slash-command replies, and docs — never raw `Level 80` / `Level 25` integer labels.
- **Fail-closed `pre_tool_call`:** Hermes treats unhandled Python hook exceptions as fail-open; `on_pre_tool_call` MUST catch `BaseException` and return `{"action": "block", ...}` on any timeout or error, stripping Hermes LLM API keys from subprocess environments.
- **Loopback-only & Epistemic Minimalism (§4):** Refuse any non-loopback `server_url` / `memory_server_url`. Never emit or advertise `https://nektar.run/verify` (removed in `84e9f855`); `receipt_guard.py` enforces §4 Epistemic Minimalism by verifying all outbound `nektarr1.*` tokens against local `/v1/tools/verify` and discarding unverified tokens or hosted links.
- **Human approval before spend/chain mutations:** Paid external queries (`BRC-105`), direct BSV Memory Anchors (Clock Anchoring, §§5, 12), Hub offer publish/revoke, and Provenance Chain key rotations (§19) require interactive approval and fail closed in unattended/cron runs.

## 2. Verification Gates

- `python -m unittest -v test_nektar_hermes.py tests/test_receipt_guard.py tests/test_schema_prefetch.py tests/test_judge_tools.py tests/test_slash_command.py`
- `node .agents/skills/spec-delta/scripts/spec-delta-scanner.mjs . --with-siblings`
