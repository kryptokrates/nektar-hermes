# nektar-hermes — Cockpit Checklist & Guardrails

**North Star ([`../nektar/docs/specs/00-product-thesis.md`](../nektar/docs/specs/00-product-thesis.md)):** Thin Python Hermes Agent adapter for Nektar's **Shared Agent Brain & Immune System** (`127.0.0.1:18420` + `:18422`). Zero policy or cryptographic verification logic lives in Python — all adjudication, gating, and receipt verification delegate strictly over loopback to the local pure-Go `nektar` engine.

## 1. Security & Honesty Invariants

- **Plain-English Access Zones:** Always use **`Public`** (wire `0`), **`Working Memory`** (wire `25`), and **`Locked Vault`** (wire `80`) in tool descriptions, slash-command replies, and docs — never raw `Level 80` / `Level 25` jargon.
- **Fail-closed `pre_tool_call`:** Hermes treats unhandled Python hook exceptions as fail-open; `on_pre_tool_call` MUST catch `BaseException` and return `{"action": "block", ...}` on any timeout or error, stripping Hermes LLM API keys from subprocess environments.
- **Loopback-only & zero fabricated receipts:** Refuse any non-loopback `server_url` / `memory_server_url`. Never emit or advertise `https://nektar.run/verify` (removed in `84e9f855`); `receipt_guard.py` must verify all outbound `nektarr1.*` tokens against local `/v1/tools/verify` and strip unverified tokens or hosted links.
- **Human approval before spend/chain mutations:** Paid external oracle queries (`BRC-105`), direct BSV timestamps, Hub offer publish/revoke, and key rotations require interactive approval and fail closed in unattended/cron runs.

## 2. Verification Gates

- `python -m unittest -v test_nektar_hermes.py tests/test_receipt_guard.py tests/test_schema_prefetch.py tests/test_judge_tools.py tests/test_slash_command.py tests/test_obsidian_vaults.py`
- `node .agents/skills/spec-delta/scripts/spec-delta-scanner.mjs . --with-siblings`
