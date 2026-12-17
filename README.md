# nektar-hermes v0.1.0 (Experimental) — Robot Judge, Outbound Receipt Guard & Sovereign MemoryProvider for Hermes Agent

> **Experimental release (`v0.1.0`):** Nektar is in active experimentation mode. Every potentially spend-bearing Mainnet action routes through Hermes's human-approval gate and fails closed in unattended runs.

A single native [Hermes Agent](https://hermes-agent.nousresearch.com) (`>=0.23.0`) plugin wiring Hermes directly to your local pure-Go **[Nektar](https://github.com/kryptokrates/nektar)** Robot Judge — **deterministic Google Mangle rules, offline-verifiable `nektarr1.*` receipts, and zero LLM guessing inside the trust boundary**.

## What One Install Gives Hermes

One command (`hermes plugins install nektar --enable`) registers everything — no second plugin and no manual MCP configuration required:

1. **5 Native Robot Judge Tools (loopback HTTP → local `nektar` daemon):**
   - `nektar_assert_fact` — commit typed ground Mangle facts (no prose) across CLKA tiers (`0`, `25`, `80`).
   - `nektar_commit_rule` — commit stratified Mangle Horn clauses and Tier-0 prohibitions / PolicyDAG rules.
   - `nektar_adjudicate` — deterministic keyless `PROVEN` / `DENIED` / `UNPROVABLE` verdicts with inline `nektarr1.*` receipts, `queries[]` batching (up to 32 checks per call), ephemeral `input_*/req_*/case_*` facts, historical `atAnchor` replay, and optional paid Hub offers (BRC-105 HTTP 402).
   - `nektar_verify` — cryptographically verify `nektarr1.*` tokens, `.receipt.json` bundles, or offline signed `.zip` Law Book archives.
   - `nektar_ledger` — inspect Law Book schemas/state/transitions, discover external Hub offers, export signed `.zip` snapshots, anchor on BSV, or publish/revoke Hub offers.
2. **Mainnet Human-Approval Gate + Fail-Closed `pre_tool_call` Hard Lock:**
   - Worst-wins policy (`BLOCK > APPROVE > ALLOW`): any paid Hub query (`hubUrl`/`offerId`), direct BSV anchor (`anchor=true` / `action="anchor"`), public Hub offer publish/revoke, or epoch key rotation returns Hermes's native `{"action": "approve", ...}` directive so the user approves before execution (and unattended/cron runs fail closed).
   - When armed with an out-of-workspace passport (`~/.config/nektar/creds/hermes.cred.json`), gates every tool call synchronously via `nektar gate -client hermes`, catching every exception/timeout fail-closed and stripping Hermes's LLM API keys from subprocess environments.
3. **Speculative Law Book Schema Prefetcher (`pre_llm_call`):**
   - Matches local Law Book shard names in the prompt and attaches the GGM-bounded `maxTier=25` schema over loopback in ~5 ms (fail-open; Tier-80 secrets are never auto-injected).
4. **Fail-Closed Outbound Receipt Glass Wall (`transform_llm_output` + `hold_stream=True`):**
   - Cryptographically verifies every `nektarr1.*` token and `/verify` link in LLM replies before display, stripping fabricated or invalid receipts automatically.
5. **Sovereign `NektarMemoryProvider`:**
   - Owner-only verbatim logs, key-token masking, delta-only handoff prefetch, `::PROGRESS` survival on compaction, and subagent/cron read-only fence.

## Quick Install

1. **Install the signed `nektar` binary** (reproducibly built with GitHub SLSA Build Provenance Attestations, `SHA256SUMS.ed25519`, and Cosign):
   - Download the archive for your platform (`linux-amd64`, `linux-arm64`, `darwin-arm64`, `darwin-amd64`, `windows-amd64`) and `SHA256SUMS` from [github.com/kryptokrates/nektar/releases](https://github.com/kryptokrates/nektar/releases) (or see [nektar.run](https://nektar.run) for platform install guides).
   - Verify build provenance before running:
     ```bash
     gh attestation verify nektar-*.tar.gz --repo kryptokrates/nektar
     ```
   - Start the local daemon:
     ```bash
     nektar serve
     ```
2. **Install & enable the single Hermes plugin:**
   ```bash
   hermes plugins install nektar --enable
   ```
3. **Optional — arm the `pre_tool_call` hard lock** (stores Hermes's self-custodied passport outside any workspace):
   ```bash
   nektar agent keygen -out ~/.config/nektar/creds/hermes.identity.json
   nektar agent grant -identity ~/.config/nektar/creds/hermes.identity.json -shard default -out ~/.config/nektar/creds/hermes.cred.json
   ```

## Security & Disclosure (Hermes Catalog Rule 13)

- **Experimental status (`v0.1.0`) & real BSV funds on `main` network:** Paid Hub adjudications (`nektar_adjudicate` with `hubUrl`/`offerId`, HTTP 402 BRC-105) and direct on-chain anchoring on the `main` network spend real BSV satoshis (bounded by `maxPriceSats`, local `SpendGuard`, and optional BRC-181 spend caps; 0-sat sponsored notarization is also available when unfunded). Every paid query, anchor, Hub offer publish/revoke, and key rotation returns Hermes's `{"action": "approve", ...}` directive in `pre_tool_call`, so Hermes prompts the user interactively and fails closed in unattended/cron runs.
- **Network endpoints:** The Python plugin itself only makes strictly validated loopback HTTP calls (`127.0.0.1` / `localhost` / `::1`) to the user's local Nektar daemon for tool execution, schema prefetch, and receipt verification. The user-installed `nektar` binary connects to the bare-origin Nektar Hubs at `https://overlay.nektar.run` (EU) and `https://overlay2.nektar.run` (US) for discovery, 0-sat/direct BSV anchoring, and reverse-tunnel offers, and generates optional offline-verifiable links for `https://nektar.run/verify`.
- **Local processes & environment:** Spawns the user-installed `nektar` binary (`nektar gate` / `nektar verify`) and local `git` (for `NektarMemoryProvider` with `core.hooksPath` quarantined to an empty directory) using a stripped environment allowlist — Hermes LLM API keys and auth tokens are never passed to subprocesses. Optional Docker usage in `install.mjs` is pinned by immutable `@sha256:` image digest (never `:latest`).
- **Local files accessed:** Reads/writes `~/.hermes/nektar.json`, `~/.hermes/state/nektar-gate.jsonl`, `~/.nektar/` (daemon loopback discovery & `http-token`), and `~/.config/nektar/creds/hermes.cred.json`. Never reads Hermes `auth.json`, `.env`, browser profiles, or third-party credential stores.
- **No self-updating code:** This plugin never downloads or overwrites its own files; updates arrive only through pinned catalog commits and `hermes plugins update`.
- **Telemetry:** None.

## Verify Plugin Tests & Catalog Validation

```bash
python3 -m unittest -v test_nektar_hermes.py tests/test_memory_provider.py tests/test_receipt_guard.py tests/test_schema_prefetch.py tests/test_judge_tools.py
hermes plugins validate .
```
