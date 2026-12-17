# nektar-hermes v0.6.1 — Robot Judge, Outbound Receipt Guard & Sovereign MemoryProvider for Hermes Agent

A lightweight [Hermes Agent](https://hermes-agent.nousresearch.com) (`>=0.23.0`) plugin wiring Hermes directly to your local pure-Go **[Nektar v0.6.1](https://github.com/kryptokrates/nektar)** Robot Judge — **deterministic Google Mangle rules, offline-verifiable `nektarr1.*` receipts, and zero LLM guessing inside the trust boundary**.

## What This Repo Ships

1. **Native Python Directory Plugin (`nektar`, repo root — `plugin.yaml` + `__init__.py`):**
   - **Synchronous Fail-Closed `pre_tool_call` Gate (`nektar gate -client hermes`):** Intercepts shell, file, network, and spend calls before execution. Explicitly catches every exception/timeout to return `{"action": "block", ...}` (closing Hermes's default fail-open plugin exception behavior) and strips Hermes's LLM API keys from subprocess environments.
   - **Speculative Law Book Schema Prefetcher (`pre_llm_call`):** Matches local Law Book shard names in the prompt and attaches the GGM-bounded `maxTier=25` schema over loopback in ~5 ms (fail-open; Tier-80 secrets are never auto-injected).
   - **Fail-Closed Outbound Receipt Glass Wall (`transform_llm_output` + `hold_stream=True`):** Verifies every `nektarr1.*` receipt token and `/verify` link emitted by an LLM against local Nektar before display, stripping any fabricated or unverified receipts automatically.
   - **Sovereign `NektarMemoryProvider`:** Owner-only verbatim logs, key-token masking, delta-only handoff prefetch, `::PROGRESS` survival on compaction, and subagent/cron read-only fence.
2. **Portable Agent Plugin MCP Connector (`nektar-mcp`, `subdir: mcp/` — `mcp/plugin.json` + `mcp/mcp.json`):**
   - Declares the local `nektar` stdio MCP server (`assert_fact`, `commit_rule`, `adjudicate`, `verify`, `ledger`) with **`trust: untrusted`**, **`cost_unit: sats`**, and **`spend_limit: 500`** so Hermes prompts the user before every write/spend call and fails closed in unattended runs.

## Quick Install

1. **Install the signed `nektar` v0.6.1 binary** (reproducibly built with GitHub SLSA Build Provenance Attestations, `SHA256SUMS.ed25519`, and Cosign):
   - Download the archive for your platform (`linux-amd64`, `linux-arm64`, `darwin-arm64`, `darwin-amd64`, `windows-amd64`) and `SHA256SUMS` from [github.com/kryptokrates/nektar/releases/tag/v0.6.1](https://github.com/kryptokrates/nektar/releases/tag/v0.6.1) (or see [nektar.run](https://nektar.run) for platform install guides).
   - Verify provenance before running:
     ```bash
     gh attestation verify nektar-*.tar.gz --repo kryptokrates/nektar
     ```
2. **Install the Hermes plugins:**
   ```bash
   hermes plugins install nektar --enable
   hermes plugins install nektar-mcp --enable
   ```
3. **Optional — arm the `pre_tool_call` hard lock** (stores Hermes's self-custodied passport outside any workspace):
   ```bash
   nektar agent keygen -out ~/.config/nektar/creds/hermes.identity.json
   nektar agent grant -identity ~/.config/nektar/creds/hermes.identity.json -shard default -out ~/.config/nektar/creds/hermes.cred.json
   ```

## Security & Disclosure (Hermes Catalog Rule 13)

- **Real BSV funds on `main` network:** Paid Hub adjudications (`adjudicate` with `hubUrl`/`offerId`, HTTP 402 BRC-105) and direct on-chain anchoring on the `main` network spend real BSV satoshis (bounded by `maxPriceSats`, local `SpendGuard`, and optional BRC-181 spend caps; 0-sat sponsored notarization is also available when unfunded). The portable MCP package (`mcp/`) marks the `nektar` server `trust: untrusted` with `spend_limit: 500` sats so Hermes asks the user before write/spend calls and fails closed in unattended runs.
- **Network endpoints:** The plugin itself only makes loopback HTTP calls (`127.0.0.1` / `localhost` / `::1`) to the user's local Nektar daemon for schema prefetch and receipt verification. The user-installed `nektar` binary connects to the bare-origin Nektar Hubs at `https://overlay.nektar.run` (EU) and `https://overlay2.nektar.run` (US) for discovery, 0-sat/direct BSV anchoring, and reverse-tunnel offers, and generates optional offline-verifiable links for `https://nektar.run/verify`.
- **Local processes & environment:** Spawns the user-installed `nektar` binary (`nektar gate` / `nektar verify` / `nektar mcp`) and local `git` (for `NektarMemoryProvider` with `core.hooksPath` quarantined to an empty directory) using a stripped environment allowlist — Hermes LLM API keys and auth tokens are never passed to subprocesses. Optional Docker usage in `install.mjs` is pinned by immutable `@sha256:` image digest (never `:latest`).
- **Local files accessed:** Reads/writes `~/.hermes/nektar.json`, `~/.hermes/state/nektar-gate.jsonl`, `~/.nektar/` (daemon state/loopback discovery), and `~/.config/nektar/creds/hermes.cred.json`. Never reads Hermes `auth.json`, `.env`, browser profiles, or third-party credential stores.
- **No self-updating code:** This plugin never downloads or overwrites its own files; updates arrive only through pinned catalog commits and `hermes plugins update`.
- **Telemetry:** None.

## Verify Plugin Tests & Catalog Validation

```bash
python3 -m unittest -v test_nektar_hermes.py tests/test_memory_provider.py tests/test_receipt_guard.py tests/test_schema_prefetch.py
hermes plugins validate .
hermes plugins validate ./mcp
```
