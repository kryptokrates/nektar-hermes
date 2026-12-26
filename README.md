# Nektar for Hermes Agent (`v1.1.4`)

> **Human approval on spend/chain actions:** Every action that can spend money on Mainnet, commit a direct on-chain Memory Anchor, publish an offer, or rotate Provenance Chain keys asks for your approval first and is blocked in unattended or cron runs.

**One shared Immutable Memory for all your AI agents — that resists epistemic drift, can't be poisoned, and never leaks your secrets.** Connects Hermes to your local **[Nektar](https://nektar.run)** Immutable Memory & deterministic Policy Graph (`arXiv:2506.13246v1`, works free at **0 sats**, local-first).

- **Single Source of Truth in Nektar:** Memory Fragments across Access Lattice levels (`Context` & `Public`), separated **Vault** secrets (`> [!LOCK]` + `bsecret://`), Git branches/lineage, and the Policy Graph all live locally in Nektar — never duplicated across agents.
- **Fragment-First Local Memory:** Run `/nektar connect` to link your local Nektar Memory Companion (`:18422`). One-way plain `.md` / `.txt` / Obsidian projections remain available whenever you want an exit copy.
- **Append-Only Reasoning Graph (AORG) & Policy Derivation:** Everyday fragments save straight to `main`; multi-fragment scenarios and cleanups run on isolated draft branches (`diff` → `merge`). Deductive Policy Derivation returns **`PROVEN`**, **`DENIED`**, or **`UNPROVABLE`** with offline-verifiable `nektarr1.*` Reconstructive Certificates.

## What You Get (1 Single Plugin)

One install (`hermes plugins install kryptokrates/nektar-hermes --enable`) gives Hermes everything — no second plugin and no manual MCP setup:

1. **`/nektar` Slash Command** (works across Desktop, CLI, TUI, Telegram, Discord, and Slack with zero LLM tokens):
   - Type `/nektar` for an interactive clickable menu, or run instant local subcommands: `/nektar connect` (starts Nektar & links Memory MCP), `/nektar memory [space]` (all-spaces `Context` & `Public` card feed with `author` & `version`), `/nektar history <space#seq>` (read-only `v1..vN` versions, who said it & diffs), `/nektar edit <space#seq> <new text>` (inline human edit pinned as Human Truth), `/nektar vault [space]` (secret-free Vault handles), `/nektar status`, `/nektar list`, `/nektar sync` (`pair`, `join`, `now`, `mode`, `revoke`), `/nektar hubs`, `/nektar show <name>`, `/nektar verify <nektarr1...>`, `/nektar share <nektarr1...>`, `/nektar start`, `/nektar doctor`, `/nektar examples`.
2. **3 Built-in Rules Tools** (talk only to your local `nektar` daemon on `127.0.0.1`, paired with the 6 Memory MCP tools `remember`, `recall`, `groundedAnswer`, `spaces`, `hygiene`, `handoff`):
   - `nektar_rules` — list or inspect Policy Graph rules, save structured facts and deterministic clauses across `public` / `context` Access Levels, or export scoped `nektar-lawbook/json` Policy Graph snapshots.
   - `nektar_adjudicate` — check 1..32 questions at once (`PROVEN` / `DENIED` / `UNPROVABLE`) with offline-verifiable Reconstructive Certificates.
   - `nektar_verify` — verify any `nektarr1.*` token, PR proof Markdown block, `.receipt.json` Reconstructive Certificate, `MemoryPacket` Delegated Graph Instance, or offline `nektar-lawbook/json` Policy Graph snapshot.
3. **Human Approval Before Spending:**
   - Any call that pays for external adjudications, commits a direct Memory Anchor on Bitcoin (BSV), publishes/revokes an offer, or rotates Provenance Chain keys asks for your approval first (and fails closed in unattended or cron runs).
   - Optionally arm the strict `pre_tool_call` gate so every tool call is checked against your Policy Graph before it runs.
4. **Epistemic Minimalism Outbound Guard (§4):**
   - Before any reply reaches you, the plugin checks every `nektarr1.*` token and `/verify` link against your local Nektar engine. Under §4 Epistemic Minimalism, any unverified or fabricated token is discarded automatically.
5. **Modular DAG Schema Context:**
   - Automatically attaches `Public` + `Context` Policy Graph schemas (never `Vault` secrets) when you mention a local Space so the agent answers in fewer turns.

## Quick Start

1. **Install the local `nektar` binary** from [nektar.run](https://nektar.run) or [github.com/kryptokrates/nektar/releases](https://github.com/kryptokrates/nektar/releases) (verified with SHA-256 + Ed25519 release signatures and Sigstore attestations) and start it:
   ```bash
   gh attestation verify nektar-*.tar.gz --repo kryptokrates/nektar
   nektar up
   ```
2. **Install and enable the Hermes plugin:**
   ```bash
   hermes plugins install kryptokrates/nektar-hermes --enable
   ```
3. **Optional — turn on the strict `pre_tool_call` tool gate:**
   ```bash
   nektar agent keygen -out ~/.config/nektar/creds/hermes.identity.json
   nektar agent grant -identity ~/.config/nektar/creds/hermes.identity.json -space default -out ~/.config/nektar/creds/hermes.cred.json
   ```

## What It Does, and When

| Moment | What happens |
|---|---|
| When you type `/nektar` | Opens a clickable menu (or runs instant read-only `status`, `list`, `hubs`, `show`, `verify` lookups) directly against your local Nektar daemon with zero LLM tokens. |
| Before a spend or chain action | Any paid external query, direct BSV Memory Anchor, public Hub publish/revoke, or key rotation asks for your approval first (`rule_key` scoped per offer/action) and fails closed in unattended or cron runs. |
| Before a tool runs (optional strict gate) | Once armed with a local credential, every tool call is checked synchronously against your Nektar Policy Graph before it executes. |
| Before the model replies (`pre_llm_call`) | When you mention a saved local Space, its Policy Graph schema (`Public` + `Context` Access Levels, never `Vault` secrets) is attached automatically so the agent needs fewer turns. |
| Before you see a reply (`transform_llm_output`) | Every `nektarr1.*` token and `/verify` link in the model's reply is cryptographically verified against your local Nektar engine; fabricated or invalid tokens are discarded automatically under Epistemic Minimalism. |

## What to Know Before You Install

- **Mainnet funds & safety:** Direct on-chain Memory Anchors on the `main` network spend real Bitcoin (BSV) satoshis as the §5 Oracle of Record (free sponsored Clock Anchoring is active by default when your wallet is empty). Every action that can spend money, write to the blockchain, publish an offer, or rotate keys asks for your approval first and is blocked in unattended or cron runs.
- **Network traffic:** The plugin itself only talks to your own machine (`127.0.0.1` / `localhost`). The local `nektar` binary connects to `https://overlay.nektar.run` and `https://overlay2.nektar.run` for Batch Anchoring and discovery, and verifies `nektarr1.*` tokens, `.receipt.json` Reconstructive Certificates, `nektar-lawbook/json` Policy Graph snapshots, and `MemoryPacket` Delegated Graph Instances 100% offline via local `/v1/verify` or the local Nektar app.
- **Local processes & credentials:** Optionally invokes your local `nektar` binary for tool gating using a minimal environment that never includes your Hermes LLM API keys. Reads/writes only `~/.hermes/nektar.json`, `~/.hermes/state/nektar-gate.jsonl`, `~/.nektar/`, and `~/.config/nektar/creds/hermes.cred.json`. Never reads Hermes `auth.json` or `.env`.
- **No self-updater, no telemetry:** Updates arrive only through Hermes plugin updates (`hermes plugins update nektar`). Optional Docker usage in `install.mjs` is pinned by exact `@sha256:` image digest (never `:latest`).
- **Works with any memory provider:** Pure standalone plugin — works alongside built-in Hermes memory and connects to your local `nektar-memory` (`:18422`).

## Tests & Validation

```bash
python3 -m unittest -v test_nektar_hermes.py tests/test_receipt_guard.py tests/test_schema_prefetch.py tests/test_judge_tools.py tests/test_slash_command.py
hermes plugins validate .
```
