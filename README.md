# Nektar for Hermes Agent (`v1.1.4`)

> **Human approval on spend/chain actions:** Every action that can spend money on Mainnet, timestamp on-chain, publish a Live Oracle offer, or rotate keys asks for your approval first and is blocked in unattended or cron runs.

**One shared memory for all your AI agents — that can't be poisoned and never leaks your secrets.** Connects Hermes to your local **[Nektar](https://nektar.run)** Shared Brain & deterministic Immune System (works free at **0 sats**, zero Obsidian plugins needed).

- **Single Source of Truth in Nektar:** Notes, `> [!LOCK]` **Locked Vault** secrets, Git branches/time-travel, and Immune-System rules all live locally in Nektar — never duplicated across Hermes or Obsidian.
- **Zero-Plugin Obsidian Integration:** Run `/nektar connect` to auto-discover your existing Obsidian vaults (`obsidian.json`). Notes move through fragment-first `ingest` / `materialize` (`[[wikilinks]]`, graph, and `[!LOCKED]` stubs work natively), while active formal rules are mirrored automatically as a read-only view in `_nektar/ACTIVE_RULES.md`.
- **Smart-Hybrid Git & Hard Rules:** Everyday notes save straight to `main`; multi-note scenarios and cleanups run on isolated draft branches (`diff` → `merge`). Binding rules return **`PROVEN`**, **`DENIED`**, or **`UNPROVABLE`** with offline-verifiable `nektarr1.*` receipts.

## What You Get (1 Single Plugin)

One install (`hermes plugins install kryptokrates/nektar-hermes --enable`) gives Hermes everything — no second plugin and no manual MCP setup:

1. **`/nektar` Slash Command** (works across Desktop, CLI, TUI, Telegram, Discord, and Slack with zero LLM tokens):
   - Type `/nektar` for an interactive clickable menu, or run instant local subcommands: `/nektar connect` (starts Nektar, links Memory MCP & auto-discovers Obsidian vaults), `/nektar status`, `/nektar list`, `/nektar sync` (`pair`, `join`, `now`, `mode`, `revoke`), `/nektar hubs`, `/nektar show <name>`, `/nektar verify <nektarr1...>`, `/nektar share <nektarr1...>` (zero-upload offline browser proof link), `/nektar start`, `/nektar doctor`, `/nektar examples`.
2. **5 Built-in Tools** (talk only to your local `nektar` daemon on `127.0.0.1`):
   - `nektar_assert_fact` — save structured facts (budgets, roles, limits, or private notes).
   - `nektar_commit_rule` — add strict yes/no rules and hard prohibitions that higher layers can never bypass.
   - `nektar_adjudicate` — check one or up to 32 questions at once (`PROVEN` / `DENIED` / `UNPROVABLE`), replay past decisions, or query rulebooks shared by others for tiny Bitcoin (BSV) micropayments.
   - `nektar_verify` — verify any `nektarr1.*` receipt token, `.receipt.json` file, or offline `.zip` rulebook snapshot.
   - `nektar_ledger` — list or inspect rulebooks, discover public offers, export `.zip` snapshots, or timestamp changes on-chain.
3. **Human Approval Before Spending:**
   - Any call that pays for an external rulebook, timestamps directly on Bitcoin (BSV), publishes/revokes an offer, or rotates keys asks for your approval first (and fails closed in unattended or cron runs).
   - Optionally arm the strict `pre_tool_call` gate so every tool call is checked against your rules before it runs.
4. **Fake-Receipt Blocker:**
   - Before any reply reaches you, the plugin checks every `nektarr1.*` receipt token and `/verify` link against your local Nektar engine. If the AI ever invents a fake receipt or broken link, it is stripped automatically.
5. **Fast Local Context:**
   - Automatically attaches public rulebook schemas (`maxTier=25`, never private secrets) when you mention a local rulebook so the agent answers in fewer turns.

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
   nektar agent grant -identity ~/.config/nektar/creds/hermes.identity.json -shard default -out ~/.config/nektar/creds/hermes.cred.json
   ```

## What It Does, and When

| Moment | What happens |
|---|---|
| When you type `/nektar` | Opens a clickable menu (or runs instant read-only `status`, `list`, `hubs`, `show`, `verify` lookups) directly against your local Nektar daemon with zero LLM tokens. |
| Before a spend or chain action | Any paid external rulebook query, direct BSV timestamp, public Hub publish/revoke, or key rotation asks for your approval first (`rule_key` scoped per offer/action) and fails closed in unattended or cron runs. |
| Before a tool runs (optional strict gate) | Once armed with a local credential, every tool call is checked synchronously against your Nektar rules before it executes. |
| Before the model replies (`pre_llm_call`) | When you mention a saved local rulebook, its schema (`Public` + `Working Memory`, never `Locked Vault` secrets) is attached automatically so the agent needs fewer turns. |
| Before you see a reply (`transform_llm_output`) | Every `nektarr1.*` receipt token and `/verify` link in the model's reply is cryptographically verified against your local Nektar engine; fabricated or invalid receipts are stripped automatically. |

## What to Know Before You Install

- **Mainnet funds & safety:** Paid queries to other people's Live Oracles and direct on-chain timestamps on the `main` network spend real Bitcoin (BSV) satoshis (free sponsored timestamps are also available when your wallet is empty). Every action that can spend money, write to the blockchain, publish an offer, or rotate keys asks for your approval first and is blocked in unattended or cron runs.
- **Network traffic:** The plugin itself only talks to your own machine (`127.0.0.1` / `localhost`). The local `nektar` binary connects to `https://overlay.nektar.run` and `https://overlay2.nektar.run` for rulebook discovery and timestamps, and verifies `nektarr1.*` receipts, `.proof.html` Proof Cards, and `.zip` Brain-Packs 100% offline via local `/v1/verify`.
- **Local processes & credentials:** Optionally invokes your local `nektar` binary for tool gating using a minimal environment that never includes your Hermes LLM API keys. Reads/writes only `~/.hermes/nektar.json`, `~/.hermes/state/nektar-gate.jsonl`, `~/.nektar/`, and `~/.config/nektar/creds/hermes.cred.json`. Never reads Hermes `auth.json` or `.env`.
- **No self-updater, no telemetry:** Updates arrive only through Hermes plugin updates (`hermes plugins update nektar`). Optional Docker usage in `install.mjs` is pinned by exact `@sha256:` image digest (never `:latest`).
- **Works with any memory provider:** Pure standalone plugin — works alongside built-in Hermes memory and connects to your local `nektar-memory` Shared Brain (`:18422`).

## Tests & Validation

```bash
python3 -m unittest -v test_nektar_hermes.py tests/test_receipt_guard.py tests/test_schema_prefetch.py tests/test_judge_tools.py tests/test_slash_command.py tests/test_obsidian_vaults.py
hermes plugins validate .
```
