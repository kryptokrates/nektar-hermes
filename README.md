# Nektar for Hermes Agent (`v0.1.0` — Experimental)

> **Experimental release (`v0.1.0`):** Nektar is in active experimentation mode. Every action that can spend money on Mainnet, timestamp on-chain, publish a rulebook, or rotate keys asks for your approval first and is blocked in unattended or cron runs.

**Hard rules, checkable receipts, and private Git memory for your agent** — powered by your local **[Nektar](https://nektar.run)** engine.

Instead of hoping an AI remembers your spending limits or safety rules, Nektar checks them deterministically on your own machine and hands back **`PROVEN`**, **`DENIED`**, or **`UNPROVABLE`** with a cryptographic receipt anyone can verify offline.

## What You Get (1 Single Plugin)

One install (`hermes plugins install nektar --enable`) gives Hermes everything — no second plugin and no manual MCP setup:

1. **5 Built-in Tools** (talk only to your local `nektar` daemon on `127.0.0.1`):
   - `nektar_assert_fact` — save structured facts (budgets, roles, limits, or private notes).
   - `nektar_commit_rule` — add strict yes/no rules and hard prohibitions that higher layers can never bypass.
   - `nektar_adjudicate` — check one or up to 32 questions at once (`PROVEN` / `DENIED` / `UNPROVABLE`), replay past decisions, or query rulebooks shared by others for tiny Bitcoin (BSV) micropayments.
   - `nektar_verify` — verify any `nektarr1.*` receipt token, `.receipt.json` file, or offline `.zip` rulebook snapshot.
   - `nektar_ledger` — inspect rulebooks, discover public offers, export `.zip` snapshots, or timestamp changes on-chain.
2. **Human Approval Before Spending:**
   - Any call that pays for an external rulebook, timestamps directly on Bitcoin (BSV), publishes/revokes an offer, or rotates keys asks for your approval first (and fails closed in unattended or cron runs).
   - Optionally arm the strict `pre_tool_call` gate so every tool call is checked against your rules before it runs.
3. **Fake-Receipt Blocker:**
   - Before any reply reaches you, the plugin checks every `nektarr1.*` receipt token and `/verify` link against your local Nektar engine. If the AI ever invents a fake receipt or broken link, it is stripped automatically.
4. **Fast Local Context & Private Git Memory:**
   - Automatically attaches public rulebook schemas (`maxTier=25`, never private secrets) when you mention a local rulebook so the agent answers in fewer turns.
   - Includes private Git-backed memory where your own messages are kept verbatim and subagents/cron jobs stay read-only.

## Quick Start

1. **Install the local `nektar` binary** from [github.com/kryptokrates/nektar/releases](https://github.com/kryptokrates/nektar/releases) (or see [nektar.run](https://nektar.run) for setup guides) and verify its provenance before running:
   ```bash
   gh attestation verify nektar-*.tar.gz --repo kryptokrates/nektar
   nektar serve
   ```
2. **Install and enable the Hermes plugin:**
   ```bash
   hermes plugins install nektar --enable
   ```
3. **Optional — turn on the strict `pre_tool_call` tool gate:**
   ```bash
   nektar agent keygen -out ~/.config/nektar/creds/hermes.identity.json
   nektar agent grant -identity ~/.config/nektar/creds/hermes.identity.json -shard default -out ~/.config/nektar/creds/hermes.cred.json
   ```

## Disclosure (Privacy, Network & Funds)

- **Experimental (`v0.1.0`) & real funds on Mainnet:** Paid queries to other people's rulebooks and direct on-chain timestamps on the `main` network spend real Bitcoin (BSV) satoshis (free sponsored timestamps are also available when your wallet is empty). Every action that can spend money, write to the blockchain, publish a rulebook, or rotate keys asks for your approval first and is blocked in unattended or cron runs.
- **Network traffic:** The plugin itself only talks to your own machine (`127.0.0.1` / `localhost`). The local `nektar` binary connects to `https://overlay.nektar.run` and `https://overlay2.nektar.run` for rulebook discovery and timestamps, and creates optional verification links for `https://nektar.run/verify`.
- **Local processes & credentials:** Runs your local `nektar` binary and `git` (with repo git hooks disabled) using a minimal environment that never includes your Hermes LLM API keys. Reads/writes only `~/.hermes/nektar.json`, `~/.hermes/state/nektar-gate.jsonl`, `~/.nektar/`, and `~/.config/nektar/creds/hermes.cred.json`. Never reads Hermes `auth.json` or `.env`.
- **No self-updater, no telemetry:** Updates arrive only through Hermes plugin updates (`hermes plugins update nektar`). Optional Docker usage in `install.mjs` is pinned by exact `@sha256:` image digest (never `:latest`).

## Tests & Validation

```bash
python3 -m unittest -v test_nektar_hermes.py tests/test_memory_provider.py tests/test_receipt_guard.py tests/test_schema_prefetch.py tests/test_judge_tools.py
hermes plugins validate .
```
