# nektar-mcp v0.6.1 — Portable Agent Plugin (Untrusted MCP Server)

Portable [Agent Plugins v1](https://agent-plugins.org) connector that registers the local pure-Go **`nektar`** Robot Judge MCP server (`assert_fact`, `commit_rule`, `adjudicate`, `verify`, `ledger`) in Hermes Agent with **`trust: untrusted`** and a **`500 sats`** per-chat spend cap.

## Prerequisites
Install the signed `nektar` single binary (`v0.6.1`+, built with GitHub SLSA Build Provenance Attestations and `SHA256SUMS.ed25519`) from [github.com/kryptokrates/nektar/releases](https://github.com/kryptokrates/nektar/releases) and ensure `nektar` is on your `PATH`.

## Security & Disclosure
- **Real funds on Mainnet:** On the `main` network, paid Hub adjudications (`adjudicate` with `hubUrl`/`offerId`) and direct on-chain anchoring spend real BSV satoshis (bounded by `maxPriceSats`, local `SpendGuard`, and optional BRC-181 spend caps; 0-sat sponsored notarization is available when unfunded). Because this package marks the `nektar` server `trust: untrusted` with `spend_limit: 500` (`cost_unit: sats`), Hermes prompts the user for approval before write/spend calls and fails closed in unattended runs.
- **Network endpoints:** The local `nektar` binary connects to the bare-origin Nektar Hubs at `https://overlay.nektar.run` and `https://overlay2.nektar.run` for discovery, anchoring, and reverse-tunnel offers, and generates optional offline-verifiable links for `https://nektar.run/verify`.
- **Local execution & state:** Spawns `nektar mcp --client hermes` locally; stores local state in `~/.nektar/`. Zero telemetry.
