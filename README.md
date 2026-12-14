# nektar-hermes v0.5.5 — Robot Judge, 2-of-2 BSV Spend Vaults & Offline iLang for Hermes Agent

A razor-thin [Hermes Agent](https://hermes-agent.nousresearch.com) (`>=0.23.0`) plugin wiring Hermes directly to your local pure-Go **[Nektar v0.5.5](https://github.com/kryptokrates/nektar)** Robot Judge and optional **[nektar-memory](https://github.com/kryptokrates/nektar-memory)** companion — **100% local, zero central servers, zero LLM guessing inside the trust boundary**.

## What It Gives Hermes
1. **Synchronous Fail-Closed `pre_tool_call` Hard Lock (`__init__.py` → `nektar gate -client hermes`):**
   - Intercepts every shell, file-write, file-read, network, and spend call before execution.
   - Enforces deterministic Google Mangle + `PolicyDAG` rules, credential/hook self-protection fences, and optional tighten-only `ilang_mode` (`M5`/`M6`/`M8` can tighten; `M1` can never bypass an L0 prohibition).
   - Explicitly catches every exception/timeout to return `{"action": "block", ...}` (closing Hermes's default fail-open plugin exception behavior) and strips Hermes's LLM API keys from subprocess environments.
2. **5-Tool Glass Wall Robot Judge MCP (`nektar`):**
   - `assert_fact`, `commit_rule`, `adjudicate`, `verify`, `ledger` — paired with BRC-179 capability pins, BRC-181 signed Spend Policies, BRC-326 structured failure explanations, attended Console `ESCALATE` holds, and 2-of-2 BSV Spend Vaults.
3. **6-Tool Encrypted Git Memory + 100% Offline MIT iLang (`nektar-memory`):**
   - `remember`, `recall`, `groundedAnswer`, `verify`, `memory`, `ilang` — drop-in `Mem-Forever` brain layout (`BRAIN.md`, `handoff/CURRENT.md`, `soul/`, `memory/`) upgraded with CLKA v3 L80 `[!LOCK]` encryption, ~400-token session boot packets, BSV handoff receipts, and SHA-256-pinned offline MIT `ilang-spec` + `ilang-dict` (**zero calls to `mcp.ilang.ai`**).

## Quick Install
```bash
hermes plugins install ./nektar-hermes --enable
node ./nektar-hermes/install.mjs /path/to/nektar /path/to/nektar-memory
```

## Verify Plugin Tests
```bash
python -m unittest discover -s . -p "test_*.py"
```
