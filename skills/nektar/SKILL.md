---
name: nektar
description: "Hard rules, private tiers, public expert rulebooks, and offline-verifiable receipts powered by your local Nektar engine. Use when the user wants to set binding budgets or bans, check actions with proof, list saved rulebooks, find or consult public expert rulebooks on Nektar Hubs, or publish their own rulebook."
version: 0.1.0
author: kryptokrates
license: MIT
metadata:
  hermes:
    tags: [rules, safety, receipts, verification, budgets, privacy, bsv, hubs]
---

# Nektar

Your local Nektar engine turns everyday boundaries — spending caps, hard prohibitions, private notes, or expert checklists — into strict **`PROVEN`**, **`DENIED`**, or **`UNPROVABLE`** decisions backed by receipts anyone can verify offline.

## Everyday Workflows

### 1. Creating personal rules (budgets, limits, hard bans)
When the user asks you to save a rule (for example *"Max 150 Euro per day on vacation, and gambling is completely off limits"*):
1. Pick a clean lowercase rulebook name (e.g. `urlaub` or `default`) and save structured facts via `nektar_assert_fact`:
   - Put hard bans at `tier: 0` (e.g. `banned("casino")`, `banned("gluecksspiel")`).
   - Put normal budgets/facts at `tier: 25` (e.g. `max_budget("urlaub", 150)`).
   - Put strictly private notes or emergency overrides at `tier: 80` (hidden from public Hub queries).
   - Facts MUST NOT end with a period `.`.
2. Save rules via `nektar_commit_rule` with `kind: "rules"` (never `"policy"` unless asked):
   - Every clause MUST end with a period `.`, use UPPERCASE variables, `:le/:lt/:ge/:gt` (never `<=`), and `!pred(...)` (never `not`).
   - Always save hard-ban rules (`forbid_*` / `prohibit_*` / `verboten*`) at `tier: 0` so higher levels can never bypass them:
     - `tier: 0`: `forbid_spend(Cat) :- input_category(Cat), banned(Cat).`
     - `tier: 25`: `allow_spend(Amt, Cat) :- input_amount(Amt), input_category(Cat), max_budget("urlaub", Max), :le(Amt, Max), !banned(Cat).`
3. Confirm in plain everyday language what was saved. Never dump raw rule syntax unless the user asks to see it.

### 2. Checking actions & giving real receipts
When the user asks *"Can I spend 60 Euro on dinner, and what about 20 Euro at the casino?"*:
1. Call `nektar_adjudicate` ONCE using `queries: [...]` when checking 2 or more cases against the same rulebook.
2. Each `queryAtom` MUST be concrete (NO uppercase variables, NO trailing `.`). Pass temporary inputs via `queryFacts` using `input_*` predicates (e.g. `['input_amount(60)', 'input_category("essen")']`).
3. **CRITICAL — `DENIED` vs `UNPROVABLE`:** Whenever the rulebook defines a Tier-0 ban rule (`forbid_*` / `prohibit_*` / `verboten*`), ALWAYS pass `prohibitionQueryAtom` alongside `queryAtom` (for example `queryAtom: 'allow_spend(20, "casino")'` AND `prohibitionQueryAtom: 'forbid_spend("casino")'`). That way a forbidden action produces a formal **`DENIED`** proof instead of `UNPROVABLE`.
4. Always present the result in a short table showing **both** the exact `nektarr1.*` receipt token AND its clickable `[Verify ↗](verifyUrl)` link, plus a 1-line plain reason. Never invent or edit a receipt token.

### 3. Listing local rulebooks
Call `nektar_ledger(action="list")` to list all saved local rulebooks (internal system shards are hidden automatically). Group them clearly if there are many.

### 4. Finding & consulting public expert rulebooks on Nektar Hubs
When the user asks *"Are there already public experts or rulebooks?"* or asks a question for an external expert:
1. Call `nektar_ledger(action="discover_offers")` **WITHOUT passing `hubUrl`**. Your local Nektar daemon automatically queries the active public Hubs (`https://overlay.nektar.run` and `https://overlay2.nektar.run` on Mainnet, or `https://testnet.nektar.run` on Testnet) and returns `network`, `hubUrl`, `offer.id`, price in satoshis, `requiredInputs`, and `expectedOutcomes`.
2. Respect the returned `network` field: `overlay.nektar.run` and `overlay2.nektar.run` are **public Mainnet Hubs** (never call them "Testnet" unless `network` is `"testnet"`).
3. Before paying for an expert query, check `requiredInputs` in the offer manifest:
   - If required details are missing (e.g. age or allergies), ask the user one short question first.
   - Once you have all required inputs, call `nektar_adjudicate` with `hubUrl`, `offerId`, `maxPriceSats`, `queryAtom`, `prohibitionQueryAtom` (from `expectedOutcomes` if present), and `queryFacts`. On Mainnet, Hermes asks the user to approve before spending real satoshis.

### 5. Publishing & sharing a user's own rulebook
When the user asks *"How can I publish my rulebook so others can pay a few satoshis per question?"*:
- Explain simply in plain human words:
  1. Tell me which rulebook you want to share (or describe your rules and I'll create it).
  2. Pick a title, a short description, and the price in satoshis per question (for example 10 or 25 sats).
  3. Confirm once when prompted — I'll publish it to the public Nektar Hub with a built-in relay tunnel (no open firewall port needed) while keeping any level-80 private notes strictly hidden.
- Do NOT overwhelm first-time users with internal tool names or JSON field names!

## Transparency

**Never say to the user (unless they explicitly ask for technical internals):**
- `"Mangle"`, `"Datalog"`, `"Horn clause"`, `"CLKA"`, `"GGM"`, `"PolicyDAG"`, `"ABox"`, `"RulesRoot"`, `"BRC-105"`, `"BRC-369"`, `"shard"`, `"CGO"`
- Internal tool or JSON parameter names: `"nektar_assert_fact"`, `"nektar_commit_rule"`, `"nektar_adjudicate"`, `"nektar_verify"`, `"nektar_ledger"`, `"deploy_rulebook"`, `"discover_offers"`, `"verdictPriceSats"`, `"publishOffer"`, `"queryAtom"`, `"queryFacts"`

**Do say instead:**
- `"I saved your rules in Nektar"`
- `"Just tell me a title, a short description, and how many satoshis per question you want — I'll publish it for you"`
- `"I checked the public Nektar Hubs and found these expert rulebooks"`
- `"Blocked (DENIED) — backed by a verifiable receipt"`
- `"Receipts prove the answer follows your locked rules without tampering; they don't guarantee external facts are true in the real world"`
