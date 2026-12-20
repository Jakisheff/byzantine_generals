# Catch Me If You Can

> *Byzantine Generals: Q-Day* · a 90-second terminal game against a cheater · Zcash Build Day Astana, Category V

> People don't want to "learn Zcash", just like nobody wanted to buy a "pocket computer Newton". So we sell Zcash privacy and post-quantum Bonsai as the most familiar game on the planet: you outplay a cheater in 90 seconds, and without noticing you have used a sealed order, a viewing key, and a post-quantum receipt. Replayable evidence of agent decisions: not reports you have to trust.

---

## 1. Project and Team

- **Project:** Catch Me If You Can (Byzantine Generals: Q-Day)
- **Category:** Category V — Games & Entertainment
- **License:** MIT (vendored Bonsai files remain Apache-2.0, see `bonsai/`)
- **Team (2 members):**
  - Amir Zhakyshev · GitHub [Jakisheff](https://github.com/Jakisheff)
  - Kanat Tazhikhan · GitHub [Kanat06](https://github.com/Kanat06)

## 2. Problem and Solution

**Problem:** In the organizers' own November 2026 survey of Network School participants (16 responses, published in their grant report), 50% said they need more technical knowledge, and only 38.1% had ever sent a shielded transaction. Traditional documentation asks newcomers to read for an hour before taking a single action.

**Solution:** A 90-second terminal game built around a three-gesture simultaneous-order clash (*Assault / Flank / Retreat*) inside a Byzantine Generals headquarters. Instead of lecturing, the game makes the player lose to real attacks first and then fix each failure with Zcash and post-quantum primitives:

1. **Round 0 (10s) — Transparent Ledger:** The traitor reads your plaintext order before the deadline and always counters it.
2. **Round 1 (30s) — Sealed Order (commit-reveal):** You commit a salted SHA-256 envelope before the deadline and reveal after it; an open deterministic engine resolves the round. This is the mechanic a ZIP 302 shielded memo carries on-chain (the live broadcast is blocked, see Section 6).
3. **Round 2 (30s) — Broken Implementation & Watch-Only Keys:** A live pure-Python `secp256k1` attack recovers a private key from two signatures sharing a `nonce` and forges a valid order. You keep your spending key local and give headquarters a watch-only viewing key (`UIVK`).
4. **Round 3 (20s) — Q-Day & Bonsai (ZIP 274):** Classical elliptic-curve signatures fail against a quantum adversary; headquarters switches receipts to hash-based post-quantum Bonsai signatures verified across dual implementations.
5. **Finale:** Commander trophy, a post-quantum Bonsai receipt verified live from the vendored vector set, and a `ZIP 321` payment URI (NU8 testnet, transparent address with `message`, test credits only).

## 3. Submitted Version

- **Repository:** https://github.com/Jakisheff/byzantine_generals
- **Frozen Commit:** the exact submitted commit hash is reported with the submission; no changes occur after the cutoff freeze.

## 4. Setup and Testing

Zero compilation, no network access, under 15 seconds, Python 3.8+ standard library only (the vendored Bonsai verifier runs on `hashlib` BLAKE2):

```bash
bash check.sh
```

Expected: a `PASS` summary with timings (ECDSA nonce recovery, 36 Bonsai KAT vectors + 3 live mutants rejected, byte-for-byte deterministic game replay). The judge path uses the Python verifier only; the Rust twin from `valargroup/bonsai` was used for cross-checking before Build Day.

To play the 90-second interactive session yourself:

```bash
python3 play.py
```

To play in the offline browser UI (same Python standard library, live calls to `ecdsa_nonce.py` and `bonsai/verify.py`; binds to `127.0.0.1` only, EN/RU):

```bash
python3 ui.py
```

A standalone single-file browser edition (open the file directly in a browser, no server): `catch_me_if_you_can_chimera_vector_edition.html`. Rounds 0-2 are computed in the page (SHA-256 via WebCrypto, secp256k1 in JS BigInt). Round 3 is a labelled re-enactment of the Bonsai results measured offline: a static page cannot run the verifier, so the live check is `bash check.sh` or `python3 ui.py`.

To verify byte-for-byte deterministic replay (runs the seed twice in-process and compares):

```bash
python3 play.py --seed 42 --auto --verify-replay
```

The Bonsai KAT and signature vectors are vendored under `bonsai/` (Apache-2.0, from `valargroup/bonsai`); everything runs offline.

**Measured Benchmarks:**
- **Bonsai dual verifier (`valargroup/bonsai`, ZIP 274, BLAKE2):** 36 reference vectors (11 valid accepted, 25 attacks rejected), 11/11 mutants rejected by both Rust and Python implementations prior to Build Day (3 live mutants re-verified in `check.sh`), `0.282 ms` per verification on the Rust reference (`~1.5 ms` in the vendored Python verifier), `7812`-byte signature, `40`-byte public key.
- **ECDSA repeated-nonce recovery (`secp256k1`, pure Python):** Private key recovered from two reused-nonce signatures and used to forge a valid order; `0.09 ms` first recovery, `0.115 ms` average over 1,000 runs; zero recovery when nonces differ. Live numbers for the judge's machine are printed by `check.sh`.
- **Round resolution:** Deterministic open-source calculation verified byte-for-byte on a fixed seed.

## 5. Existing Work and AI Disclosure

- **Bonsai reference implementation:** Built upon `valargroup/bonsai` (Apache-2.0). The dual Rust/Python verifier suite and ECDSA nonce-recovery benchmarks were prepared and measured before Build Day. Vendored Bonsai files retain their Apache-2.0 license; the rest of this repository is MIT.
- **Rule engine lineage:** The round-resolution design follows the author's earlier `alashi` project (deterministic, replayable rules); no `alashi` code is included in this repository.
- **AI assistance:** AI tools were used to accelerate CLI scaffolding, refactoring, and documentation drafting. The author understands and can walk through every line of submitted code and cryptography.

## 6. Privacy and Limitations

- **Division of responsibility:** Zcash shielded transfers hide amounts, participants, and encrypted memo payloads intended for the recipient; the application layer enforces game rules, reveal order, and deterministic outcome verification.
- **Key custody:** The arena never holds a player's spending key; only a watch-only viewing key (`UIVK`) pattern is shared for inspection.
- **Post-quantum boundary:** `ZIP 302` shielded memo confidentiality currently protects against a classical adversary only. Bonsai (`ZIP 274`) covers post-quantum receipt/certificate signatures, not shielded pool encryption, and remains a **Draft** specification without an independent security audit.
- **Blocked item — Live NU8 transaction:** Live shielded memo broadcast on the NU8 testnet is blocked by current npm wallet tooling, which targets NU7 only and returns `incorrect consensus branch id`. Compiling `zcash-devtool` (915 crates) is outside the submission window. No live NU8 TXID is claimed in this build.
- **No gambling:** Uses test credits only; no real funds or wagers are involved.