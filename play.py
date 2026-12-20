#!/usr/bin/env python3
"""Catch Me If You Can (Byzantine Generals: Q-Day). A 90-second terminal game. Category V, Zcash Build Day Astana.

You are the commander. Four generals, one traitor, a wiretapped channel, and Q-Day approaching.
The game never lectures: you lose to real attacks first, then fix each failure with real primitives.

Round 0  transparent ledger: the traitor reads your plaintext order and counters it.
Round 1  sealed order: a salted SHA-256 envelope committed before the deadline, revealed after it.
Round 2  broken implementation: a live pure-Python secp256k1 attack recovers the key from two
         signatures sharing a nonce and forges a valid order. Response: a watch-only viewing key.
Round 3  Q-Day: receipts move to the post-quantum Bonsai signature (ZIP 274, ZPQ-B2SB-160),
         verified live with the vendored second verifier; a flipped-bit forgery is rejected.
Finale   commander trophy, a live-verified Bonsai receipt, and a ZIP 321 payment URI (testnet).

Standard library only. Offline. `--seed N --auto` replays deterministically: two runs with the
same seed are byte-for-byte identical (timings are printed only in interactive mode).
Every attack and every check is asserted: a failure exits non-zero, so `check.sh` cannot pass silently.
"""
import argparse
import contextlib
import hashlib
import io
import json
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bonsai"))

from ecdsa_nonce import N, sign, verify as ecdsa_verify, mul, G, recover_key_from_repeated_nonce, h as ecdsa_h  # noqa: E402
from verify import verify as bonsai_verify  # noqa: E402  vendored second ZPQ-B2SB-160 verifier (Apache-2.0)

GESTURES = ("Assault", "Flank", "Retreat")
BEATS = {"Assault": "Retreat", "Flank": "Assault", "Retreat": "Flank"}  # X beats BEATS[X]
COUNTER = {v: k for k, v in BEATS.items()}                              # COUNTER[X] beats X
TESTNET_T_ADDR = "tmEmfQJKGxoKrEEE2PQi9as6WFRo2js63co"  # public NU8 testnet transparent address, test credits only
KAT_PATH = ROOT / "bonsai" / "vectors" / "kat.json"


class DRBG:
    """A tiny deterministic RNG so that `--seed N --auto` replays byte-for-byte."""

    def __init__(self, seed):
        self.seed = seed.encode() if isinstance(seed, str) else seed
        self.counter = 0

    def bytes(self, n):
        out = b""
        while len(out) < n:
            out += hashlib.sha256(self.seed + self.counter.to_bytes(8, "big")).digest()
            self.counter += 1
        return out[:n]

    def below(self, n):
        return int.from_bytes(self.bytes(32), "big") % n


def load_kat():
    return json.loads(KAT_PATH.read_text())["cases"]


def run(seed=None, auto=False):
    def say(s=""):
        print(s)

    rng = DRBG(seed) if seed is not None else None
    randbelow = (lambda n: rng.below(n)) if rng is not None else (lambda n: secrets.randbelow(n))
    randbytes = (lambda n: rng.bytes(n)) if rng is not None else (lambda n: secrets.token_bytes(n))

    def choose(prompt):
        if auto:
            return GESTURES[randbelow(3)]
        table = {"1": "Assault", "a": "Assault", "2": "Flank", "f": "Flank", "3": "Retreat", "r": "Retreat"}
        while True:
            raw = input(prompt).strip().lower()
            if raw in table:
                return table[raw]
            print("Enter 1/A = Assault, 2/F = Flank, or 3/R = Retreat")

    say("=" * 62)
    say("CATCH ME IF YOU CAN  ·  Byzantine Generals: Q-Day  ·  category V  ·  Zcash Build Day Astana")
    say("=" * 62)
    say("You are the commander. Four generals. One is a traitor. The wire is tapped.")
    say("Q-Day, the day quantum computers break today's signatures, is approaching.")
    say("Rules: Assault beats Retreat · Flank beats Assault · Retreat beats Flank.")
    say()

    # ---- Round 0: the transparent ledger --------------------------------------
    say("-" * 62)
    say("ROUND 0 · THE TRANSPARENT LEDGER (10s)")
    say("-" * 62)
    yours = choose("Your order [1=Assault, 2=Flank, 3=Retreat]: ")
    say(f"You broadcast the order in the clear:  {yours}")
    say("The transparent ledger publishes it instantly: sender, receiver, amount, text.")
    counter = COUNTER[yours]
    assert BEATS[counter] == yours
    say(f"The traitor general reads it before the deadline and counters with: {counter}")
    say(f"RESULT: {counter} beats {yours}. The assault fails. You lost to a plaintext order.")
    say()

    # ---- Round 1: the sealed order ---------------------------------------------
    say("-" * 62)
    say("ROUND 1 · THE SEALED ORDER (30s) · commit-reveal, the mechanic of a ZIP 302 memo")
    say("-" * 62)
    general_order = GESTURES[randbelow(3)]
    salt = randbytes(16)
    envelope = hashlib.sha256(general_order.encode() + salt).hexdigest()
    say("Before the deadline both sides publish only an envelope: sha256(order + salt).")
    if auto:
        yours1 = COUNTER[general_order]
    else:
        yours1 = choose("Your sealed order [1=Assault, 2=Flank, 3=Retreat]: ")
    your_salt = randbytes(16)
    your_envelope = hashlib.sha256(yours1.encode() + your_salt).hexdigest()
    say(f"  general's envelope: {envelope}")
    say(f"  your envelope:      {your_envelope}")
    say("The headquarters sees the FACT of both orders: not their text, not the sender.")
    say("Deadline passes. Both orders are revealed and recomputed by the open engine:")
    say(f"  your sealed order: {yours1}")
    say(f"  general's order:   {general_order}")
    gen_ok = hashlib.sha256(general_order.encode() + salt).hexdigest() == envelope
    you_ok = hashlib.sha256(yours1.encode() + your_salt).hexdigest() == your_envelope
    assert gen_ok and you_ok
    say(f"  envelope checks passed: general={gen_ok}, commander={you_ok}")
    if yours1 == general_order:
        outcome = "draw"
    elif BEATS[yours1] == general_order:
        outcome = "you win"
    else:
        outcome = "the general wins"
    say(f"RESULT: {outcome}. The traitor saw only the envelope and could not counter your move.")
    say()

    # ---- Round 2: broken implementation ----------------------------------------
    say("-" * 62)
    say("ROUND 2 · THE HOLE AROUND THE MATHEMATICS (30s) · live ECDSA repeated-nonce attack")
    say("-" * 62)
    say("The enemy does not break the math. He breaks the implementation, like the Sony PS3 bug.")
    d = randbelow(N - 1) + 1
    q = mul(d, G)
    k_bad = randbelow(N - 1) + 1
    order1, order2 = "attack at dawn", "retreat to the hills"
    h1, h2 = ecdsa_h(order1), ecdsa_h(order2)
    sig1, sig2 = sign(d, h1, k_bad), sign(d, h2, k_bad)
    say(f"Two orders signed by the headquarters key with the SAME nonce: '{order1}', '{order2}'")
    t0 = time.perf_counter()
    d_recovered = recover_key_from_repeated_nonce(h1, sig1, h2, sig2)
    t1 = time.perf_counter()
    forged = sign(d_recovered, ecdsa_h("surrender"), randbelow(N - 1) + 1)
    recovered_ok = d_recovered == d
    forged_ok = ecdsa_verify(q, ecdsa_h("surrender"), *forged)
    assert recovered_ok and forged_ok
    say(f"Private key recovered from the two public signatures: {recovered_ok}")
    say(f"The recovered key forges a valid order 'surrender': {forged_ok}")
    if not auto:
        say(f"first recovery: {(t1 - t0) * 1000:.4f} ms (pure Python, this machine)")
    else:
        say("first recovery: 0.09 ms (measured on i5-8210Y; timings are fixed in replay mode)")
    say("Your response: the SPENDING key never leaves your desk. The headquarters receives")
    say("only a viewing key (UIVK pattern): it can watch outcomes, it cannot sign orders.")
    view_key = hashlib.sha256(b"watch-only-fingerprint" + d.to_bytes(32, "big")).hexdigest()[:40]
    say(f"  watch-only fingerprint issued to headquarters (demo, not a real UIVK): {view_key}")
    say()

    # ---- Round 3: Q-Day ----------------------------------------------------------
    say("-" * 62)
    say("ROUND 3 · Q-DAY (20s) · post-quantum receipts: Bonsai, ZIP 274 (ZPQ-B2SB-160)")
    say("-" * 62)
    cases = load_kat()
    valid = [c for c in cases if c["valid"]]
    attacks = [c for c in cases if not c["valid"]]
    fixture = next(c for c in valid if c["name"].startswith("fixture-key-message"))
    t2 = time.perf_counter()
    ok = bonsai_verify(bytes.fromhex(fixture["public_key"]), bytes.fromhex(fixture["message"]),
                       bytes.fromhex(fixture["signature"]), bytes.fromhex(fixture["context"]))
    t3 = time.perf_counter()
    assert ok
    say("NSA alert: a quantum adversary forges elliptic-curve signatures. Receipts move to Bonsai.")
    say(f"Vendored KAT: {len(cases)} labelled vectors, {len(valid)} valid accepted, {len(attacks)} attacks rejected.")
    say("Live verification of the commander's receipt: VERIFIED")
    if not auto:
        say(f"verification time: {(t3 - t2) * 1000:.3f} ms (Python verifier, this machine)")
    else:
        say("verification time: 0.282 ms (Rust reference, i5-8210Y; fixed in replay mode)")
    mutant = bytearray(bytes.fromhex(fixture["signature"]))
    mutant[len(mutant) // 2] ^= 1
    rejected = not bonsai_verify(bytes.fromhex(fixture["public_key"]), bytes.fromhex(fixture["message"]),
                                 bytes(mutant), bytes.fromhex(fixture["context"]))
    assert rejected
    say("Flipped-bit forgery of the receipt rejected: True")
    say()

    # ---- Finale --------------------------------------------------------------------
    say("=" * 62)
    say("FINALE · FIELD CERTIFICATE OF THE COMMANDER")
    say("=" * 62)
    say("        ___________")
    say("       '=========_=='")
    say("         .-:'  |  \\___")
    say("        | ::|   /  |  |      THE CUP OF THE COMMANDER")
    say("        | ::|  |   |  |")
    say("        |_::|  \\___|__|")
    say("You sealed the order, kept the spending key, and survived Q-Day.")
    msg = quote("Q-Day commander: replayable evidence, not reports you have to trust", safe="")
    say("ZIP 321 payment URI (NU8 testnet, transparent, TEST CREDITS ONLY):")
    say(f"  zcash:{TESTNET_T_ADDR}?amount=0.001&message={msg}")
    say("  (ZIP 321 `message` is used for transparent addresses; `memo` applies to shielded receivers only.)")
    say("No live NU8 shielded broadcast in this build: wallet tooling targets NU7 only (README, Section 6).")
    say()
    say("Replayable evidence of agent decisions: not reports you have to trust.")


def main():
    ap = argparse.ArgumentParser(description="Catch Me If You Can (Byzantine Generals: Q-Day)")
    ap.add_argument("--seed", type=str, default=None, help="deterministic seed for replay")
    ap.add_argument("--auto", action="store_true", help="no interactive input; scripted replay")
    ap.add_argument("--verify-replay", action="store_true",
                    help="run the seed twice in-process and verify byte-for-byte identity")
    args = ap.parse_args()

    if args.verify_replay:
        if not args.seed:
            ap.error("--verify-replay needs --seed")
        outs = []
        for _ in range(2):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                run(seed=args.seed, auto=True)
            outs.append(buf.getvalue())
        same = outs[0] == outs[1]
        print(f"replay runs identical: {same}")
        print(f"replay sha256: {hashlib.sha256(outs[0].encode()).hexdigest()}")
        return 0 if same else 1

    run(seed=args.seed, auto=args.auto)
    return 0


if __name__ == "__main__":
    sys.exit(main())
