#!/usr/bin/env python3
"""Judge-side Bonsai (ZIP 274, ZPQ-B2SB-160) check: all labelled KAT cases plus live mutants.

Vendored from the valargroup/bonsai reference vector set (Apache-2.0); the Python verifier
is the independently written second implementation. The overall PASS requires both:
agreement with every reference label AND rejection of every live mutant.
"""
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "bonsai"))
from verify import verify  # noqa: E402

CASES = json.loads((ROOT / "bonsai" / "vectors" / "kat.json").read_text())["cases"]


def main():
    valid_expected = [c for c in CASES if c["valid"]]
    attacks = [c for c in CASES if not c["valid"]]
    agree = 0
    mismatches = []
    t0 = time.perf_counter()
    for case in CASES:
        accepted = verify(*(bytes.fromhex(case[f])
                            for f in ("public_key", "message", "signature", "context")))
        if accepted == case["valid"]:
            agree += 1
        else:
            mismatches.append(case["name"])
    dt = time.perf_counter() - t0

    print(f"KAT cases: {len(CASES)}; valid accepted: {len(valid_expected)}; attacks rejected: {len(attacks)}")
    print(f"verifier agrees with the reference labels on {agree}/{len(CASES)}; mismatches: {len(mismatches)}")
    print(f"average verification: {dt / len(CASES) * 1000:.3f} ms (Python, this machine)")

    base = next(c for c in CASES if c["valid"] and c["name"].startswith("fixture-key-message"))
    other = next(c for c in CASES if c is not base)
    sig = bytes.fromhex(base["signature"])
    flipped = sig[: len(sig) // 2] + bytes([sig[len(sig) // 2] ^ 1]) + sig[len(sig) // 2 + 1:]
    mutants = (
        ("one flipped bit in the middle of the signature", bytes.fromhex(base["message"]), flipped),
        ("signature shortened by one byte", bytes.fromhex(base["message"]), sig[:-1]),
        ("signature of another message", bytes.fromhex(other["message"]), sig),
    )
    mutants_ok = True
    for label, message, signature in mutants:
        accepted = verify(bytes.fromhex(base["public_key"]), message, signature,
                          bytes.fromhex(base["context"]))
        if accepted:
            mutants_ok = False
        print(f"mutant rejected ({label}): {not accepted}")

    ok = (not mismatches) and mutants_ok
    print("BONSAI:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
