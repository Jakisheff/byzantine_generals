#!/usr/bin/env bash
# Catch Me If You Can (Byzantine Generals: Q-Day) — one-command judge check.
# Zero compilation, no network, Python 3.8+ standard library only.
set -euo pipefail
cd "$(dirname "$0")"

echo "Catch Me If You Can · judge check · zero compilation, offline"
echo "== [1/3] ECDSA repeated-nonce recovery (secp256k1, pure Python) =="
python3 ecdsa_nonce.py
echo
echo "== [2/3] Bonsai (ZIP 274, ZPQ-B2SB-160): 36 labelled KAT cases + live mutants =="
python3 bonsai_host_check.py
echo
echo "== [3/3] Deterministic game replay, seed 42, verified byte-for-byte =="
python3 play.py --seed 42 --auto --verify-replay
echo
echo "PASS: ECDSA attack reproduced; Bonsai KAT reproduced; game replay deterministic."
echo "To play the interactive session: python3 play.py"
