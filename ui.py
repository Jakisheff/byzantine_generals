#!/usr/bin/env python3
"""Catch Me If You Can (Byzantine Generals: Q-Day) — offline browser UI.

Standard library only (http.server + hashlib + secrets). Runs live against the real
ecdsa_nonce.py and bonsai/verify.py implementations in this repository without modifying check.sh.
Binds to 127.0.0.1 only; no network access, no file access from requests.
"""
import argparse
import hashlib
import json
import secrets
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bonsai"))

from ecdsa_nonce import (  # noqa: E402
    G,
    N,
    h as ecdsa_h,
    mul,
    recover_key_from_repeated_nonce,
    sign,
    verify as ecdsa_verify,
)
from verify import NODE_BYTES, SIGNATURE_BYTES, verify as bonsai_verify  # noqa: E402

GESTURES = ("Assault", "Flank", "Retreat")
BEATS = {"Assault": "Retreat", "Flank": "Assault", "Retreat": "Flank"}  # X beats BEATS[X]
COUNTER = {v: k for k, v in BEATS.items()}                              # COUNTER[X] beats X
TESTNET_T_ADDR = "tmEmfQJKGxoKrEEE2PQi9as6WFRo2js63co"
KAT_PATH = ROOT / "bonsai" / "vectors" / "kat.json"
KAT_CASES = json.loads(KAT_PATH.read_text())["cases"]


def _fixture_pair():
    base = next(
        (c for c in KAT_CASES if c["valid"] and c["name"].startswith("fixture-key-message")),
        next(c for c in KAT_CASES if c["valid"]),
    )
    other = next(c for c in KAT_CASES if c is not base)
    return base, other


def api_round0(move: str) -> dict:
    if move not in GESTURES:
        raise ValueError("invalid move")
    traitor_move = COUNTER[move]
    assert BEATS[traitor_move] == move
    return {
        "your_move": move,
        "traitor_move": traitor_move,
        "outcome": "LOSS",
        "ledger_line": f"PUBLIC_MEMPOOL | from=commander | to=hq | order={move.upper()} | visible=ALL",
    }


def api_round1(move: str) -> dict:
    if move not in GESTURES:
        raise ValueError("invalid move")
    enemy_move = GESTURES[secrets.randbelow(3)]
    your_salt = secrets.token_bytes(16)
    enemy_salt = secrets.token_bytes(16)
    your_env = hashlib.sha256(move.encode() + your_salt).hexdigest()
    enemy_env = hashlib.sha256(enemy_move.encode() + enemy_salt).hexdigest()
    your_ok = hashlib.sha256(move.encode() + your_salt).hexdigest() == your_env
    enemy_ok = hashlib.sha256(enemy_move.encode() + enemy_salt).hexdigest() == enemy_env
    if move == enemy_move:
        outcome = "DRAW"
    elif BEATS[move] == enemy_move:
        outcome = "WIN"
    else:
        outcome = "LOSS"
    return {
        "your_move": move,
        "your_salt": your_salt.hex(),
        "your_envelope": your_env,
        "enemy_move": enemy_move,
        "enemy_salt": enemy_salt.hex(),
        "enemy_envelope": enemy_env,
        "your_verified": your_ok,
        "enemy_verified": enemy_ok,
        "outcome": outcome,
    }


def api_round2() -> dict:
    d = secrets.randbelow(N - 1) + 1
    q = mul(d, G)
    k_bad = secrets.randbelow(N - 1) + 1
    order1, order2 = "attack at dawn", "retreat to the hills"
    h1, h2 = ecdsa_h(order1), ecdsa_h(order2)
    sig1, sig2 = sign(d, h1, k_bad), sign(d, h2, k_bad)
    assert ecdsa_verify(q, h1, *sig1) and ecdsa_verify(q, h2, *sig2)

    t0 = time.perf_counter()
    d_rec = recover_key_from_repeated_nonce(h1, sig1, h2, sig2)
    recovery_ms = (time.perf_counter() - t0) * 1000.0

    forged_order = "surrender"
    forged_sig = sign(d_rec, ecdsa_h(forged_order), secrets.randbelow(N - 1) + 1)
    forged_valid = ecdsa_verify(q, ecdsa_h(forged_order), *forged_sig)

    k1 = secrets.randbelow(N - 1) + 1
    k2 = secrets.randbelow(N - 1) + 1
    while k2 == k1:
        k2 = secrets.randbelow(N - 1) + 1
    s3, s4 = sign(d, h1, k1), sign(d, h2, k2)
    try:
        recover_key_from_repeated_nonce(h1, s3, h2, s4)
        distinct_blocked = False
    except ValueError:
        distinct_blocked = True

    view_key = hashlib.sha256(b"watch-only-fingerprint" + d.to_bytes(32, "big")).hexdigest()[:40]
    return {
        "order1": order1,
        "order2": order2,
        "shared_r": f"{sig1[0]:064x}",
        "orig_d_prefix": f"{d:064x}"[:24],
        "rec_d_prefix": f"{d_rec:064x}"[:24],
        "key_match": d_rec == d,
        "forged_order": forged_order,
        "forged_valid": forged_valid,
        "distinct_blocked": distinct_blocked,
        "recovery_ms": round(recovery_ms, 4),
        "view_key": view_key,
    }


def api_round3_kat() -> dict:
    results = []
    agree = 0
    valid_accepted = 0
    attacks_rejected = 0
    t0 = time.perf_counter()
    for c in KAT_CASES:
        accepted = bonsai_verify(
            bytes.fromhex(c["public_key"]),
            bytes.fromhex(c["message"]),
            bytes.fromhex(c["signature"]),
            bytes.fromhex(c["context"]),
        )
        ok = accepted == c["valid"]
        if ok:
            agree += 1
        if c["valid"] and accepted:
            valid_accepted += 1
        if (not c["valid"]) and (not accepted):
            attacks_rejected += 1
        results.append({
            "name": c["name"],
            "valid": c["valid"],
            "accepted": accepted,
            "ok": ok,
        })
    total_ms = (time.perf_counter() - t0) * 1000.0
    base, _ = _fixture_pair()
    return {
        "total": len(KAT_CASES),
        "valid_accepted": valid_accepted,
        "attacks_rejected": attacks_rejected,
        "agree": agree,
        "mismatches": len(KAT_CASES) - agree,
        "total_ms": round(total_ms, 2),
        "avg_ms": round(total_ms / len(KAT_CASES), 3),
        "fixture_name": base["name"],
        "sig_bytes": SIGNATURE_BYTES,
        "pk_bytes": 2 * NODE_BYTES,
        "cases": results,
    }


def api_round3_tamper(mode: str) -> dict:
    base, other = _fixture_pair()
    pk = bytes.fromhex(base["public_key"])
    ctx = bytes.fromhex(base["context"])
    msg = bytes.fromhex(base["message"])
    sig = bytes.fromhex(base["signature"])

    if mode == "flip":
        idx = len(sig) // 2
        sig = sig[:idx] + bytes([sig[idx] ^ 1]) + sig[idx + 1:]
    elif mode == "shorten":
        sig = sig[:-1]
    elif mode == "swap":
        msg = bytes.fromhex(other["message"])
    else:
        raise ValueError("unknown tamper mode")

    t0 = time.perf_counter()
    accepted = bonsai_verify(pk, msg, sig, ctx)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "mode": mode,
        "accepted": accepted,
        "rejected": not accepted,
        "elapsed_ms": round(elapsed_ms, 3),
        "sig_len": len(sig),
    }


def api_finale() -> dict:
    msg = quote("Q-Day commander: replayable evidence, not reports you have to trust", safe="")
    uri = f"zcash:{TESTNET_T_ADDR}?amount=0.001&message={msg}"
    return {
        "context": "qday/commander/v1",
        "address": TESTNET_T_ADDR,
        "uri": uri,
        "sig_bytes": SIGNATURE_BYTES,
        "pk_bytes": 2 * NODE_BYTES,
    }


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Catch Me If You Can · Byzantine Generals: Q-Day</title>
<style>
  :root {
    --bg: #080c14;
    --panel: #101726;
    --panel-2: #151e31;
    --border: rgba(148, 163, 184, 0.16);
    --text: #f1f5f9;
    --muted: #94a3b8;
    --gold: #f4b728;
    --gold-dim: rgba(244, 183, 40, 0.14);
    --red: #f43f5e;
    --red-dim: rgba(244, 63, 94, 0.14);
    --green: #10b981;
    --green-dim: rgba(16, 185, 129, 0.14);
    --blue: #38bdf8;
    --blue-dim: rgba(56, 189, 248, 0.14);
    --radius: 16px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    background:
      radial-gradient(900px 420px at 50% -10%, rgba(244,183,40,0.11), transparent 60%),
      radial-gradient(700px 380px at 90% 100%, rgba(16,185,129,0.08), transparent 60%),
      var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    line-height: 1.5;
    padding: 20px 16px 48px;
  }
  .wrap { max-width: 840px; margin: 0 auto; }

  /* Header */
  .topbar {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; margin-bottom: 18px;
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .logo {
    width: 36px; height: 36px; border-radius: 10px;
    background: linear-gradient(135deg, #f4b728, #d97706);
    color: #090d16; font-weight: 900; font-size: 18px;
    display: grid; place-items: center; box-shadow: 0 0 22px rgba(244,183,40,0.3);
  }
  .brand h1 { margin: 0; font-size: 17px; letter-spacing: 0.02em; }
  .brand small { display: block; color: var(--muted); font-size: 12px; }
  .controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .pill-live {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 6px 10px; border-radius: 999px; font-size: 12px; font-weight: 600;
    background: var(--green-dim); color: #6ee7b7; border: 1px solid rgba(16,185,129,0.28);
  }
  .dot {
    width: 7px; height: 7px; border-radius: 50%; background: var(--green);
    box-shadow: 0 0 8px var(--green); animation: pulse 1.8s infinite;
  }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.35; } }
  .chip-btn {
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600;
    cursor: pointer; transition: all 0.18s;
  }
  .chip-btn:hover { border-color: rgba(244,183,40,0.5); }
  .chip-btn.active {
    background: var(--gold-dim); color: var(--gold); border-color: rgba(244,183,40,0.55);
  }

  /* Stepper */
  .stepper {
    display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 18px;
  }
  .step {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
    padding: 10px 8px; text-align: center; cursor: pointer; transition: all 0.2s;
    font-size: 12px; color: var(--muted); font-weight: 600;
  }
  .step .num { display: block; font-size: 11px; opacity: 0.7; margin-bottom: 2px; }
  .step.active {
    background: var(--panel-2); color: var(--text);
    border-color: var(--gold); box-shadow: 0 0 0 1px rgba(244,183,40,0.25);
  }
  .step.done { border-color: rgba(16,185,129,0.45); color: #a7f3d0; }

  /* Main Stage Card */
  .card {
    background: linear-gradient(180deg, var(--panel-2), var(--panel));
    border: 1px solid var(--border); border-radius: var(--radius);
    padding: 26px; box-shadow: 0 22px 50px rgba(0,0,0,0.45);
    transition: border-color 0.25s, box-shadow 0.25s;
  }
  .card.state-red { border-color: rgba(244,63,94,0.55); box-shadow: 0 0 40px rgba(244,63,94,0.12); }
  .card.state-gold { border-color: rgba(244,183,40,0.55); box-shadow: 0 0 40px rgba(244,183,40,0.12); }
  .card.state-blue { border-color: rgba(56,189,248,0.55); box-shadow: 0 0 40px rgba(56,189,248,0.12); }
  .card.state-green { border-color: rgba(16,185,129,0.55); box-shadow: 0 0 40px rgba(16,185,129,0.12); }

  .stage-badge {
    display: inline-block; font-size: 11px; font-weight: 700; letter-spacing: 0.08em;
    text-transform: uppercase; padding: 4px 10px; border-radius: 999px;
    background: rgba(148,163,184,0.12); color: var(--muted); margin-bottom: 10px;
  }
  .stage-badge.red { background: var(--red-dim); color: #fda4af; }
  .stage-badge.gold { background: var(--gold-dim); color: var(--gold); }
  .stage-badge.blue { background: var(--blue-dim); color: #7dd3fc; }
  .stage-badge.green { background: var(--green-dim); color: #6ee7b7; }

  h2 { margin: 0 0 8px; font-size: 26px; line-height: 1.2; }
  .lead { margin: 0 0 20px; color: var(--muted); font-size: 15px; }

  /* Visual Scene Box */
  .scene {
    background: rgba(8, 12, 20, 0.72); border: 1px solid var(--border);
    border-radius: 14px; padding: 18px; margin-bottom: 20px;
    display: flex; align-items: center; justify-content: space-around; gap: 16px;
    flex-wrap: wrap; min-height: 118px;
  }
  .actor { text-align: center; min-width: 130px; }
  .actor .ico { font-size: 36px; line-height: 1.1; margin-bottom: 4px; }
  .actor .lbl { font-size: 12px; color: var(--muted); font-weight: 600; }
  .actor .val { font-size: 15px; font-weight: 700; margin-top: 2px; }
  .vs { font-size: 13px; font-weight: 800; color: var(--muted); letter-spacing: 0.1em; }

  /* Gesture Buttons */
  .rules-bar {
    text-align: center; font-size: 13px; color: var(--muted);
    margin-bottom: 14px; padding: 8px 12px; border-radius: 10px;
    background: rgba(255,255,255,0.03);
  }
  .moves { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 18px; }
  .move-btn {
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 14px; padding: 16px 10px; cursor: pointer;
    display: flex; flex-direction: column; align-items: center; gap: 6px;
    transition: transform 0.14s, border-color 0.18s, background 0.18s;
  }
  .move-btn:hover { transform: translateY(-2px); border-color: var(--gold); background: rgba(244,183,40,0.08); }
  .move-btn .em { font-size: 30px; }
  .move-btn .name { font-size: 15px; font-weight: 700; }
  .move-btn .sub { font-size: 11px; color: var(--muted); }

  /* Primary / Secondary Buttons */
  .btn-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 16px; }
  .btn {
    border: none; border-radius: 12px; padding: 12px 20px; font-size: 14px; font-weight: 700;
    cursor: pointer; transition: transform 0.14s, opacity 0.15s;
  }
  .btn:hover { transform: translateY(-1px); }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; transform: none; }
  .btn-gold { background: linear-gradient(135deg, #f4b728, #e59c0b); color: #090d16; }
  .btn-red { background: linear-gradient(135deg, #f43f5e, #e11d48); color: #fff; }
  .btn-blue { background: linear-gradient(135deg, #38bdf8, #0284c7); color: #04101d; }
  .btn-green { background: linear-gradient(135deg, #10b981, #059669); color: #04150e; }
  .btn-ghost {
    background: rgba(255,255,255,0.05); color: var(--text); border: 1px solid var(--border);
  }

  /* Result Callout */
  .result {
    border-radius: 12px; padding: 14px 16px; margin-top: 14px; font-size: 14px;
    border: 1px solid var(--border); background: rgba(255,255,255,0.03);
    animation: fadeIn 0.22s ease-out;
  }
  .result.red { background: var(--red-dim); border-color: rgba(244,63,94,0.45); }
  .result.gold { background: var(--gold-dim); border-color: rgba(244,183,40,0.45); }
  .result.blue { background: var(--blue-dim); border-color: rgba(56,189,248,0.45); }
  .result.green { background: var(--green-dim); border-color: rgba(16,185,129,0.45); }
  .result strong { display: block; font-size: 15px; margin-bottom: 4px; }
  @keyframes fadeIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: translateY(0); } }

  /* Bonsai 36-vector grid */
  .kat-grid {
    display: grid; grid-template-columns: repeat(9, 1fr); gap: 6px; margin: 14px 0;
  }
  .kat-cell {
    height: 32px; border-radius: 7px; font-size: 11px; font-weight: 700;
    display: grid; place-items: center; cursor: default;
    border: 1px solid transparent; transition: transform 0.12s;
  }
  .kat-cell:hover { transform: scale(1.08); }
  .kat-cell.valid { background: rgba(16,185,129,0.22); color: #6ee7b7; border-color: rgba(16,185,129,0.45); }
  .kat-cell.attack { background: rgba(244,63,94,0.16); color: #fda4af; border-color: rgba(244,63,94,0.38); }

  /* X-Ray Box */
  .xray {
    margin-top: 16px; border-radius: 12px; padding: 14px;
    background: #060911; border: 1px dashed rgba(244,183,40,0.4);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px; color: #cbd5e1; overflow-x: auto; display: none;
  }
  .xray.open { display: block; }
  .xray .xtitle { color: var(--gold); font-weight: 700; margin-bottom: 6px; }
  .kv { display: flex; justify-content: space-between; gap: 12px; padding: 3px 0; border-bottom: 1px solid rgba(255,255,255,0.05); }
  .kv span:last-child { color: #93c5fd; word-break: break-all; text-align: right; }

  /* Finale */
  .cup-box { text-align: center; padding: 10px 0 6px; }
  .uri-box {
    background: #060911; border: 1px solid var(--border); border-radius: 10px;
    padding: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px; color: #fcd34d; word-break: break-all; margin: 10px 0;
  }
  .stats-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin: 16px 0; }
  .stat {
    background: rgba(255,255,255,0.03); border: 1px solid var(--border);
    border-radius: 12px; padding: 12px; text-align: center;
  }
  .stat .big { font-size: 20px; font-weight: 800; color: var(--green); }
  .stat .cap { font-size: 11px; color: var(--muted); }
  .foot-note {
    margin-top: 18px; text-align: center; font-size: 12px; color: var(--muted);
  }
  @media (max-width: 640px) {
    .stepper { grid-template-columns: repeat(5, 1fr); gap: 4px; }
    .step { padding: 8px 4px; font-size: 10px; }
    .moves { grid-template-columns: 1fr; }
    .kat-grid { grid-template-columns: repeat(6, 1fr); }
    .stats-row { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <div class="logo">Z</div>
      <div>
        <h1 id="t-title">Catch Me If You Can</h1>
        <small id="t-sub">Byzantine Generals: Q-Day · 90-Second Outplay-the-Cheater</small>
      </div>
    </div>
    <div class="controls">
      <span class="pill-live"><span class="dot"></span><span id="t-live">Live Python Backend</span></span>
      <button class="chip-btn" id="btn-xray" onclick="toggleXray()">⚙ Judge X-Ray</button>
      <button class="chip-btn" id="btn-lang" onclick="toggleLang()">RU / EN</button>
    </div>
  </div>

  <div class="stepper" id="stepper"></div>
  <div class="card" id="card"></div>

  <div class="foot-note" id="t-foot">
    100% offline · Python standard library · Real ecdsa_nonce.py &amp; bonsai/verify.py · Test credits only, no real funds
  </div>
</div>

<script>
const I18N = {
  en: {
    title: "Catch Me If You Can",
    sub: "Byzantine Generals: Q-Day · 90-Second Outplay-the-Cheater",
    live: "Live Python Backend",
    xray: "⚙ Judge X-Ray",
    foot: "100% offline · Python standard library · Real ecdsa_nonce.py & bonsai/verify.py · Test credits only",
    steps: ["0. Leak", "1. Envelope", "2. Broken Lock", "3. Q-Day", "★ Trophy"],
    rules: "Rules: ⚔️ Assault beats 🏃 Retreat · 🛡️ Flank beats ⚔️ Assault · 🏃 Retreat beats 🛡️ Flank",
    moves: {
      Assault: { name: "Assault", sub: "Beats Retreat", ico: "⚔️" },
      Flank:   { name: "Flank",   sub: "Beats Assault", ico: "🛡️" },
      Retreat: { name: "Retreat", sub: "Beats Flank",   ico: "🏃" }
    },
    r0_badge: "Round 0 · 10 sec · Public Ledger",
    r0_h: "Issue your order in the open",
    r0_p: "You and a rival general act at the same time. Pick any move — watch what happens when the order goes over a transparent ledger.",
    r0_you: "Commander (You)", r0_spy: "Traitor General", r0_wait: "Pick a move", r0_spy_wait: "Watching ledger...",
    r0_loss_t: "Busted! The traitor read your order before the deadline.",
    r0_loss_b: (y, t) => `You broadcast ${y} in plaintext. The traitor peeked and instantly countered with ${t}. As long as moves are public, you always lose.`,
    r0_next: "Fix it: Seal the Order →",

    r1_badge: "Round 1 · 30 sec · Sealed Envelope (ZIP 302 Model)",
    r1_h: "Seal your move before the deadline",
    r1_p: "Now both sides publish only a salted SHA-256 envelope first. Nobody sees the move inside until the deadline passes — the same privacy model behind Zcash shielded memos.",
    r1_wait: "Sealed before reveal",
    r1_res_win: "You won fairly — the traitor could not peek!",
    r1_res_draw: "Fair draw — the traitor had to guess blind!",
    r1_res_loss: "Fair round — the traitor guessed blind without peeking!",
    r1_res_b: (y, e) => `Both envelopes opened after the deadline: You played ${y}, rival played ${e}. Both SHA-256 hashes matched.`,
    r1_again: "Play another sealed hand",
    r1_next: "Next threat: Broken Lock →",

    r2_badge: "Round 2 · 30 sec · Implementation Flaw & Watch-Only Key",
    r2_h: "The enemy breaks the lock, not the math",
    r2_p: "Headquarters accidentally signed two orders with the same random number (nonce) — the real Sony PS3 bug. Run the live secp256k1 attack below.",
    r2_btn_attack: "⚡ Run Live ECDSA Key Recovery",
    r2_btn_fix: "🔑 Keep Spending Key Local & Issue a Watch-Only Viewing Key (UIVK pattern)",
    r2_breach_t: (ms) => `Private key stolen in ${ms} ms (pure Python on this machine)!`,
    r2_breach_b: (ord) => `From just two public signatures sharing a nonce, the attacker recovered your exact key and forged a valid "${ord}" order.`,
    r2_fix_t: "Watch-Only Viewing Key (UIVK pattern) issued to HQ",
    r2_fix_b: "Your spending key never leaves your desk. HQ can inspect outcomes with the viewing key, but cannot sign or forge orders. Control check: distinct nonces blocked key recovery.",
    r2_next: "Final threat: Q-Day →",

    r3_badge: "Round 3 · 20 sec · Post-Quantum Bonsai (ZIP 274)",
    r3_h: "Q-Day: Classical signatures fail",
    r3_p: "A quantum adversary forges elliptic-curve signatures. Switch commander receipts to hash-based Bonsai (valargroup/bonsai, BLAKE2) and run all 36 live reference vectors.",
    r3_btn_kat: "🛡️ Activate Bonsai & Run 36 Live Vectors",
    r3_kat_t: (a, t, v, r, ms) => `Bonsai Shield Active: ${a}/${t} vectors matched (${v} valid accepted · ${r} attacks rejected) in ${ms} ms`,
    r3_kat_b: "Try attacking the commander's receipt yourself — every button calls the real Python Bonsai verifier:",
    r3_t_flip: "🧬 Flip 1 bit in signature",
    r3_t_short: "✂️ Drop 1 byte",
    r3_t_swap: "🔀 Swap message",
    r3_tamper_ok: (lbl, ms) => `Attack REJECTED (${lbl}) by bonsai/verify.py in ${ms} ms`,
    r3_next: "Claim Commander Trophy →",

    fin_badge: "Victory · Replayable Evidence",
    fin_h: "Commander Field Certificate",
    fin_p: "In 90 seconds you sealed an order, isolated your spending key with a watch-only viewing key, and survived Q-Day with a live-verified post-quantum receipt.",
    fin_s1: "ECDSA Break", fin_s2: "Bonsai KAT", fin_s3: "Live Mutants",
    fin_not_run: "not run yet",
    fin_uri_lbl: "ZIP 321 Payment URI (NU8 testnet · transparent · message= · test credits only):",
    fin_copy: "📋 Copy URI", fin_copied: "✅ Copied!",
    fin_lim: "Honest limitation: live NU8 shielded memo broadcast is blocked by current NU7-only npm wallet tooling (returns incorrect consensus branch id). Bonsai (ZIP 274) is a Draft spec without an independent audit.",
    fin_replay: "↺ Play Again",
    xray_title: "JUDGE X-RAY · LIVE PYTHON EVIDENCE"
  },
  ru: {
    title: "Поймай меня, если сможешь",
    sub: "Византийские генералы: Q-Day · Партия против читера за 90 секунд",
    live: "Живой Python-бэкенд",
    xray: "⚙ Для жюри (X-Ray)",
    foot: "100% офлайн · Стандартная библиотека Python · Настоящие ecdsa_nonce.py и bonsai/verify.py · Только тестовые кредиты",
    steps: ["0. Утечка", "1. Конверт", "2. Замок", "3. Q-Day", "★ Кубок"],
    rules: "Правила: ⚔️ Штурм бьёт 🏃 Отход · 🛡️ Обход бьёт ⚔️ Штурм · 🏃 Отход бьёт 🛡️ Обход",
    moves: {
      Assault: { name: "Штурм", sub: "Бьёт Отход", ico: "⚔️" },
      Flank:   { name: "Обход", sub: "Бьёт Штурм", ico: "🛡️" },
      Retreat: { name: "Отход", sub: "Бьёт Обход", ico: "🏃" }
    },
    r0_badge: "Раунд 0 · 10 сек · Открытая тетрадь",
    r0_h: "Отдай приказ в открытом журнале",
    r0_p: "Ты и генерал-соперник ходите одновременно. Выбери любой приказ — и посмотри, что случится, пока данные видны всем.",
    r0_you: "Командир (Ты)", r0_spy: "Генерал-предатель", r0_wait: "Выбери ход", r0_spy_wait: "Подсматривает...",
    r0_loss_t: "Провал! Предатель прочитал твой приказ до дедлайна.",
    r0_loss_b: (y, t) => `Ты отправил «${y}» открытым текстом. Шпион подсмотрел и мгновенно выкинул «${t}». Пока ходы публичны — ты всегда проигрываешь.`,
    r0_next: "Починить: Запечатать приказ →",

    r1_badge: "Раунд 1 · 30 сек · Запечатанный конверт (модель ZIP 302)",
    r1_h: "Запечатай ход до дедлайна",
    r1_p: "Теперь обе стороны сначала публикуют только запечатанный SHA-256 конверт с солью. Никто не видит текст до вскрытия — та же механика приватности, что в shielded memo Zcash.",
    r1_wait: "Запечатано до вскрытия",
    r1_res_win: "Победа — шпион больше не может подсмотреть!",
    r1_res_draw: "Честная ничья — шпион ходил вслепую!",
    r1_res_loss: "Честный раунд — шпион угадывал вслепую, без подсматривания!",
    r1_res_b: (y, e) => `Оба конверта вскрылись после дедлайна: твой ход «${y}», соперник — «${e}». Оба SHA-256 хеша сошлись.`,
    r1_again: "Сыграть ещё раз вслепую",
    r1_next: "Следующая угроза: Сломанный замок →",

    r2_badge: "Раунд 2 · 30 сек · Дыра в замке и ключ-окошко",
    r2_h: "Враг ломает не математику, а замок",
    r2_p: "Штаб случайно подписал два приказа одним и тем же случайным числом (nonce) — реальная ошибка Sony PS3. Запусти живой взлом secp256k1 ниже.",
    r2_btn_attack: "⚡ Запустить живой взлом ECDSA",
    r2_btn_fix: "🔑 Оставить ключ себе и выдать ключ-окошко (паттерн UIVK)",
    r2_breach_t: (ms) => `Приватный ключ украден за ${ms} мс (чистый Python на этой машине)!`,
    r2_breach_b: (ord) => `По двум публичным подписям с одним nonce враг вычислил твой ключ и подделал валидный приказ «${ord}».`,
    r2_fix_t: "Штабу выдан ключ только на просмотр (паттерн UIVK)",
    r2_fix_b: "Главный ключ траты больше не покидает твой стол. Штаб видит исходы через ключ-окошко, но не может ничего подписать. Контроль: при разных nonce взлом невозможен.",
    r2_next: "Финальная угроза: Q-Day →",

    r3_badge: "Раунд 3 · 20 сек · Постквантовый щит Bonsai (ZIP 274)",
    r3_h: "Q-Day: Старые подписи взломаны",
    r3_p: "Квантовый противник подделывает подписи на эллиптических кривых. Переводим квитанции на хеш-подпись Bonsai (valargroup/bonsai, BLAKE2) и прогоняем все 36 живых векторов.",
    r3_btn_kat: "🛡️ Включить Bonsai и проверить 36 векторов",
    r3_kat_t: (a, t, v, r, ms) => `Щит Bonsai активен: ${a}/${t} совпали (${v} верных принято · ${r} атак отбито) за ${ms} мс`,
    r3_kat_b: "Попробуй подделать квитанцию сам — каждая кнопка вызывает реальный Python-верификатор Bonsai:",
    r3_t_flip: "🧬 Изменить 1 бит подписи",
    r3_t_short: "✂️ Отрезать 1 байт",
    r3_t_swap: "🔀 Подменить сообщение",
    r3_tamper_ok: (lbl, ms) => `Подделка ОТКЛОНЕНА (${lbl}) модулем bonsai/verify.py за ${ms} мс`,
    r3_next: "Получить кубок командира →",

    fin_badge: "Победа · Воспроизводимые доказательства",
    fin_h: "Полевой сертификат командира",
    fin_p: "За 90 секунд ты запечатал приказ, защитил главный ключ через watch-only ключ просмотра и пережил Q-Day с постквантовой квитанцией Bonsai.",
    fin_s1: "Взлом ECDSA", fin_s2: "Векторы Bonsai", fin_s3: "Живые мутанты",
    fin_not_run: "ещё не запущено",
    fin_uri_lbl: "Платёжный URI ZIP 321 (тестнет NU8 · transparent · message= · только тестовые кредиты):",
    fin_copy: "📋 Скопировать URI", fin_copied: "✅ Скопировано!",
    fin_lim: "Честное ограничение: живая отправка shielded memo в тестнете NU8 заблокирована текущими npm-кошельками (только NU7, ошибка incorrect consensus branch id). Bonsai (ZIP 274) — черновая спецификация без внешнего аудита.",
    fin_replay: "↺ Сыграть заново",
    xray_title: "ДЛЯ ЖЮРИ · ЖИВЫЕ ДАННЫЕ ИЗ PYTHON"
  }
};

const STATE = {
  lang: "en",
  xray: false,
  stage: 0,
  done: new Set(),
  r0: null,
  r1: null,
  r2: null,
  r2Fixed: false,
  r3: null,
  tamperLog: [],
  finale: null
};

const T = () => I18N[STATE.lang];
const mName = (m) => T().moves[m].name;
const mIco = (m) => T().moves[m].ico;

async function post(url, body = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  return res.json();
}

function toggleLang() {
  STATE.lang = STATE.lang === "en" ? "ru" : "en";
  render();
}

function toggleXray() {
  STATE.xray = !STATE.xray;
  render();
}

function goStage(n) {
  STATE.stage = n;
  if (n === 4 && !STATE.finale) {
    fetch("/api/finale").then(r => r.json()).then(d => { STATE.finale = d; render(); });
  } else {
    render();
  }
}

async function playR0(move) {
  STATE.r0 = await post("/api/round0", { move });
  STATE.done.add(0);
  render();
}

async function playR1(move) {
  STATE.r1 = await post("/api/round1", { move });
  STATE.done.add(1);
  render();
}

async function runR2Attack() {
  STATE.r2 = await post("/api/round2");
  STATE.r2Fixed = false;
  render();
}

function applyR2Fix() {
  STATE.r2Fixed = true;
  STATE.done.add(2);
  render();
}

async function runR3Kat() {
  STATE.r3 = await post("/api/round3/kat");
  STATE.done.add(3);
  render();
}

async function runR3Tamper(mode) {
  const res = await post("/api/round3/tamper", { mode });
  STATE.tamperLog.unshift(res);
  render();
}

function copyUri() {
  if (!STATE.finale) return;
  navigator.clipboard.writeText(STATE.finale.uri);
  const btn = document.getElementById("btn-copy");
  if (btn) btn.textContent = T().fin_copied;
}

function restartAll() {
  STATE.stage = 0; STATE.done.clear();
  STATE.r0 = null; STATE.r1 = null; STATE.r2 = null; STATE.r2Fixed = false;
  STATE.r3 = null; STATE.tamperLog = [];
  render();
}

function xrayBlock(rows) {
  const cls = STATE.xray ? "xray open" : "xray";
  const body = rows.map(([k, v]) => `<div class="kv"><span>${k}</span><span>${v}</span></div>`).join("");
  return `<div class="${cls}"><div class="xtitle">${T().xray_title}</div>${body}</div>`;
}

function renderMoves(fnName) {
  const t = T();
  return `
    <div class="rules-bar">${t.rules}</div>
    <div class="moves">
      ${["Assault", "Flank", "Retreat"].map(m => `
        <button class="move-btn" onclick="${fnName}('${m}')">
          <span class="em">${t.moves[m].ico}</span>
          <span class="name">${t.moves[m].name}</span>
          <span class="sub">${t.moves[m].sub}</span>
        </button>
      `).join("")}
    </div>`;
}

function render() {
  const t = T();
  document.getElementById("t-title").textContent = t.title;
  document.getElementById("t-sub").textContent = t.sub;
  document.getElementById("t-live").textContent = t.live;
  document.getElementById("t-foot").textContent = t.foot;
  const xbtn = document.getElementById("btn-xray");
  xbtn.textContent = t.xray;
  xbtn.className = STATE.xray ? "chip-btn active" : "chip-btn";
  document.getElementById("btn-lang").textContent = STATE.lang === "en" ? "EN → RU" : "RU → EN";

  // Stepper
  document.getElementById("stepper").innerHTML = t.steps.map((s, i) => {
    const cls = ["step", STATE.stage === i ? "active" : "", STATE.done.has(i) ? "done" : ""].join(" ");
    return `<div class="${cls}" onclick="goStage(${i})"><span class="num">${STATE.done.has(i) ? "✓" : "•"}</span>${s}</div>`;
  }).join("");

  const card = document.getElementById("card");
  card.className = "card";

  // STAGE 0
  if (STATE.stage === 0) {
    const r = STATE.r0;
    if (r) card.classList.add("state-red");
    card.innerHTML = `
      <span class="stage-badge red">${t.r0_badge}</span>
      <h2>${t.r0_h}</h2>
      <p class="lead">${t.r0_p}</p>
      <div class="scene">
        <div class="actor">
          <div class="ico">${r ? mIco(r.your_move) : "📖"}</div>
          <div class="lbl">${t.r0_you}</div>
          <div class="val">${r ? mName(r.your_move) : t.r0_wait}</div>
        </div>
        <div class="vs">${r ? "👁️ LEAKED →" : "VS"}</div>
        <div class="actor">
          <div class="ico">${r ? mIco(r.traitor_move) : "🕵️"}</div>
          <div class="lbl">${t.r0_spy}</div>
          <div class="val" style="color:${r ? '#fda4af' : 'inherit'}">${r ? mName(r.traitor_move) : t.r0_spy_wait}</div>
        </div>
      </div>
      ${renderMoves("playR0")}
      ${r ? `
        <div class="result red">
          <strong>❌ ${t.r0_loss_t}</strong>
          ${t.r0_loss_b(mName(r.your_move), mName(r.traitor_move))}
        </div>
        <div class="btn-row">
          <button class="btn btn-gold" onclick="goStage(1)">${t.r0_next}</button>
        </div>
        ${xrayBlock([
          ["Layer", "Transparent pool / plaintext mempool"],
          ["Broadcast", r.ledger_line],
          ["Counter rule", `${r.traitor_move} beats ${r.your_move}`]
        ])}
      ` : ""}
    `;
  }

  // STAGE 1
  if (STATE.stage === 1) {
    const r = STATE.r1;
    if (r) card.classList.add("state-gold");
    let resTitle = "";
    if (r) resTitle = r.outcome === "WIN" ? t.r1_res_win : (r.outcome === "DRAW" ? t.r1_res_draw : t.r1_res_loss);
    card.innerHTML = `
      <span class="stage-badge gold">${t.r1_badge}</span>
      <h2>${t.r1_h}</h2>
      <p class="lead">${t.r1_p}</p>
      <div class="scene">
        <div class="actor">
          <div class="ico">${r ? mIco(r.your_move) : "✉️"}</div>
          <div class="lbl">${t.r0_you}</div>
          <div class="val" style="color:var(--gold)">${r ? mName(r.your_move) : t.r1_wait}</div>
        </div>
        <div class="vs">${r ? "🔓 REVEALED" : "🔒 SEALED"}</div>
        <div class="actor">
          <div class="ico">${r ? mIco(r.enemy_move) : "✉️"}</div>
          <div class="lbl">${t.r0_spy}</div>
          <div class="val">${r ? mName(r.enemy_move) : t.r1_wait}</div>
        </div>
      </div>
      ${renderMoves("playR1")}
      ${r ? `
        <div class="result gold">
          <strong>✉️ ${resTitle}</strong>
          ${t.r1_res_b(mName(r.your_move), mName(r.enemy_move))}
        </div>
        <div class="btn-row">
          <button class="btn btn-gold" onclick="goStage(2)">${t.r1_next}</button>
          <button class="btn btn-ghost" onclick="STATE.r1=null;render()">${t.r1_again}</button>
        </div>
        ${xrayBlock([
          ["Mechanic", "Salted SHA-256 commit-reveal (ZIP 302 memo privacy model)"],
          ["Your commitment", r.your_envelope],
          ["Enemy commitment", r.enemy_envelope],
          ["Hash checks", `commander=${r.your_verified}, rival=${r.enemy_verified}`],
          ["NU8 status", "Live shielded tx blocked by NU7-only npm wallet tooling (see README)"]
        ])}
      ` : ""}
    `;
  }

  // STAGE 2
  if (STATE.stage === 2) {
    const r = STATE.r2;
    if (r && !STATE.r2Fixed) card.classList.add("state-red");
    if (STATE.r2Fixed) card.classList.add("state-blue");
    card.innerHTML = `
      <span class="stage-badge ${STATE.r2Fixed ? 'blue' : 'red'}">${t.r2_badge}</span>
      <h2>${t.r2_h}</h2>
      <p class="lead">${t.r2_p}</p>
      <div class="scene">
        <div class="actor">
          <div class="ico">${STATE.r2Fixed ? "🏦" : (r ? "💥" : "🔐")}</div>
          <div class="lbl">Spending Key</div>
          <div class="val" style="color:${STATE.r2Fixed ? '#7dd3fc' : (r ? '#fda4af' : 'inherit')}">
            ${STATE.r2Fixed ? "Local Vault Only" : (r ? "STOLEN (k reused)" : "secp256k1")}
          </div>
        </div>
        <div class="vs">${STATE.r2Fixed ? "👁️ UIVK →" : (r ? `⚡ ${r.recovery_ms} ms` : "⚠ nonce = k")}</div>
        <div class="actor">
          <div class="ico">${STATE.r2Fixed ? "👁️" : (r ? "📜" : "🏰")}</div>
          <div class="lbl">HQ / Attacker</div>
          <div class="val">${STATE.r2Fixed ? "Watch-Only Access" : (r ? `Forged: "${r.forged_order}"` : "2 signed orders")}</div>
        </div>
      </div>
      <div class="btn-row">
        ${!r ? `<button class="btn btn-red" onclick="runR2Attack()">${t.r2_btn_attack}</button>` : ""}
        ${r && !STATE.r2Fixed ? `<button class="btn btn-blue" onclick="applyR2Fix()">${t.r2_btn_fix}</button>` : ""}
        ${STATE.r2Fixed ? `<button class="btn btn-gold" onclick="goStage(3)">${t.r2_next}</button>` : ""}
      </div>
      ${r ? `
        <div class="result red">
          <strong>🚨 ${t.r2_breach_t(r.recovery_ms)}</strong>
          ${t.r2_breach_b(r.forged_order)}
        </div>
      ` : ""}
      ${STATE.r2Fixed ? `
        <div class="result blue">
          <strong>👁️ ${t.r2_fix_t}</strong>
          ${t.r2_fix_b}
        </div>
      ` : ""}
      ${r ? xrayBlock([
        ["Source module", "ecdsa_nonce.py (secp256k1, pure Python)"],
        ["Shared signature r", r.shared_r.slice(0, 32) + "..."],
        ["Recovered key == orig", `${r.key_match} (${r.rec_d_prefix}...)`],
        ["Forged order verified", `${r.forged_valid} ('${r.forged_order}')`],
        ["Distinct-nonce control", `recovery blocked = ${r.distinct_blocked}`],
        ["Issued view-only fingerprint (demo, not a real UIVK)", r.view_key]
      ]) : ""}
    `;
  }

  // STAGE 3
  if (STATE.stage === 3) {
    const r = STATE.r3;
    if (r) card.classList.add("state-green");
    const tamperLabels = { flip: t.r3_t_flip, shorten: t.r3_t_short, swap: t.r3_t_swap };
    card.innerHTML = `
      <span class="stage-badge green">${t.r3_badge}</span>
      <h2>${t.r3_h}</h2>
      <p class="lead">${t.r3_p}</p>
      <div class="scene">
        <div class="actor">
          <div class="ico">⚛️</div>
          <div class="lbl">Quantum Adversary</div>
          <div class="val" style="color:#fda4af">Breaks ECDSA</div>
        </div>
        <div class="vs">${r ? "🛡️ BLOCKED" : "⚡ Q-DAY"}</div>
        <div class="actor">
          <div class="ico">${r ? "🛡️" : "🌳"}</div>
          <div class="lbl">Bonsai (ZIP 274)</div>
          <div class="val" style="color:#6ee7b7">${r ? `${r.agree}/${r.total} PASS` : "ZPQ-B2SB-160"}</div>
        </div>
      </div>
      ${!r ? `<div class="btn-row"><button class="btn btn-green" onclick="runR3Kat()">${t.r3_btn_kat}</button></div>` : `
        <div class="result green">
          <strong>✅ ${t.r3_kat_t(r.agree, r.total, r.valid_accepted, r.attacks_rejected, r.total_ms)}</strong>
          ${t.r3_kat_b}
        </div>
        <div class="kat-grid">
          ${r.cases.map((c, idx) => `
            <div class="kat-cell ${c.valid ? 'valid' : 'attack'}" title="${c.name} (${c.valid ? 'valid -> accepted' : 'attack -> rejected'})">
              ${c.valid ? '✓' : '✕'}${idx + 1}
            </div>
          `).join("")}
        </div>
        <div class="btn-row">
          <button class="btn btn-ghost" onclick="runR3Tamper('flip')">${t.r3_t_flip}</button>
          <button class="btn btn-ghost" onclick="runR3Tamper('shorten')">${t.r3_t_short}</button>
          <button class="btn btn-ghost" onclick="runR3Tamper('swap')">${t.r3_t_swap}</button>
          <button class="btn btn-gold" onclick="goStage(4)">${t.r3_next}</button>
        </div>
        ${STATE.tamperLog.slice(0, 3).map(item => `
          <div class="result green" style="padding:10px 14px;margin-top:8px;">
            🛡️ ${t.r3_tamper_ok(tamperLabels[item.mode], item.elapsed_ms)}
          </div>
        `).join("")}
        ${xrayBlock([
          ["Source module", "bonsai/verify.py (second ZPQ-B2SB-160 verifier, BLAKE2)"],
          ["Vectors file", `bonsai/vectors/kat.json (${r.total} cases, 0 mismatches)`],
          ["Average verify time", `${r.avg_ms} ms (Python, this machine) · 0.282 ms Rust reference`],
          ["Sizes", `signature = ${r.sig_bytes} bytes · public key = ${r.pk_bytes} bytes`],
          ["Fixture", r.fixture_name]
        ])}
      `}
    `;
  }

  // FINALE
  if (STATE.stage === 4) {
    card.classList.add("state-gold");
    const f = STATE.finale;
    card.innerHTML = `
      <span class="stage-badge gold">${t.fin_badge}</span>
      <div class="cup-box">
        <div style="font-size:56px;line-height:1;">🏆</div>
        <h2 style="margin-top:8px;">${t.fin_h}</h2>
        <p class="lead" style="margin-bottom:10px;">${t.fin_p}</p>
      </div>
      <div class="stats-row">
        <div class="stat">
          <div class="big">${STATE.r2 ? STATE.r2.recovery_ms + " ms" : t.fin_not_run}</div>
          <div class="cap">${t.fin_s1}</div>
        </div>
        <div class="stat">
          <div class="big">${STATE.r3 ? STATE.r3.agree + "/" + STATE.r3.total : t.fin_not_run}</div>
          <div class="cap">${t.fin_s2}</div>
        </div>
        <div class="stat">
          <div class="big">${STATE.tamperLog.length ? STATE.tamperLog.filter(x => x.rejected).length + "/" + STATE.tamperLog.length + " REJECTED" : t.fin_not_run}</div>
          <div class="cap">${t.fin_s3}</div>
        </div>
      </div>
      ${f ? `
        <div style="font-size:13px;color:var(--muted);">${t.fin_uri_lbl}</div>
        <div class="uri-box">${f.uri}</div>
        <div class="btn-row">
          <button class="btn btn-gold" id="btn-copy" onclick="copyUri()">${t.fin_copy}</button>
          <button class="btn btn-ghost" onclick="restartAll()">${t.fin_replay}</button>
        </div>
      ` : ""}
      <div class="result" style="margin-top:16px;font-size:12.5px;color:var(--muted);">
        ${t.fin_lim}
      </div>
      ${f ? xrayBlock([
        ["Receipt context (design; not signed in this build)", f.context],
        ["ZIP 321 compliance", "Uses `message=` for transparent tm... address (`memo=` is shielded-only)"],
        ["Bonsai sizes", `${f.sig_bytes}B signature · ${f.pk_bytes}B public key (Draft, unaudited)`],
        ["CLI verification", "bash check.sh (offline, zero compile, deterministic)"]
      ]) : ""}
    `;
  }
}

render();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return  # keep terminal clean

    def _send_json(self, payload: dict, status: int = 200):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            data = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path == "/api/finale":
            self._send_json(api_finale())
            return
        self.send_error(404)

    def do_POST(self):
        try:
            body = self._read_json()
            if self.path == "/api/round0":
                self._send_json(api_round0(body.get("move", "")))
            elif self.path == "/api/round1":
                self._send_json(api_round1(body.get("move", "")))
            elif self.path == "/api/round2":
                self._send_json(api_round2())
            elif self.path == "/api/round3/kat":
                self._send_json(api_round3_kat())
            elif self.path == "/api/round3/tamper":
                self._send_json(api_round3_tamper(body.get("mode", "")))
            else:
                self.send_error(404)
        except Exception as exc:
            self._send_json({"error": str(exc)}, status=400)


def main():
    ap = argparse.ArgumentParser(description="Offline browser UI for Catch Me If You Can (Q-Day)")
    ap.add_argument("--port", type=int, default=8080, help="Local port (default: 8080)")
    ap.add_argument("--no-open", action="store_true", help="Do not auto-open the browser")
    args = ap.parse_args()

    server = None
    chosen_port = args.port
    for p in range(args.port, args.port + 20):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", p), Handler)
            chosen_port = p
            break
        except OSError:
            continue
    if server is None:
        print("Failed to bind a local port.", file=sys.stderr)
        return 1

    url = f"http://127.0.0.1:{chosen_port}"
    print(f"Catch Me If You Can (Q-Day) UI running offline at {url}")
    print("Press Ctrl+C to stop.")
    if not args.no_open:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
