#!/usr/bin/env python3
"""T4: восстановление приватного ключа ECDSA из двух подписей с одинаковым nonce (ошибка Sony PS3, 2010).

Кривая secp256k1, чистый Python, без библиотек. Схема честная: ключ генерируется случайно,
подписи настоящие, восстановление идёт только по двум публичным парам (r, s) и хешам сообщений.
Результат: совпадение ключа и время восстановления. Ничего чужого не взламывается.
"""
import hashlib
import secrets
import time

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def mul(k, point):
    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def sign(d, h, k):
    r = mul(k, G)[0] % N
    s = pow(k, -1, N) * (h + r * d) % N
    return r, s


def verify(q, h, r, s):
    w = pow(s, -1, N)
    point = add(mul(h * w % N, G), mul(r * w % N, q))
    return point is not None and point[0] % N == r


def recover_key_from_repeated_nonce(h1, sig1, h2, sig2):
    r1, s1 = sig1
    r2, s2 = sig2
    if r1 != r2:
        raise ValueError("nonce differs: nothing to recover")
    k = (h1 - h2) * pow(s1 - s2, -1, N) % N
    return (s1 * k - h1) * pow(r1, -1, N) % N


def h(text):
    return int.from_bytes(hashlib.sha256(text.encode()).digest(), "big") % N


def main():
    d = secrets.randbelow(N - 1) + 1
    q = mul(d, G)
    k_bad = secrets.randbelow(N - 1) + 1
    h1, h2 = h("attack at dawn"), h("retreat to the hills")
    sig1, sig2 = sign(d, h1, k_bad), sign(d, h2, k_bad)
    assert verify(q, h1, *sig1) and verify(q, h2, *sig2)
    t0 = time.perf_counter()
    d2 = recover_key_from_repeated_nonce(h1, sig1, h2, sig2)
    t1 = time.perf_counter()
    n = 1000
    t2 = time.perf_counter()
    for _ in range(n):
        recover_key_from_repeated_nonce(h1, sig1, h2, sig2)
    t3 = time.perf_counter()
    k_good1, k_good2 = secrets.randbelow(N - 1) + 1, secrets.randbelow(N - 1) + 1
    sig3, sig4 = sign(d, h1, k_good1), sign(d, h2, k_good2)
    print("private key recovered:", d2 == d)
    print("recovered key forges a valid signature on a new order:", verify(q, h("surrender"), *sign(d2, h("surrender"), secrets.randbelow(N - 1) + 1)))
    print("first recovery ms: %.4f" % ((t1 - t0) * 1000))
    print("average recovery ms over %d runs: %.5f" % (n, (t3 - t2) * 1000 / n))
    try:
        recover_key_from_repeated_nonce(h1, sig3, h2, sig4)
        print("distinct nonces: key recovered (unexpected)")
    except ValueError as e:
        print("distinct nonces: no recovery,", e)
    forged_ok = verify(q, h("surrender"), *sign(d2, h("surrender"), secrets.randbelow(N - 1) + 1))
    assert d2 == d and forged_ok, "repeated-nonce recovery failed"


if __name__ == "__main__":
    main()
