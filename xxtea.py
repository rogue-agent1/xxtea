#!/usr/bin/env python3
"""xxtea - XXTEA block cipher implementation."""
import sys, struct

DELTA = 0x9E3779B9

def _mx(z, y, total, key, p, e):
    return ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((total ^ y) + (key[(p & 3) ^ e] ^ z))) & 0xFFFFFFFF

def encrypt(data, key):
    n = len(data)
    if n < 2:
        return data
    rounds = 6 + 52 // n
    total = 0
    z = data[-1]
    for _ in range(rounds):
        total = (total + DELTA) & 0xFFFFFFFF
        e = (total >> 2) & 3
        for p in range(n - 1):
            y = data[p + 1]
            data[p] = (data[p] + _mx(z, y, total, key, p, e)) & 0xFFFFFFFF
            z = data[p]
        y = data[0]
        data[-1] = (data[-1] + _mx(z, y, total, key, n - 1, e)) & 0xFFFFFFFF
        z = data[-1]
    return data

def decrypt(data, key):
    n = len(data)
    if n < 2:
        return data
    rounds = 6 + 52 // n
    total = (rounds * DELTA) & 0xFFFFFFFF
    y = data[0]
    for _ in range(rounds):
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = data[p - 1]
            data[p] = (data[p] - _mx(z, y, total, key, p, e)) & 0xFFFFFFFF
            y = data[p]
        z = data[-1]
        data[0] = (data[0] - _mx(z, y, total, key, 0, e)) & 0xFFFFFFFF
        y = data[0]
        total = (total - DELTA) & 0xFFFFFFFF
    return data

def test():
    key = [1, 2, 3, 4]
    plain = [0x12345678, 0x9ABCDEF0, 0x11111111, 0x22222222]
    original = plain[:]
    encrypted = encrypt(plain[:], key)
    assert encrypted != original
    decrypted = decrypt(encrypted[:], key)
    assert decrypted == original
    # single pair
    p2 = [0xDEADBEEF, 0xCAFEBABE]
    o2 = p2[:]
    e2 = encrypt(p2[:], key)
    d2 = decrypt(e2[:], key)
    assert d2 == o2
    print("OK: xxtea")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        test()
    else:
        print("Usage: xxtea.py test")
