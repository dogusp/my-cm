#!/usr/bin/env python3
"""Write a WinPR SAM line (`user:domain:lmhash:nthash:::`) for FreeRDP's NTLM server.

The NT hash is MD4 over the UTF-16LE password (MS-NLMP 3.3.1, NTOWFv1). MD4 is written out
here (RFC 1320) because the distribution's OpenSSL no longer provides it. The password is read
from a file and never passed on a command line.

Usage: m0-ntlm-sam <user> <password-file>   (prints the line on stdout)
"""
import struct
import sys


def md4(data: bytes) -> bytes:
    def f(x, y, z): return (x & y) | (~x & z)
    def g(x, y, z): return (x & y) | (x & z) | (y & z)
    def h(x, y, z): return x ^ y ^ z
    def rotl(v, s): v &= 0xFFFFFFFF; return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF

    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        aa, bb, cc, dd = a, b, c, d
        r1 = [3, 7, 11, 19]
        for k in range(16):
            i = k
            if i % 4 == 0: a = rotl(a + f(b, c, d) + x[k], r1[0])
            elif i % 4 == 1: d = rotl(d + f(a, b, c) + x[k], r1[1])
            elif i % 4 == 2: c = rotl(c + f(d, a, b) + x[k], r1[2])
            else: b = rotl(b + f(c, d, a) + x[k], r1[3])
        r2 = [3, 5, 9, 13]
        for n, k in enumerate([0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]):
            t = x[k] + 0x5A827999
            if n % 4 == 0: a = rotl(a + g(b, c, d) + t, r2[0])
            elif n % 4 == 1: d = rotl(d + g(a, b, c) + t, r2[1])
            elif n % 4 == 2: c = rotl(c + g(d, a, b) + t, r2[2])
            else: b = rotl(b + g(c, d, a) + t, r2[3])
        r3 = [3, 9, 11, 15]
        for n, k in enumerate([0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]):
            t = x[k] + 0x6ED9EBA1
            if n % 4 == 0: a = rotl(a + h(b, c, d) + t, r3[0])
            elif n % 4 == 1: d = rotl(d + h(a, b, c) + t, r3[1])
            elif n % 4 == 2: c = rotl(c + h(d, a, b) + t, r3[2])
            else: b = rotl(b + h(c, d, a) + t, r3[3])
        a, b, c, d = [(v + w) & 0xFFFFFFFF for v, w in zip((a, b, c, d), (aa, bb, cc, dd))]
    return struct.pack("<4I", a, b, c, d)


def main() -> None:
    # RFC 1320 appendix A.5 test vectors guard the implementation.
    assert md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    assert md4(b"message digest").hex() == "d9130a8164549fe818874806e1c7014b"
    assert md4(b"1234567890" * 8).hex() == "e33b4ddc9c38f2199c3e7b164fcc0536"
    user, password_file = sys.argv[1], sys.argv[2]
    with open(password_file, encoding="utf-8") as fh:
        password = fh.read().strip()
    print(f"{user}:::{md4(password.encode('utf-16-le')).hex()}:::")


if __name__ == "__main__":
    main()
