#!/usr/bin/env python3
"""Check fixed-base products using an independent Ed448 scalar multiplier.

Usage: python3 tools/gen_openssl_vectors.py [--check] [--openssl PATH]
Requires an OpenSSL executable with Ed448 support to regenerate the fixture.
The Rust tests need only the checked-in vectors.
"""

import argparse
import hashlib
import subprocess
from pathlib import Path

from decaf448_ref import D, L, P, fe_to_bytes, rfc_encode


def product(openssl, seed):
    # RFC 8410 DER wrappers for a 57-byte Ed448 seed and public key.
    private_prefix = bytes.fromhex("3047020100300506032b6571043b0439")
    public_prefix = bytes.fromhex("3043300506032b6571033a00")
    spki = subprocess.run(
        [openssl, "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=private_prefix + seed, stdout=subprocess.PIPE, check=True,
    ).stdout
    if len(spki) != len(public_prefix) + 57 or not spki.startswith(public_prefix):
        raise ValueError("unexpected Ed448 public key format")
    public = spki[len(public_prefix):]

    # RFC 8032 §§5.2.3, 5.2.5. Recover the affine point from OpenSSL's
    # signed y-coordinate, then apply RFC 9496 §5.3.2 for its wire encoding.
    y = int.from_bytes(public[:56], "little")
    assert y < P and public[56] in (0, 128)
    yy = y * y % P
    xx = (1 - yy) * pow(1 - D * yy, -1, P) % P
    x = pow(xx, (P + 1) // 4, P)
    assert x * x % P == xx
    if (x & 1) != public[56] >> 7:
        x = P - x

    # OpenSSL computed [s]B. The decaf448 generator is [2]B (RFC 9496 §5).
    h = bytearray(hashlib.shake_256(seed).digest(56))
    h[0] &= 252
    h[55] |= 128
    k = (int.from_bytes(h, "little") // 2) % L
    return fe_to_bytes(k).hex() + " " + rfc_encode((x, y, 1, x * y % P)).hex()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    fixture = Path(__file__).resolve().parents[1] / "tests/vectors/openssl_ed448_products.txt"
    header = "# Canonical scalar and decaf448 encoding of its generator multiple.\n"
    lines = [product(args.openssl, bytes([i]) * 57) for i in range(16)]
    contents = header + "\n".join(lines) + "\n"
    if args.check:
        if fixture.read_text() != contents:
            raise SystemExit("OpenSSL Ed448 products differ from the fixture")
    else:
        fixture.write_text(contents)


if __name__ == "__main__":
    main()
