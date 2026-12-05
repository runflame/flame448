#!/usr/bin/env python3
"""Scalar constants, the inversion chain and scalar test vectors for decaf448.

The decaf448 scalars are the integers modulo the prime group order

    l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885

of RFC 9496, section 5.  Every number the Rust scalar code needs but nobody
should type by hand comes out of this script:

    gen_scalar_vectors.py              write tests/vectors/scalar_*.txt
    gen_scalar_vectors.py --check      fail if those files are stale
    gen_scalar_vectors.py --constants  print L, LFACTOR, R, RR for
                                       src/backend/serial/u64/constants.rs
    gen_scalar_vectors.py --chain      print the addition chain for l - 2
                                       used by Scalar56::montgomery_invert
    gen_scalar_vectors.py --rfc FILE   also check l against the RFC text

Only the Python standard library is used.  The pseudorandom operands are
SHAKE256 output under a fixed seed, so every run writes the same bytes.
"""

import argparse
import hashlib
import os
import sys

# ---------------------------------------------------------------------------
# The scalar field
# ---------------------------------------------------------------------------

# l = 2^446 - C, in the form RFC 9496 states it.
C = 13818066809895115352007386748515426880336692474882178609894547503885
L = 2**446 - C

LIMB_BITS = 56
LIMBS = 8
LIMB_MASK = 2**LIMB_BITS - 1

# The Montgomery radix of Scalar56: one bit per bit of its eight limbs.
MONTGOMERY_R = 2 ** (LIMB_BITS * LIMBS)

SCALAR_BYTES = 56
WIDE_BYTES = 112


def is_probable_prime(n):
    """Miller-Rabin with fixed bases; guards the transcription of C."""
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53]
    for p in small:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in small:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def self_check():
    assert L.bit_length() == 446
    assert C.bit_length() == 224
    assert is_probable_prime(L), "l is not prime: C was mistyped"
    # 2^448 = 4 l + 4 C and 4 C < l, which is why R below is so short.
    assert MONTGOMERY_R % L == 4 * C


def check_against_rfc(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    start = text.index("5.  decaf448\n\n")
    section = text[start : text.index("5.1.  Implementation Constants", start)]
    flat = " ".join(section.split())
    assert ("l = 2^446 - %d " % C) in flat, "l differs from RFC 9496 section 5"
    print("l matches %s" % path)


# ---------------------------------------------------------------------------
# Constants for src/backend/serial/u64/constants.rs
# ---------------------------------------------------------------------------


def limbs(x):
    assert 0 <= x < MONTGOMERY_R
    return [(x >> (LIMB_BITS * i)) & LIMB_MASK for i in range(LIMBS)]


def scalar_constants():
    """The Montgomery constants of Scalar56, each checked against its definition."""
    lfactor = (-pow(L, -1, 2**LIMB_BITS)) % 2**LIMB_BITS
    r = MONTGOMERY_R % L
    rr = MONTGOMERY_R**2 % L
    assert (lfactor * limbs(L)[0] + 1) % 2**LIMB_BITS == 0
    assert (lfactor * L + 1) % 2**LIMB_BITS == 0
    assert (r - 2**448) % L == 0 and 0 <= r < L
    assert (rr - 2**896) % L == 0 and 0 <= rr < L
    return lfactor, r, rr


def rust_scalar56(name, doc, value):
    out = ["/// %s" % line if line else "///" for line in doc]
    out.append("pub(crate) const %s: Scalar56 = Scalar56([" % name)
    for limb in limbs(value):
        digits = "%014x" % limb
        out.append("    0x00%s_%s_%s_%s," % (digits[0:2], digits[2:6], digits[6:10], digits[10:14]))
    out.append("]);")
    return "\n".join(out)


def print_constants():
    lfactor, r, rr = scalar_constants()
    print(rust_scalar56("L", ["The order of the decaf448 group, \u2113 = 2^446 \u2212", "%d." % C], L))
    print()
    digits = "%014x" % lfactor
    print("/// The Montgomery factor \u2212\u2113\u207b\u00b9 mod 2^56 for one limb: `LFACTOR * L[0]` is \u22121 modulo 2^56.")
    print(
        "pub(crate) const LFACTOR: u64 = 0x00%s_%s_%s_%s;"
        % (digits[0:2], digits[2:6], digits[6:10], digits[10:14])
    )
    print()
    print(
        rust_scalar56(
            "R",
            ["R mod \u2113, where R = 2^448 is the Montgomery radix: the number 1 in Montgomery form."],
            r,
        )
    )
    print()
    print(
        rust_scalar56(
            "RR",
            [
                "R\u00b2 mod \u2113, where R = 2^448.  A Montgomery product with it multiplies by R, which",
                "converts a number to Montgomery form.",
            ],
            rr,
        )
    )
    print()
    print("// For documentation examples: little-endian bytes of l and of l + 2.")
    for label, value in (("l", L), ("l + 2", L + 2)):
        raw = value.to_bytes(SCALAR_BYTES, "little")
        print("// %s:" % label)
        for i in range(0, SCALAR_BYTES, 8):
            print("//     " + " ".join("0x%02x," % b for b in raw[i : i + 8]))


# ---------------------------------------------------------------------------
# Addition chain for l - 2
# ---------------------------------------------------------------------------

# Width of the sliding window used below the leading run of ones.
CHAIN_WINDOW = 4


def binary_name(value):
    return "_" + bin(value)[2:]


def inversion_chain():
    """Builds the chain and replays it on exponents.

    l - 2 is a run of ones (bits 445..224) followed by 224 irregular bits.
    The run is the exponent 2^run - 1, built by doubling the run length; the
    tail is consumed by a sliding window over odd multiples 1, 3, ..., 15.

    Returns (run_steps, tail_steps, squarings, multiplications), where a run
    step is (name, source, squarings, multiplier) and a tail step is
    (zeros, width, value).
    """
    exponent = L - 2
    bits = bin(exponent)[2:]
    run = len(bits) - len(bits.lstrip("1"))
    tail = bits[run:]

    squarings = 1  # _10
    multiplications = 2 ** (CHAIN_WINDOW - 1) - 1  # _11 ... _1111

    # x<k> stands for the exponent 2^k - 1; x3 is the table entry _111.
    known = {"_1": 1, "_111": 7, "x3": 7}
    run_steps = []
    k = 3
    run_bits = bin(run)[2:]
    assert run_bits.startswith("11"), "the run must be long enough to start from x3"
    for bit in run_bits[2:]:
        source = "x%d" % k
        run_steps.append(("x%d" % (2 * k), source, k, source))
        known["x%d" % (2 * k)] = known[source] * 2**k + known[source]
        squarings += k
        multiplications += 1
        k *= 2
        if bit == "1":
            source = "x%d" % k
            run_steps.append(("x%d" % (k + 1), source, 1, "_1"))
            known["x%d" % (k + 1)] = known[source] * 2 + 1
            squarings += 1
            multiplications += 1
            k += 1
    assert k == run and known["x%d" % run] == 2**run - 1

    tail_steps = []
    reached = known["x%d" % run]
    zeros = 0
    i = 0
    while i < len(tail):
        if tail[i] == "0":
            zeros += 1
            i += 1
            continue
        j = min(i + CHAIN_WINDOW, len(tail))
        while tail[j - 1] == "0":
            j -= 1
        value = int(tail[i:j], 2)
        tail_steps.append((zeros, j - i, value))
        reached = reached * 2 ** (zeros + j - i) + value
        squarings += zeros + j - i
        multiplications += 1
        zeros = 0
        i = j
    assert zeros == 0, "l - 2 is odd, so the tail ends in a window"
    assert reached == exponent, "the chain does not reach l - 2"
    return run, run_steps, tail_steps, squarings, multiplications


def print_chain():
    run, run_steps, tail_steps, squarings, multiplications = inversion_chain()
    width = max(len(name) for name, _, _, _ in run_steps)
    print("// %d squarings and %d multiplications in all." % (squarings, multiplications))
    print()
    print("// The leading run: x<k> is the power 2^k - 1, up to k = %d." % run)
    print("let %-*s = _111;" % (width, "x3"))
    for name, source, count, multiplier in run_steps:
        print("let %-*s = square_multiply(&%s, %d, &%s);" % (width, name, source, count, multiplier))
    print()
    tail_bits = sum(zeros + bits for zeros, bits, _ in tail_steps)
    print("// The low %d bits: each step shifts in (zeros + window width) bits and" % tail_bits)
    print("// multiplies by the odd power that the window spells.")
    print("let mut y = x%d;" % run)
    for zeros, bits, value in tail_steps:
        count = "%d + %d" % (zeros, bits) if zeros else "    %d" % bits
        print("y = square_multiply(&y, %s, &%s);" % (count, binary_name(value)))
    used = sorted({value for _, _, value in tail_steps})
    print()
    print("// Table entries used by the windows: " + ", ".join(binary_name(v) for v in used))


# ---------------------------------------------------------------------------
# Test vectors
# ---------------------------------------------------------------------------

SEED = b"decaf448 scalar test vectors v1"


class Drbg:
    """Deterministic bytes: SHAKE256(seed / label / counter)."""

    def __init__(self, label):
        self.prefix = SEED + b"/" + label.encode() + b"/"
        self.counter = 0

    def bytes(self, n):
        block = hashlib.shake_256(self.prefix + str(self.counter).encode()).digest(n)
        self.counter += 1
        return block

    def bits(self, k):
        return int.from_bytes(self.bytes((k + 7) // 8), "little") % 2**k

    def below(self, bound):
        # 64 surplus bits make the bias negligible.
        return self.bits(bound.bit_length() + 64) % bound


def le(x, n=SCALAR_BYTES):
    return x.to_bytes(n, "little").hex()


# Integers below 2^448 that stress the reduction: the neighbourhood of 0, of l
# and of its multiples, and the limb and encoding boundaries.
EDGES = [
    0,
    1,
    2,
    L - 2,
    L - 1,
    L,
    L + 1,
    2**446 - 1,
    2**446,
    2**448 - 1,  # every limb of Scalar56 all ones
    (L - 1) // 2,
    (L + 1) // 2,
    2 * L - 1,
    2 * L,
    4 * L - 1,
    4 * L,
    4 * L + 1,
    C,
    4 * C,  # 2^448 mod l
    2**56 - 1,
    2**56,
    2**224 - 1,
    2**224,
    2**445,
    2**447,
]

# The operands paired with each other in the two-operand files.
PAIR_EDGES = [0, 1, L - 1, L, L + 1, 2**446 - 1, 2**448 - 1, (L + 1) // 2, 2**224, 4 * C]

CASES_PER_FILE = 200


def random_operand(drbg, i):
    """A 448-bit operand; the kind cycles so that each file mixes them."""
    kind = i % 4
    if kind == 0:
        return drbg.bits(448)
    if kind == 1:
        return drbg.below(L)
    sparse = 0
    for _ in range(1 + drbg.bits(2)):
        sparse |= 1 << drbg.below(448)
    if kind == 2:
        return sparse
    return (2**448 - 1) ^ sparse


def unary_operands(label):
    drbg = Drbg(label)
    operands = list(EDGES)
    i = 0
    while len(operands) < CASES_PER_FILE:
        operands.append(random_operand(drbg, i))
        i += 1
    return operands


def binary_operands(label):
    drbg = Drbg(label)
    pairs = [(a, b) for a in PAIR_EDGES for b in PAIR_EDGES]
    i = 0
    while len(pairs) < CASES_PER_FILE:
        pairs.append((random_operand(drbg, i), random_operand(drbg, i // 4)))
        i += 1
    return pairs


def header(title, fields, notes):
    lines = ["# decaf448 scalars: %s" % title]
    lines.append("# Generated by tools/gen_scalar_vectors.py; do not edit by hand.")
    lines.append("# Fields: %s" % " ".join(fields))
    lines.extend("#   %s" % note for note in notes)
    lines.append("")
    return lines


OPERAND_NOTE = "56-byte little-endian integer below 2^448, reduced mod l on input"


def gen_reduce():
    lines = header(
        "reduction of a 448-bit integer, Scalar::from_bytes_mod_order.",
        ["input", "reduced"],
        ["input    56-byte little-endian integer below 2^448", "reduced  canonical encoding of input mod l"],
    )
    for x in unary_operands("reduce"):
        lines.append("%s %s" % (le(x), le(x % L)))
    return lines


def gen_reduce_wide():
    lines = header(
        "reduction of an 896-bit integer, Scalar::from_bytes_mod_order_wide.",
        ["input", "reduced"],
        ["input    112-byte little-endian integer below 2^896", "reduced  canonical encoding of input mod l"],
    )
    drbg = Drbg("reduce_wide")
    top = 2**448
    inputs = list(EDGES)
    inputs += [
        top,
        top + 1,
        2**896 - 1,
        2**896 - 2**448,  # high half all ones, low half zero
        L * top,
        (L - 1) * top + (L - 1),
        (L + 1) * top + (L + 1),
        (top - 1) * top + (L - 1),
        L * L - 1,
        L * L,
        L * L + 1,
        (2**896 // L) * L - 1,  # the largest input congruent to l - 1
        (2**896 // L) * L,
        2**895,
        2**504,
    ]
    for _ in range(15):
        k = drbg.bits(448)
        inputs += [k * L, k * L + L - 1]
    for _ in range(10):
        inputs.append(drbg.bits(448) * top)
    while len(inputs) < CASES_PER_FILE:
        inputs.append(drbg.bits(896))
    for x in inputs:
        lines.append("%s %s" % (le(x, WIDE_BYTES), le(x % L)))
    return lines


def gen_binary(name, title, result, op):
    lines = header(
        title,
        ["a", "b", result],
        ["a, b  %s" % OPERAND_NOTE, "%s  canonical encoding of the result" % result],
    )
    for a, b in binary_operands(name):
        lines.append("%s %s %s" % (le(a), le(b), le(op(a, b) % L)))
    return lines


def gen_neg():
    lines = header(
        "negation, -a mod l.",
        ["a", "negation"],
        ["a         %s" % OPERAND_NOTE, "negation  canonical encoding of -a mod l"],
    )
    for a in unary_operands("neg"):
        lines.append("%s %s" % (le(a), le(-a % L)))
    return lines


def gen_invert():
    lines = header(
        "inversion, a^(l - 2) mod l.",
        ["a", "inverse"],
        [
            "a        %s" % OPERAND_NOTE,
            "inverse  canonical encoding of a^(l - 2) mod l: 1/a, or 0 when a = 0 mod l",
        ],
    )
    for a in unary_operands("invert"):
        inverse = pow(a, L - 2, L)
        assert a * inverse % L == (0 if a % L == 0 else 1)
        lines.append("%s %s" % (le(a), le(inverse)))
    return lines


def gen_canonical():
    lines = header(
        "canonical decoding, Scalar::from_canonical_bytes.",
        ["verdict", "bytes"],
        [
            "verdict  ok if bytes must be accepted, bad if they must be rejected",
            "bytes    56-byte little-endian integer; canonical means below l",
        ],
    )
    drbg = Drbg("canonical")
    values = list(EDGES)
    values += [L + 2, L - 1 + 2**446, L - 1 + 2**447, 1 + 2**447, 2**448 - 2**440, 2**440]
    i = 0
    while len(values) < CASES_PER_FILE:
        kind = i % 5
        if kind == 0:
            values.append(drbg.below(L))
        elif kind == 1:
            values.append(L + drbg.below(2**448 - L))
        elif kind == 2:
            # canonical apart from one of the two bits above l's top bit
            values.append(drbg.below(L) | (1 << (446 + drbg.bits(1))))
        elif kind == 3:
            values.append(L + drbg.bits(1 + drbg.below(224)))
        else:
            values.append(L - 1 - drbg.bits(1 + drbg.below(224)))
        i += 1
    for x in values:
        assert 0 <= x < 2**448
        lines.append("%s %s" % ("ok" if x < L else "bad", le(x)))
    return lines


def gen_hash():
    lines = header(
        "hashing, Scalar::hash_from_bytes::<Shake256> and Scalar::from_hash.",
        ["message", "scalar"],
        [
            "message  the bytes that are hashed, never empty",
            "scalar   canonical encoding of the first 112 bytes of SHAKE256(message),",
            "         read as a little-endian integer and reduced mod l",
        ],
    )
    drbg = Drbg("hash")
    messages = [b"\x00", b"decaf448", b"The quick brown fox jumps over the lazy dog"]
    # Lengths on both sides of the SHAKE256 rate of 136 bytes.
    for length in list(range(1, 20)) + [55, 56, 57, 112, 135, 136, 137, 200, 272, 273]:
        messages.append(drbg.bytes(length))
    for message in messages:
        wide = hashlib.shake_256(message).digest(WIDE_BYTES)
        lines.append("%s %s" % (message.hex(), le(int.from_bytes(wide, "little") % L)))
    return lines


def vector_files():
    return {
        "scalar_reduce.txt": gen_reduce(),
        "scalar_reduce_wide.txt": gen_reduce_wide(),
        "scalar_add.txt": gen_binary("add", "addition, a + b mod l.", "sum", lambda a, b: a + b),
        "scalar_sub.txt": gen_binary("sub", "subtraction, a - b mod l.", "difference", lambda a, b: a - b),
        "scalar_mul.txt": gen_binary("mul", "multiplication, a * b mod l.", "product", lambda a, b: a * b),
        "scalar_neg.txt": gen_neg(),
        "scalar_invert.txt": gen_invert(),
        "scalar_canonical.txt": gen_canonical(),
        "scalar_hash.txt": gen_hash(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="verify the vector files instead of writing them")
    parser.add_argument("--constants", action="store_true", help="print the Rust scalar constants")
    parser.add_argument("--chain", action="store_true", help="print the addition chain for l - 2")
    parser.add_argument("--rfc", metavar="FILE", help="plain text of RFC 9496 to check l against")
    args = parser.parse_args()

    self_check()
    if args.rfc:
        check_against_rfc(args.rfc)
    if args.constants:
        print_constants()
    if args.chain:
        print_chain()
    if args.constants or args.chain:
        return 0

    directory = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "vectors")
    stale = []
    for name, lines in sorted(vector_files().items()):
        path = os.path.normpath(os.path.join(directory, name))
        text = "\n".join(lines) + "\n"
        cases = sum(1 for line in lines if line and not line.startswith("#"))
        if args.check:
            try:
                with open(path, encoding="utf-8") as f:
                    current = f.read()
            except FileNotFoundError:
                current = None
            if current != text:
                stale.append(name)
            print("%-24s %4d cases  %s" % (name, cases, "STALE" if current != text else "ok"))
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            print("%-24s %4d cases  written" % (name, cases))
    if stale:
        print("stale vector files: %s; rerun without --check" % ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
