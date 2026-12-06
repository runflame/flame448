#!/usr/bin/env python3
"""Field constants, the exponentiation chain and the limb bounds of FieldElement56.

The field of decaf448 is the integers modulo p = 2^448 - 2^224 - 1.  The Rust
crate holds an element in eight 56-bit limbs; this script produces every
number that code needs but nobody should type by hand, and replays its limb
arithmetic with Python's integers to measure how large an intermediate value
can get.

    gen_field_constants.py              print the Rust constants
    gen_field_constants.py --check      fail unless the Rust sources hold
                                        exactly the constants printed here
    gen_field_constants.py --chain      print the addition chain for
                                        (p - 3) / 4 used by pow_p34
    gen_field_constants.py --bounds     print the worst-case size of every
                                        intermediate of the limb arithmetic

Every mode first checks each constant against its definition, the chain
against the exponent and the limb model against plain modular arithmetic.
Only the Python standard library is used.
"""

import argparse
import math
import os
import sys

import rfc9496_vectors as rfc
from decaf448_ref import (
    D,
    DHAT,
    MINUS_FOUR_DHAT,
    ONE_MINUS_TWO_D,
    SQRT_MINUS_D,
    TWO_DHAT,
    P,
    Stream,
    fe_invert,
    fe_to_bytes,
    is_negative,
    limbs56,
)

LIMB_BITS = 56
LIMBS = 8
MASK = 2**LIMB_BITS - 1

# The bounds of src/backend/serial/u64/field.rs: limbs of a tight value are
# below 2^57, limbs of a loose value below 2^60.
TIGHT_BITS = 57
LOOSE_BITS = 60

# Subtraction adds this multiple of p first, so that no limb goes negative.
BIAS_MULTIPLE = 32

U64 = 2**64
U128 = 2**128

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# The magnitude of TWO_DHAT, the operand of the small-constant multiplication.
MINUS_TWO_DHAT = 78164

P_LIMBS = limbs56(P)
BIAS_LIMBS = [BIAS_MULTIPLE * limb for limb in P_LIMBS]


def check_constants():
    assert P == 2**448 - 2**224 - 1 and P % 4 == 3
    assert P_LIMBS == [MASK, MASK, MASK, MASK, MASK - 1, MASK, MASK, MASK]
    assert (D + 39081) % P == 0 and 0 <= D < P
    assert DHAT == (D - 1) % P
    assert TWO_DHAT == 2 * DHAT % P
    assert MINUS_FOUR_DHAT == -4 * DHAT % P == 156328
    assert ONE_MINUS_TWO_D == (1 - 2 * D) % P == 78163
    assert SQRT_MINUS_D * SQRT_MINUS_D % P == -D % P and not is_negative(SQRT_MINUS_D)
    assert (TWO_DHAT + MINUS_TWO_DHAT) % P == 0 and MINUS_TWO_DHAT < 2**32
    # The two constants the RFC prints in full.
    assert (D, SQRT_MINUS_D, ONE_MINUS_TWO_D) == (rfc.D, rfc.SQRT_MINUS_D, rfc.ONE_MINUS_TWO_D)
    # The bias is a multiple of p whose every limb exceeds a loose limb.
    assert sum(limb << (LIMB_BITS * i) for i, limb in enumerate(BIAS_LIMBS)) == BIAS_MULTIPLE * P
    assert all(2**LOOSE_BITS <= limb < U64 for limb in BIAS_LIMBS)


def hex_limb(limb):
    digits = "%016x" % limb
    return "0x%s_%s_%s_%s" % (digits[0:4], digits[4:8], digits[8:12], digits[12:16])


def rust_limbs(value_limbs, indent):
    return ["%s%s," % (indent, hex_limb(limb)) for limb in value_limbs]


def rust_field_element(name, doc, value):
    out = ["/// %s" % line if line else "///" for line in doc]
    out.append("pub(crate) const %s: FieldElement56 = FieldElement56::from_limbs([" % name)
    out += rust_limbs(limbs56(value), "    ")
    out.append("]);")
    return "\n".join(out)


def backend_constants():
    """The field section of src/backend/serial/u64/constants.rs, one block per constant."""
    return [
        rust_field_element(
            "D",
            [
                "The `d` of edwards448, −39081: the curve of RFC 9496, which the element derivation",
                "function is written for.",
            ],
            D,
        ),
        rust_field_element(
            "DHAT",
            [
                "The `d` of the twisted curve −x² + y² = 1 + `DHAT`·x²·y² that points are kept on:",
                "`D` − 1 = −39082.",
            ],
            DHAT,
        ),
        rust_field_element(
            "TWO_DHAT",
            ["2·`DHAT` = −78164, the factor on `T` in the cached form of a point."],
            TWO_DHAT,
        ),
        "\n".join(
            [
                "/// −2·`DHAT` = 78164 as a machine word, for `FieldElement56::mul_small`: the product",
                "/// with `TWO_DHAT` is the negation of the product with this.",
                "pub(crate) const MINUS_TWO_DHAT: u32 = %d;" % MINUS_TWO_DHAT,
            ]
        ),
        rust_field_element(
            "MINUS_FOUR_DHAT",
            ["−4·`DHAT` = 156328, which decoding multiplies s² by."],
            MINUS_FOUR_DHAT,
        ),
        rust_field_element(
            "ONE_MINUS_TWO_D",
            ["1 − 2·`D` = 78163, a constant of the element derivation function."],
            ONE_MINUS_TWO_D,
        ),
        rust_field_element(
            "SQRT_MINUS_D",
            [
                "The non-negative square root of −`D` = 39081, used by decoding and encoding.",
                "It is the one field constant that is not a small integer.",
            ],
            SQRT_MINUS_D,
        ),
    ]


def decimal_literal(name, doc, value, width=64):
    """A Rust string constant holding the decimal digits of `value`, wrapped with `\\`."""
    digits = str(value)
    chunks = [digits[i : i + width] for i in range(0, len(digits), width)]
    out = ["    /// %s" % doc, "    const %s: &str = \"\\" % name]
    out += ["        %s\\" % chunk for chunk in chunks[:-1]]
    out.append("        %s\";" % chunks[-1])
    return "\n".join(out)


def backend_test_constants():
    """Decimal numerals for the tests of constants.rs, as RFC 9496 section 5.1 prints them."""
    return [
        decimal_literal("D_DECIMAL", "`D`, as RFC 9496 section 5.1 prints it.", rfc.D),
        decimal_literal("SQRT_MINUS_D_DECIMAL", "`SQRT_MINUS_D`, as RFC 9496 section 5.1 prints it.", rfc.SQRT_MINUS_D),
    ]


def field_element_constants():
    """Constants of src/backend/serial/u64/field.rs."""
    minus_one = ["    pub const MINUS_ONE: FieldElement56 = FieldElement56::from_limbs(["]
    minus_one += rust_limbs(limbs56(P - 1), "        ")
    minus_one.append("    ]);")
    bias = ["const P32: [u64; 8] = ["]
    bias += rust_limbs(BIAS_LIMBS, "    ")
    bias.append("];")
    return ["\n".join(minus_one), "\n".join(bias)]


def rust_bytes(name, doc, value):
    raw = fe_to_bytes(value)
    out = ["    /// %s" % doc, "    const %s: [u8; 56] = [" % name]
    # Fifteen to a line is how rustfmt fills an array of bytes at this depth.
    for i in range(0, len(raw), 15):
        out.append("        " + " ".join("0x%02x," % b for b in raw[i : i + 15]))
    out.append("    ];")
    return "\n".join(out)


def unit_test_constants():
    """A fixed element and what the tests of src/field.rs expect of it."""
    a = Stream("decaf448 field unit tests").below(P)
    assert a not in (0, 1, P - 1)
    return [
        rust_bytes("A_BYTES", "A field element with nothing special about it.", a),
        rust_bytes("ASQ_BYTES", "`A_BYTES` squared.", a * a % P),
        rust_bytes("AINV_BYTES", "The inverse of `A_BYTES`.", fe_invert(a)),
        rust_bytes("AP34_BYTES", "`A_BYTES` to the power (p − 3)/4.", pow(a, (P - 3) // 4, P)),
    ]


# Where each group of generated text has to appear, relative to the crate root.
GENERATED = [
    ("src/backend/serial/u64/constants.rs", backend_constants),
    ("src/backend/serial/u64/constants.rs", backend_test_constants),
    ("src/backend/serial/u64/field.rs", field_element_constants),
    ("src/field.rs", unit_test_constants),
]


def print_constants():
    for path, blocks in GENERATED:
        print("// " + "-" * 72)
        print("// %s" % path)
        print("// " + "-" * 72)
        print()
        for block in blocks():
            print(block)
            print()


def code_of(text):
    """The code of a piece of Rust with comment lines and all whitespace removed.

    rustfmt is free to reflow a constant, and the prose around it may be
    edited by hand; only the tokens are compared.
    """
    lines = [line for line in text.split("\n") if not line.strip().startswith("//")]
    return "".join("".join(lines).split())


def check_sources():
    root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    stale = 0
    for path, blocks in GENERATED:
        with open(os.path.join(root, path), encoding="utf-8") as f:
            source = code_of(f.read())
        for block in blocks():
            found = code_of(block) in source
            title = next(line.strip() for line in block.split("\n") if not line.strip().startswith("//"))
            print("%-36s %s  %s" % (path, "ok   " if found else "STALE", title[:60]))
            stale += not found
    if stale:
        print("%d generated constants differ from the sources; paste the output of this script" % stale, file=sys.stderr)
    return 1 if stale else 0


# ---------------------------------------------------------------------------
# The addition chain for (p - 3) / 4
# ---------------------------------------------------------------------------

EXPONENT = (P - 3) // 4


def chain_steps():
    """The chain, as (name, source, squarings, multiplier, exponent) steps.

    (p - 3) / 4 = 2^446 - 2^222 - 1 is 223 one bits, a zero bit and 222 one
    bits.  Write x<k> for the power 2^k - 1, a run of k ones.  Two rules build
    runs: x<2k> = x<k>^(2^k) * x<k> doubles a run, and x<k+1> = x<k>^2 * x<1>
    extends it by one.  Reading the bits of 222 from the top, doubling at each
    bit and extending at each one bit, reaches x222; x223 is one extension
    more, and x223^(2^223) * x222 is the exponent.
    """
    known = {"x1": 1}
    steps = []

    def step(name, source, squarings, multiplier):
        known[name] = known[source] * 2**squarings + known[multiplier]
        steps.append((name, source, squarings, multiplier, known[name]))

    k = 1
    for bit in bin(222)[3:]:
        step("x%d" % (2 * k), "x%d" % k, k, "x%d" % k)
        k *= 2
        if bit == "1":
            step("x%d" % (k + 1), "x%d" % k, 1, "x1")
            k += 1
    assert k == 222
    step("x223", "x222", 1, "x1")
    for name, _, _, _, exponent in steps:
        assert exponent == 2 ** int(name[1:]) - 1
    step("result", "x223", 223, "x222")
    assert known["result"] == EXPONENT == 2**446 - 2**222 - 1
    return steps


def check_chain():
    steps = chain_steps()
    squarings = sum(count for _, _, count, _, _ in steps)
    multiplications = len(steps)
    # The chain is replayed on an actual field element as well.
    x = Stream("decaf448 field chain").below(P)
    values = {"x1": x}
    for name, source, count, multiplier, _ in steps:
        values[name] = pow(values[source], 2**count, P) * values[multiplier] % P
    assert values["result"] == pow(x, EXPONENT, P)
    # Inversion finishes the chain with two squarings and a multiplication.
    assert pow(values["result"], 4, P) * x % P == fe_invert(x)
    return steps, squarings, multiplications


def print_chain():
    steps, squarings, multiplications = check_chain()
    print("// (p - 3) / 4 = 2^446 - 2^222 - 1")
    print("// %d squarings and %d multiplications; x<k> is the power 2^k - 1." % (squarings, multiplications))
    print("let x1 = self;")
    for name, source, count, multiplier, _ in steps:
        power = "%s.square()" % source if count == 1 else "%s.pow2k(%d)" % (source, count)
        if name == "result":
            print("&%s * &%s" % (power, multiplier))
        else:
            print("let %s = &%s * %s;" % (name, power, "x1" if multiplier == "x1" else "&" + multiplier))


# ---------------------------------------------------------------------------
# The limb arithmetic of FieldElement56, replayed with exact integers
# ---------------------------------------------------------------------------


class Trace:
    """Records the largest value seen under each name and checks it fits its Rust type."""

    def __init__(self):
        self.peak = {}

    def note(self, name, value, limit):
        assert 0 <= value < limit, "%s = %d does not fit below 2^%d" % (name, value, limit.bit_length() - 1)
        self.peak[name] = max(self.peak.get(name, 0), value)
        return value


def value_of(limbs):
    return sum(limb << (LIMB_BITS * i) for i, limb in enumerate(limbs))


def model_reduce(limbs, trace):
    """FieldElement56::reduce: one parallel carry step."""
    carries = [limb >> LIMB_BITS for limb in limbs]
    out = [limb & MASK for limb in limbs]
    for i in range(1, LIMBS):
        out[i] += carries[i - 1]
    out[0] += carries[7]
    out[4] += carries[7]
    for limb in out:
        trace.note("reduce: output limb", limb, U64)
    return out


def model_sub(a, b, trace):
    biased = []
    for x, y, bias in zip(a, b, BIAS_LIMBS):
        raised = trace.note("sub: a + 32p", x + bias, U64)
        biased.append(trace.note("sub: a + 32p - b", raised - y, U64))
    out = model_reduce(biased, trace)
    for limb in out:
        trace.note("sub: output limb", limb, U64)
    return out


def columns4(a, b, trace, name):
    """The seven columns of the product of two four-limb numbers."""
    out = [0] * 7
    for i in range(4):
        for j in range(4):
            out[i + j] += a[i] * b[j]
    for column in out:
        trace.note(name, column, U128)
    return out


def model_fold(low, high, mid, trace, op):
    """Karatsuba recombination modulo p, then the carry chain."""
    c = [0] * 8
    for k in range(4):
        c[k] = low[k] + high[k]
        c[4 + k] = trace.note(op + ": mid - low", mid[k] - low[k], U128)
        if k < 3:
            c[k] += trace.note(op + ": mid - low", mid[k + 4] - low[k + 4], U128)
            c[4 + k] += mid[k + 4] + high[k + 4]
    # Replay the single chain and the two independent Apple ARM64 chains.
    for split in (False, True):
        out = [0] * 8
        carry = middle = 0
        for i in range(8):
            if split and i == 4:
                middle, carry = carry, 0
            t = trace.note(op + ": column plus carry", c[i] + carry, U128)
            out[i] = t & MASK
            carry = t >> LIMB_BITS
        trace.note(op + ": carry out of the top limb", carry, U128)
        for i, incoming in ((0, carry), (4, carry + middle)):
            t = trace.note(op + ": folded carry plus limb", out[i] + incoming, 1 << 69)
            out[i] = t & MASK
            out[i + 1] += trace.note(op + ": carry of the wrapped carry", t >> LIMB_BITS, 1 << 13)
        for limb in out:
            trace.note(op + ": output limb", limb, U64)
        assert value_of(out) % P == value_of(c) % P
    return out


def model_mul(a, b, trace):
    a_sum = [trace.note("mul: low half + high half", a[i] + a[i + 4], U64) for i in range(4)]
    b_sum = [trace.note("mul: low half + high half", b[i] + b[i + 4], U64) for i in range(4)]
    low = columns4(a[:4], b[:4], trace, "mul: column of a half product")
    high = columns4(a[4:], b[4:], trace, "mul: column of a half product")
    mid = columns4(a_sum, b_sum, trace, "mul: column of the middle product")
    return model_fold(low, high, mid, trace, "mul")


def model_square(a, trace):
    a_sum = [trace.note("square: low half + high half", a[i] + a[i + 4], U64) for i in range(4)]
    for limb in a_sum:
        trace.note("square: doubled limb", 2 * limb, U64)
    low = columns4(a[:4], a[:4], trace, "square: column of a half square")
    high = columns4(a[4:], a[4:], trace, "square: column of a half square")
    mid = columns4(a_sum, a_sum, trace, "square: column of the middle square")
    return model_fold(low, high, mid, trace, "square")


def model_mul_small(a, c, trace):
    out = [0] * 8
    carry = 0
    for i in range(8):
        t = trace.note("mul_small: limb product plus carry", a[i] * c + carry, U128)
        out[i] = t & MASK
        carry = t >> LIMB_BITS
    trace.note("mul_small: carry out of the top limb", carry, U64)
    out[0] += carry
    out[4] += carry
    for limb in out:
        trace.note("mul_small: output limb", limb, U64)
    return out


def model_to_bytes(limbs, trace):
    h = model_reduce(limbs, trace)
    assert value_of(h) < 2 * P
    # q = 1 exactly when the value is p or more: the carry out of value + 2^224 + 1.
    q = (h[0] + 1) >> LIMB_BITS
    for i in range(1, 8):
        q = (h[i] + q + (1 if i == 4 else 0)) >> LIMB_BITS
    trace.note("to_bytes: q", q, 2)
    h[0] += q
    h[4] += q
    carry = 0
    for i in range(8):
        t = h[i] + carry
        h[i] = t & MASK
        carry = t >> LIMB_BITS
    assert carry == q
    return value_of(h).to_bytes(56, "little")


def random_limbs(rng, bits):
    return [rng.bits(bits) for _ in range(LIMBS)]


def patterned_operands(top):
    """Limb patterns at the bound: all limbs, each half, alternating limbs, single limbs."""
    patterns = [
        [top] * 8,
        [top] * 4 + [0] * 4,
        [0] * 4 + [top] * 4,
        [top, 0] * 4,
        [0, top] * 4,
        [0] * 8,
    ]
    patterns += [[top if i == j else 0 for i in range(8)] for j in range(8)]
    return patterns


def run_model(cases=200):
    """Runs every routine at its documented bound, on edge patterns and random limbs."""
    trace = Trace()
    rng = Stream("decaf448 field limb model")
    loose = 2**LOOSE_BITS - 1
    tight = 2**TIGHT_BITS

    loose_operands = patterned_operands(loose) + [random_limbs(rng, LOOSE_BITS) for _ in range(cases)]
    any_operands = patterned_operands(U64 - 1) + [random_limbs(rng, 64) for _ in range(cases)]

    for a in any_operands:
        out = model_reduce(a, trace)
        assert value_of(out) % P == value_of(a) % P and max(out) < tight
        assert model_to_bytes(a, trace) == fe_to_bytes(value_of(a))

    for i, a in enumerate(loose_operands):
        out = model_square(a, trace)
        assert value_of(out) % P == value_of(a) ** 2 % P and max(out) < tight
        for c in (0, 1, MINUS_TWO_DHAT, 2**32 - 1):
            out = model_mul_small(a, c, trace)
            assert value_of(out) % P == value_of(a) * c % P and max(out) < tight
        # Every pattern against every pattern; random operands against a few neighbours.
        partners = loose_operands if i < 14 else loose_operands[:14] + loose_operands[i : i + 3]
        for b in partners:
            out = model_mul(a, b, trace)
            assert value_of(out) % P == value_of(a) * value_of(b) % P and max(out) < tight
            out = model_sub(a, b, trace)
            assert value_of(out) % P == (value_of(a) - value_of(b)) % P and max(out) < tight
    return trace


def print_bounds():
    trace = run_model()
    print("Worst case over limbs up to 2^%d - 1 (reduce and to_bytes: up to 2^64 - 1)." % LOOSE_BITS)
    print("Each column and carry grows with every input limb, so the all-maximal")
    print("operand attains the bound.")
    print()
    for name in sorted(trace.peak):
        peak = trace.peak[name]
        print("%-40s < 2^%-4d (%.3f bits)" % (name, peak.bit_length(), math.log2(peak + 1)))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="compare the Rust sources with the generated constants")
    parser.add_argument("--chain", action="store_true", help="print the addition chain for (p - 3) / 4")
    parser.add_argument("--bounds", action="store_true", help="print the worst-case sizes of the limb arithmetic")
    args = parser.parse_args()

    check_constants()
    check_chain()
    if args.bounds:
        print_bounds()
        return 0
    run_model(cases=40)
    if args.chain:
        print_chain()
        return 0
    if args.check:
        return check_sources()
    print_constants()
    return 0


if __name__ == "__main__":
    sys.exit(main())
