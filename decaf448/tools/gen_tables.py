#!/usr/bin/env python3
"""Precomputed multiples of the generator, as a Rust source file.

With its `precomputed-tables` feature the Rust crate carries two tables of
multiples of the decaf448 generator B, so that the two most common scalar
multiplications never have to build one:

  * the radix-16 table of DECAF_BASEPOINT_TABLE, 56 parts of eight points,
    part i holding j * 256^i * B for j = 1..8, which fixed-base multiplication
    reads;
  * the 64 odd multiples B, 3B, ..., 127B, which the variable-time
    computation of a*A + b*B reads.

Both hold points of the twisted curve in affine cached form, as 56-bit limbs.
That is 512 points and 12288 limbs: this script computes them with the
reference model, checks them, and writes the whole Rust file.

    gen_tables.py             write src/backend/serial/u64/basepoint_tables.rs
    gen_tables.py --check     fail unless that file is exactly what would be
                              written
    gen_tables.py --stdout    print the file instead of writing it

Every mode first checks the tables numerically: each entry against a scalar
multiplication done bit by bit, each entry for the invariant of the twisted
model, and both tables through Python models of the Rust algorithms that read
them.  The Rust tests compare the same constants with what the run-time
constructors of the crate build, which ties the two implementations together.

The values come from decaf448_ref.py.  Only the Python standard library is
used.
"""

import argparse
import os
import sys

from decaf448_ref import (
    DHAT,
    L,
    P,
    TW_BASEPOINT,
    TW_IDENTITY,
    Stream,
    add_affine_niels_tw,
    add_tw,
    double_tw,
    fe_invert,
    is_valid_tw,
    limbs56,
    scalar_mul_tw,
    sub_affine_niels_tw,
    to_affine_niels_tw,
)

# Where the generated file goes, relative to the crate root.
OUTPUT = "src/backend/serial/u64/basepoint_tables.rs"

# The radix-16 table: PARTS lookup tables of ENTRIES points each.  A scalar
# has 2 * PARTS signed radix-16 digits, and part i serves digits 2i and 2i+1.
PARTS = 56
ENTRIES = 8

# The table of odd multiples: B, 3B, ..., (2 * ODD_MULTIPLES - 1) B.
ODD_MULTIPLES = 64
NAF_WIDTH = 8

# ---------------------------------------------------------------------------
# The tables
# ---------------------------------------------------------------------------


def multiples(point, count):
    """[point, 2 point, ..., count point], by repeated addition."""
    out = [point]
    while len(out) < count:
        out.append(add_tw(out[-1], point))
    return out


def basepoint_table():
    """The radix-16 table: PARTS lists of ENTRIES points, part i for 256^i B."""
    parts = []
    power = TW_BASEPOINT
    for _ in range(PARTS):
        parts.append(multiples(power, ENTRIES))
        for _ in range(8):
            power = double_tw(power)
    return parts


def odd_multiples():
    """[B, 3B, 5B, ..., 127B]."""
    twice = double_tw(TW_BASEPOINT)
    out = [TW_BASEPOINT]
    while len(out) < ODD_MULTIPLES:
        out.append(add_tw(out[-1], twice))
    return out


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def affine(point):
    x, y, z, _ = point
    z_inv = fe_invert(z)
    return (x * z_inv % P, y * z_inv % P)


def from_affine_niels(niels):
    """The point that an affine cached triple stands for, after checking that it is one."""
    y_plus_x, y_minus_x, xy2d = niels
    assert all(0 <= value < P for value in niels)
    half = fe_invert(2)
    x = (y_plus_x - y_minus_x) * half % P
    y = (y_plus_x + y_minus_x) * half % P
    assert xy2d == 2 * DHAT * x * y % P
    point = (x, y, 1, x * y % P)
    assert is_valid_tw(point)
    return point


def radix_16(k):
    """The 112 signed radix-16 digits of a scalar, as Scalar::as_radix_16 computes them."""
    assert 0 <= k < L
    digits = []
    carry = 0
    for i in range(2 * PARTS):
        coefficient = ((k >> (4 * i)) & 15) + carry
        carry = (coefficient + 8) >> 4
        digits.append(coefficient - (carry << 4))
    assert carry == 0 and all(-8 <= digit < 8 for digit in digits) and 0 <= digits[-1] <= 4
    assert sum(digit << (4 * i) for i, digit in enumerate(digits)) == k
    return digits


def add_digit(acc, niels_entries, digit):
    """acc + digit * (the point whose multiples 1..8 are niels_entries)."""
    if digit > 0:
        return add_affine_niels_tw(acc, niels_entries[digit - 1])
    if digit < 0:
        return sub_affine_niels_tw(acc, niels_entries[-digit - 1])
    return acc


def model_mul_base(niels_parts, k):
    """k * B from the radix-16 table, in the order BasepointTable::mul_base works."""
    digits = radix_16(k)
    acc = TW_IDENTITY
    for i in range(1, 2 * PARTS, 2):
        acc = add_digit(acc, niels_parts[i // 2], digits[i])
    for _ in range(4):
        acc = double_tw(acc)
    for i in range(0, 2 * PARTS, 2):
        acc = add_digit(acc, niels_parts[i // 2], digits[i])
    return acc


def non_adjacent_form(k, w):
    """The width-w non-adjacent form of a scalar, least significant digit first."""
    assert 0 <= k < L
    digits = []
    while k:
        if k & 1:
            digit = k & ((1 << w) - 1)
            if digit >= 1 << (w - 1):
                digit -= 1 << w
            k -= digit
        else:
            digit = 0
        digits.append(digit)
        k >>= 1
    assert len(digits) <= 447
    return digits


def model_mul_naf(niels_odd, k):
    """k * B from the table of odd multiples, as the double-base multiplication reads it."""
    acc = TW_IDENTITY
    for digit in reversed(non_adjacent_form(k, NAF_WIDTH)):
        acc = double_tw(acc)
        if digit > 0:
            acc = add_affine_niels_tw(acc, niels_odd[digit // 2])
        elif digit < 0:
            acc = sub_affine_niels_tw(acc, niels_odd[-digit // 2])
    return acc


def test_scalars():
    rng = Stream("gen_tables scalars")
    edge = [0, 1, 2, 7, 8, 9, 15, 16, 127, 128, 255, 256, L - 1, L - 2, L - 8, (L - 1) // 2, 2**445, 2**445 - 1]
    # Every digit at its extremes: 0x77.., 0x88.. and 0xff.. below the order.
    edge += [int(nibble * 111, 16) for nibble in "78f"]
    return edge + [rng.below(L) for _ in range(40)]


def check_tables(parts, odd):
    niels_parts = [[to_affine_niels_tw(point) for point in part] for part in parts]
    niels_odd = [to_affine_niels_tw(point) for point in odd]

    # Each entry is the multiple it is said to be, computed another way, and
    # its cached form stands for a point of the subgroup the formulas are
    # complete on.
    for i, part in enumerate(niels_parts):
        assert len(part) == ENTRIES
        for j, niels in enumerate(part):
            expected = scalar_mul_tw((j + 1) * 256**i, TW_BASEPOINT)
            assert affine(from_affine_niels(niels)) == affine(expected), (i, j)
    assert len(niels_parts) == PARTS

    assert len(niels_odd) == ODD_MULTIPLES
    for j, niels in enumerate(niels_odd):
        expected = scalar_mul_tw(2 * j + 1, TW_BASEPOINT)
        assert affine(from_affine_niels(niels)) == affine(expected), j

    # The first entry of both tables is the generator itself.
    assert from_affine_niels(niels_parts[0][0]) == TW_BASEPOINT == from_affine_niels(niels_odd[0])

    # The algorithms that read the tables give k * B.
    for k in test_scalars():
        expected = affine(scalar_mul_tw(k, TW_BASEPOINT))
        assert affine(model_mul_base(niels_parts, k)) == expected, k
        assert affine(model_mul_naf(niels_odd, k)) == expected, k

    return niels_parts, niels_odd


# ---------------------------------------------------------------------------
# Rust text
# ---------------------------------------------------------------------------

HEADER = """\
//! Precomputed multiples of the generator, for the 64-bit serial backend.
//!
//! **This file is generated.**  `tools/gen_tables.py` writes it, and
//! `tools/gen_tables.py --check` fails if it has been changed by hand or
//! has fallen behind the script.  To change anything here, change the
//! script and run it again.
//!
//! The file holds two tables of multiples of the generator B of decaf448,
//! as the point `TWISTED_BASEPOINT_POINT` of the twisted curve:
//!
//! * `DECAF_BASEPOINT_TABLE_INNER`, the radix-16 table that fixed-base
//!   multiplication reads: 56 parts of eight points, where part i holds
//!   256^i·B, 2·256^i·B, …, 8·256^i·B;
//! * `AFFINE_ODD_MULTIPLES_OF_BASEPOINT`, the 64 odd multiples B, 3B, …,
//!   127B that the variable-time computation of a·A + b·B reads.
//!
//! The points are in affine cached form (y+x, y−x, 2d̂xy), and every
//! coordinate is fully reduced: eight limbs of 56 bits, least significant
//! first.  The tables take 86 016 and 12 288 bytes.
//!
//! The script computes the points with the Python reference model and
//! checks each of them against an independent scalar multiplication.  The
//! tests of `crate::constants` check in turn that the constants are what
//! the run-time constructors of the crate build from the generator.

use crate::backend::serial::curve_models::AffineNielsPoint;
use crate::backend::serial::u64::field::FieldElement56;
use crate::decaf::DecafBasepointTable;
use crate::edwards::EdwardsBasepointTable;
use crate::window::{LookupTable, NafLookupTable8};
"""

BASEPOINT_TABLE_DOC = """\
/// The table of the multiples of the generator behind
/// [`DECAF_BASEPOINT_TABLE`](crate::constants::DECAF_BASEPOINT_TABLE).
///
/// Part i holds j·256^i·B for j = 1, …, 8.
"""

ODD_MULTIPLES_DOC = """\
/// The odd multiples B, 3B, 5B, …, 127B of the generator: entry j is
/// (2j + 1)·B.
"""


def rust_field_element(name, value, indent):
    limbs = ["0x%016x," % limb for limb in limbs56(value)]
    return [
        "%s%s: FieldElement56::from_limbs([" % (indent, name),
        "%s    %s" % (indent, " ".join(limbs[:4])),
        "%s    %s" % (indent, " ".join(limbs[4:])),
        "%s])," % indent,
    ]


def rust_point(niels, indent, comment):
    y_plus_x, y_minus_x, xy2d = niels
    out = ["%s// %s" % (indent, comment), "%sAffineNielsPoint {" % indent]
    out += rust_field_element("y_plus_x", y_plus_x, indent + "    ")
    out += rust_field_element("y_minus_x", y_minus_x, indent + "    ")
    out += rust_field_element("xy2d", xy2d, indent + "    ")
    out.append("%s}," % indent)
    return out


def rust_source(niels_parts, niels_odd):
    out = HEADER.split("\n")

    out += BASEPOINT_TABLE_DOC.rstrip("\n").split("\n")
    out.append("#[rustfmt::skip]")
    out.append("pub(crate) static DECAF_BASEPOINT_TABLE_INNER: DecafBasepointTable =")
    out.append("    DecafBasepointTable(EdwardsBasepointTable([")
    for i, part in enumerate(niels_parts):
        out.append("        LookupTable([")
        for j, niels in enumerate(part):
            out += rust_point(niels, "            ", "%d·256^%d·B" % (j + 1, i))
        out.append("        ]),")
    out.append("    ]));")
    out.append("")

    out += ODD_MULTIPLES_DOC.rstrip("\n").split("\n")
    out.append("#[rustfmt::skip]")
    out.append("pub(crate) static AFFINE_ODD_MULTIPLES_OF_BASEPOINT: NafLookupTable8<AffineNielsPoint> =")
    out.append("    NafLookupTable8([")
    for j, niels in enumerate(niels_odd):
        out += rust_point(niels, "        ", "%d·B" % (2 * j + 1))
    out.append("    ]);")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def output_path():
    root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    return os.path.join(root, OUTPUT)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="compare the Rust file with the generated text")
    group.add_argument("--stdout", action="store_true", help="print the Rust file instead of writing it")
    args = parser.parse_args()

    niels_parts, niels_odd = check_tables(basepoint_table(), odd_multiples())
    source = rust_source(niels_parts, niels_odd)

    if args.stdout:
        sys.stdout.write(source)
        return 0

    path = output_path()
    if args.check:
        try:
            with open(path, encoding="utf-8") as f:
                current = f.read()
        except FileNotFoundError:
            current = None
        if current != source:
            print("%s  STALE  run tools/gen_tables.py to rewrite it" % OUTPUT, file=sys.stderr)
            return 1
        print("%s  ok     %d + %d points" % (OUTPUT, PARTS * ENTRIES, ODD_MULTIPLES))
        return 0

    with open(path, "w", encoding="utf-8") as f:
        f.write(source)
    print("wrote %s: %d + %d points, %d bytes" % (OUTPUT, PARTS * ENTRIES, ODD_MULTIPLES, len(source.encode())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
