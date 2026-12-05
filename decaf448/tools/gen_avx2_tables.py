#!/usr/bin/env python3
"""The odd multiples of the generator for the AVX2 backend, as a Rust source file.

The vector backend of the Rust crate has its own form of a point that is
about to be added, the cached point (Y - X, Y + X, 2 Z, -2 DHAT T) with its
four field elements side by side in vectors of 28-bit limbs.  With the
`precomputed-tables` feature the crate carries the 64 odd multiples B, 3B,
..., 127B of the decaf448 generator in that form, for the variable-time
computation of a*A + b*B.  This script computes them, checks them, and writes
the whole Rust file.

    gen_avx2_tables.py             write src/backend/vector/avx2/basepoint_tables.rs
    gen_avx2_tables.py --check     fail unless that file is exactly what would
                                   be written
    gen_avx2_tables.py --stdout    print the file instead of writing it

The entries are projective, and the table is by definition the one that the
Rust constructor NafLookupTable8::<CachedPoint>::from builds from the
generator: the same additions in the same order, by the parallel formulas of
docs/parallel-formulas.md, which this script evaluates on field elements.
Each coordinate is written fully reduced.  A Rust test builds the table at
run time and compares it with the constant coordinate by coordinate.

Every mode first checks the table numerically: each entry against a scalar
multiplication done bit by bit with the serial formulas of the reference
model, each entry for the invariant of the twisted model, and the table as a
whole through a Python model of the algorithm that reads it.

The values come from decaf448_ref.py, and the scalars, the recoding and the
list of expected points from gen_tables.py.  Only the Python standard
library is used.
"""

import argparse
import os
import sys

from decaf448_ref import (
    DHAT,
    P,
    TW_BASEPOINT,
    TW_IDENTITY,
    fe_invert,
    is_valid_tw,
    scalar_mul_tw,
    to_limbs,
)
from gen_tables import NAF_WIDTH, ODD_MULTIPLES, affine, non_adjacent_form, odd_multiples, test_scalars

# Where the generated file goes, relative to the crate root.
OUTPUT = "src/backend/vector/avx2/basepoint_tables.rs"

# -2 * DHAT, the small constant that the cached form multiplies T by.
MINUS_TWO_DHAT = 78164
assert (MINUS_TWO_DHAT + 2 * DHAT) % P == 0

# A field element is sixteen limbs of 28 bits in the vector backend.
LIMB_BITS = 28
LIMBS = 16

# ---------------------------------------------------------------------------
# The parallel formulas, on field elements
# ---------------------------------------------------------------------------


def vec_double(p1):
    """2 * p1 as ExtendedPoint::double computes it."""
    x, y, z, _ = p1
    s1, s2, s3, s4 = x * x % P, y * y % P, z * z % P, (x + y) * (x + y) % P
    s5 = (s1 + s2) % P
    s6 = (s1 - s2) % P
    s8 = (s1 - s2 + 2 * s3) % P
    s9 = (s1 + s2 - s4) % P
    return (s8 * s9 % P, s5 * s6 % P, s8 * s6 % P, s5 * s9 % P)


def vec_cached(p2):
    """The cached form (Y - X, Y + X, 2 Z, -2 DHAT T) of an addend."""
    x, y, z, t = p2
    return ((y - x) % P, (y + x) % P, 2 * z % P, MINUS_TWO_DHAT * t % P)


def vec_neg_cached(c2):
    """The cached form of the negation of the point that c2 stands for."""
    return (c2[1], c2[0], c2[2], -c2[3] % P)


def vec_add(p1, c2):
    """p1 + p2 as the addition of an ExtendedPoint and a CachedPoint computes it."""
    x1, y1, z1, t1 = p1
    s8 = (y1 - x1) * c2[0] % P
    s9 = (y1 + x1) * c2[1] % P
    s10 = z1 * c2[2] % P
    s11 = t1 * c2[3] % P
    s12 = (s9 - s8) % P
    s13 = (s9 + s8) % P
    s14 = (s10 + s11) % P
    s15 = (s10 - s11) % P
    return (s12 * s14 % P, s15 * s13 % P, s15 * s14 % P, s12 * s13 % P)


def odd_multiples_cached():
    """[B, 3B, ..., 127B] as cached points, built as the Rust constructor builds them."""
    a = TW_BASEPOINT
    a2 = vec_double(a)
    table = [vec_cached(a)]
    while len(table) < ODD_MULTIPLES:
        table.append(vec_cached(vec_add(a2, table[-1])))
    return table


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def from_cached(c2):
    """The point that a cached quadruple stands for, after checking that it is one."""
    assert all(0 <= value < P for value in c2)
    half = fe_invert(2)
    x = (c2[1] - c2[0]) * half % P
    y = (c2[1] + c2[0]) * half % P
    z = c2[2] * half % P
    t = c2[3] * fe_invert(MINUS_TWO_DHAT) % P
    point = (x, y, z, t)
    assert is_valid_tw(point)
    return point


def model_mul_naf(table, k):
    """k * B from the table, as the vector double-base multiplication reads it."""
    acc = TW_IDENTITY
    for digit in reversed(non_adjacent_form(k, NAF_WIDTH)):
        acc = vec_double(acc)
        if digit > 0:
            acc = vec_add(acc, table[digit // 2])
        elif digit < 0:
            acc = vec_add(acc, vec_neg_cached(table[-digit // 2]))
    return acc


def check_table(table):
    assert len(table) == ODD_MULTIPLES

    # Each entry is the multiple it is said to be, computed another way, and
    # stands for a point of the subgroup the formulas are complete on.
    serial = odd_multiples()
    for j, cached in enumerate(table):
        point = from_cached(cached)
        assert affine(point) == affine(scalar_mul_tw(2 * j + 1, TW_BASEPOINT)), j
        assert affine(point) == affine(serial[j]), j

    # The first entry is the generator itself, whose Z is 1.
    assert from_cached(table[0]) == TW_BASEPOINT

    # The algorithm that reads the table gives k * B.
    for k in test_scalars():
        product = model_mul_naf(table, k)
        assert is_valid_tw(product), k
        assert affine(product) == affine(scalar_mul_tw(k, TW_BASEPOINT)), k


# ---------------------------------------------------------------------------
# Rust text
# ---------------------------------------------------------------------------

HEADER = """\
//! The odd multiples of the generator, for the AVX2 backend.
//!
//! **This file is generated.**  `tools/gen_avx2_tables.py` writes it, and
//! `tools/gen_avx2_tables.py --check` fails if it has been changed by hand
//! or has fallen behind the script.  To change anything here, change the
//! script and run it again.
//!
//! The file holds one table, `BASEPOINT_ODD_LOOKUP_TABLE`: the 64 odd
//! multiples B, 3B, …, 127B of the generator B of decaf448, as the point
//! `TWISTED_BASEPOINT_POINT` of the twisted curve, which the variable-time
//! computation of a·A + b·B reads on the vector backend.
//!
//! The points are in the cached form (Y − X, Y + X, 2·Z, −2d̂·T) of the
//! vector backend.  They are projective, with the coordinates that the
//! constructor of the table computes from the generator at run time, and
//! every coordinate is fully reduced: sixteen limbs of 28 bits.  A vector
//! holds limbs i and i + 8 of the four coordinates of a point, in the order
//!
//! ```text
//! (a_i, a_(i+8), b_i, b_(i+8), c_i, c_(i+8), d_i, d_(i+8))
//! ```
//!
//! for the point (a, b, c, d).  The table takes 16 384 bytes.
//!
//! The script evaluates the parallel formulas with the Python reference
//! model and checks each entry against an independent scalar
//! multiplication.  A test of the `edwards` module beside this one checks
//! in turn that the constant is what the constructor builds.

use crate::backend::vector::avx2::edwards::CachedPoint;
use crate::backend::vector::avx2::field::FieldElement28x4;
use crate::backend::vector::packed_simd::u32x8;
use crate::window::NafLookupTable8;
"""

TABLE_DOC = """\
/// The odd multiples B, 3B, 5B, …, 127B of the generator: entry j is
/// (2j + 1)·B.
"""


def rust_vector(elements, i, indent):
    """Vector i of four field elements: limbs i and i + 8 of each in turn."""
    lanes = []
    for limbs in elements:
        lanes += [limbs[i], limbs[i + 8]]
    return "%su32x8::new_const(%s)," % (indent, ", ".join("0x%07x" % lane for lane in lanes))


def rust_point(cached, indent, comment):
    elements = [to_limbs(value, LIMB_BITS, LIMBS) for value in cached]
    out = ["%s// %s" % (indent, comment), "%sCachedPoint(FieldElement28x4([" % indent]
    out += [rust_vector(elements, i, indent + "    ") for i in range(LIMBS // 2)]
    out.append("%s]))," % indent)
    return out


def rust_source(table):
    out = HEADER.split("\n")
    out += TABLE_DOC.rstrip("\n").split("\n")
    out.append("#[rustfmt::skip]")
    out.append("pub(crate) static BASEPOINT_ODD_LOOKUP_TABLE: NafLookupTable8<CachedPoint> =")
    out.append("    NafLookupTable8([")
    for j, cached in enumerate(table):
        out += rust_point(cached, "        ", "%d·B" % (2 * j + 1))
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

    table = odd_multiples_cached()
    check_table(table)
    source = rust_source(table)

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
            print("%s  STALE  run tools/gen_avx2_tables.py to rewrite it" % OUTPUT, file=sys.stderr)
            return 1
        print("%s  ok     %d points" % (OUTPUT, ODD_MULTIPLES))
        return 0

    with open(path, "w", encoding="utf-8") as f:
        f.write(source)
    print("wrote %s: %d points, %d bytes" % (OUTPUT, ODD_MULTIPLES, len(source.encode())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
