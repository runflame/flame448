#!/usr/bin/env python3
"""Curve constants of the Rust crate, and the RFC 9496 vectors of its tests.

The group stage of the crate needs three numbers that nobody should type: the
generator as a point of the twisted curve, the encoding of the generator and
the order of the group.  Its tests need Appendix B of RFC 9496.  This script
formats all of them as Rust.

    gen_curve_constants.py              print the Rust constants and tables
    gen_curve_constants.py --check      fail unless the Rust sources hold
                                        exactly what is printed here

Every mode first checks each constant against its definition: the generator
is on the twisted curve, lies in the subgroup the formulas are complete on,
has order exactly l and encodes to the string of RFC 9496 section 5; l is the
number the RFC prints and annihilates the generator.  When the text of the RFC
is at hand (see rfc9496_extract.py for where it is looked for), the tables of
the tests are also compared with it line by line.

The values come from decaf448_ref.py and from rfc9496_vectors.py, which
rfc9496_extract.py reads out of the text of the RFC.  Only the Python standard
library is used.
"""

import argparse
import os
import re
import sys

import rfc9496_vectors as rfc
from decaf448_ref import (
    BASEPOINT_ENCODING,
    DHAT,
    L,
    P,
    TW_BASEPOINT,
    TW_IDENTITY,
    encode_tw,
    decode_tw,
    eq_tw,
    is_negative,
    is_valid_tw,
    limbs56,
    scalar_mul_tw,
)
from gen_field_constants import code_of, rust_limbs
from rfc9496_extract import find_rfc_text

SCALAR_BYTES = 56

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def check_constants():
    x, y, z, t = TW_BASEPOINT

    # A point of the twisted curve -x^2 + y^2 = 1 + DHAT x^2 y^2, in affine
    # extended coordinates.
    assert z == 1 and t == x * y % P
    assert (y * y - x * x - 1 - DHAT * x * x * y * y) % P == 0
    assert is_valid_tw(TW_BASEPOINT)

    # The closed forms of docs/decaf448-twisted.md, section 7.
    assert x == 2**447 - 2**224 - 2**223
    assert 4 * x * x % P == 5 and 195414 * y * y % P == 9
    assert not is_negative(x) and not is_negative(y)

    # It represents the generator of RFC 9496 and is the representative of
    # order exactly l: l times it is the identity itself, not (0, -1).
    assert BASEPOINT_ENCODING.hex() == rfc.GENERATOR == rfc.MULTIPLES[1]
    assert encode_tw(TW_BASEPOINT) == BASEPOINT_ENCODING
    assert eq_tw(decode_tw(BASEPOINT_ENCODING), TW_BASEPOINT)
    lx, ly, lz, _ = scalar_mul_tw(L, TW_BASEPOINT)
    assert lx == 0 and ly == lz and TW_IDENTITY == (0, 1, 1, 0)

    # The order, as the RFC prints it.
    assert L == rfc.L and L.bit_length() == 446
    assert int.from_bytes(order_bytes(), "little") == L


def order_bytes():
    return L.to_bytes(SCALAR_BYTES, "little")


# ---------------------------------------------------------------------------
# Rust text
# ---------------------------------------------------------------------------


def rust_point_field(name, value):
    out = ["    %s: FieldElement56::from_limbs([" % name]
    out += rust_limbs(limbs56(value), "        ")
    out.append("    ]),")
    return out


def backend_constants():
    """The generator, for src/backend/serial/u64/constants.rs."""
    x, y, z, t = TW_BASEPOINT
    out = [
        "/// The generator of decaf448 as a point of the twisted curve: of its two representatives,",
        "/// the one of order ℓ, so that its multiples are the points of order ℓ.",
        "///",
        "/// Its x = 2^447 − 2^224 − 2^223 and its y are the non-negative roots of x² = 5/4 and",
        "/// y² = 9/195414; Z = 1 and T = x·y.",
        "pub(crate) const TWISTED_BASEPOINT_POINT: EdwardsPoint = EdwardsPoint {",
    ]
    for name, value in (("X", x), ("Y", y), ("Z", z), ("T", t)):
        out += rust_point_field(name, value)
    out.append("};")
    return ["\n".join(out)]


def rust_byte_rows(raw, indent, per_line):
    return [indent + " ".join("0x%02x," % b for b in raw[i : i + per_line]) for i in range(0, len(raw), per_line)]


def public_constants():
    """The encoded generator and the order, for src/constants.rs."""
    compressed = [
        "/// The canonical generator of the decaf448 group, in compressed form.",
        "///",
        "/// This is the encoding that RFC 9496 gives in its section 5: the field element 1/√5.",
        "pub const DECAF_BASEPOINT_COMPRESSED: CompressedDecaf = CompressedDecaf([",
    ]
    compressed += rust_byte_rows(BASEPOINT_ENCODING, "    ", 14)
    compressed.append("]);")
    order = ["pub const BASEPOINT_ORDER: [u8; 56] = ["]
    order += rust_byte_rows(order_bytes(), "    ", 14)
    order.append("];")
    return ["\n".join(compressed), "\n".join(order)]


def rfc_groups(hex_string, digits, per_line):
    """`hex_string` laid out as the RFC prints it: groups of `digits`, `per_line` to a line."""
    groups = [hex_string[i : i + digits] for i in range(0, len(hex_string), digits)]
    return [" ".join(groups[i : i + per_line]) for i in range(0, len(groups), per_line)]


def rust_string(lines, indent):
    """A Rust string literal that keeps the RFC's line breaks."""
    out = [indent + '"' + lines[0]]
    out += [indent + " " + line for line in lines[1:]]
    out[-1] += '"'
    return out


def rust_element(hex_string, indent):
    return rust_string(rfc_groups(hex_string, 8, 7), indent)


def rust_encoding_table(name, doc, encodings, label=None):
    out = ["/// %s" % line for line in doc]
    out.append("const %s: [&str; %d] = [" % (name, len(encodings)))
    for i, encoding in enumerate(encodings):
        if label:
            out.append("    // " + label % i)
        lines = rust_element(encoding, "    ")
        lines[-1] += ","
        out += lines
    out.append("];")
    return "\n".join(out)


def rfc_test_tables():
    """Appendix B of RFC 9496, for tests/rfc9496.rs."""
    generator = ["/// The encoding of the canonical generator, from section 5."]
    generator.append("const GENERATOR: &str =")
    lines = rust_element(rfc.GENERATOR, "    ")
    lines[-1] += ";"
    generator += lines

    uniform = [
        "/// Appendix B.3: inputs of the element derivation function, each with the encoding of",
        "/// its output.",
        "const UNIFORM_BYTE_STRINGS: [(&str, &str); %d] = [" % len(rfc.UNIFORM),
    ]
    for source, encoding in rfc.UNIFORM:
        uniform.append("    (")
        lines = rust_string(rfc_groups(source, 56, 1), "        ")
        lines[-1] += ","
        uniform += lines
        lines = rust_element(encoding, "        ")
        lines[-1] += ","
        uniform += lines
        uniform.append("    ),")
    uniform.append("];")

    return [
        "\n".join(generator),
        rust_encoding_table(
            "MULTIPLES_OF_THE_GENERATOR",
            ["Appendix B.1: the encodings of the multiples 0 to 15 of the canonical generator."],
            rfc.MULTIPLES,
            "B[%2d]",
        ),
        rust_encoding_table(
            "NON_CANONICAL_FIELD_ENCODINGS",
            ["Appendix B.2: non-canonical field encodings."],
            rfc.INVALID_NONCANONICAL,
        ),
        rust_encoding_table(
            "NEGATIVE_FIELD_ELEMENTS",
            ["Appendix B.2: negative field elements."],
            rfc.INVALID_NEGATIVE,
        ),
        rust_encoding_table(
            "NON_SQUARE_X2",
            ["Appendix B.2: non-square x^2."],
            rfc.INVALID_NONSQUARE,
        ),
        "\n".join(uniform),
    ]


# Where each group of generated text has to appear, relative to the crate root.
GENERATED = [
    ("src/backend/serial/u64/constants.rs", backend_constants),
    ("src/constants.rs", public_constants),
    ("tests/rfc9496.rs", rfc_test_tables),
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


def string_literals(text):
    """The string literals of a piece of Rust that has no escapes in them, quotes included."""
    return re.findall(r'"[^"]*"', text)


def check_rfc_layout():
    """Compare the layout of the test tables with the text of the RFC, if it is at hand.

    Every line of every table entry has to be a line of Appendix B or of
    section 5, digit for digit and space for space.  Returns None when the
    text is not available.
    """
    path = find_rfc_text()
    if path is None:
        return None
    with open(path, encoding="utf-8") as f:
        text = f.read()
    for block in rfc_test_tables():
        for literal in string_literals(block):
            for line in literal.strip('"').split("\n"):
                assert line.strip() in text, "not a line of the RFC: %r" % line
    return path


def check_sources():
    root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    stale = 0
    for path, blocks in GENERATED:
        with open(os.path.join(root, path), encoding="utf-8") as f:
            raw = f.read()
        source = code_of(raw)
        for block in blocks():
            # The code has to be there, whatever its layout.  String literals
            # are compared as they stand, because the tables of the tests
            # keep the spacing and the line breaks of the RFC.
            found = code_of(block) in source and all(literal in raw for literal in string_literals(block))
            title = next(line.strip() for line in block.split("\n") if not line.strip().startswith("//"))
            print("%-36s %s  %s" % (path, "ok   " if found else "STALE", title[:60]))
            stale += not found
    if stale:
        print("%d generated blocks differ from the sources; paste the output of this script" % stale, file=sys.stderr)
    return 1 if stale else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="compare the Rust sources with the generated text")
    args = parser.parse_args()

    check_constants()
    rfc_text = check_rfc_layout()
    if args.check:
        if rfc_text:
            print("the test tables are laid out as in %s" % rfc_text)
        else:
            print("RFC text not found: the layout of the test tables was not compared with it")
        return check_sources()
    print_constants()
    return 0


if __name__ == "__main__":
    sys.exit(main())
