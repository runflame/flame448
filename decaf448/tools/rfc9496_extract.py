#!/usr/bin/env python3
"""Extract the decaf448 constants and test vectors from the text of RFC 9496.

The reference model and the vector generator must use the numbers of the RFC
exactly, and nobody should type them.  This script reads the plain-text RFC
(https://www.rfc-editor.org/rfc/rfc9496.txt) and writes what section 5 and
Appendix B say into rfc9496_vectors.py, a module of plain literals that the
other tools import:

    rfc9496_extract.py [FILE]          write rfc9496_vectors.py
    rfc9496_extract.py --check [FILE]  fail if rfc9496_vectors.py is stale

FILE defaults to $RFC9496_TXT, then to target/ref/rfc9496.txt in the flame448
workspace.  Only the Python standard library is used.
"""

import argparse
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "rfc9496_vectors.py")
WORKSPACE_COPY = os.path.normpath(os.path.join(HERE, "..", "..", "target", "ref", "rfc9496.txt"))

ELEMENT_BYTES = 56
UNIFORM_BYTES = 112

# One element encoding as the RFC prints it: fourteen groups of eight digits.
_ELEMENT = r"((?:\s+[0-9a-f]{8}){14})"


def find_rfc_text(path=None):
    """The path of the RFC text to use, or None if there is none to be found."""
    for candidate in (path, os.environ.get("RFC9496_TXT"), WORKSPACE_COPY):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def _between(text, start, end):
    # Section titles occur twice, in the table of contents and in the body;
    # the body is the later one.
    i = text.rindex(start)
    return text[i : text.index(end, i)]


def _hex(groups):
    return "".join(groups.split())


def extract(path):
    """Parse the RFC text at `path` into a dict of the decaf448 data."""
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8")
    data = {"SOURCE_SHA256": hashlib.sha256(raw).hexdigest()}

    # Section 5: the group order and the encoding of the generator.
    intro = _between(text, "5.  decaf448\n", "5.1.  Implementation Constants")
    order = re.search(r"l = 2\^446 -\s+(\d+)\n", intro)
    data["L"] = 2**446 - int(order.group(1))
    generator = re.search(r"Section 5\.3\.2, is:" + _ELEMENT, intro)
    data["GENERATOR"] = _hex(generator.group(1))

    # Section 5.1: the five named constants, decimal, possibly wrapped.
    constants = _between(text, "5.1.  Implementation Constants", "5.2.  Square Root")
    found = {m.group(1): int(_hex(m.group(2))) for m in re.finditer(r"\*\s+(\w+) =((?:\s+\d+)+)", constants)}
    names = ["D", "ONE_MINUS_D", "ONE_MINUS_TWO_D", "SQRT_MINUS_D", "INVSQRT_MINUS_D"]
    assert sorted(found) == sorted(names), "unexpected constants in section 5.1: %r" % sorted(found)
    for name in names:
        data[name] = found[name]

    # Appendix B.1: multiples 0..15 of the generator.
    b1 = _between(text, "B.1.  Multiples of the Generator", "B.2.  Invalid Encodings")
    multiples = [(int(m.group(1)), _hex(m.group(2))) for m in re.finditer(r"B\[\s*(\d+)\]:" + _ELEMENT, b1)]
    assert [k for k, _ in multiples] == list(range(16))
    data["MULTIPLES"] = [encoding for _, encoding in multiples]

    # Appendix B.2: three groups of invalid encodings, each under a # heading.
    b2 = _between(text, "B.2.  Invalid Encodings", "B.3.  Group Elements")
    headings = {
        "Non-canonical field encodings.": "INVALID_NONCANONICAL",
        "Negative field elements.": "INVALID_NEGATIVE",
        "Non-square x^2.": "INVALID_NONSQUARE",
    }
    blocks = re.split(r"#\s+(.*)\n", b2)[1:]
    assert blocks[0::2] == list(headings), "unexpected headings in B.2: %r" % blocks[0::2]
    for heading, body in zip(blocks[0::2], blocks[1::2]):
        data[headings[heading]] = [_hex(m.group(1)) for m in re.finditer(_ELEMENT, "\n" + body)]

    # Appendix B.3: inputs and outputs of the element derivation function.
    b3 = _between(text, "B.3.  Group Elements from Uniform Byte Strings", "Acknowledgements")
    pairs = re.finditer(r"I:((?:\s+[0-9a-f]{56}){4})\s+O:" + _ELEMENT, b3)
    data["UNIFORM"] = [(_hex(m.group(1)), _hex(m.group(2))) for m in pairs]

    _check_shape(data)
    return data


def _check_shape(data):
    elements = [data["GENERATOR"]] + data["MULTIPLES"] + [output for _, output in data["UNIFORM"]]
    for key in ("INVALID_NONCANONICAL", "INVALID_NEGATIVE", "INVALID_NONSQUARE"):
        assert len(data[key]) == 7, "%s: expected 7 encodings, found %d" % (key, len(data[key]))
        elements += data[key]
    assert all(len(bytes.fromhex(e)) == ELEMENT_BYTES for e in elements)
    assert len(data["MULTIPLES"]) == 16
    assert len(data["UNIFORM"]) == 7
    assert all(len(bytes.fromhex(i)) == UNIFORM_BYTES for i, _ in data["UNIFORM"])
    assert data["MULTIPLES"][1] == data["GENERATOR"]
    assert data["L"].bit_length() == 446


def render(data):
    """The source text of rfc9496_vectors.py for the extracted `data`."""
    out = [
        '"""Constants and test vectors of decaf448, taken from RFC 9496.',
        "",
        "Generated by rfc9496_extract.py from the plain text of the RFC; do not edit",
        "by hand.  Integers are the decimal values of sections 5 and 5.1.  Encodings",
        "are the hex strings of Appendix B with the whitespace removed.",
        '"""',
        "",
        "# SHA-256 of the RFC text these values were read from.",
        'SOURCE_SHA256 = "%s"' % data["SOURCE_SHA256"],
        "",
        "# Section 5: the order of the group.",
        "L = %d" % data["L"],
        "",
        "# Section 5: the encoding of the canonical generator.",
        'GENERATOR = "%s"' % data["GENERATOR"],
        "",
        "# Section 5.1: implementation constants.",
    ]
    for name in ("D", "ONE_MINUS_D", "ONE_MINUS_TWO_D", "SQRT_MINUS_D", "INVSQRT_MINUS_D"):
        out.append("%s = %d" % (name, data[name]))
    lists = [
        ("MULTIPLES", "Appendix B.1: encodings of 0*G, 1*G, ..., 15*G."),
        ("INVALID_NONCANONICAL", "Appendix B.2: non-canonical field encodings."),
        ("INVALID_NEGATIVE", "Appendix B.2: negative field elements."),
        ("INVALID_NONSQUARE", "Appendix B.2: non-square x^2."),
    ]
    for name, comment in lists:
        out += ["", "# %s" % comment, "%s = [" % name]
        out += ['    "%s",' % encoding for encoding in data[name]]
        out.append("]")
    out += ["", "# Appendix B.3: (112-byte input, encoding of the derived element).", "UNIFORM = ["]
    for source, encoding in data["UNIFORM"]:
        out += ["    (", '        "%s",' % source, '        "%s",' % encoding, "    ),"]
    out.append("]")
    return "\n".join(out) + "\n"


def matches_module(data, module):
    """True if an imported rfc9496_vectors `module` holds exactly `data`."""
    return all(getattr(module, name, None) == value for name, value in data.items())


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("file", nargs="?", metavar="FILE", help="plain text of RFC 9496")
    parser.add_argument("--check", action="store_true", help="verify rfc9496_vectors.py instead of writing it")
    args = parser.parse_args()

    path = find_rfc_text(args.file)
    if path is None:
        sys.exit("RFC text not found: pass its path, or set RFC9496_TXT")
    source = render(extract(path))
    if args.check:
        with open(OUTPUT, encoding="utf-8") as f:
            if f.read() != source:
                sys.exit("%s is stale: it differs from %s" % (OUTPUT, path))
        print("%s matches %s" % (os.path.basename(OUTPUT), path))
    else:
        with open(OUTPUT, "w", encoding="utf-8") as f:
            f.write(source)
        print("wrote %s from %s" % (OUTPUT, path))


if __name__ == "__main__":
    main()
