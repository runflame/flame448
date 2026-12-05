#!/usr/bin/env python3
"""An independent model of decaf448 and the cases of conformance_rfc9496_model.txt.

This is a second opinion on the crate.  The model below is RFC 9496, section 5,
transcribed formula by formula onto edwards448, the curve the RFC describes the
group on.  It shares no code with tools/decaf448_ref.py and knows nothing of
the twisted curve the crate computes on, so an error common to the crate and to
the reference model in tools/ would show up here as a disagreement.

Usage (Python 3, standard library only):

    python3 tests/conformance_rfc9496_model.py            # rewrite the vector file
    python3 tests/conformance_rfc9496_model.py --check    # fail if the file is stale
    python3 tests/conformance_rfc9496_model.py --rfc FILE # also check the model
                                                          # against the RFC's text

The output is tests/vectors/conformance_rfc9496_model.txt, which
tests/conformance_model.rs replays through the public API.  The cases come from
a SHAKE256 stream with a fixed seed: the file is the same on every run.
"""

import hashlib
import os
import re
import sys

# ----------------------------------------------------------------------------
# The field and the constants of section 5.1
# ----------------------------------------------------------------------------

P = 2**448 - 2**224 - 1

# Section 5: "l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885".
L = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885

# Section 5.1 prints these as decimal numerals; here they are computed from
# what the RFC says they are, and --rfc compares them with the numerals.
D = (-39081) % P
ONE_MINUS_D = 39082
ONE_MINUS_TWO_D = 78163


def is_negative(x):
    """IS_NEGATIVE of section 2: the low bit of the canonical representative."""
    return (x % P) & 1 == 1


def ct_abs(x):
    """CT_ABS of section 2."""
    x %= P
    return (P - x) % P if x & 1 else x


def inverse(x):
    return pow(x % P, P - 2, P)


def square_root(x):
    """A square root of x, or None.  p is 3 mod 4."""
    x %= P
    r = pow(x, (P + 1) // 4, P)
    return r if r * r % P == x else None


SQRT_MINUS_D = ct_abs(square_root(-D))
INVSQRT_MINUS_D = inverse(SQRT_MINUS_D)


def sqrt_ratio_m1(u, v):
    """SQRT_RATIO_M1 of section 5.2."""
    u %= P
    v %= P
    r = u * pow(u * v, (P - 3) // 4, P) % P
    check = v * r * r % P
    was_square = check == u
    return was_square, ct_abs(r)


# ----------------------------------------------------------------------------
# Section 5.3: the group operations, on internal representations (x, y, z, t)
# ----------------------------------------------------------------------------


def decode(string):
    """Decode of section 5.3.1.  Returns None where the RFC says decoding fails."""
    if len(string) != 56:
        return None
    s = int.from_bytes(string, "little")
    if s >= P:
        return None
    if is_negative(s):
        return None
    ss = s * s % P
    u1 = (1 + ss) % P
    u2 = (u1 * u1 - 4 * D * ss) % P
    was_square, invsqrt = sqrt_ratio_m1(1, u2 * u1 * u1)
    u3 = ct_abs(2 * s * invsqrt * u1 * SQRT_MINUS_D)
    x = u3 * invsqrt * u2 * INVSQRT_MINUS_D % P
    y = (1 - ss) * invsqrt * u1 % P
    t = x * y % P
    if not was_square:
        return None
    return (x, y, 1, t)


def encode(point):
    """Encode of section 5.3.2."""
    x0, _y0, z0, t0 = point
    u1 = (x0 + t0) * (x0 - t0) % P
    _, invsqrt = sqrt_ratio_m1(1, u1 * ONE_MINUS_D * x0 * x0)
    ratio = ct_abs(invsqrt * u1 * SQRT_MINUS_D)
    u2 = (INVSQRT_MINUS_D * ratio * z0 - t0) % P
    s = ct_abs(ONE_MINUS_D * invsqrt * x0 * u2)
    return s.to_bytes(56, "little")


def equals(a, b):
    """Equals of section 5.3.3."""
    return (a[0] * b[1] - a[1] * b[0]) % P == 0


def map_to_group(string):
    """MAP of section 5.3.4."""
    assert len(string) == 56
    t = int.from_bytes(string, "little") % P
    r = (-t * t) % P
    u0 = D * (r - 1) % P
    u1 = (u0 + 1) * (u0 - r) % P
    was_square, v = sqrt_ratio_m1(ONE_MINUS_TWO_D, (r + 1) * u1)
    v_prime = v if was_square else t * v % P
    sgn = 1 if was_square else P - 1
    s = v_prime * (r + 1) % P
    w0 = 2 * ct_abs(s) % P
    w1 = (s * s + 1) % P
    w2 = (s * s - 1) % P
    w3 = (v_prime * s * (r - 1) * ONE_MINUS_TWO_D + sgn) % P
    return (w0 * w3 % P, w2 * w1 % P, w1 * w3 % P, w0 * w2 % P)


def add(a, b):
    """Addition on edwards448, x² + y² = 1 + D·x²·y², in extended coordinates.

    D is not a square, so the law has no exceptional pairs.
    """
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    xx = x1 * x2 % P
    yy = y1 * y2 % P
    dtt = D * t1 * t2 % P
    zz = z1 * z2 % P
    e = ((x1 + y1) * (x2 + y2) - xx - yy) % P
    f = (zz - dtt) % P
    g = (zz + dtt) % P
    h = (yy - xx) % P
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def neg(a):
    return ((-a[0]) % P, a[1], a[2], (-a[3]) % P)


def sub(a, b):
    return add(a, neg(b))


IDENTITY = (0, 1, 1, 0)


def scalar_mul(k, a):
    acc = IDENTITY
    for bit in bin(k)[2:] if k else "":
        acc = add(acc, acc)
        if bit == "1":
            acc = add(acc, a)
    return acc


def from_uniform_bytes(string):
    """The element derivation function of section 5.3.4."""
    assert len(string) == 112
    return add(map_to_group(string[:56]), map_to_group(string[56:]))


def on_curve(a):
    x, y, z, t = a
    zi = inverse(z)
    x, y, t = x * zi % P, y * zi % P, t * zi % P
    return (x * x + y * y - 1 - D * x * x * y * y) % P == 0 and t == x * y % P


# Section 5: the encoding of the canonical generator, 28 bytes of 0x66 and 28 of 0x33.
GENERATOR_ENCODING = bytes([0x66] * 28 + [0x33] * 28)
G = decode(GENERATOR_ENCODING)


def self_check():
    """What can be checked without the text of the RFC."""
    assert SQRT_MINUS_D * SQRT_MINUS_D % P == (-D) % P
    assert G is not None and on_curve(G)
    assert encode(G) == GENERATOR_ENCODING
    # "This repetitive constant is equal to 1/sqrt(5)".
    s = int.from_bytes(GENERATOR_ENCODING, "little")
    assert 5 * s * s % P == 1
    assert pow(2, L - 1, L) == 1
    assert encode(scalar_mul(L, G)) == bytes(56)
    assert encode(scalar_mul(L - 1, G)) == encode(neg(G))
    assert encode(IDENTITY) == bytes(56)


# ----------------------------------------------------------------------------
# The text of the RFC, when it is at hand
# ----------------------------------------------------------------------------


def check_against_rfc(path):
    """Compares the constants and the model with sections 5, 5.1 and Appendix B."""
    with open(path, encoding="utf-8") as handle:
        text = handle.read()

    section5 = text[text.rindex("\n5.  decaf448") : text.rindex("\n6.  API Considerations")]

    def numeral(pattern):
        match = re.search(pattern + r"\s*=\s*((?:\d+\s+)+)", section5)
        return int("".join(match.group(1).split()))

    assert numeral(r"\*  D") == D
    assert numeral(r"ONE_MINUS_D") == ONE_MINUS_D == (1 - D) % P
    assert numeral(r"ONE_MINUS_TWO_D") == ONE_MINUS_TWO_D == (1 - 2 * D) % P
    assert numeral(r"\*  SQRT_MINUS_D") == SQRT_MINUS_D
    assert numeral(r"INVSQRT_MINUS_D") == INVSQRT_MINUS_D
    match = re.search(r"l = 2\^446 -\s+(\d+)", section5)
    assert 2**446 - int(match.group(1)) == L
    match = re.search(r"Section 5.3.2, is:\s+((?:[0-9a-f]{8}\s+){14})", section5)
    assert bytes.fromhex("".join(match.group(1).split())) == GENERATOR_ENCODING

    appendix = text[text.rindex("\nAppendix B.  Test Vectors for decaf448") : text.rindex("\nAcknowledgements")]
    b1 = appendix[appendix.index("B.1.") : appendix.index("B.2.")]
    b2 = appendix[appendix.index("B.2.") : appendix.index("B.3.")]
    b3 = appendix[appendix.index("B.3.") :]

    multiples = []
    for match in re.finditer(r"B\[\s*(\d+)\]:((?:\s+[0-9a-f]{8}){14})", b1):
        assert int(match.group(1)) == len(multiples)
        multiples.append(bytes.fromhex("".join(match.group(2).split())))
    assert len(multiples) == 16
    acc = IDENTITY
    for k, encoding in enumerate(multiples):
        assert encode(acc) == encoding
        assert encode(scalar_mul(k, G)) == encoding
        decoded = decode(encoding)
        assert decoded is not None and equals(decoded, acc) and encode(decoded) == encoding
        acc = add(acc, G)

    invalid = re.findall(r"((?:[0-9a-f]{8}\s+){14})", b2)
    assert len(invalid) == 21
    for i, entry in enumerate(invalid):
        string = bytes.fromhex("".join(entry.split()))
        s = int.from_bytes(string, "little")
        assert decode(string) is None
        # Each group fails for the reason its heading gives.  The strings of
        # the first group have an even low byte and an odd residue s - p, the
        # negation of an encoding: a decoder that reduces before it looks at
        # the sign rejects them without a canonicity check, which is why the
        # cases below add p + s for encodings s.
        if i < 7:
            assert s >= P and not string[0] & 1 and decode((2 * P - s).to_bytes(56, "little")) is not None
        elif i < 14:
            assert s < P and is_negative(s) and decode((P - s).to_bytes(56, "little")) is not None
        else:
            assert s < P and not is_negative(s)

    pairs = re.findall(r"I:((?:\s+[0-9a-f]{56}){4})\s+O:((?:\s+[0-9a-f]{8}){14})", b3)
    assert len(pairs) == 7
    for string, encoding in pairs:
        string = bytes.fromhex("".join(string.split()))
        assert encode(from_uniform_bytes(string)) == bytes.fromhex("".join(encoding.split()))

    return "constants of sections 5 and 5.1, 16 multiples, 21 invalid encodings, 7 derived elements"


# ----------------------------------------------------------------------------
# Inverting MAP, to find inputs whose images are equal or opposite
# ----------------------------------------------------------------------------

K = D * (D - 1) % P
M = (2 * K + 1) % P
N = ONE_MINUS_TWO_D


def map_preimages(target):
    """Every t, up to sign, with MAP(t) equal to `target` as a group element.

    With r = -t², the u1 of MAP is K·r² - M·r + K, and its s satisfies
    s²·u1 = N·(r + 1) on the square branch and s²·u1 = N·r·(r + 1) on the
    other.  The target fixes s² up to inversion, which leaves four quadratics
    in r.  Every candidate is confirmed with MAP itself, so nothing here is
    taken on trust.
    """
    s = int.from_bytes(encode(target), "little")
    candidates = [s * s % P]
    if s:
        candidates.append(inverse(s * s))
    found = set()
    for ss in candidates:
        quadratics = [
            (ss * K, -(ss * M + N), ss * K - N),
            (ss * K - N, -(ss * M + N), ss * K),
        ]
        for a, b, c in quadratics:
            a, b, c = a % P, b % P, c % P
            if a == 0:
                roots = [(-c) * inverse(b) % P] if b else []
            else:
                root = square_root(b * b - 4 * a * c)
                if root is None:
                    continue
                roots = [(-b + root) * inverse(2 * a) % P, (-b - root) * inverse(2 * a) % P]
            for r in roots:
                t = square_root(-r)
                if t is not None and equals(map_to_group(t.to_bytes(56, "little")), target):
                    found.add(min(t, P - t))
    return sorted(found)


# ----------------------------------------------------------------------------
# The cases
# ----------------------------------------------------------------------------

SEED = b"decaf448 conformance review: independent RFC 9496 model, vector file v1"


class Stream:
    """A deterministic source of bytes and integers."""

    def __init__(self, label):
        self.label = SEED + b"/" + label
        self.counter = 0

    def bytes(self, n):
        self.counter += 1
        return hashlib.shake_256(self.label + self.counter.to_bytes(8, "little")).digest(n)

    def below(self, n):
        return int.from_bytes(self.bytes((n.bit_length() + 7) // 8 + 16), "little") % n


def le(x, n=56):
    return x.to_bytes(n, "little")


def build():
    lines = []
    counts = {}

    def comment(text):
        lines.append("# " + text)

    def emit(tag, *fields):
        counts[tag] = counts.get(tag, 0) + 1
        lines.append(" ".join([tag] + [f.hex() for f in fields]))

    def verdict(string):
        point = decode(string)
        if point is None:
            emit("invalid", string)
        else:
            assert encode(point) == string
            emit("valid", string)
        return point is not None

    # -- Decode -----------------------------------------------------------------

    comment("Decode: named values of s")
    named = [0, 1, 2, 3, P - 3, P - 2, P - 1, P, P + 1, P + 2, 2**448 - 1, 2**447, 2**224, 2**224 - 1,
             2**224 + 1, 2**223, (P - 1) // 2, (P + 1) // 2, 2**446, 2**448 - 2**224, 2**448 - 2]
    for s in named:
        verdict(le(s))

    comment("Decode: every even s below 256, and for each one that decodes its aliases p + s and p - s")
    small_valid = []
    for s in range(4, 256, 2):
        if verdict(le(s)):
            small_valid.append(s)
    for s in small_valid:
        emit("invalid", le(P + s))
        emit("invalid", le(P - s))
    assert all(decode(le(P + s)) is None and decode(le(P - s)) is None for s in small_valid)

    comment("Decode: odd s below 32")
    for s in range(5, 32, 2):
        verdict(le(s))

    comment("Decode: every even s from p - 129 up to p - 3, the largest canonical values")
    for s in range(P - 129, P - 2, 2):
        verdict(le(s))

    rng = Stream(b"decode")
    comment("Decode: the encodings of elements, and p - s for each")
    elements = []
    for i in range(48):
        kind = i % 3
        if kind == 0:
            point = from_uniform_bytes(rng.bytes(112))
        elif kind == 1:
            point = scalar_mul(rng.below(L), G)
        else:
            point = map_to_group(rng.bytes(56))
        encoding = encode(point)
        decoded = decode(encoding)
        assert decoded is not None and equals(decoded, point)
        assert verdict(encoding)
        elements.append((point, encoding))
        s = int.from_bytes(encoding, "little")
        if s:
            emit("invalid", le(P - s))

    comment("Decode: random strings with the low bit clear")
    for _ in range(96):
        string = bytearray(rng.bytes(56))
        string[0] &= 0xFE
        verdict(bytes(string))
    comment("Decode: random strings of p or more")
    for _ in range(16):
        string = bytearray(rng.bytes(56))
        string[28:] = b"\xff" * 28
        string[0] &= 0xFE
        assert not verdict(bytes(string))

    # -- Addition, subtraction, negation, doubling ------------------------------

    rng = Stream(b"arithmetic")
    identity = (IDENTITY, bytes(56))
    generator = (G, GENERATOR_ENCODING)

    def pick():
        return elements[rng.below(len(elements))]

    comment("a + b, a - b, -a, a + a")
    pairs = [(identity, identity), (identity, generator), (generator, identity), (generator, generator)]
    a = pick()
    pairs += [(a, a), (a, (neg(a[0]), encode(neg(a[0])))), (a, identity), (identity, a)]
    pairs += [(pick(), pick()) for _ in range(24)]
    for (a, ea), (b, eb) in pairs:
        emit("add", ea, eb, encode(add(a, b)))
        emit("sub", ea, eb, encode(sub(a, b)))
        emit("neg", ea, encode(neg(a)))
        emit("double", ea, encode(add(a, a)))

    # -- Multiplication by scalars ----------------------------------------------

    rng = Stream(b"scalars")
    edge_scalars = [0, 1, 2, 7, 8, 9, 15, 16, 17, 255, 256, 2**224, 2**445, 2**445 + 1, (L - 1) // 2,
                    (L + 1) // 2, L - 2**224, L - 17, L - 16, L - 9, L - 8, L - 2, L - 1,
                    int("8" * 111, 16), int("7" * 111, 16)]
    assert all(0 <= k < L for k in edge_scalars)

    comment("k*a")
    a = pick()
    for k in edge_scalars:
        emit("mul", le(k), a[1], encode(scalar_mul(k, a[0])))
    for k in [0, 1, L - 1, rng.below(L)]:
        emit("mul", le(k), bytes(56), bytes(56))
    for _ in range(24):
        k = rng.below(L)
        a = pick()
        emit("mul", le(k), a[1], encode(scalar_mul(k, a[0])))

    comment("k*G")
    for k in edge_scalars:
        emit("basemul", le(k), encode(scalar_mul(k, G)))
    for bit in range(0, 446, 37):
        emit("basemul", le(2**bit), encode(scalar_mul(2**bit, G)))
    for _ in range(24):
        k = rng.below(L)
        emit("basemul", le(k), encode(scalar_mul(k, G)))

    # -- Element derivation -----------------------------------------------------

    rng = Stream(b"derivation")

    def uniform(string):
        emit("uniform", string, encode(from_uniform_bytes(string)))

    one = le(1)
    assert encode(map_to_group(one)) == bytes(56)

    comment("derivation: constant strings")
    for byte in [0x00, 0xFF, 0x01, 0x80, 0x7F, 0xFE]:
        uniform(bytes([byte]) * 112)

    comment("derivation: MAP(t) alone, as t || 1, since MAP(1) is the identity")
    # The two roots where MAP's u1 vanishes: t² = (1 - D)/D and t² = -D/(D - 1).
    u1_zero = [square_root((1 - D) * inverse(D)), square_root(-D * inverse(D - 1))]
    assert None not in u1_zero
    lone = [0, 1, 2, P - 1, P - 2, P, P + 1, 2**448 - 1, 2**447, 2**224, 2**224 - 1, 2**224 + 1,
            (P - 1) // 2, (P + 1) // 2, SQRT_MINUS_D, P - SQRT_MINUS_D] + u1_zero + [P - t for t in u1_zero]
    for t in lone:
        uniform(le(t) + one)
        uniform(one + le(t))
    for t in [1, P - 1, P + 1] + u1_zero:
        assert encode(map_to_group(le(t))) == bytes(56)
    for _ in range(12):
        uniform(rng.bytes(56) + one)

    comment("derivation: halves of p or more, equal halves, halves t and -t, a zero half")
    for i in range(24):
        string = bytearray(rng.bytes(112))
        kind = i % 6
        if kind == 0:
            string[28:56] = b"\xff" * 28
        elif kind == 1:
            string[84:] = b"\xff" * 28
        elif kind == 2:
            string[56:] = string[:56]
        elif kind == 3:
            t = int.from_bytes(string[:56], "little") % P
            string[:56] = le(t)
            string[56:] = le(P - t)
        elif kind == 4:
            string[:56] = bytes(56)
        else:
            string[56:] = bytes(56)
        uniform(bytes(string))

    comment("derivation: halves with one image by different routes, and halves with opposite images")
    same = opposite = 0
    while same < 16 or opposite < 16:
        t1 = int.from_bytes(rng.bytes(56), "little") % P
        image = map_to_group(le(t1))
        preimages = map_preimages(image)
        assert min(t1, P - t1) in preimages
        for t in preimages:
            if t in (t1, P - t1) or same >= 16:
                continue
            string = le(t1) + le(t)
            assert encode(from_uniform_bytes(string)) == encode(add(image, image))
            uniform(string)
            same += 1
        for t in map_preimages(neg(image)):
            if opposite >= 16:
                continue
            string = le(t1) + le(P - t if opposite % 2 else t)
            assert encode(from_uniform_bytes(string)) == bytes(56)
            uniform(string)
            opposite += 1

    comment("derivation: random strings")
    for _ in range(32):
        uniform(rng.bytes(112))

    # -- Sums of products ---------------------------------------------------------

    rng = Stream(b"sums")
    comment("sum of products")
    for i in range(16):
        n = 1 + i % 6
        terms = []
        acc = IDENTITY
        for j in range(n):
            a = [pick(), identity, generator, pick()][(i + j) % 4] if i % 2 else pick()
            k = [rng.below(L), 0, 1, L - 1][(i * 3 + j) % 4] if i % 3 == 0 else rng.below(L)
            if terms and i % 5 == 4:
                a = terms[0][1]
            terms.append((k, a))
            acc = add(acc, scalar_mul(k, a[0]))
        fields = [encode(acc)]
        for k, a in terms:
            fields += [le(k), a[1]]
        emit("sum", *fields)

    comment("a*A + b*G")
    for i in range(20):
        a = [0, 1, L - 1][i] if i < 3 else rng.below(L)
        b = [0, 1, L - 1][i - 3] if 3 <= i < 6 else rng.below(L)
        point = [identity, generator, (neg(G), encode(neg(G)))][i - 6] if 6 <= i < 9 else pick()
        emit("double_base", le(a), point[1], le(b), encode(add(scalar_mul(a, point[0]), scalar_mul(b, G))))

    header = [
        "# decaf448: cases from a model of RFC 9496, section 5, on edwards448 that shares",
        "# no code with tools/ and does not know the curve the crate computes on.",
        "# Generated by tests/conformance_rfc9496_model.py; do not edit by hand.",
        "# Fields: a tag, then the fields that tag calls for.",
        "#   valid e                  the 56 bytes e decode, and encoding the element gives e back",
        "#   invalid e                the 56 bytes e must not decode",
        "#   add a b r                r = a + b, as 56-byte encodings",
        "#   sub a b r                r = a - b",
        "#   neg a r                  r = -a",
        "#   double a r               r = a + a",
        "#   mul k a r                r = k*a, for a canonical 56-byte scalar k",
        "#   basemul k r              r = k*G, for the canonical generator G",
        "#   uniform b r              r = the element derived from the 112 bytes b",
        "#   sum r k1 a1 ... kn an    r = k1*a1 + ... + kn*an",
        "#   double_base a A b r      r = a*A + b*G",
    ]
    return "\n".join(header + lines) + "\n", counts


def main(argv):
    self_check()

    if "--rfc" in argv:
        path = argv[argv.index("--rfc") + 1]
        print("model against the RFC: ok  (%s)" % check_against_rfc(path))

    text, counts = build()
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "conformance_rfc9496_model.txt")
    summary = ", ".join("%s %d" % item for item in sorted(counts.items()))

    if "--check" in argv:
        with open(target, encoding="utf-8") as handle:
            if handle.read() != text:
                print("STALE: %s" % target)
                return 1
        print("ok: %s  (%s)" % (target, summary))
        return 0

    with open(target, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("wrote %s: %d cases, %d bytes  (%s)" % (target, sum(counts.values()), len(text), summary))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
