#!/usr/bin/env python3
"""Reference model of the decaf448 group of RFC 9496, in two representations.

The *RFC model* is section 5 of RFC 9496 taken literally: an element is held
as a point of edwards448, x^2 + y^2 = 1 + D x^2 y^2, in extended coordinates.

The *twisted model* is the representation the Rust crate uses: an element is
held as a point of the twisted curve -x^2 + y^2 = 1 + DHAT x^2 y^2 with
DHAT = D - 1.  Both curves are 2-isogenous images of one Jacobi quartic, and
an encoding is a coordinate on that quartic, so the twisted model can decode,
encode, compare and derive elements directly in its own coordinates.  Its
outputs are byte for byte those of the RFC model; docs/decaf448-twisted.md
has the derivation, and the self-test below is the evidence.

    decaf448_ref.py               run the self-test
    decaf448_ref.py --cases N     self-test with N random cases per property
    decaf448_ref.py --rfc FILE    also compare rfc9496_vectors.py with the RFC
    decaf448_ref.py --constants   print every constant with its 56-bit limbs

A point is a tuple (X, Y, Z, T) of integers modulo P with x = X/Z, y = Y/Z and
X*Y = Z*T.  Nothing here is constant time: the model defines results, not how
to compute them safely.  Only the Python standard library is used.
"""

import argparse
import hashlib
import sys
import time
from collections import namedtuple

import rfc9496_extract
import rfc9496_vectors as rfc

# ---------------------------------------------------------------------------
# The field of integers modulo p
# ---------------------------------------------------------------------------

P = 2**448 - 2**224 - 1

FIELD_BYTES = 56
ELEMENT_BYTES = 56
UNIFORM_BYTES = 112
SCALAR_BYTES = 56


def fe_from_bytes(data):
    """Reads 56 little-endian bytes as a field element; values >= p are reduced."""
    assert len(data) == FIELD_BYTES
    return int.from_bytes(data, "little") % P


def fe_to_bytes(x):
    """The canonical encoding of x: its least non-negative residue, little-endian."""
    return (x % P).to_bytes(FIELD_BYTES, "little")


def fe_invert(x):
    """x^(p-2): the inverse of x, and 0 when x = 0."""
    return pow(x, P - 2, P)


def is_square(x):
    """True if x is a nonzero square modulo p."""
    return pow(x, (P - 1) // 2, P) == 1


def is_negative(x):
    """IS_NEGATIVE of RFC 9496: the least non-negative residue of x is odd."""
    return x % P & 1 == 1


def ct_abs(x):
    """CT_ABS of RFC 9496: -x if x is negative, else x."""
    x %= P
    return P - x if x & 1 else x


def sqrt_ratio_m1(u, v):
    """SQRT_RATIO_M1 of RFC 9496, section 5.2.

    Returns (True, +sqrt(u/v)) if u/v is a nonzero square, (True, 0) if u = 0,
    (False, 0) if v = 0 and u != 0, and (False, +sqrt(-u/v)) otherwise, where
    +sqrt is the non-negative root.
    """
    u %= P
    v %= P
    r = u * pow(u * v, (P - 3) // 4, P) % P
    was_square = v * r * r % P == u
    return was_square, ct_abs(r)


# ---------------------------------------------------------------------------
# Constants, each computed from its definition
# ---------------------------------------------------------------------------

# The d of edwards448, and the three values RFC 9496 derives from it.
D = -39081 % P
ONE_MINUS_D = (1 - D) % P
ONE_MINUS_TWO_D = (1 - 2 * D) % P
MINUS_D = -D % P

# The non-negative square root of -D, and its inverse.
SQRT_MINUS_D = ct_abs(pow(MINUS_D, (P + 1) // 4, P))
INVSQRT_MINUS_D = fe_invert(SQRT_MINUS_D)

# The d of the twisted curve, and the multiples of it the formulas use.
DHAT = (D - 1) % P
TWO_DHAT = 2 * DHAT % P
MINUS_FOUR_DHAT = -4 * DHAT % P

# The order of the group.  The RFC is the only source for this number.
L = rfc.L

# The encoding of the canonical generator.
BASEPOINT_ENCODING = bytes.fromhex(rfc.GENERATOR)

assert P % 4 == 3
assert (ONE_MINUS_D, ONE_MINUS_TWO_D, MINUS_D) == (39082, 78163, 39081)
assert SQRT_MINUS_D * SQRT_MINUS_D % P == MINUS_D and not is_negative(SQRT_MINUS_D)
assert SQRT_MINUS_D * INVSQRT_MINUS_D % P == 1
assert (DHAT + 39082) % P == 0 and (TWO_DHAT + 78164) % P == 0 and MINUS_FOUR_DHAT == 156328
assert (D, ONE_MINUS_D, ONE_MINUS_TWO_D) == (rfc.D, rfc.ONE_MINUS_D, rfc.ONE_MINUS_TWO_D)
assert (SQRT_MINUS_D, INVSQRT_MINUS_D) == (rfc.SQRT_MINUS_D, rfc.INVSQRT_MINUS_D)

# ---------------------------------------------------------------------------
# Helpers shared by the two models
# ---------------------------------------------------------------------------

# Why a 56-byte string is not the encoding of an element, in the order RFC 9496
# section 5.3.1 makes its checks.
REJECT_REASONS = ("noncanonical", "negative", "nonsquare")

# The invalid encodings of RFC 9496 Appendix B.2, under the reason for each group.
RFC_INVALID_ENCODINGS = (
    ("noncanonical", rfc.INVALID_NONCANONICAL),
    ("negative", rfc.INVALID_NEGATIVE),
    ("nonsquare", rfc.INVALID_NONSQUARE),
)


def _scalar_mul(k, point, identity, add, double):
    """k * point by left-to-right double-and-add; k is any non-negative integer."""
    assert k >= 0
    acc = identity
    for bit in bin(k)[2:]:
        acc = double(acc)
        if bit == "1":
            acc = add(acc, point)
    return acc


def _parse_s(data):
    """Steps 1 and 2 of Decode: the integer s, or the reason it is rejected."""
    assert len(data) == ELEMENT_BYTES
    s = int.from_bytes(data, "little")
    if s >= P:
        return None, "noncanonical"
    if is_negative(s):
        return None, "negative"
    return s, None


def _elligator(data):
    """Step 2 of MAP: the values w0, w1, w2, w3 of RFC 9496 section 5.3.4.

    They describe the point (|s|, -w3) of the Jacobi quartic through
    w0 = 2|s|, w1 = s^2 + 1 and w2 = s^2 - 1.  The two models differ only in
    how they carry that point to their curve.
    """
    t = fe_from_bytes(data)
    r = -t * t % P
    u0 = D * (r - 1) % P
    u1 = (u0 + 1) * (u0 - r) % P
    was_square, v = sqrt_ratio_m1(ONE_MINUS_TWO_D, (r + 1) * u1)
    v_prime = v if was_square else t * v % P
    sgn = 1 if was_square else -1
    s = v_prime * (r + 1) % P
    w0 = 2 * ct_abs(s) % P
    w1 = (s * s + 1) % P
    w2 = (s * s - 1) % P
    w3 = (v_prime * s * (r - 1) * ONE_MINUS_TWO_D + sgn) % P
    return w0, w1, w2, w3


# ---------------------------------------------------------------------------
# The RFC model: internal points on edwards448, a = 1, d = D
# ---------------------------------------------------------------------------

RFC_IDENTITY = (0, 1, 1, 0)


def rfc_add(p1, p2):
    """The sum of two points of edwards448.

    The addition law of x^2 + y^2 = 1 + D x^2 y^2 is complete because D is not
    a square, so this one formula serves every pair of points.
    """
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = x1 * x2 % P
    b = y1 * y2 % P
    c = D * t1 * t2 % P
    d = z1 * z2 % P
    e = ((x1 + y1) * (x2 + y2) - a - b) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b - a) % P
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def rfc_double(p1):
    """2 * p1."""
    return rfc_add(p1, p1)


def rfc_neg(p1):
    """-p1."""
    x, y, z, t = p1
    return (-x % P, y, z, -t % P)


def rfc_sub(p1, p2):
    """p1 - p2."""
    return rfc_add(p1, rfc_neg(p2))


def rfc_scalar_mul(k, p1):
    """k * p1."""
    return _scalar_mul(k, p1, RFC_IDENTITY, rfc_add, rfc_double)


def rfc_decode_checked(data):
    """Decode of RFC 9496 section 5.3.1.

    Returns (point, None) for a valid encoding and (None, reason) otherwise,
    with reason one of REJECT_REASONS.
    """
    s, reason = _parse_s(data)
    if reason:
        return None, reason
    ss = s * s % P
    u1 = (1 + ss) % P
    u2 = (u1 * u1 - 4 * D * ss) % P
    was_square, invsqrt = sqrt_ratio_m1(1, u2 * u1 * u1)
    u3 = ct_abs(2 * s * invsqrt * u1 * SQRT_MINUS_D)
    x = u3 * invsqrt * u2 * INVSQRT_MINUS_D % P
    y = (1 - ss) * invsqrt * u1 % P
    t = x * y % P
    if not was_square:
        return None, "nonsquare"
    return (x, y, 1, t), None


def rfc_decode(data):
    """Decode of RFC 9496 section 5.3.1: a point, or None."""
    return rfc_decode_checked(data)[0]


def rfc_encode(p1):
    """Encode of RFC 9496 section 5.3.2."""
    x0, y0, z0, t0 = p1
    u1 = (x0 + t0) * (x0 - t0) % P
    _, invsqrt = sqrt_ratio_m1(1, u1 * ONE_MINUS_D * x0 * x0)
    ratio = ct_abs(invsqrt * u1 * SQRT_MINUS_D)
    u2 = (INVSQRT_MINUS_D * ratio * z0 - t0) % P
    s = ct_abs(ONE_MINUS_D * invsqrt * x0 * u2)
    return fe_to_bytes(s)


def rfc_equals(p1, p2):
    """Equals of RFC 9496 section 5.3.3."""
    return (p1[0] * p2[1] - p1[1] * p2[0]) % P == 0


def rfc_map(data):
    """MAP of RFC 9496 section 5.3.4, on a 56-byte string."""
    w0, w1, w2, w3 = _elligator(data)
    return (w0 * w3 % P, w2 * w1 % P, w1 * w3 % P, w0 * w2 % P)


def rfc_from_uniform_bytes(data):
    """The element derivation function of RFC 9496 section 5.3.4."""
    assert len(data) == UNIFORM_BYTES
    return rfc_add(rfc_map(data[:56]), rfc_map(data[56:]))


# ---------------------------------------------------------------------------
# The twisted model: internal points on -x^2 + y^2 = 1 + DHAT x^2 y^2
# ---------------------------------------------------------------------------
#
# Invariant.  Every point this model produces is an affine point of the
# twisted curve that lies in H = 2 * E-hat(F_p), the subgroup of order 2l made
# of the l-torsion and its translate by the 2-torsion point (0, -1).  A group
# element is a coset {P, P + (0, -1)} of H.  The points at infinity have order
# 4 and so are outside H; the unified addition below fails only when the sum
# or the difference of its operands is at infinity, which cannot happen in H.
# is_valid_tw() tests the invariant.

TW_IDENTITY = (0, 1, 1, 0)

# The point of order two that an element's two representatives differ by.
TW_TORSION = (0, P - 1, 1, 0)

# How many additions and doublings have completed, and how many met a zero
# denominator instead: the self-test reports the totals.
_formula_calls = {"add": 0, "double": 0, "exceptional": 0}


class ExceptionalCase(ArithmeticError):
    """A twisted addition formula met a zero denominator."""


def _complete_tw(kind, e, f, g, h):
    # The completed point ((e : g), (h : f)) as an extended one.  Its f and g
    # are the denominators of the affine formulas.
    if f == 0 or g == 0:
        _formula_calls["exceptional"] += 1
        raise ExceptionalCase("zero denominator in a twisted addition formula")
    _formula_calls[kind] += 1
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def add_tw(p1, p2):
    """The sum of two twisted points: the unified extended formulas for a = -1.

    Raises ExceptionalCase on a zero denominator, which the invariant rules
    out for operands in H.
    """
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = t1 * TWO_DHAT * t2 % P
    d = 2 * z1 * z2 % P
    return _complete_tw("add", (b - a) % P, (d - c) % P, (d + c) % P, (b + a) % P)


def double_tw(p1):
    """2 * p1 by the dedicated doubling formulas for a = -1."""
    x, y, z, _ = p1
    xx = x * x % P
    yy = y * y % P
    zz2 = 2 * z * z % P
    e = ((x + y) * (x + y) - yy - xx) % P
    g = (yy - xx) % P
    return _complete_tw("double", e, (zz2 - g) % P, g, (yy + xx) % P)


def neg_tw(p1):
    """-p1."""
    x, y, z, t = p1
    return (-x % P, y, z, -t % P)


def sub_tw(p1, p2):
    """p1 - p2."""
    return add_tw(p1, neg_tw(p2))


def torque_tw(p1):
    """p1 + (0, -1): the other representative of the same element."""
    x, y, z, t = p1
    return (-x % P, -y % P, z, t)


def scalar_mul_tw(k, p1):
    """k * p1."""
    return _scalar_mul(k, p1, TW_IDENTITY, add_tw, double_tw)


def to_cached_tw(p2):
    """The cached form (Y + X, Y - X, Z, 2 DHAT T) of an addend."""
    x, y, z, t = p2
    return ((y + x) % P, (y - x) % P, z, TWO_DHAT * t % P)


def add_cached_tw(p1, c2):
    """p1 + p2, with p2 given in cached form."""
    x1, y1, z1, t1 = p1
    y_plus_x, y_minus_x, z2, t2d = c2
    pp = (y1 + x1) * y_plus_x % P
    mm = (y1 - x1) * y_minus_x % P
    tt2d = t1 * t2d % P
    zz2 = 2 * z1 * z2 % P
    return _complete_tw("add", (pp - mm) % P, (zz2 - tt2d) % P, (zz2 + tt2d) % P, (pp + mm) % P)


def sub_cached_tw(p1, c2):
    """p1 - p2, with p2 given in cached form."""
    x1, y1, z1, t1 = p1
    y_plus_x, y_minus_x, z2, t2d = c2
    pm = (y1 + x1) * y_minus_x % P
    mp = (y1 - x1) * y_plus_x % P
    tt2d = t1 * t2d % P
    zz2 = 2 * z1 * z2 % P
    return _complete_tw("add", (pm - mp) % P, (zz2 + tt2d) % P, (zz2 - tt2d) % P, (pm + mp) % P)


def to_affine_niels_tw(p2):
    """The affine cached form (y + x, y - x, 2 DHAT x y) of an addend."""
    x, y, z, _ = p2
    z_inv = fe_invert(z)
    x, y = x * z_inv % P, y * z_inv % P
    return ((y + x) % P, (y - x) % P, TWO_DHAT * x * y % P)


def add_affine_niels_tw(p1, n2):
    """p1 + p2, with p2 given in affine cached form."""
    return add_cached_tw(p1, (n2[0], n2[1], 1, n2[2]))


def sub_affine_niels_tw(p1, n2):
    """p1 - p2, with p2 given in affine cached form."""
    return sub_cached_tw(p1, (n2[0], n2[1], 1, n2[2]))


def decode_tw_checked(data):
    """Decode, directly to the twisted curve.

    Accepts and rejects exactly the strings rfc_decode_checked() does, for the
    same reasons.  Returns (point, None) or (None, reason).
    """
    s, reason = _parse_s(data)
    if reason:
        return None, reason
    ss = s * s % P
    u1 = (1 - ss) % P
    u2 = (u1 * u1 + MINUS_FOUR_DHAT * ss) % P
    was_square, invsqrt = sqrt_ratio_m1(1, u2 * u1 * u1)
    u3 = invsqrt * u1 % P
    u4 = 2 * s * u3 % P
    x = u4 * invsqrt * u2 % P
    y = (1 + ss) * u3 % P
    if is_negative(u4 * SQRT_MINUS_D):
        y = -y % P
    t = x * y % P
    if not was_square:
        return None, "nonsquare"
    return (x, y, 1, t), None


def decode_tw(data):
    """Decode, directly to the twisted curve: a point, or None."""
    return decode_tw_checked(data)[0]


def encode_tw(p1):
    """Encode, directly from the twisted curve."""
    x0, _, z0, t0 = p1
    u1 = (x0 + t0) * (x0 - t0) % P
    _, invsqrt = sqrt_ratio_m1(1, u1 * x0 * x0)
    ratio = ct_abs(invsqrt * u1)
    u2 = (ratio * z0 - SQRT_MINUS_D * t0) % P
    s = ct_abs(invsqrt * x0 * u2)
    return fe_to_bytes(s)


def eq_tw(p1, p2):
    """Equals: true when two twisted points represent the same element."""
    return (p1[0] * p2[1] - p1[1] * p2[0]) % P == 0


def map_tw(data):
    """MAP on a 56-byte string, directly to the twisted curve."""
    w0, w1, w2, w3 = _elligator(data)
    return (w0 * w3 % P, w2 * w1 % P, w2 * w3 % P, w0 * w1 % P)


def from_uniform_bytes_tw(data):
    """The element derivation function, directly to the twisted curve."""
    assert len(data) == UNIFORM_BYTES
    return add_tw(map_tw(data[:56]), map_tw(data[56:]))


def is_on_curve_tw(p1):
    """True if p1 is an affine point of the twisted curve with consistent T."""
    x, y, z, t = p1
    return z % P != 0 and (x * y - z * t) % P == 0 and (y * y - x * x - z * z - DHAT * t * t) % P == 0


def is_valid_tw(p1):
    """The invariant of the twisted model: p1 is on the curve and lies in H.

    A point of the curve is in H exactly when x = 0 or 1 - y^2 is a square,
    since that is when it has a preimage on the Jacobi quartic.
    """
    x, y, z, _ = p1
    return is_on_curve_tw(p1) and (x % P == 0 or is_square(z * z - y * y))


def has_order_dividing_2l_tw(p1):
    """The invariant again, from the definition of H: l * p1 is (0, 1) or (0, -1)."""
    return scalar_mul_tw(L, p1)[0] == 0


def _basepoint_tw():
    # Of the two representatives of the generator, the one of order exactly l.
    g = decode_tw(BASEPOINT_ENCODING)
    for candidate in (g, torque_tw(g)):
        x, y, z, _ = scalar_mul_tw(L, candidate)
        if x == 0 and y == z:
            return candidate
    raise AssertionError("no representative of the generator has order l")


# The generator in twisted affine coordinates: (x, y, 1, x * y), of order l.
TW_BASEPOINT = _basepoint_tw()
TW_BASEPOINT_X, TW_BASEPOINT_Y, _, TW_BASEPOINT_T = TW_BASEPOINT

# Both coordinates are the non-negative roots: x^2 = 5/4 and y^2 = 9/195414.
assert TW_BASEPOINT_X == 2**447 - 2**224 - 2**223 and 4 * TW_BASEPOINT_X**2 % P == 5
assert 195414 * TW_BASEPOINT_Y**2 % P == 9 and not is_negative(TW_BASEPOINT_X) and not is_negative(TW_BASEPOINT_Y)
assert encode_tw(TW_BASEPOINT) == BASEPOINT_ENCODING

# ---------------------------------------------------------------------------
# The two models behind one interface
# ---------------------------------------------------------------------------

Model = namedtuple(
    "Model",
    "name identity basepoint add sub double neg scalar_mul decode_checked encode equals map from_uniform_bytes",
)

RFC = Model(
    name="RFC",
    identity=RFC_IDENTITY,
    basepoint=rfc_decode(BASEPOINT_ENCODING),
    add=rfc_add,
    sub=rfc_sub,
    double=rfc_double,
    neg=rfc_neg,
    scalar_mul=rfc_scalar_mul,
    decode_checked=rfc_decode_checked,
    encode=rfc_encode,
    equals=rfc_equals,
    map=rfc_map,
    from_uniform_bytes=rfc_from_uniform_bytes,
)

TWISTED = Model(
    name="twisted",
    identity=TW_IDENTITY,
    basepoint=TW_BASEPOINT,
    add=add_tw,
    sub=sub_tw,
    double=double_tw,
    neg=neg_tw,
    scalar_mul=scalar_mul_tw,
    decode_checked=decode_tw_checked,
    encode=encode_tw,
    equals=eq_tw,
    map=map_tw,
    from_uniform_bytes=from_uniform_bytes_tw,
)

# ---------------------------------------------------------------------------
# Limbs, and a deterministic source of test inputs
# ---------------------------------------------------------------------------


def to_limbs(x, bits, count):
    """The integer x as `count` little-endian limbs of `bits` bits each."""
    assert 0 <= x < 1 << (bits * count)
    return [(x >> (bits * i)) & ((1 << bits) - 1) for i in range(count)]


def limbs56(x):
    """x as eight 56-bit little-endian limbs: the layout of FieldElement56 and Scalar56."""
    return to_limbs(x, 56, 8)


class Stream:
    """A reproducible stream of test inputs: SHAKE256 of a label and a counter."""

    def __init__(self, label):
        self._label = label.encode()
        self._counter = 0

    def bytes(self, n):
        """The next n pseudorandom bytes."""
        self._counter += 1
        return hashlib.shake_256(b"%s/%d" % (self._label, self._counter)).digest(n)

    def bits(self, k):
        """The next pseudorandom integer below 2^k."""
        return int.from_bytes(self.bytes((k + 7) // 8), "little") >> (-k % 8)

    def below(self, bound):
        """The next pseudorandom integer below `bound`, with negligible bias."""
        return int.from_bytes(self.bytes((bound.bit_length() + 135) // 8), "little") % bound


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------


class _Skipped(Exception):
    """A group of checks could not run; the message says why."""


def _is_probable_prime(n):
    # Miller-Rabin to fixed bases: enough to catch a mangled constant.
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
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


def _affine(p1):
    z_inv = fe_invert(p1[2])
    return p1[0] * z_inv % P, p1[1] * z_inv % P


def _same_point(p1, p2):
    # Equality of projective points, which is finer than equality of elements.
    return all((p1[i] * p2[2] - p2[i] * p1[2]) % P == 0 for i in (0, 1, 3))


def _test_constants():
    # Quadratic characters the construction rests on.
    assert not is_square(-1) and not is_square(D) and not is_square(ONE_MINUS_D)
    assert is_square(MINUS_D) and is_square(DHAT)
    # l is prime, and Hasse's interval for the order of a curve over F_p is
    # shorter than l and contains 4l.  Both curves have a point of order l, so
    # both have exactly 4l points.
    assert _is_probable_prime(L)
    assert (4 * L - (P + 1)) ** 2 <= 4 * P and 16 * P < L * L
    for model in (RFC, TWISTED):
        assert model.encode(model.scalar_mul(L, model.basepoint)) == bytes(ELEMENT_BYTES)
        assert model.encode(model.basepoint) == BASEPOINT_ENCODING
    # The twisted generator is the representative of order exactly l, and the
    # other one is what Decode returns for the generator's encoding.
    assert _same_point(scalar_mul_tw(L, TW_BASEPOINT), TW_IDENTITY)
    assert is_valid_tw(TW_BASEPOINT) and TW_BASEPOINT[2] == 1
    assert decode_tw(BASEPOINT_ENCODING) == torque_tw(TW_BASEPOINT)
    return "5 constants of RFC 9496 section 5.1 recomputed and matched; l prime, l*G = identity in both models"


def _test_rfc_text(path):
    found = rfc9496_extract.find_rfc_text(path)
    if found is None:
        assert path is None, "no RFC text at %s" % path
        raise _Skipped("no RFC text found (pass --rfc FILE), so rfc9496_vectors.py was not compared with it")
    assert rfc9496_extract.matches_module(rfc9496_extract.extract(found), rfc), "rfc9496_vectors.py is stale"
    return "rfc9496_vectors.py matches %s" % found


def _test_sqrt_ratio(rng, n):
    for _ in range(n):
        r, v = rng.below(P - 1) + 1, rng.below(P - 1) + 1
        assert sqrt_ratio_m1(r * r * v, v) == (True, ct_abs(r))
        assert sqrt_ratio_m1(-r * r * v, v) == (False, ct_abs(r))
        assert sqrt_ratio_m1(0, v) == (True, 0)
        assert sqrt_ratio_m1(r, 0) == (False, 0)
    assert sqrt_ratio_m1(0, 0) == (True, 0)
    return "%d random cases of each of the four outcomes" % n


def _test_rfc_vectors(model):
    # B.1: multiples of the generator, by repeated addition and by scalar_mul.
    acc = model.identity
    for k, expected in enumerate(rfc.MULTIPLES):
        assert model.encode(acc).hex() == expected
        assert model.encode(model.scalar_mul(k, model.basepoint)).hex() == expected
        point, reason = model.decode_checked(bytes.fromhex(expected))
        assert reason is None and model.equals(point, acc) and model.encode(point).hex() == expected
        acc = model.add(acc, model.basepoint)
    # B.2: invalid encodings, each rejected for the reason its heading gives.
    invalid = 0
    for expected_reason, encodings in RFC_INVALID_ENCODINGS:
        for encoding in encodings:
            assert model.decode_checked(bytes.fromhex(encoding)) == (None, expected_reason)
            invalid += 1
    # B.3: element derivation, and Decode then Encode of its outputs.
    for source, expected in rfc.UNIFORM:
        derived = model.from_uniform_bytes(bytes.fromhex(source))
        assert model.encode(derived).hex() == expected
        point, reason = model.decode_checked(bytes.fromhex(expected))
        assert reason is None and model.equals(point, derived) and model.encode(point).hex() == expected
    return "%d multiples, %d invalid encodings, %d derivations" % (len(rfc.MULTIPLES), invalid, len(rfc.UNIFORM))


def _quartic(s):
    # The right-hand side of the Jacobi quartic t^2 = s^4 + 2 (1 - 2D) s^2 + 1.
    return (pow(s, 4, P) + 2 * ONE_MINUS_TWO_D * s * s + 1) % P


def _isogeny(a, s, t):
    # The image (2s / (1 + a s^2), (1 - a s^2) / t) of a point of the quartic:
    # on edwards448 for a = 1, on the twisted curve for a = -1.
    x, y = 2 * s * fe_invert(1 + a * s * s) % P, (1 - a * s * s) * fe_invert(t) % P
    return (x, y, 1, x * y % P)


def _test_jacobi_quartic(rng, n):
    """An encoding is a point of the Jacobi quartic; each model holds an image of it."""
    same_pair = lambda p1, p2: _same_point(p1, p2) or _same_point(p1, torque_tw(p2))
    done = 0
    while done < n:
        s = 2 * (1 + rng.below((P - 3) // 2))  # even, nonzero, below p - 1
        data = fe_to_bytes(s)
        on_e, reason = rfc_decode_checked(data)
        # Accepted exactly when the quartic has a point with this s.
        assert _quartic(s) != 0 and (reason is None) == is_square(_quartic(s))
        assert _quartic(s) == ((1 - s * s) ** 2 + MINUS_FOUR_DHAT * s * s) % P
        if reason:
            continue
        on_twist = decode_tw(data)
        # Of the two roots, t is the one with 2 s SQRT_MINUS_D / t non-negative.
        # decode_tw returns the image of (s, t) itself, not its other representative.
        t = pow(_quartic(s), (P + 1) // 4, P)
        if is_negative(2 * s * SQRT_MINUS_D * fe_invert(t)):
            t = P - t
        assert on_twist == _isogeny(-1, s, t)
        # The coset of (s, t) by the 2-torsion of the quartic lands in one pair
        # {P, P + (0, -1)} on each curve: the pair that Decode returns a member of.
        s_inv = fe_invert(s)
        for s2, t2 in ((s, t), (-s, -t), (s_inv, -t * s_inv * s_inv), (-s_inv, t * s_inv * s_inv)):
            assert _quartic(s2) == t2 * t2 % P
            assert same_pair(on_e, _isogeny(1, s2, t2)) and same_pair(on_twist, _isogeny(-1, s2, t2))
        # The other root gives the negative of the element.
        assert same_pair(rfc_neg(on_e), _isogeny(1, s, -t)) and same_pair(neg_tw(on_twist), _isogeny(-1, s, -t))
        done += 1
    return "%d encodings traced through both 2-isogenies" % n


def _test_equivalence(rng, n):
    """Byte-identical outputs of the two models on random elements."""
    binary = ((rfc_add, add_tw), (rfc_sub, sub_tw))
    unary = ((rfc_double, double_tw), (rfc_neg, neg_tw))
    q_rfc, q_tw, q_enc = RFC.basepoint, TW_BASEPOINT, BASEPOINT_ENCODING
    equal = unequal = 0
    for i in range(n):
        # Element derivation.
        source = rng.bytes(UNIFORM_BYTES)
        p_rfc, p_tw = rfc_from_uniform_bytes(source), from_uniform_bytes_tw(source)
        p_enc = rfc_encode(p_rfc)
        assert encode_tw(p_tw) == p_enc
        # Decode, then encode.
        d_rfc, d_tw = rfc_decode(p_enc), decode_tw(p_enc)
        assert rfc_encode(d_rfc) == p_enc and encode_tw(d_tw) == p_enc
        assert is_valid_tw(p_tw) and is_valid_tw(d_tw)
        # Arithmetic, on representatives of varying shape: derived (Z != 1) or
        # decoded (Z = 1), and on the twisted side either member of the coset.
        a_rfc, a_tw = (p_rfc, p_tw) if i % 2 else (d_rfc, d_tw)
        if i % 3 == 0:
            a_tw = torque_tw(a_tw)
        for f_rfc, f_tw in binary:
            assert rfc_encode(f_rfc(a_rfc, q_rfc)) == encode_tw(f_tw(a_tw, q_tw))
        for f_rfc, f_tw in unary:
            assert rfc_encode(f_rfc(a_rfc)) == encode_tw(f_tw(a_tw))
        # Equality and inequality.
        sum_rfc, sum_tw = rfc_add(a_rfc, q_rfc), add_tw(a_tw, q_tw)
        pairs = (
            (d_rfc, p_rfc, d_tw, p_tw, True),
            (rfc_sub(sum_rfc, q_rfc), p_rfc, sub_tw(sum_tw, q_tw), p_tw, True),
            (p_rfc, q_rfc, p_tw, q_tw, p_enc == q_enc),
            (p_rfc, rfc_neg(p_rfc), p_tw, neg_tw(p_tw), p_enc == bytes(ELEMENT_BYTES)),
            (sum_rfc, p_rfc, sum_tw, p_tw, q_enc == bytes(ELEMENT_BYTES)),
        )
        for l_rfc, r_rfc, l_tw, r_tw, expected in pairs:
            assert rfc_equals(l_rfc, r_rfc) == expected and eq_tw(l_tw, r_tw) == expected
            assert rfc_equals(r_rfc, l_rfc) == expected and eq_tw(r_tw, l_tw) == expected
            equal, unequal = equal + expected, unequal + (not expected)
        q_rfc, q_tw, q_enc = p_rfc, p_tw, p_enc
    return (
        "%d derivations, %d decode-encode round trips, %d each of P+Q, P-Q, 2P, -P, "
        "%d equal and %d unequal pairs" % (n, n, n, equal, unequal)
    )


def _test_small_elements():
    # Every pair from a handful of special elements, through all operations.
    encodings = [bytes(ELEMENT_BYTES)] + [bytes.fromhex(m) for m in rfc.MULTIPLES[1:4]]
    encodings += [rfc_encode(rfc_scalar_mul(L - k, RFC.basepoint)) for k in (1, 2)]
    pairs = 0
    for a_enc in encodings:
        for b_enc in encodings:
            a_rfc, b_rfc, a_tw, b_tw = rfc_decode(a_enc), rfc_decode(b_enc), decode_tw(a_enc), decode_tw(b_enc)
            for b_rep in (b_tw, torque_tw(b_tw)):
                assert rfc_encode(rfc_add(a_rfc, b_rfc)) == encode_tw(add_tw(a_tw, b_rep))
                assert rfc_encode(rfc_sub(a_rfc, b_rfc)) == encode_tw(sub_tw(a_tw, b_rep))
                assert rfc_equals(a_rfc, b_rfc) == eq_tw(a_tw, b_rep) == (a_enc == b_enc)
            assert rfc_encode(rfc_double(a_rfc)) == encode_tw(double_tw(a_tw))
            assert rfc_encode(rfc_neg(a_rfc)) == encode_tw(neg_tw(a_tw))
            pairs += 1
    return "%d pairs of identity, G, 2G, 3G, -G, -2G" % pairs


def _test_scalar_mul(rng, n):
    for k in list(range(16)) + [L - 1, L, L + 1, 2**446 - 1, 2**448 - 1]:
        expected = rfc_encode(rfc_scalar_mul(k, RFC.basepoint))
        assert encode_tw(scalar_mul_tw(k, TW_BASEPOINT)) == expected
        if k < 16:
            assert expected.hex() == rfc.MULTIPLES[k]
    for _ in range(n):
        k = rng.bits(446)
        assert rfc_encode(rfc_scalar_mul(k, RFC.basepoint)) == encode_tw(scalar_mul_tw(k, TW_BASEPOINT))
    # Other bases: a derived point and its decoded form.
    other = max(n // 30, 20)
    for i in range(other):
        k, source = rng.bits(446), rng.bytes(UNIFORM_BYTES)
        p_rfc, p_tw = rfc_from_uniform_bytes(source), from_uniform_bytes_tw(source)
        if i % 2:
            p_tw = decode_tw(encode_tw(p_tw))
        assert rfc_encode(rfc_scalar_mul(k, p_rfc)) == encode_tw(scalar_mul_tw(k, p_tw))
    return "k*G for k = 0..15 and 5 edge scalars, %d random 446-bit k; k*P for %d random k, P" % (n, other)


def _test_map(rng, n):
    # MAP alone, before the two halves are added, including its special inputs.
    root = lambda x: pow(x, (P + 1) // 4, P)
    special = [0, 1, P - 1, 2, P - 2, 2**224, 2**448 - 1, P, P + 1, 2**448 - 2**224]
    special += [root(ONE_MINUS_D * fe_invert(D)), root(D * fe_invert(ONE_MINUS_D))]
    inputs = [x.to_bytes(FIELD_BYTES, "little") for x in special] + [rng.bytes(FIELD_BYTES) for _ in range(n)]
    for data in inputs:
        # MAP finds the point (|s|, -w3) of the Jacobi quartic, with w1 = s^2 + 1.
        _, w1, _, w3 = _elligator(data)
        assert ((w1 - 1) ** 2 + 2 * ONE_MINUS_TWO_D * (w1 - 1) + 1 - w3 * w3) % P == 0
        on_twist = map_tw(data)
        assert is_valid_tw(on_twist)
        assert encode_tw(on_twist) == rfc_encode(rfc_map(data))
        assert encode_tw(on_twist) == encode_tw(map_tw(fe_to_bytes(fe_from_bytes(data))))
        assert encode_tw(on_twist) == encode_tw(map_tw(fe_to_bytes(-fe_from_bytes(data))))
    # MAP ends with s = 0, and so with the identity, for seven inputs: t = 0,
    # where the ratio (1 - 2D) / (D * DHAT) is not a square and v_prime is
    # t * v; t = 1 and -1, where r + 1 = 0; and the four roots of
    # (u0 + 1) * (u0 - r) = 0.  Both models agree on them, and on no others.
    assert not is_square(ONE_MINUS_TWO_D * fe_invert(D * DHAT))
    roots = special[-2:]
    to_identity = [0, 1, P - 1] + roots + [P - x for x in roots]
    assert len(set(to_identity)) == 7
    identity = bytes(ELEMENT_BYTES)
    for x in to_identity:
        data = x.to_bytes(FIELD_BYTES, "little")
        assert encode_tw(map_tw(data)) == rfc_encode(rfc_map(data)) == identity
    for data in inputs:
        if fe_from_bytes(data) not in to_identity:
            assert encode_tw(map_tw(data)) != identity
    # Hence the element derivation function returns the identity for the
    # all-zero string, and for any two halves that are among the seven modulo p.
    halves = [x.to_bytes(FIELD_BYTES, "little") for x in to_identity + [P, P + 1]]
    assert halves[0] + halves[0] == bytes(UNIFORM_BYTES)
    for low in halves:
        for high in halves:
            assert encode_tw(from_uniform_bytes_tw(low + high)) == identity
            assert rfc_encode(rfc_from_uniform_bytes(low + high)) == identity
    return "%d special and %d random inputs; the 7 inputs that give the identity, and their %d pairs" % (
        len(special),
        n,
        len(halves) ** 2,
    )


def _test_rejection(rng, n):
    """The two models reject exactly the same strings, for the same reasons."""
    cases = []
    for expected_reason, encodings in RFC_INVALID_ENCODINGS:
        cases += [(bytes.fromhex(e), expected_reason) for e in encodings]
    # Boundaries.  s = p - 1 is the one accepted-looking s with 1 - s^2 = 0.
    cases += [(x.to_bytes(ELEMENT_BYTES, "little"), reason) for x, reason in (
        (0, None), (1, "negative"), (P - 1, "nonsquare"), (P - 2, "negative"),
        (P, "noncanonical"), (P + 1, "noncanonical"), (2**448 - 1, "noncanonical"),
    )]
    structured = max(n // 10, 50)
    for _ in range(structured):
        valid = rfc_encode(rfc_from_uniform_bytes(rng.bytes(UNIFORM_BYTES)))
        s = int.from_bytes(valid, "little")
        cases.append((valid, None))
        cases.append((fe_to_bytes(-s), "negative"))
        cases.append(((P + rng.below(2**224 + 1)).to_bytes(ELEMENT_BYTES, "little"), "noncanonical"))
    known = len(cases)
    # Uniform strings, a quarter of which decode, and uniform strings with an
    # even first byte, half of which decode.
    cases += [(rng.bytes(ELEMENT_BYTES), "?") for _ in range(n // 2)]
    for _ in range(n):
        data = rng.bytes(ELEMENT_BYTES)
        cases.append((bytes([data[0] & 0xFE]) + data[1:], "?"))
    tally = dict.fromkeys((None,) + REJECT_REASONS, 0)
    for data, expected_reason in cases:
        on_e, reason = rfc_decode_checked(data)
        on_twist, reason_tw = decode_tw_checked(data)
        assert reason == reason_tw and (expected_reason in ("?", reason))
        assert (on_e is None) == (on_twist is None) == (reason is not None)
        if reason is None:
            assert rfc_encode(on_e) == data and encode_tw(on_twist) == data and is_valid_tw(on_twist)
        tally[reason] += 1
    return "%d strings (%d constructed, %d random): %d valid, %d noncanonical, %d negative, %d nonsquare" % (
        len(cases), known, len(cases) - known,
        tally[None], tally["noncanonical"], tally["negative"], tally["nonsquare"],
    )


def _test_invariant(rng, n):
    """The twisted points stay in H, and unified addition is exception-free there."""
    sqrt_dhat = pow(DHAT, (P + 1) // 4, P)
    assert sqrt_dhat * sqrt_dhat % P == DHAT
    assert is_valid_tw(TW_IDENTITY) and is_valid_tw(TW_TORSION) and _same_point(double_tw(TW_TORSION), TW_IDENTITY)
    additions = definitive = outside = 0
    q = TW_BASEPOINT
    for i in range(n):
        source = rng.bytes(UNIFORM_BYTES)
        mapped = map_tw(source[:56])
        derived = from_uniform_bytes_tw(source)
        decoded = decode_tw(encode_tw(derived))
        # Every way a point enters the model lands in H.
        for point in (mapped, derived, decoded):
            assert is_valid_tw(point)
            if i % 10 == 0:
                assert has_order_dividing_2l_tw(point)
                definitive += 1
        before = _formula_calls["add"]
        for p in (mapped, derived, decoded):
            # add_tw raises on a zero denominator, so each call is a check.
            assert _same_point(add_tw(p, p), double_tw(p))
            assert _same_point(add_tw(p, neg_tw(p)), TW_IDENTITY)
            assert _same_point(add_tw(p, TW_IDENTITY), p) and _same_point(add_tw(TW_IDENTITY, p), p)
            # Operands that differ by the 2-torsion point, in either order.
            assert _same_point(add_tw(p, TW_TORSION), torque_tw(p))
            assert _same_point(add_tw(TW_TORSION, p), torque_tw(p))
            assert _same_point(add_tw(p, torque_tw(p)), torque_tw(double_tw(p)))
            assert _same_point(add_tw(torque_tw(p), p), torque_tw(double_tw(p)))
            assert _same_point(add_tw(p, torque_tw(neg_tw(p))), TW_TORSION)
            assert _same_point(double_tw(torque_tw(p)), double_tw(p))
            for result in (add_tw(p, q), sub_tw(p, q), add_tw(torque_tw(p), q), add_tw(q, p)):
                assert is_on_curve_tw(result)
            assert is_valid_tw(add_tw(p, q)) and is_valid_tw(double_tw(p)) and is_valid_tw(neg_tw(p))
            # The 2-torsion point changes neither the encoding nor equality.
            for same in (torque_tw(p), add_tw(p, TW_TORSION)):
                assert encode_tw(same) == encode_tw(p) and eq_tw(same, p) and eq_tw(p, same)
                assert eq_tw(same, q) == eq_tw(p, q) and is_valid_tw(same)
        additions += _formula_calls["add"] - before
        # Outside H the same formulas do fail, and Equals is not to be trusted.
        # (x, y) -> (1 / (c y), 1 / (c x)) with c^2 = DHAT sends P to T4 - P for
        # a point at infinity T4.  Doubling shows 2 * T4 = (0, -1): T4 has order
        # 4, so it is not in H, and neither is T4 - P.
        if i % 5 == 0:
            x, y = _affine(derived)
            x4, y4 = fe_invert(sqrt_dhat * y), fe_invert(sqrt_dhat * x)
            stray = (x4, y4, 1, x4 * y4 % P)
            assert is_on_curve_tw(stray) and not is_valid_tw(stray)
            assert _same_point(double_tw(stray), torque_tw(neg_tw(double_tw(derived))))
            assert eq_tw(stray, derived) and encode_tw(stray) != encode_tw(derived)
            for f in (add_tw, sub_tw):
                try:
                    f(derived, stray)
                except ExceptionalCase:
                    outside += 1
                else:
                    raise AssertionError("expected an exceptional case outside H")
        q = derived
    return (
        "%d points (mapped, derived, decoded) in H, %d of them also by l*P; %d unified additions of the "
        "kinds P+P, P-P, P+0, P+torsion, P+(P+torsion), P+Q, none exceptional; %d additions with one "
        "operand outside H, all exceptional" % (3 * n, definitive, additions, outside)
    )


def _test_formula_variants(rng, n):
    """Cached and affine-cached additions agree with the plain formulas."""
    q = TW_BASEPOINT
    for i in range(n):
        p = from_uniform_bytes_tw(rng.bytes(UNIFORM_BYTES))
        if i % 2:
            p = decode_tw(encode_tw(p))
        for a, b in ((p, q), (q, p), (p, p), (p, TW_IDENTITY), (p, torque_tw(p))):
            assert _same_point(add_cached_tw(a, to_cached_tw(b)), add_tw(a, b))
            assert _same_point(sub_cached_tw(a, to_cached_tw(b)), sub_tw(a, b))
            assert _same_point(add_affine_niels_tw(a, to_affine_niels_tw(b)), add_tw(a, b))
            assert _same_point(sub_affine_niels_tw(a, to_affine_niels_tw(b)), sub_tw(a, b))
        q = p
    return "%d random points, 5 operand pairs each" % n


def _decode_tw_rfc_shape(data):
    # RFC 9496 Decode with 1 + ss and 1 - ss exchanged.
    s = int.from_bytes(data, "little")
    ss = s * s % P
    u1 = (1 - ss) % P
    u2 = (u1 * u1 - 4 * DHAT * ss) % P
    _, invsqrt = sqrt_ratio_m1(1, u2 * u1 * u1)
    u3 = ct_abs(2 * s * invsqrt * u1 * SQRT_MINUS_D)
    x = u3 * invsqrt * u2 * INVSQRT_MINUS_D % P
    y = (1 + ss) * invsqrt * u1 % P
    return (x, y, 1, x * y % P)


def _encode_tw_rfc_shape(p1):
    # RFC 9496 Encode with ONE_MINUS_D replaced by MINUS_D, that is a - d for a = -1.
    x0, _, z0, t0 = p1
    u1 = (x0 + t0) * (x0 - t0) % P
    _, invsqrt = sqrt_ratio_m1(1, u1 * MINUS_D * x0 * x0)
    ratio = ct_abs(invsqrt * u1 * SQRT_MINUS_D)
    u2 = (INVSQRT_MINUS_D * ratio * z0 - t0) % P
    return fe_to_bytes(ct_abs(MINUS_D * invsqrt * x0 * u2))


def _test_relation_to_rfc_formulas(rng, n):
    """Two remarks of docs/decaf448-twisted.md, checked."""
    for _ in range(n):
        source = rng.bytes(UNIFORM_BYTES)
        on_e, on_twist = rfc_from_uniform_bytes(source), from_uniform_bytes_tw(source)
        encoding = encode_tw(on_twist)
        # The twisted formulas are the RFC's with the sign of a flipped.
        assert _encode_tw_rfc_shape(on_twist) == encoding
        reshaped = _decode_tw_rfc_shape(encoding)
        assert is_valid_tw(reshaped) and encode_tw(reshaped) == encoding
        # The 4-isogeny from edwards448 to the twisted curve is not the
        # correspondence used here: it carries P to a representative of 2P.
        x, y = _affine(on_e)
        x4 = 2 * x * y * fe_invert(y * y - x * x) % P
        y4 = (y * y + x * x) * fe_invert(2 - y * y - x * x) % P
        image = (x4, y4, 1, x4 * y4 % P)
        assert is_valid_tw(image) and encode_tw(image) == rfc_encode(rfc_double(on_e))
    return "%d elements: RFC-shaped twisted formulas agree; the 4-isogeny acts as doubling" % n


def selftest(cases=3000, rfc_path=None):
    """Runs every check, printing one line per group.  Raises on the first failure."""
    label = "decaf448_ref self-test v1"
    started = time.time()
    calls_before = dict(_formula_calls)
    print('decaf448 reference model: self-test, %d random cases per property, seed "%s"' % (cases, label))
    few = max(cases // 10, 100)
    tests = [
        ("constants", _test_constants),
        ("RFC text", lambda: _test_rfc_text(rfc_path)),
        ("SQRT_RATIO_M1", lambda: _test_sqrt_ratio(Stream(label + "/sqrt"), few)),
        ("RFC 9496 Appendix B, RFC model", lambda: _test_rfc_vectors(RFC)),
        ("RFC 9496 Appendix B, twisted model", lambda: _test_rfc_vectors(TWISTED)),
        ("Jacobi quartic", lambda: _test_jacobi_quartic(Stream(label + "/quartic"), few)),
        ("twisted = RFC, random elements", lambda: _test_equivalence(Stream(label + "/elements"), cases)),
        ("twisted = RFC, special elements", _test_small_elements),
        ("twisted = RFC, scalar multiples", lambda: _test_scalar_mul(Stream(label + "/scalars"), cases)),
        ("twisted = RFC, MAP", lambda: _test_map(Stream(label + "/map"), few)),
        ("twisted = RFC, rejection", lambda: _test_rejection(Stream(label + "/reject"), cases)),
        ("invariant", lambda: _test_invariant(Stream(label + "/invariant"), few)),
        ("cached forms", lambda: _test_formula_variants(Stream(label + "/cached"), few)),
        ("relation to RFC formulas", lambda: _test_relation_to_rfc_formulas(Stream(label + "/relation"), few)),
    ]
    skipped = 0
    for name, test in tests:
        clock = time.time()
        try:
            summary = test()
            print("ok  %s (%.1f s): %s" % (name, time.time() - clock, summary))
        except _Skipped as reason:
            skipped += 1
            print("--  %s: SKIPPED, %s" % (name, reason))
        sys.stdout.flush()
    # The only zero denominators were the ones the invariant test provoked
    # with a point outside H: one addition and one subtraction per such point.
    calls = {kind: count - calls_before[kind] for kind, count in _formula_calls.items()}
    assert calls["exceptional"] == 2 * len(range(0, few, 5))
    print(
        "ok  twisted formulas: %d additions and %d doublings completed; %d zero denominators, all provoked outside H"
        % (calls["add"], calls["double"], calls["exceptional"])
    )
    print(
        "%d groups of checks passed, %d skipped, in %.1f s" % (len(tests) - skipped, skipped, time.time() - started)
    )


# ---------------------------------------------------------------------------
# Constants for the Rust crate
# ---------------------------------------------------------------------------


def named_constants():
    """(name, value, definition) for every integer constant of the two models."""
    return [
        ("P", P, "2^448 - 2^224 - 1, the field prime"),
        ("L", L, "the group order, 2^446 - 0x%x" % (2**446 - L)),
        ("D", D, "-39081, the d of edwards448"),
        ("DHAT", DHAT, "D - 1 = -39082, the d of the twisted curve"),
        ("TWO_DHAT", TWO_DHAT, "2 * DHAT = -78164"),
        ("MINUS_FOUR_DHAT", MINUS_FOUR_DHAT, "-4 * DHAT = 156328"),
        ("ONE_MINUS_D", ONE_MINUS_D, "1 - D = 39082"),
        ("ONE_MINUS_TWO_D", ONE_MINUS_TWO_D, "1 - 2 * D = 78163"),
        ("MINUS_D", MINUS_D, "-D = 39081"),
        ("SQRT_MINUS_D", SQRT_MINUS_D, "the non-negative square root of -D"),
        ("INVSQRT_MINUS_D", INVSQRT_MINUS_D, "1 / SQRT_MINUS_D"),
        ("TW_BASEPOINT_X", TW_BASEPOINT_X, "x of the generator on the twisted curve, 2^447 - 2^224 - 2^223"),
        ("TW_BASEPOINT_Y", TW_BASEPOINT_Y, "y of the generator on the twisted curve, with y^2 = 9/195414"),
        ("TW_BASEPOINT_T", TW_BASEPOINT_T, "TW_BASEPOINT_X * TW_BASEPOINT_Y"),
    ]


def print_constants():
    for name, value, definition in named_constants():
        print("%s: %s" % (name, definition))
        print("  decimal  %d" % value)
        print("  hex      0x%0112x" % value)
        print("  limbs56  [%s]" % ", ".join("0x%014x" % limb for limb in limbs56(value)))
        print()
    print("BASEPOINT_ENCODING: the 56-byte encoding of the generator")
    print("  hex      %s" % BASEPOINT_ENCODING.hex())


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--cases", type=int, default=3000, metavar="N", help="random cases per property (default 3000)")
    parser.add_argument("--rfc", metavar="FILE", help="plain text of RFC 9496 to check rfc9496_vectors.py against")
    parser.add_argument("--constants", action="store_true", help="print the constants instead of testing")
    args = parser.parse_args()
    if args.constants:
        print_constants()
    else:
        selftest(args.cases, args.rfc)


if __name__ == "__main__":
    main()
