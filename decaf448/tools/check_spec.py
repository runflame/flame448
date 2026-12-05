#!/usr/bin/env python3
"""Execute the pseudo-code of docs/decaf448-twisted.md against the reference model.

The Rust code is written from the specification, not from decaf448_ref.py, so
the formulas printed there have to be the tested ones.  This script lifts the
code blocks of sections 5 and 6 out of the Markdown, runs them as written and
compares the results with the twisted model on special and random inputs.

    check_spec.py            check the specification
    check_spec.py --cases N  use N random inputs per formula (default 500)

Only the Python standard library is used.
"""

import argparse
import os
import re

import decaf448_ref as ref

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.normpath(os.path.join(HERE, "..", "docs", "decaf448-twisted.md"))


class Fe:
    """A field element with the operators the pseudo-code uses."""

    def __init__(self, value):
        self.v = (value.v if isinstance(value, Fe) else value) % ref.P

    def __add__(self, other):
        return Fe(self.v + Fe(other).v)

    def __sub__(self, other):
        return Fe(self.v - Fe(other).v)

    def __rsub__(self, other):
        return Fe(Fe(other).v - self.v)

    def __mul__(self, other):
        return Fe(self.v * Fe(other).v)

    def __neg__(self):
        return Fe(-self.v)

    def __pow__(self, exponent):
        return Fe(pow(self.v, exponent, ref.P))

    __radd__ = __add__
    __rmul__ = __mul__


def _sqrt_ratio_m1(u, v):
    was_square, r = ref.sqrt_ratio_m1(Fe(u).v, Fe(v).v)
    return was_square, Fe(r)


# The names a formula may use without defining them.
ENVIRONMENT = {
    "SQRT_RATIO_M1": _sqrt_ratio_m1,
    "IS_NEGATIVE": lambda x: ref.is_negative(Fe(x).v),
    "CT_ABS": lambda x: Fe(ref.ct_abs(Fe(x).v)),
    "CT_SELECT": lambda x: x,
    "D": Fe(ref.D),
    "DHAT": Fe(ref.DHAT),
    "ONE_MINUS_TWO_D": Fe(ref.ONE_MINUS_TWO_D),
    "SQRT_MINUS_D": Fe(ref.SQRT_MINUS_D),
}


def section(text, heading):
    """The body of the section with this heading, up to the next heading of its level."""
    level = heading.split(" ")[0]
    start = text.index("\n%s\n" % heading) + len(heading) + 2
    following = re.search(r"^#{1,%d} " % len(level), text[start:], re.M)
    return text[start : start + following.start()] if following else text[start:]


def blocks(body):
    """The indented code blocks of a section, each as a list of Python statements."""
    found, current = [], []
    for line in body.split("\n") + [""]:
        code = line.split("//")[0].rstrip()
        if re.match(r" {4,}\S", line) and " = " in code:
            code = code.strip().replace("^", "**").replace(" IF ", " if ").replace(" ELSE ", " else ")
            current.append(code)
        elif line.strip() and not re.match(r" {4,}", line) and current:
            found.append(current)
            current = []
    return found + ([current] if current else [])


def run(statements, **inputs):
    """Runs one block on the given inputs and returns every name it defined."""
    scope = dict(ENVIRONMENT)
    scope.update((name, Fe(value)) for name, value in inputs.items())
    exec("\n".join(statements), {"__builtins__": {}}, scope)
    return scope


def as_int(value):
    return Fe(value).v


def from_completed(scope):
    # Section 5: a completed point becomes (X3*T3 : Y3*Z3 : Z3*T3 : X3*Y3).
    x, y, z, t = (as_int(scope[name]) for name in ("X3", "Y3", "Z3", "T3"))
    return (x * t % ref.P, y * z % ref.P, z * t % ref.P, x * y % ref.P)


def same_point(p1, p2):
    return all((p1[i] * p2[2] - p2[i] * p1[2]) % ref.P == 0 for i in (0, 1, 3))


def check(cases):
    with open(SPEC, encoding="utf-8") as f:
        text = f.read()
    rng = ref.Stream("decaf448 check_spec v1")

    add, sub, double = blocks(section(text, "## 5. Point arithmetic"))
    (decode,) = blocks(section(text, "### 6.1 Decode"))
    (encode,) = blocks(section(text, "### 6.2 Encode"))
    map_section = section(text, "### 6.4 MAP and element derivation")
    (elligator,) = blocks(map_section)
    map_result = re.search(r"3\. Return `\(([^)]*)\)`", map_section).group(1)

    # Points to compute with: both representatives, Z = 1 and Z != 1.
    points = [ref.TW_IDENTITY, ref.TW_TORSION, ref.TW_BASEPOINT, ref.torque_tw(ref.TW_BASEPOINT)]
    for i in range(cases):
        point = ref.from_uniform_bytes_tw(rng.bytes(ref.UNIFORM_BYTES))
        points.append(ref.decode_tw(ref.encode_tw(point)) if i % 2 else point)

    # Section 5: addition and subtraction with a cached point, doubling.
    previous = ref.TW_BASEPOINT
    for p in points:
        for q in (previous, p, ref.neg_tw(p), ref.torque_tw(p), ref.TW_IDENTITY):
            operands = dict(zip(("X1", "Y1", "Z1", "T1", "X2", "Y2", "Z2", "T2"), p + q))
            assert same_point(from_completed(run(add, **operands)), ref.add_tw(p, q))
            assert same_point(from_completed(run(sub, **operands)), ref.sub_tw(p, q))
        doubled = from_completed(run(double, X1=p[0], Y1=p[1], Z1=p[2]))
        assert same_point(doubled, ref.double_tw(p))
        previous = p

    # Section 6.2: Encode.
    for p in points:
        scope = run(encode, x0=p[0], y0=p[1], z0=p[2], t0=p[3])
        assert ref.fe_to_bytes(as_int(scope["s"])) == ref.encode_tw(p)

    # Section 6.1: step 3 of Decode, on every even s below p that is offered.
    strings = [ref.encode_tw(p) for p in points] + [ref.fe_to_bytes(ref.P - 1)]
    strings += [ref.fe_to_bytes(rng.below(ref.P) & ~1) for _ in range(cases)]
    accepted = 0
    for data in strings:
        scope = run(decode, s=int.from_bytes(data, "little"))
        expected, reason = ref.decode_tw_checked(data)
        assert scope["was_square"] == (reason is None)
        if expected:
            assert tuple(as_int(scope[name]) for name in "xy") + (1, as_int(scope["t"])) == expected
            accepted += 1

    # Section 6.4: MAP, steps 2 and 3.
    inputs = [x.to_bytes(ref.FIELD_BYTES, "little") for x in (0, 1, ref.P - 1, 2, ref.P, 2**448 - 1)]
    inputs += [rng.bytes(ref.FIELD_BYTES) for _ in range(cases)]
    for data in inputs:
        scope = run(elligator, t=ref.fe_from_bytes(data))
        result = eval("(%s)" % map_result, {"__builtins__": {}}, scope)
        assert tuple(as_int(coordinate) for coordinate in result) == ref.map_tw(data)

    print("ok  section 5: add, sub and double on %d points, 5 addends each" % len(points))
    print("ok  section 6.2: Encode on %d points" % len(points))
    print("ok  section 6.1: Decode on %d strings, %d of them valid" % (len(strings), accepted))
    print("ok  section 6.4: MAP on %d inputs" % len(inputs))
    print("the pseudo-code of %s agrees with decaf448_ref.py" % os.path.relpath(SPEC, os.path.join(HERE, "..")))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--cases", type=int, default=500, metavar="N", help="random inputs per formula (default 500)")
    check(parser.parse_args().cases)


if __name__ == "__main__":
    main()
