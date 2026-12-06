"""Feasibility model for four-lane IFMA multiplication modulo the Goldilocks prime.

Models one lane; the other three perform the same independent operations. Run
with python3 tools/ifma_model.py from the crate directory. This model uses
ordinary Python integers to check the bounds of the proposed machine operations.
"""

import argparse
import random
import subprocess
from pathlib import Path

P = (1 << 448) - (1 << 224) - 1
WIDTHS = (45, 45, 45, 45, 44) * 2
MASK45 = (1 << 45) - 1
MASK52 = (1 << 52) - 1


def pack(x):
    limbs = []
    for width in WIDTHS:
        limbs.append(x & ((1 << width) - 1))
        x >>= width
    assert x == 0
    return limbs


def value(limbs):
    total = 0
    for width, limb in reversed(list(zip(WIDTHS, limbs))):
        total = (total << width) + limb
    return total


def half_product(x, y):
    """Five by five multiply with the low/high 52-bit IFMA accumulator semantics."""
    low = [0] * 10
    high = [0] * 10
    for i, a in enumerate(x):
        for j, b in enumerate(y):
            assert 0 <= a < 1 << 47 and 0 <= b < 1 << 47
            product = a * b
            low[i + j] += product & MASK52
            high[i + j] += product >> 52
    assert max(low) < 1 << 55 and max(high) < 1 << 45
    # At the next radix-2^45 position, a high 52-bit slice has weight 2^7.
    columns = [word & MASK45 for word in low]
    for i in range(9):
        columns[i + 1] += (low[i] >> 45) + (high[i] << 7)
    assert max(columns) < 1 << 52
    return columns


def multiply(a, b):
    assert all(0 <= v < 1 << 46 for v in a + b)
    low = half_product(a[:5], b[:5])
    high = half_product(a[5:], b[5:])
    mid = half_product([a[i] + a[i + 5] for i in range(5)],
                       [b[i] + b[i + 5] for i in range(5)])
    # Bias the subtractions by a multiple of p so all columns stay unsigned.
    # A half-product column at index 5 has weight 2^225 = 2 * 2^224.
    z = [limb << 12 for limb in pack(P)]
    for i in range(5):
        z[i] += low[i] + high[i] + 2 * mid[i + 5] - 2 * low[i + 5]
        z[i + 5] += mid[i] + 2 * (high[i + 5] + mid[i + 5]) - low[i]

    carry = 0
    for i, width in enumerate(WIDTHS):
        column = z[i] + carry
        assert 0 <= column < 1 << 58
        z[i] = column & ((1 << width) - 1)
        carry = column >> width
    # 2^448 is congruent to 1 + 2^224. The two loose output limbs can
    # immediately enter the next multiplication.
    z[0] += carry
    z[5] += carry
    assert all(0 <= v < 1 << 46 for v in z)
    return z


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--probe", type=Path, help="also check every lane of the native Rust binary")
    probe = parser.parse_args().probe
    rows = []
    expected_rows = []

    def checked(a, b):
        result = multiply(a, b)
        if probe is not None:
            rows.append(" ".join(map(str, a + b)))
            expected_rows.append(result)
        return result

    fixture = Path(__file__).resolve().parents[1] / "tests/vectors/field_mul.txt"
    vectors = 0
    for line in fixture.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        a, b, expected = (int.from_bytes(bytes.fromhex(s), "little") for s in line.split())
        assert value(checked(pack(a), pack(b))) % P == expected
        vectors += 1
    assert vectors == 260

    top = (1 << 46) - 1
    edge = [pack(n) for n in (0, 1, P - 1, P, P + 1, (1 << 448) - 1)]
    edge += [[top] * 10, [top, 0] * 5, [0, top] * 5]
    edge += [[top if i == j else 0 for i in range(10)] for j in range(10)]
    for a in edge:
        for b in edge:
            assert value(checked(a, b)) % P == value(a) * value(b) % P

    rng = random.Random(44852)
    a = [top] * 10
    expected = value(a) % P
    for _ in range(10000):
        b = [rng.getrandbits(46) for _ in range(10)]
        a = checked(a, b)
        expected = expected * value(b) % P
        assert value(a) % P == expected
    print(f"{vectors} field vectors, {len(edge)**2} edge pairs and 10000 chained products passed")
    if probe is not None:
        run = subprocess.run([str(probe.resolve())], input="\n".join(rows) + "\n",
                             text=True, stdout=subprocess.PIPE, check=True)
        lines = run.stdout.splitlines()
        assert len(lines) == len(expected_rows), "native probe returned the wrong number of rows"
        for i, (line, expected) in enumerate(zip(lines, expected_rows)):
            assert list(map(int, line.split())) == expected, f"native mismatch on row {i + 1}"
        print(f"native probe matched all {len(lines)} limb arrays")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("the arithmetic checks require Python assertions; run without -O")
    main()
