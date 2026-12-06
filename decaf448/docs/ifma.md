# AVX-512IFMA field experiment

Dalek 4.1.3 packs four independent field operations in a 256-bit vector.
Its IFMA path requires AVX-512IFMA and AVX-512VL. The four-lane approach
is based on work by isis agora lovecruft and Henry de Valence. Upstream
5.1.0 fixed an arithmetic correctness issue in the older IFMA backend.
Use the patched upstream as the reference for point integration.
[RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)
· [Rust instruction semantics](https://doc.rust-lang.org/core/arch/x86_64/fn._mm256_madd52lo_epu64.html).

## Field representation and bounds

Each lane holds a Decaf448 field element split at φ = 2²²⁴. Each half
has five limbs with bit widths 45, 45, 45, 45 and 44. The limb positions
of each half are powers of 2⁴⁵. Multiplication accepts all ten input
limbs below 2⁴⁶. The sum of corresponding limbs of its halves is below
2⁴⁷, within the 52-bit IFMA input limit.

Karatsuba computes L = a₀b₀, H = a₁b₁ and M = (a₀+a₁)(b₀+b₁).
Each half product takes 25 low and 25 high multiply-adds. Each column
contains at most five terms. Its low accumulator stays below 5·2⁵² and
its high accumulator below 5·2⁴². Move each high accumulator into the
next radix-2⁴⁵ column with weight 2⁷, together with the carry from the
low accumulator. Every resulting column is below 2⁵² because
2⁴⁵ + 5·2⁷ + 5·2⁴⁹ < 2⁵².

The product modulo p is (L+H) + (M−L)φ. Column five of a half product
stands at 2²²⁵ = 2φ. With j = i+5, for i from zero through four, the
ten result coefficients before carrying are

    z[i] = L[i] + H[i] + 2·M[j] − 2·L[j]
    z[j] = M[i] + 2·(H[j] + M[j]) − L[i]

The kernel starts each coefficient at 4096 times the corresponding
digit of p. This contributes zero modulo p and keeps unsigned
subtractions in range. The smallest bias exceeds 2⁵³ and each
subtrahend is below 2⁵³. Each bias is below 2⁵⁷ and the positive
terms sum to less than 5·2⁵². Even with the incoming carry each
column fits below 2⁵⁸. The carry out of a 44-bit digit is below 2¹⁴.
After the final fold into limbs zero and five, every output limb is
below 2⁴⁶ and can immediately enter another multiplication. These
bounds cover this kernel. The point formulas introduce additional
additions, subtractions and lazy negations that need their own bounds.

## Evaluation and integration

The [model](../tools/ifma_model.py) checks 260 existing multiplication
vectors, 361 boundary pairs and 10,000 chained products against integer
arithmetic modulo p. A stable Rust 1.90 cross-build of the
[probe](../tools/ifma_probe.rs) emits 75 YMM low and 75 YMM high IFMA
instructions for four field products. The existing AVX2 kernel uses 192
packed multiplies plus additions. The two instruction counts leave carry
costs, scheduling and register spills to be measured. This checkout was
tested on Apple Silicon. Native IFMA correctness and throughput are open.

1. Run the probe on native IFMA hardware, then measure packed multiplication
   and specialized squaring against the existing AVX2 kernels on the same
   processor. Compare dependent and independent operations with inputs
   already in each backend's format. A nine-limb radix-2⁵² implementation
   is a useful competing layout if the mixed-radix carries dominate.
2. Reuse the four-coordinate Edwards formulas and scalar-multiplication
   loops. Establish range contracts at every field operation, including
   subtraction and cached-point negation. Generate and verify the tables
   for the new representation. Measure variable-base multiplication and
   small and large multiscalar workloads including conversion costs. The
   current default precomputed fixed-base path uses its own serial table.
3. After native verification, a proposed build option is
   `--cfg decaf448_backend="avx512ifma"`. Compile the isolated kernels
   with per-function target features. At runtime check AVX2, AVX-512IFMA,
   AVX-512VL and OS register support, then fall back to the existing AVX2
   or serial backend. An explicit serial build stays serial. Exercise each
   dispatch path and the full conformance corpus, and inspect optimized
   constant-time selections on the native target.
