The `inner_product_proof` module proves an inner product of two committed vectors with a proof of logarithmic size.

Inner product argument protocol
===============================

This is a description of what the [`InnerProductProof`] type does. Why it
works is the subject of the
[inner product proof notes](crate::notes::inner_product_proof).

The relation to prove is
\\[
\operatorname{PK}\left\\{
  ({\mathbf{G}}, {\mathbf{H}} \in {\mathbb G}^n, P\', Q \in {\mathbb G}; {\mathbf{a}}, {\mathbf{b}} \in {\mathbb Z\_p}^n)
  : P\' = {\langle {\mathbf{a}}, {\mathbf{G}} \rangle} + {\langle {\mathbf{b}}, {\mathbf{H}} \rangle} + {\langle {\mathbf{a}}, {\mathbf{b}} \rangle} Q
\right\\}
\\] where \\(n = 2^{k}\\) is a power of \\(2\\), \\({\mathbb G}\\) is the
`decaf448` group and \\(p\\) is its order.

Prover’s algorithm
------------------

The protocol is easiest to follow as a conversation between a prover and a
verifier. The implementation is non-interactive, and the changes that
makes are listed afterwards.

There are \\(k = \lg n\\) rounds, counted down: \\(j = k,\ldots,1\\). In
round \\(j\\) the prover computes
\\[
\begin{aligned}
  L\_{j} &\gets {\langle {\mathbf{a}}\_{\operatorname{lo}}, {\mathbf{G}}\_{\operatorname{hi}} \rangle} + {\langle {\mathbf{b}}\_{\operatorname{hi}}, {\mathbf{H}}\_{\operatorname{lo}} \rangle} + {\langle {\mathbf{a}}\_{\operatorname{lo}}, {\mathbf{b}}\_{\operatorname{hi}} \rangle} Q, \\\\
  R\_{j} &\gets {\langle {\mathbf{a}}\_{\operatorname{hi}}, {\mathbf{G}}\_{\operatorname{lo}} \rangle} + {\langle {\mathbf{b}}\_{\operatorname{lo}}, {\mathbf{H}}\_{\operatorname{hi}} \rangle} + {\langle {\mathbf{a}}\_{\operatorname{hi}}, {\mathbf{b}}\_{\operatorname{lo}} \rangle} Q,
\end{aligned}
\\]
and sends \\(L\_{j}, R\_{j}\\). The verifier answers with a challenge
\\(u\_{j} {\xleftarrow{\\$}}{\mathbb{Z}\_p}\\). The prover folds its vectors
with it,
\\[
\begin{aligned}
  {\mathbf{a}} &\gets {\mathbf{a}}\_{\operatorname{lo}} \cdot u\_{j} + u\_{j}^{-1} \cdot {\mathbf{a}}\_{\operatorname{hi}}, \\\\
  {\mathbf{b}} &\gets {\mathbf{b}}\_{\operatorname{lo}} \cdot u\_{j}^{-1} + u\_{j} \cdot {\mathbf{b}}\_{\operatorname{hi}},
\end{aligned}
\\]
and both sides fold the generators,
\\[
\begin{aligned}
  {\mathbf{G}} &\gets {\mathbf{G}}\_{\operatorname{lo}} \cdot u\_{j}^{-1} + u\_{j} \cdot {\mathbf{G}}\_{\operatorname{hi}}, \\\\
  {\mathbf{H}} &\gets {\mathbf{H}}\_{\operatorname{lo}} \cdot u\_{j} + u\_{j}^{-1} \cdot {\mathbf{H}}\_{\operatorname{hi}}.
\end{aligned}
\\]
All four vectors now have length \\(2^{j-1}\\) and go into the next round.
When round \\(j = 1\\) is over, each has a single entry. The prover sends
\\(a, b = {\mathbf{a}}\_{0}, {\mathbf{b}}\_{0}\\), and the verifier accepts
if and only if
\\[
\begin{aligned}
L\_{1} u\_{1}^{2} + \cdots + L\_{k} u\_{k}^{2} + P\' + R\_{k} u\_{k}^{-2} + \cdots + R\_{1} u\_{1}^{-2}&\overset ? = aG + bH + abQ,
\end{aligned}
\\]
where \\(G, H = {\mathbf{G}}\_{0}, {\mathbf{H}}\_{0}\\).

For a vector of length \\(1\\) there are no rounds: the proof is \\(a\\)
and \\(b\\) alone.

### Without interaction

The verifier is replaced by a Merlin transcript, the one the parent protocol
has been writing to. The parent protocol passes it in, so the challenges
depend on everything that was said before the inner product argument
started. The exchange becomes:

1. A domain separator is appended: the message `"ipp v1"` with label
   `"dom-sep"`, then \\(n\\) as a 64-bit integer with label `"n"`.
2. In every round, \\(L\_{j}\\) is appended with label `"L"` and
   \\(R\_{j}\\) with label `"R"`, each as its 56-byte encoding. The
   challenge \\(u\_{j}\\) is then read with label `"u"`: 112 bytes of
   transcript output, reduced modulo \\(p\\).

The verifier does the same with the \\(L\_{j}\\) and \\(R\_{j}\\) it finds
in the proof, and refuses a proof in which one of them is the identity
element.

The proof is what the prover would have sent,
\\(L\_{k},R\_{k},\ldots,L\_{1},R\_{1},a,b\\), in the order of the rounds.
Each group element and each scalar takes 56 bytes, so the proof has
\\(56 \cdot (2 \lg n + 2)\\) bytes.

### Factors on the generators

The parent protocols do not use the generators \\({\mathbf{G}}\\) and
\\({\mathbf{H}}\\) as they are. They use multiples of them,
\\(g\_{i} G\_{i}\\) and \\(h\_{i} H\_{i}\\), with public scalars
\\(g\_{i}, h\_{i}\\). The range proof, for example, has
\\(h\_{i} = y^{-i}\\). Computing these multiples would cost \\(2n\\) scalar
multiplications on each side. The functions of this module take the factors
as separate arguments instead and move them into the scalars:

* In the first round the prover multiplies the entries of
  \\({\mathbf{a}}\\) and \\({\mathbf{b}}\\) by the factors when it computes
  \\(L\_{k}\\) and \\(R\_{k}\\). It also puts the factors into the two
  scalars of each sum when it folds the generators. After that round the
  folded generators include the factors, and the later rounds run as
  described above.
* The verifier multiplies the coefficient of each \\(G\_{i}\\) and
  \\(H\_{i}\\) in its final check by \\(g\_{i}\\) and \\(h\_{i}\\).

Verifier’s algorithm
--------------------

The verifier needs the final \\(G\\) and \\(H\\), which depend on the
challenges \\(u\_{k},\ldots,u\_{1}\\). The prover has to produce the
vectors \\({\mathbf{G}}\\), \\({\mathbf{H}}\\) of every round, because
\\(L\_{j}\\) and \\(R\_{j}\\) are computed from them. The verifier does
not. It can express the final \\(G\\) and \\(H\\) directly as combinations
of the original generators and never fold anything.

Write \\({\mathbf{G}}^{(j)}\\) for the vector \\({\mathbf{G}}\\) as it
enters round \\(j\\), so that \\({\mathbf{G}}^{(k)} =
(G\_{0}, \ldots, G\_{n-1})\\) is the original vector with entries
\\(G\_{i}\\). One round does \\[
\begin{aligned}
  {\mathbf{G}}^{(j-1)} = ({\mathbf{G}}^{(j)})\_{\operatorname{lo}} u\_{j}^{-1} + ({\mathbf{G}}^{(j)})\_{\operatorname{hi}} u\_{j},\end{aligned}
\\]
so every \\(G\_{i}\\) picks up one factor \\(u\_{j}^{\pm 1}\\) per round,
and its coefficient in the final \\(G\\) is
\\[
\begin{aligned}
  s\_{i} &= u\_{k}^{b(i,k)} \cdots u\_1^{b(i,1)},\end{aligned}
\\] where
\\(b(i,j)\\) is \\(-1\\) if \\(G\_{i}\\) is in the low half of
\\({\mathbf{G}}^{(j)}\\) and \\(+1\\) if it is in the high half. In round
\\(j\\) the vector has length \\(2^{j}\\) and \\(G\_{i}\\) sits in its entry
\\((i \mod 2^{j})\\), hence
\\[
  b(i,j) =
           \begin{cases}
             -1 & \text{if $(i \mod 2^{j})  <  2^{j-1}$ }\\\\
             +1 & \text{if $(i \mod 2^{j}) \ge 2^{j-1}$ }\\\\
           \end{cases}.
\\]
That condition reads one bit of \\(i\\):
\\[
  b(i,j) =
           \begin{cases}
             -1 & \text{if bit $j-1$ of $i$ is 0} \\\\
             +1 & \text{if bit $j-1$ of $i$ is 1} \\\\
           \end{cases}.
\\]
So \\(G = {\langle {\mathbf{s}}, {\mathbf{G}} \rangle}\\). (The paper
states this with indices and bits that start at \\(1\\). Here they start at
\\(0\\).)

\\({\mathbf{H}}\\) is folded like \\({\mathbf{G}}\\) with \\(u\_{j}\\) and
\\(u\_{j}^{-1}\\) exchanged, so every exponent changes sign and
\\(H = {\langle 1/{\mathbf{s}}, {\mathbf{H}} \rangle}\\).

The inverses come for free. Let \\(i\'\\) be \\(i\\) with all \\(k\\) bits
flipped, which is \\(i\' = n - 1 - i\\). Every \\(b(i\',j)\\) is the opposite
of \\(b(i,j)\\), so \\(s\_{i\'} = 1/s\_{i}\\). The vector
\\(1/{\mathbf{s}}\\) is therefore \\({\mathbf{s}}\\) read backwards.

The implementation computes \\({\mathbf{s}}\\) with one batch inversion and
one multiplication per entry. The entry
\\(s\_{0} = u\_{k}^{-1} \cdots u\_{1}^{-1}\\) is the inverse of the product
of the challenges. For \\(i > 0\\), let \\(m\\) be the position of the
highest set bit of \\(i\\). Clearing that bit gives an index whose entry is
already known, and setting it again changes the exponent of \\(u\_{m+1}\\)
from \\(-1\\) to \\(+1\\):
\\[
  s\_{i} = s\_{i - 2^{m}} \cdot u\_{m+1}^{2}.
\\]

### Verification equation

With these coefficients the check of the verifier is
\\[
\begin{aligned}
P\' \overset ? =& aG +bH +abQ - \sum\_{j=1}^{k} \left( L\_{j} u\_{j}^{2} + u\_{j}^{-2} R\_{j} \right) \\\\
=& {\langle a \cdot {\mathbf{s}}, {\mathbf{G}} \rangle} + {\langle b /{\mathbf{s}}, {\mathbf{H}} \rangle} + abQ - \sum\_{j=1}^{k} \left( L\_{j} u\_{j}^{2} + u\_{j}^{-2} R\_{j} \right),
\end{aligned}
\\]
a single multiscalar multiplication with
\\(n + n + 1 + k + k = 2(n+k) + 1\\) points.

A parent protocol has checks of its own over mostly the same points. It
does not run this multiscalar multiplication. It asks for the scalars

\\[
  \\{u\_{1}^{2}, \dots, u\_{k}^{2}, u\_{1}^{-2}, \dots, u\_{k}^{-2}, s\_0, \dots, s\_{n-1}\\}
\\]

and adds the terms of the equation above to its own multiscalar
multiplication. The method [`InnerProductProof::verification_scalars`]
returns these scalars for a given proof.
