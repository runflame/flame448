Notes on how and why Bulletproofs work, for readers of the code.

The notes belong to the internal documentation of the crate. `make
doc-internal` builds it with the private items included and the formulas
typeset.

Table of Contents
=================

Why the proofs are sound and what they hide is explained here:

* [Inner product proof](crate::notes::inner_product_proof)
* [Range proof](crate::notes::range_proof)
* [Constraint system proof](crate::notes::r1cs_proof)

What the code does, step by step, is described with the code:

* [`range_proof`](crate::range_proof): aggregated range proof protocol.
* [`range_proof_mpc`](crate::range_proof_mpc): multiparty API for range proof aggregation.
* [`inner_product_proof`](crate::inner_product_proof): inner product argument protocol.
* [`r1cs::notes`](../r1cs/notes/index.html): constraint system proof
  protocol. The [`r1cs`](../r1cs/index.html) module exists only if the
  crate is built with the `yoloproofs` feature, and so do these two pages.

The modules that hold the protocols are private. Their types are re-exported
from the root of the crate, so the public documentation shows how to use the
API and the internal documentation shows how it works.

The group
=========

The protocols need a group \\({\mathbb G}\\) of prime order in which
discrete logarithms are hard to compute, and nothing else. In this crate
\\({\mathbb G}\\) is `decaf448`, the group that RFC 9496 builds from the
curve edwards448. Its order is a 446-bit prime.

These notes follow the Bulletproofs paper and write \\(p\\) for the order of
the group, so that \\({\mathbb Z\_p}\\) is the field of scalars. (RFC 9496
calls the order \\(l\\) and keeps \\(p\\) for the prime of the field that
the curve is defined over. That field does not appear in the notes.)

A scalar and a group element each take 56 bytes when they are sent or
hashed. A challenge is made from 112 bytes of transcript output, reduced
modulo \\(p\\).

Notation
========

The notation is not that of the original [Bulletproofs
paper][bulletproofs_paper]. The paper writes the group multiplicatively. The
implementation, like every implementation over an elliptic curve, is
additive, and the notes are easier to compare with the code when they use
the notation of the code.

Lower-case letters \\(a, b, c\\) stand for scalars in
\\({\mathbb Z\_p}\\) and upper-case letters \\(G,H,P,Q\\) for elements of
\\({\mathbb G}\\). Bold letters are vectors: \\({\mathbf{a}}\\) is a vector
of scalars and \\({\mathbf{G}}\\) a vector of group elements. The inner
product of two vectors is written \\({\langle -, - \rangle}\\). There are
two kinds:
\\({\langle {\mathbf{a}}, {\mathbf{b}} \rangle} \in {\mathbb Z\_p}\\)
is a scalar, and
\\({\langle {\mathbf{a}}, {\mathbf{G}} \rangle} \in {\mathbb G}\\)
is a group element, the result of a multiscalar multiplication. The vectors
whose entries are all \\(0\\) or all \\(1\\) are \\({\mathbf{0}}\\) and
\\({\mathbf{1}}\\).

The first entry of a vector has index \\(0\\), where the paper starts at
\\(1\\). The powers of a scalar \\(y\\) form the vector
\\[
\begin{aligned}
  {\mathbf{y}}^{n} &= (1,y,y^{2},\ldots,y^{n-1}),
\end{aligned}
\\]
whose entry \\(i\\) is \\(y^{i}\\). A vector \\({\mathbf{v}}\\) of even
length \\(2k\\) splits into a low half
\\({\mathbf{v}}\_{\operatorname{lo}}\\) and a high half
\\({\mathbf{v}}\_{\operatorname{hi}}\\):
\\[
\begin{aligned}
    {\mathbf{v}}\_{\operatorname{lo}} &= (v\_0,   \ldots, v\_{k-1})\\\\
    {\mathbf{v}}\_{\operatorname{hi}} &= (v\_{k}, \ldots, v\_{2k-1})
\end{aligned}
\\]

A Pedersen commitment to a value \\(v\\) is
\\[
\begin{aligned}
    \operatorname{Com}(v) &= \operatorname{Com}(v, {\widetilde{v}}) = v \cdot B + {\widetilde{v}} \cdot {\widetilde{B}},
\end{aligned}
\\]
with \\(B\\) the generator for values and \\({\widetilde{B}}\\) the
generator for blinding factors. The blinding factor of a value always
carries the name of the value with a tilde, \\({\widetilde{v}}\\) for
\\(v\\). This makes it possible to leave it out and write
\\(\operatorname{Com}(v)\\) for
\\(\operatorname{Com}(v, {\widetilde{v}})\\).

A *vector Pedersen commitment* commits to two vectors at once:
\\[
\begin{aligned}
    \operatorname{Com}({\mathbf{a}}\_{L}, {\mathbf{a}}\_{R})
 &= \operatorname{Com}({\mathbf{a}}\_{L}, {\mathbf{a}}\_{R}, {\widetilde{a}})
  = {\langle {\mathbf{a}}\_{L}, {\mathbf{G}} \rangle} + {\langle {\mathbf{a}}\_{R}, {\mathbf{H}} \rangle} + {\widetilde{a}} {\widetilde{B}},\end{aligned}
\\]
where \\({\mathbf{G}}\\) and \\({\mathbf{H}}\\) are vectors of generators.
It is the commitment to the single vector
\\({\mathbf{a}}\_{L} \Vert {\mathbf{a}}\_{R}\\) with the bases
\\({\mathbf{G}} \Vert {\mathbf{H}}\\). The protocols always handle the two
halves separately, and the notation follows them.

The names of the paper translate as follows:
\\[
\begin{aligned}
          g        &\xrightarrow{} B                     & \gamma   &\xrightarrow{} \tilde{v}    \\\\
          h        &\xrightarrow{} \widetilde{B}         & \alpha   &\xrightarrow{} \tilde{a}    \\\\
    {\mathbf{g}}   &\xrightarrow{} {\mathbf{G}}          & \rho     &\xrightarrow{} \tilde{s}    \\\\
    {\mathbf{h}}   &\xrightarrow{} {\mathbf{H}}          & \tau\_i  &\xrightarrow{} \tilde{t}\_i \\\\
                   &                                     & \mu      &\xrightarrow{} \tilde{e}    \\\\
\end{aligned}
\\]

[bulletproofs_paper]: https://eprint.iacr.org/2017/1066.pdf
