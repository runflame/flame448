The `range_proof` module proves that several committed integers lie in a given range, with one proof for all of them.

Aggregated range proof protocol
===============================

This is a description of what the [`RangeProof`] type and the types of the
[`range_proof_mpc`](crate::range_proof_mpc) module do. Why it works is the
subject of the [range proof notes](crate::notes::range_proof).

The aggregated range proof is a zero-knowledge proof of the relation
\\[
\operatorname{ZK-PK}\left\\{
  v\_{(0)}, v\_{(1)}, \dots, v\_{(m-1)}  \in {\mathbb Z\_p}
  : v\_{(0)}, v\_{(1)}, \dots, v\_{(m-1)} \in \[0, 2^n)
\right\\}
\\]
where \\(n\\) and \\(m\\) are powers of \\(2\\) and \\(p\\) is the order
of the `decaf448` group. The implementation accepts
\\(n = 8, 16, 32, 64\\).

Party and Dealer's algorithm
----------------------------

The proof is made by \\(m\\) parties and one dealer. Party \\(j\\) holds
the secret value \\(v\_{(j)}\\) and does not show it to anybody. The dealer
holds no secrets: it plays the part of the verifier towards the parties,
and afterwards puts their answers together. The types that implement the
two roles are described with the
[`range_proof_mpc`](crate::range_proof_mpc#api-for-the-aggregated-multiparty-computation-protocol)
module. A prover with all the values in its own hands runs the same
protocol, playing every role itself.

Party \\(j\\) uses its own share of the generators,
\\({\mathbf{G}}\_{(j)}\\) and \\({\mathbf{H}}\_{(j)}\\), with \\(n\\)
generators in each. It writes \\(v\_{(j)}\\) in binary as
\\({\mathbf{a}}\_{L, (j)} \in \\{0,1\\}^{n}\\), sets
\\({\mathbf{a}}\_{R, (j)} = {\mathbf{a}}\_{L, (j)} - {\mathbf{1}}\\), and
makes three commitments: to the value, to its bits, and to the factors
\\({\mathbf{s}}\_{L, (j)}, {\mathbf{s}}\_{R, (j)}\\) that will blind the bits.
\\[
\begin{aligned}
V\_{(j)} &\gets \operatorname{Com}(v\_{(j)}, {\widetilde{v}\_{(j)}})                   && = v\_{(j)} \cdot B + {\widetilde{v}\_{(j)}} \cdot {\widetilde{B}} \\\\
A\_{(j)} &\gets \operatorname{Com}({\mathbf{a}}\_{L, (j)}, {\mathbf{a}}\_{R, (j)}) && = {\langle {\mathbf{a}}\_{L, (j)}, {\mathbf{G}\_{(j)}} \rangle} + {\langle {\mathbf{a}}\_{R, (j)}, {\mathbf{H}\_{(j)}} \rangle} + {\widetilde{a}\_{(j)}} {\widetilde{B}} \\\\
S\_{(j)} &\gets \operatorname{Com}({\mathbf{s}}\_{L, (j)}, {\mathbf{s}}\_{R, (j)}) && = {\langle {\mathbf{s}}\_{L, (j)}, {\mathbf{G}\_{(j)}} \rangle} + {\langle {\mathbf{s}}\_{R, (j)}, {\mathbf{H}\_{(j)}} \rangle} + {\widetilde{s}\_{(j)}} {\widetilde{B}}
\end{aligned}
\\]
The blinding factor \\(\widetilde{v}\_{(j)}\\) is given to the party
together with the value. The party draws
\\(\widetilde{a}\_{(j)}, \widetilde{s}\_{(j)}\\) at random from
\\({\mathbb Z\_p}\\) and \\({\mathbf{s}}\_{L, (j)}, {\mathbf{s}}\_{R, (j)}\\)
at random from \\({\mathbb Z\_p}^{n}\\).

Every party sends \\(V\_{(j)}\\), \\(A\_{(j)}\\) and \\(S\_{(j)}\\) to the
dealer as a `BitCommitment`. The dealer appends the \\(V\_{(j)}\\) to the
protocol transcript one by one, in the order of the parties, and adds up
the rest:
\\[
\begin{aligned}
	A &= \sum\_{j=0}^{m-1} A\_{(j)} \\\\
	S &= \sum\_{j=0}^{m-1} S\_{(j)}
\end{aligned}
\\]
It appends \\(A\\) and \\(S\\) to the transcript, takes the challenge
scalars \\(y,z \in {\mathbb Z\_p}\\) from it, and sends them to all the
parties as a `BitChallenge`.

Each party has its own offsets into the powers of the two challenges:
the scalar \\(z\_{(j)} = z^{j}\\) and the vector
\\({\mathbf{y}}^{n}\_{(j)} = y^{j \cdot n} \cdot {\mathbf{y}}^{n}\\), which
is entries \\(j \cdot n\\) to \\((j+1) \cdot n - 1\\) of
\\({\mathbf{y}}^{n \cdot m}\\). With them it builds two vector polynomials
of degree \\(1\\):
\\[
\begin{aligned}
  {\mathbf{l}}\_{(j)}(x) &= {\mathbf{l}}\_{0, (j)} + {\mathbf{l}}\_{1, (j)} x \\\\
  {\mathbf{r}}\_{(j)}(x) &= {\mathbf{r}}\_{0, (j)} + {\mathbf{r}}\_{1, (j)} x \\\\
  {\mathbf{l}}\_{0, (j)} &\gets {\mathbf{a}}\_{L, (j)} - z {\mathbf{1}} \\\\
  {\mathbf{l}}\_{1, (j)} &\gets {\mathbf{s}}\_{L, (j)} \\\\
  {\mathbf{r}}\_{0, (j)} &\gets {\mathbf{y}}^{n}\_{(j)} \circ ({\mathbf{a}}\_{R, (j)}   + z {\mathbf{1}}) + z^{2} z\_{(j)} {\mathbf{2}}^{n} \\\\
  {\mathbf{r}}\_{1, (j)} &\gets {\mathbf{y}}^{n}\_{(j)} \circ {\mathbf{s}}\_{R, (j)}
\end{aligned}
\\]
Their inner product is a polynomial of degree \\(2\\),
\\[
  t\_{(j)}(x) = {\langle {\mathbf{l}}\_{(j)}(x), {\mathbf{r}}\_{(j)}(x) \rangle} = t\_{0, (j)} + t\_{1, (j)} x + t\_{2, (j)} x^{2},
\\]
whose coefficients the party computes with three inner products instead of
four, by Karatsuba's method:
\\[
\begin{aligned}
  t\_{0, (j)} &\gets {\langle {\mathbf{l}}\_{0, (j)}, {\mathbf{r}}\_{0, (j)} \rangle},  \\\\
  t\_{2, (j)} &\gets {\langle {\mathbf{l}}\_{1, (j)}, {\mathbf{r}}\_{1, (j)} \rangle},  \\\\
  t\_{1, (j)} &\gets {\langle {\mathbf{l}}\_{0, (j)}+ {\mathbf{l}}\_{1, (j)}, {\mathbf{r}}\_{0, (j)} + {\mathbf{r}}\_{1, (j)} \rangle} - t\_{0, (j)} - t\_{2, (j)}
\end{aligned}
\\]
The party commits to \\(t\_{1, (j)}\\) and \\(t\_{2, (j)}\\),
\\[
\begin{aligned}
T\_{1, (j)} &\gets \operatorname{Com}(t\_{1, (j)}, {\tilde{t}\_{1, (j)}})  && = t\_{1, (j)} \cdot B + {\tilde{t}\_{1, (j)}} \cdot {\widetilde{B}} \\\\
T\_{2, (j)} &\gets \operatorname{Com}(t\_{2, (j)}, {\tilde{t}\_{2, (j)}})  && = t\_{2, (j)} \cdot B + {\tilde{t}\_{2, (j)}} \cdot {\widetilde{B}}
\end{aligned}
\\]
with \\(\tilde{t}\_{1, (j)}, \tilde{t}\_{2, (j)}\\) drawn at random from
\\({\mathbb Z\_p}\\), and sends the two commitments to the dealer as a
`PolyCommitment`. The dealer adds them up,
\\[
\begin{aligned}
	T\_1 &= \sum\_{j=0}^{m-1} T\_{1, (j)} \\\\
	T\_2 &= \sum\_{j=0}^{m-1} T\_{2, (j)}
\end{aligned}
\\]
appends \\(T\_1\\) and \\(T\_2\\) to the transcript, takes the challenge
scalar \\(x \in {\mathbb Z\_p}\\) from it, and sends it to all the parties
as a `PolyChallenge`.

A party that receives \\(x = 0\\) stops: with that challenge its answer
would contain the unblinded vectors. Otherwise it evaluates its
polynomials at \\(x\\),
\\[
\begin{aligned}
  \mathbf{l}\_{(j)}  &\gets  {\mathbf{l}}\_{0, (j)} + {\mathbf{l}}\_{1, (j)} x\\\\
  \mathbf{r}\_{(j)}  &\gets  {\mathbf{r}}\_{0, (j)} + {\mathbf{r}}\_{1, (j)} x\\\\
  t\_{(j)}(x)        &\gets  t\_{0, (j)} + t\_{1, (j)} x + t\_{2, (j)} x^{2}
\end{aligned}
\\]
and computes the two blinding factors that go with the values:
\\[
\begin{aligned}
  {\tilde{t}}\_{(j)}(x) &\gets z^{2} z\_{(j)} {\tilde{v}}\_{(j)} + x {\tilde{t}}\_{1, (j)} + x^{2} {\tilde{t}}\_{2, (j)} \\\\
   \tilde{e}\_{(j)}     &\gets {\widetilde{a}}\_{(j)}   + x {\widetilde{s}}\_{(j)}
\end{aligned}
\\]
It sends
\\(t\_{(j)}(x), {\tilde{t}}\_{(j)}(x), \tilde{e}\_{(j)}, \mathbf{l}\_{(j)}(x), \mathbf{r}\_{(j)}(x)\\)
to the dealer as a `ProofShare`. The dealer adds up the scalars,
\\[
\begin{aligned}
	t(x) &= \sum\_{j=0}^{m-1} t\_{(j)}(x) \\\\
	{\tilde{t}}(x) &= \sum\_{j=0}^{m-1} {\tilde{t}}\_{(j)}(x) \\\\
	{\tilde{e}} &= \sum\_{j=0}^{m-1} \tilde{e}\_{(j)}
\end{aligned}
\\]
appends \\(t(x), {\tilde{t}}(x), {\tilde{e}}\\) to the transcript, takes a
challenge scalar \\(w \in {\mathbb Z\_p}\\) from it, and makes the point
\\[
	Q \gets  w \cdot B.
\\]
It joins the vectors of the parties end to end,
\\[
\begin{aligned}
	{\mathbf{l}}(x) &= {\mathbf{l}}\_{(0)}(x) \Vert {\mathbf{l}}\_{(1)}(x) \Vert \dots \Vert {\mathbf{l}}\_{(m-1)}(x) \\\\
	{\mathbf{r}}(x) &= {\mathbf{r}}\_{(0)}(x) \Vert {\mathbf{r}}\_{(1)}(x) \Vert \dots \Vert {\mathbf{r}}\_{(m-1)}(x)
\end{aligned}
\\]
and runs the [inner product argument](crate::inner_product_proof) on them
as the prover of the relation
\\[
\operatorname{PK}\left\\{
  ({\mathbf{G}}, {\mathbf{H}}\' \in {\mathbb G}^{n \cdot m}, P\', Q \in {\mathbb G}; {\mathbf{l}}, {\mathbf{r}} \in {\mathbb Z\_p}^{n\cdot m})
  : P\' = {\langle {\mathbf{l}}, {\mathbf{G}} \rangle} + {\langle {\mathbf{r}}, {\mathbf{H}}\' \rangle} + {\langle {\mathbf{l}}, {\mathbf{r}} \rangle} Q
\right\\}
\\]
where \\({\mathbf{H}}\' = {\mathbf{y}}^{-n \cdot m} \circ {\mathbf{H}}\\),
and \\({\mathbf{G}}\\), \\({\mathbf{H}}\\) are the generators of the
parties joined in the same way. The factors \\(y^{-i}\\) are given to the
inner product argument as factors on the generators, so
\\({\mathbf{H}}\'\\) is never computed.

The inner product argument yields \\(2k\\) points and \\(2\\) scalars,
where \\(k = \lg(n \cdot m)\\):
\\(\\{L\_k, R\_k, \\dots, L\_1, R\_1, a, b\\}\\).

The complete range proof consists of \\(9+2k\\) elements of 56 bytes each,
four group elements and three scalars followed by the inner product
argument:
\\[
  \\{A, S, T\_1, T\_2, t(x), {\tilde{t}}(x), \tilde{e}, L\_k, R\_k, \\dots, L\_1, R\_1, a, b\\}
\\]

### The transcript

The challenges come from a Merlin transcript, the one the caller passes
in, so that they depend on whatever the caller has appended to it before.
The dealer writes and reads the following, in this order. A group element
is appended as its 56-byte encoding and a scalar as its 56-byte canonical
encoding. A challenge is 112 bytes of transcript output, reduced modulo
\\(p\\).

1. The domain separator: the message `"rangeproof v1"` with label
   `"dom-sep"`, then \\(n\\) with label `"n"` and \\(m\\) with label
   `"m"`, each as a 64-bit integer.
2. Every \\(V\_{(j)}\\), in the order of the parties, each with label
   `"V"`.
3. \\(A\\) with label `"A"` and \\(S\\) with label `"S"`.
4. The challenges \\(y\\) and \\(z\\) are read, with labels `"y"` and
   `"z"`.
5. \\(T\_1\\) with label `"T_1"` and \\(T\_2\\) with label `"T_2"`.
6. The challenge \\(x\\) is read, with label `"x"`.
7. \\(t(x)\\) with label `"t_x"`, \\({\tilde{t}}(x)\\) with label
   `"t_x_blinding"` and \\({\tilde{e}}\\) with label `"e_blinding"`.
8. The challenge \\(w\\) is read, with label `"w"`.
9. The inner product argument for vectors of length \\(n \cdot m\\)
   continues the transcript with a domain separator and messages of its
   own.

Verifier's algorithm
--------------------

The verifier is given the bitsize \\(n\\), the \\(m\\) value commitments
\\(V\_{(j)}\\), and the proof: \\(56 \cdot (9 + 2 k)\\) bytes, where
\\(k = \lg(n \cdot m)\\), that hold
\\[
  \\{A, S, T\_1, T\_2, t(x), {\tilde{t}}(x), \tilde{e}, L\_{k}, R\_{k}, \\dots, L\_1, R\_1, a, b\\}.
\\]
It first checks its parameters: \\(n\\) must be \\(8\\), \\(16\\), \\(32\\)
or \\(64\\), and the generators at hand must be enough for \\(m\\) parties
with \\(n\\) bits each.

The verifier then writes to its transcript what the dealer wrote, taking
the points and scalars from the proof, and reads the same challenges:

1. \\(V\_{(0)}, V\_{(1)}, \dots, V\_{(m-1)}, A, S\\) are appended and the
   challenges \\(y,z \in {\mathbb Z\_p}\\) are read,
2. \\(T\_1, T\_2\\) are appended and the challenge \\(x \in {\mathbb Z\_p}\\)
   is read,
3. \\(t(x), {\tilde{t}}(x), \tilde{e}\\) are appended and the challenge
   \\(w \in {\mathbb Z\_p}\\) is read.

A proof in which \\(A\\), \\(S\\), \\(T\_1\\), \\(T\_2\\) or one of the
\\(L\_{j}, R\_{j}\\) is the identity element is refused at this point. A
value commitment may be the identity: that is the commitment to zero with
the blinding factor zero.

From the rest of the transcript the verifier computes the scalars of the
[inner product argument](crate::inner_product_proof#verifiers-algorithm):
\\[
	\\{u\_{1}^{2}, \dots, u\_{k}^{2}, u\_{1}^{-2}, \dots, u\_{k}^{-2}, s\_0, \dots, s\_{n \cdot m-1}\\}
\\]
This fails if the proof does not have exactly \\(\lg(n \cdot m)\\) pairs
\\(L\_{j}, R\_{j}\\). In particular, a number of commitments that is not a
power of two is refused here.

Two equations remain to be checked.

1. The constant term of the polynomial \\(t(x)\\) is what it has to be
   (see the [notes](crate::notes::range_proof#proving-that-t_0-is-correct-1)):
   \\[
   \begin{aligned}
   t(x) B + {\tilde{t}}(x) {\widetilde{B}} &\stackrel{?}{=} \sum\_{j=0}^{m-1} z^{j+2} V\_{(j)} + \delta(y,z) B + x T\_{1} + x^{2} T\_{2},\\\\
   \delta(y,z) &= (z - z^{2}) \cdot {\langle {\mathbf{1}}, {\mathbf{y}}^{n \cdot m} \rangle} - \sum\_{j=0}^{m-1} z^{j+3} \cdot {\langle {\mathbf{1}}, {\mathbf{2}}^{n} \rangle}
   \end{aligned}
   \\]
   As a comparison with the identity element:
   \\[
   0 \stackrel{?}{=} \sum\_{j=0}^{m-1} z^{j+2} V\_{(j)} + \delta(y,z) B + x T\_{1} + x^{2} T\_{2} - t(x) B - {\tilde{t}}(x) {\widetilde{B}}.
   \\]

2. The inner product argument holds for the vectors
   \\(\mathbf{l}(x), \mathbf{r}(x)\\) that make up \\(t(x)\\) (see the
   [inner product protocol](crate::inner_product_proof#verification-equation)):
   \\[
   P\' \overset ? = {\langle a \cdot {\mathbf{s}}, {\mathbf{G}} \rangle} + {\langle {\mathbf{y}^{-n \cdot m}} \circ (b /{\mathbf{s}}), {\mathbf{H}} \rangle} + abQ - \sum\_{j=1}^{k} \left( L\_{j} u\_{j}^{2} + u\_{j}^{-2} R\_{j} \right).
   \\]
   As a comparison with the identity element, with \\(Q = wB\\) and
   \\(P\' = P + t(x) wB\\) written out (see the
   [inner product proof notes](crate::notes::inner_product_proof) for
   where they come from):
   \\[
   0 \overset ? = P + t(x) wB - {\langle a \cdot {\mathbf{s}}, {\mathbf{G}} \rangle} - {\langle {\mathbf{y}^{-n \cdot m}} \circ (b /{\mathbf{s}}), {\mathbf{H}} \rangle} - abwB + \sum\_{j=1}^{k} \left( L\_{j} u\_{j}^{2} + u\_{j}^{-2} R\_{j} \right).
   \\]
   The point \\(P\\) is
   [defined](crate::notes::range_proof#proving-that-mathbflx-mathbfrx-are-correct-1)
   as

\\[
\begin{aligned}
  P &= -{\widetilde{e}} {\widetilde{B}} + A + x S - z{\langle {\mathbf{1}}, {\mathbf{G}} \rangle} + z{\langle {\mathbf{y}}^{n \cdot m}, {\mathbf{H}\'} \rangle} + \sum\_{j=0}^{m-1} {\langle z^{j+2} \cdot {\mathbf{2}}^n, {\mathbf{H}\'}\_{\[j \cdot n : (j+1) \cdot n\]} \rangle}  \\\\
  &= -{\widetilde{e}} {\widetilde{B}} + A + x S - z{\langle {\mathbf{1}}, {\mathbf{G}} \rangle} + z{\langle {\mathbf{1}}, {\mathbf{H}} \rangle} + \sum\_{j=0}^{m-1} {\langle z^{j+2} \cdot {\mathbf{2}}^n \circ {\mathbf{y}}^{-n \cdot m}\_{\[j \cdot n : (j+1) \cdot n\]}, {\mathbf{H}}\_{\[j \cdot n : (j+1) \cdot n\]} \rangle}\\\\
  &= -{\widetilde{e}} {\widetilde{B}} + A + x S - z{\langle {\mathbf{1}}, {\mathbf{G}} \rangle} + z{\langle {\mathbf{1}}, {\mathbf{H}} \rangle} + {\langle {{\mathbf{y}}^{-n \cdot m} \circ z^2 (z^0 \mathbf{2}^n \Vert z^1 \mathbf{2}^n \Vert \dots \Vert z^{m-1} \mathbf{2}^n)}, {\mathbf{H}} \rangle}
\end{aligned}
\\]

The verifier does not check the two equations one after the other. It
draws a random factor \\(c \\; {\xleftarrow{\\$}} \\; {\mathbb Z\_p}\\),
multiplies the first equation by \\(c\\) and adds it to the second. If
either equation fails, the sum fails for all but one value of \\(c\\).

That one value must not be known to the prover while it makes the proof:
a prover that knows \\(c\\) can make both equations fail by amounts that
cancel in the sum. The implementation therefore draws \\(c\\) from a
generator that is keyed with the transcript, which at this point depends
on the whole proof except the scalars \\(a\\) and \\(b\\), and that is
reseeded from the source of randomness the verifier was given. The factor
is random if that source is, and in any case it is not fixed before the
proof is.

Collecting the scalars that multiply each point leaves a single
multiscalar multiplication:
\\[
\begin{aligned}
0 \quad \stackrel{?}{=} & \quad 1       \cdot A \\\\
                      {}+{} & \quad x       \cdot S \\\\
                      {}+{} & \quad cz^2    \cdot V\_{(0)} + cz^3 \cdot V\_{(1)} + \dots + cz^{m+1} \cdot V\_{(m-1)} \\\\
                      {}+{} & \quad cx      \cdot T\_1 \\\\
                      {}+{} & \quad cx^2    \cdot T\_2 \\\\
                      {}+{} & \quad \Big(w \big(t(x) - ab\big) + c \big(\delta(y,z) - t(x)\big) \Big) \cdot B\\\\
                      {}+{} & \quad (-{\widetilde{e}} - c{\tilde{t}}(x)) \cdot \widetilde{B} \\\\
                      {}+{} & \quad {\langle {-z\mathbf{1} - a\mathbf{s}}, {\mathbf{G}} \rangle}\\\\
                      {}+{} & \quad {\langle {z\mathbf{1} + {\mathbf{y}}^{-n \cdot m} \circ (z^2 (z^0 \mathbf{2}^n \Vert z^1 \mathbf{2}^n \Vert \dots \Vert z^{m-1} \mathbf{2}^n) - b/{\mathbf{s}})}, {\mathbf{H}} \rangle}\\\\
                      {}+{} & \quad {\langle \[u\_{1}^2,    \dots, u\_{k}^2    \], \[L\_1, \dots, L\_{k}\] \rangle}\\\\
                      {}+{} & \quad {\langle \[u\_{1}^{-2}, \dots, u\_{k}^{-2} \], \[R\_1, \dots, R\_{k}\] \rangle}
\end{aligned}
\\]
where \\(1/{\mathbf{s}}\\) is the vector of the inverses of the entries of
\\(\mathbf{s}\\), which is \\(\mathbf{s}\\) read backwards.

The points \\(A, S, T\_1, T\_2, L\_{j}, R\_{j}\\) and \\(V\_{(j)}\\) are
decoded for this multiplication. If one of them is not the encoding of a
group element, the proof is refused.

Individual share validation
---------------------------

One party that sends a wrong `ProofShare`, by mistake or on purpose, is
enough to make the aggregated `RangeProof` wrong, and the proof itself
does not say whose share it was. The dealer therefore verifies the proof
it has assembled, and if the proof is refused it checks the share of every
party on its own. The parties whose shares fail are reported, so that the
protocol can be run again without them.

A share is checked against what the same party sent before, its
`BitCommitment` and its `PolyCommitment`, and against the challenges
\\(y, z, x\\). The checks are the two equations of the verifier restricted
to one party, and a third one that takes the place of the inner product
argument.

1. \\(t\_{(j)}(x)\\) is the inner product of the two vectors:
   \\[
   t\_{(j)}(x) \stackrel{?}{=} {\langle \mathbf{l}\_{(j)}(x), \mathbf{r}\_{(j)}(x) \rangle}
   \\]
   The dealer has both vectors, so it computes their inner product. No
   inner product argument is needed, because nothing has to be made short
   here.

2. The vectors \\(\mathbf{l}\_{(j)}(x), \mathbf{r}\_{(j)}(x)\\) are the
   ones that \\(A\_{(j)}\\) and \\(S\_{(j)}\\) commit to:
   \\[
   A\_{(j)} + xS\_{(j)} - z{\langle {\mathbf{1}}, {\mathbf{G}}\_{(j)} \rangle} + z{\langle {\mathbf{1}}, {\mathbf{H}}\_{(j)} \rangle} + {\langle z^{2} z\_{(j)} ({\mathbf{y}}^{n}\_{(j)})^{-1} \circ {\mathbf{2}}^n, {\mathbf{H}}\_{(j)} \rangle} \stackrel{?}{=} {\widetilde{e}}\_{(j)} {\widetilde{B}} + {\langle \mathbf{l}\_{(j)}(x), {\mathbf{G}}\_{(j)} \rangle} + {\langle \mathbf{r}\_{(j)}(x) \circ ({\mathbf{y}}^{n}\_{(j)})^{-1}, {\mathbf{H}}\_{(j)} \rangle}
   \\]
   With \\(z\_{(j)} = z^j\\) and
   \\({\mathbf{y}}^{n}\_{(j)} = y^{j \cdot n} \cdot {\mathbf{y}}^n\\), and
   everything moved to one side, this is one multiscalar multiplication:
   \\[
   \begin{aligned}
   0 \quad \stackrel{?}{=} & \quad 1       \cdot A\_{(j)} \\\\
   {}+{} & \quad x       \cdot S\_{(j)} \\\\
   {}+{} & \quad (-{\widetilde{e}\_{(j)}}) \cdot \widetilde{B} \\\\
   {}+{} & \quad {\langle {- \mathbf{l}\_{(j)}(x)} -z\mathbf{1}, {\mathbf{G}\_{(j)}} \rangle}\\\\
   {}+{} & \quad {\langle {- \mathbf{r}\_{(j)}(x)} \circ {\mathbf{y}}^{-n} y^{-j \cdot n} + z\mathbf{1} + z^{j+2} \cdot {\mathbf{y}}^{-n} y^{-j \cdot n} \circ {\mathbf{2}}^n, {\mathbf{H}}\_{(j)} \rangle}
   \end{aligned}
   \\]

3. The constant term of the polynomial \\(t\_{(j)}(x)\\) is what it has to
   be:
   \\[
   \begin{aligned}
   t\_{(j)}(x) B + {\tilde{t}}\_{(j)}(x) {\widetilde{B}} &\stackrel{?}{=} z^{2} z\_{(j)} V\_{(j)} + \delta\_{(j)}(y,z) B + x T\_{1, (j)} + x^{2} T\_{2, (j)},\\\\
   \delta\_{(j)}(y,z) &= (z - z^{2}) \cdot {\langle {\mathbf{1}}, {\mathbf{y}}^{n}\_{(j)} \rangle} - z^{3} z\_{(j)} \cdot {\langle {\mathbf{1}}, {\mathbf{2}}^{n} \rangle}
   \end{aligned}
   \\]
   With the same substitutions, this is a second multiscalar
   multiplication:
   \\[
   \begin{aligned}
   0 \quad \stackrel{?}{=} & \quad z^{j+2}    \cdot V\_{(j)} \\\\
   {}+{} & \quad x      \cdot T\_{1, (j)} \\\\
   {}+{} & \quad x^2    \cdot T\_{2, (j)} \\\\
   {}+{} & \quad \big(\delta\_{(j)}(y,z) - t\_{(j)}(x)\big) \cdot B\\\\
   {}+{} & \quad (-{\tilde{t}}\_{(j)}(x)) \cdot \widetilde{B}, \\\\
   \delta\_{(j)}(y,z) &= (z - z^{2}) \cdot y^{j \cdot n} \cdot {\langle {\mathbf{1}}, {\mathbf{y}}^n \rangle} - z^{j+3} \cdot {\langle {\mathbf{1}}, {\mathbf{2}}^{n} \rangle}
   \end{aligned}
   \\]

The dealer checks the three in this order and blames the party at the
first one that fails. Equations 2 and 3 are checked separately, each with
a multiscalar multiplication of its own. A share whose vectors do not have
\\(n\\) entries each is blamed before any of this, when the dealer puts
the shares together.

A refused proof does not always come with a party to blame. The verifier
refuses a proof in which \\(A\\), \\(S\\), \\(T\_1\\) or \\(T\_2\\) is the
identity element, and the dealer writes the sums of the parties'
commitments into the proof as they come, the identity included. The three
checks above do not look at the sums: if one of them is the identity,
every share passes and the list of blamed parties is empty. A party cannot
do this to the others. Each party commits with the generators
\\(\mathbf{G}\_{(j)}, \mathbf{H}\_{(j)}\\) of its own position, so the
terms of two parties never cancel; \\(S\\), for instance, is the identity
only if every party blinds its bits with
\\({\mathbf{s}}\_{L, (j)} = {\mathbf{s}}\_{R, (j)} = {\mathbf{0}}\\) and the
factors \\(\widetilde{s}\_{(j)}\\) of all the parties add up to zero. That is every
party acting together, or one party alone whose randomness has failed. The
remedy is to run the protocol again with fresh randomness.
