Constraint system proof protocol
================================

This is a description of what [`Prover::prove`](crate::r1cs::Prover::prove) and
[`Verifier::verify`](crate::r1cs::Verifier::verify) compute, step by step. It
uses the names of the notes, where the background is:

* [Constraint system](crate::notes::r1cs_proof#constraint-system) says
  what a constraint system is and how one is built.
* [Constraint system proof](crate::notes::r1cs_proof#constraint-system-proof)
  derives the equations that the protocol checks.

All scalars are integers modulo the order \\(p\\) of the `decaf448` group.
A scalar and a group element take 56 bytes each.

Prover’s algorithm
------------------

The prover begins with its secret values \\(\mathbf{v}\\). It commits to
each of them and appends each commitment to the transcript:

\\[
V\_i \gets \operatorname{Com}(v\_i, {\widetilde{v}\_i}) = v\_i \cdot B + {\widetilde{v}\_i} \cdot {\widetilde{B}}
\\]
The blinding factors \\(\widetilde{v}\_i\\) are random. They are supplied
by the caller, which lets a proof refer to commitments that exist already.

The constraints are
[built](crate::notes::r1cs_proof#building-constraints) in two phases.

In the first phase no challenges are available. The prover allocates
multiplication gates as they are asked for, records the weights
\\(\mathbf{W}\_L\',\mathbf{W}\_R\',\mathbf{W}\_O\',\mathbf{W}\_V\'\\) of
the constraints, and assigns values to the left, right and output wires
of the gates,
\\(\mathbf{a}\_L\', \mathbf{a}\_R\', \mathbf{a}\_O\'\\).

The \\(n\'\\) gates of this phase are committed with vector Pedersen
commitments:

\\[
\begin{aligned}
\tilde{a}\' \;&{\xleftarrow{\\$}}\; \mathbb Z\_p \\\\
\tilde{o}\' \;&{\xleftarrow{\\$}}\; \mathbb Z\_p \\\\
A\_I\'          &\gets \widetilde{B} \cdot \tilde{a}\' + \langle \mathbf{G}\' , \mathbf{a}\_L\' \rangle + \langle \mathbf{H}\', \mathbf{a}\_R\' \rangle \\\\
A\_O\'          &\gets \widetilde{B} \cdot \tilde{o}\' + \langle \mathbf{G}\' , \mathbf{a}\_O\' \rangle \\\\
\end{aligned}
\\]

The prover also draws the vectors \\(\mathbf{s}\_L\', \mathbf{s}\_R\'\\)
that will blind the left and right wires, and commits to them:

\\[
\begin{aligned}
\mathbf{s}\_L\' \; &{\xleftarrow{\\$}}\; {\mathbb Z\_p}^{n\'} \\\\
\mathbf{s}\_R\' \; &{\xleftarrow{\\$}}\; {\mathbb Z\_p}^{n\'} \\\\
\tilde{s}\' \;     &{\xleftarrow{\\$}}\; \mathbb Z\_p \\\\
S\'                 &\gets \widetilde{B} \cdot \tilde{s}\' + \langle \mathbf{G}\', \mathbf{s}\_L\' \rangle + \langle \mathbf{H}\', \mathbf{s}\_R\' \rangle
\end{aligned}
\\]

The number \\(m\\) of the commitments \\(V\_i\\) is appended to the
transcript, then \\(A\_I\'\\), \\(A\_O\'\\) and \\(S\'\\), and then a domain
separator that says whether a second phase follows.

The second phase consists of the callbacks that were registered for it.
They may ask the transcript for challenges, and they use them to allocate
further gates
\\(\mathbf{a}\_{L}\'\', \mathbf{a}\_{R}\'\', \mathbf{a}\_{O}\'\'\\) and to
add constraints with the weights
\\(\mathbf{W}\_L\'\',\mathbf{W}\_R\'\',\mathbf{W}\_O\'\',\mathbf{W}\_V\'\'\\).

The \\(n\'\'\\) gates of this phase and their blinding vectors
\\(\mathbf{s}\_L\'\', \mathbf{s}\_R\'\'\\) are committed like those of the
first phase:

\\[
\begin{aligned}
\tilde{a}\'\'        \;&{\xleftarrow{\\$}}\; \mathbb Z\_p \\\\
\tilde{o}\'\'        \;&{\xleftarrow{\\$}}\; \mathbb Z\_p \\\\
A\_I\'\'                 &\gets \widetilde{B} \cdot \tilde{a}\'\' + \langle \mathbf{G}\'\' , \mathbf{a}\_L\'\' \rangle + \langle \mathbf{H}\'\', \mathbf{a}\_R\'\' \rangle \\\\
A\_O\'\'                 &\gets \widetilde{B} \cdot \tilde{o}\'\' + \langle \mathbf{G}\'\' , \mathbf{a}\_O\'\' \rangle \\\\
\mathbf{s}\_L\'\'   \; &{\xleftarrow{\\$}}\; {\mathbb Z\_p}^{n\'\'} \\\\
\mathbf{s}\_R\'\'   \; &{\xleftarrow{\\$}}\; {\mathbb Z\_p}^{n\'\'} \\\\
\tilde{s}\'\' \;       &{\xleftarrow{\\$}}\; \mathbb Z\_p \\\\
S\'\'                   &\gets \widetilde{B} \cdot \tilde{s}\'\' + \langle \mathbf{G}\'\' , \mathbf{s}\_L\'\' \rangle + \langle \mathbf{H}\'\', \mathbf{s}\_R\'\' \rangle
\end{aligned}
\\]

If the second phase allocated no gates, or if there was no second phase,
there is nothing to commit to. The three blinding factors are then zero
and \\(A\_I\'\'\\), \\(A\_O\'\'\\), \\(S\'\'\\) are the identity element.

\\(A\_I\'\'\\), \\(A\_O\'\'\\) and \\(S\'\'\\) are appended to the
transcript, which returns the challenges \\(y,z \in {\mathbb Z\_p}\\).

The prover flattens the \\(q\\) constraints with the powers of \\(z\\):

\\[
\begin{aligned}
\mathbf{w}\_L &\gets z \mathbf{z}^q \cdot (\mathbf{W}\_L\' \Vert \mathbf{W}\_L\'\'), \\\\
\mathbf{w}\_R &\gets z \mathbf{z}^q \cdot (\mathbf{W}\_R\' \Vert \mathbf{W}\_R\'\'), \\\\
\mathbf{w}\_O &\gets z \mathbf{z}^q \cdot (\mathbf{W}\_O\' \Vert \mathbf{W}\_O\'\'), \\\\
\mathbf{w}\_V &\gets z \mathbf{z}^q \cdot \mathbf{W}\_V,
\end{aligned}
\\]
where \\(\mathbf{W}\_V\\) has the rows of \\(\mathbf{W}\_V\'\\) and then
those of \\(\mathbf{W}\_V\'\'\\). The vectors
\\(\mathbf{w}\_L, \mathbf{w}\_R, \mathbf{w}\_O\\) have length
\\(n = n\' + n\'\'\\), and \\(\mathbf{w}\_V\\) has length \\(m\\).

Then come the blinded polynomials and their inner product:

\\[
\begin{aligned}
  {\mathbf{l}}(x)  &\gets (\mathbf{a}\_L\' \Vert \mathbf{a}\_L\'\') \cdot x + (\mathbf{s}\_L\' \Vert \mathbf{s}\_L\'\') \cdot x^3 + \mathbf{y}^{-n} \circ \mathbf{w}\_R \cdot x + (\mathbf{a}\_O\' \Vert \mathbf{a}\_O\'\') \cdot x^2 \\\\
  {\mathbf{r}}(x)  &\gets \mathbf{y}^n \circ (\mathbf{a}\_R\' \Vert \mathbf{a}\_R\'\') \cdot x + \mathbf{y}^n \circ (\mathbf{s}\_R\' \Vert \mathbf{s}\_R\'\') \cdot x^3 + \mathbf{w}\_L \cdot x - \mathbf{y}^n + \mathbf{w}\_O \\\\
  t(x)             &\gets {\langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle}
\end{aligned}
\\]

The prover commits to the coefficients \\(t\_1, t\_3, t\_4, t\_5, t\_6\\)
of \\(t(x)\\) with fresh blinding factors. The coefficient \\(t\_0\\) is
zero, and \\(t\_2\\) is the one that the proof is about; neither gets a
commitment.

\\[
\begin{aligned}
  &\tilde{t}\_1, \tilde{t}\_3, \tilde{t}\_4, \tilde{t}\_5, \tilde{t}\_6 \;{\xleftarrow{\\$}}\; \mathbb Z\_p \\\\
  &T\_i \gets \operatorname{Com}(t\_i, {\tilde{t}\_i}) = t\_i \cdot B + {\tilde{t}\_i} \cdot {\widetilde{B}} \\\\
\end{aligned}
\\]

\\(T\_1, T\_3, T\_4, T\_5, T\_6\\) are appended to the transcript, which
returns the challenges \\(u,x \in {\mathbb Z\_p}\\).

With \\(u\\) and \\(x\\) known, the prover computes the synthetic blinding
factors \\({\tilde{t}}(x)\\) and \\(\tilde{e}\\):

\\[
\begin{aligned}
  \tilde{t}\_2    &\gets \langle \mathbf{w}\_V, \tilde{\mathbf{v}} \rangle \\\\
  {\tilde{t}}(x)  &\gets \sum\_{i = 1}^{6} x^i \tilde{t}\_{i} \\\\
  {\tilde{e}}     &\gets (\tilde{a}\' + u \tilde{a}\'\') \cdot x + (\tilde{o}\' + u \tilde{o}\'\') \cdot x^2 + (\tilde{s}\' + u \tilde{s}\'\') \cdot x^3 \\\\
\end{aligned}
\\]

\\(t(x), {\tilde{t}}(x), {\tilde{e}}\\) are appended to the transcript,
which returns the challenge \\(w \in {\mathbb Z\_p}\\). It defines the
point

\\[
	Q \gets  w \cdot B.
\\]

The prover evaluates \\(\mathbf{l}(x)\\) and \\(\mathbf{r}(x)\\) and
[pads them](crate::notes::r1cs_proof#padding-mathbflx-and-mathbfrx-for-the-inner-product-proof)
to the next power of two, \\(n \rightarrow n^{+}\\):

\\[
\begin{aligned}
             n^{+} &\gets 2^{\lceil \log\_2 n \rceil} \\\\
\mathbf{l}^{+}     &\gets \mathbf{l}(x) \hspace{0.1cm} \Vert \hspace{0.1cm} \mathbf{0} \\\\
\mathbf{r}^{+}     &\gets \mathbf{r}(x) \hspace{0.1cm} \Vert \hspace{0.1cm} \[-y^n,\dots,-y^{n^{+}-1}\]
\end{aligned}
\\]
(A system without gates is padded to \\(n^{+} = 1\\).)

The generators are adjusted with the challenges \\(y\\) and \\(u\\), and
\\(n^{+}\\) of them are taken, those of the padding scaled like those of
the second phase:

\\[
\begin{aligned}
\hat{\mathbf{G}}^{+}  &\gets \mathbf{G}\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \mathbf{G}\'\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \[G\_n,\dots,G\_{n^{+}-1}\] \\\\
\hat{\mathbf{H}}^{+}  &\gets \mathbf{y}^{-n^{+}} \circ \big( \mathbf{H}\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \mathbf{H}\'\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \[H\_n,\dots,H\_{n^{+}-1}\]\big) \\\\
\end{aligned}
\\]

The last step is the
[inner product argument](crate::inner_product_proof) for the relation
\\[
\operatorname{PK}\left\\{
  (\hat{\mathbf{G}}^{+}, \hat{\mathbf{H}}^{+} \in {\mathbb G}^{n^{+}}, P\', Q \in {\mathbb G}; \mathbf{l}^{+}, \mathbf{r}^{+} \in {\mathbb Z\_p}^{n^{+}})
   : P\' = {\langle \mathbf{l}^{+}, \hat{\mathbf{G}}^{+} \rangle} + {\langle \mathbf{r}^{+}, \hat{\mathbf{H}}^{+} \rangle} + {\langle \mathbf{l}^{+}, \mathbf{r}^{+} \rangle} Q
\right\\}
\\]
The prover does not scale any generators for it. It passes the factors
\\(1\\) and \\(u\\) for \\(\mathbf{G}\\) and the factors
\\(y^{-i}\\) and \\(u \cdot y^{-i}\\) for \\(\mathbf{H}\\) to the inner
product argument, which
[applies them as it goes](crate::inner_product_proof#factors-on-the-generators).

The inner product argument yields \\(2k\\) group elements and \\(2\\)
scalars, where \\(k = \log\_2 n^{+}\\):
\\(\\{L\_k, R\_k, \\dots, L\_1, R\_1, a, b\\}\\).

The complete proof is
\\[
  \\{A\_I\', A\_O\', S\', A\_I\'\', A\_O\'\', S\'\', T\_1, T\_3, T\_4, T\_5, T\_6, t(x), {\tilde{t}}(x), \tilde{e}, L\_k, R\_k, \\dots, L\_1, R\_1, a, b\\}
\\]
[`R1CSProof::to_bytes`](crate::r1cs::R1CSProof::to_bytes) writes it in this
order after one version byte. If \\(A\_I\'\'\\), \\(A\_O\'\'\\) and
\\(S\'\'\\) are all the identity element, the version byte is 0 and the
three are left out, which gives \\(1 + 56 \cdot (13 + 2k)\\) bytes.
Otherwise the version byte is 1 and the proof takes
\\(1 + 56 \cdot (16 + 2k)\\) bytes.

Verifier’s algorithm
--------------------

The verifier is given the \\(m\\) value commitments \\(V\_i\\) and the
proof,

\\[
  \\{A\_I\', A\_O\', S\', A\_I\'\', A\_O\'\', S\'\', T\_1, T\_3, T\_4, T\_5, T\_6, t(x), {\tilde{t}}(x), \tilde{e}, L\_k, R\_k, \\dots, L\_1, R\_1, a, b\\}
\\]
which is \\(13 + 2k\\) or \\(16 + 2k\\) elements of 56 bytes after its
version byte. Here \\(k = \log\_2 n^{+}\\), and \\(n^{+}\\) is the number
\\(n\\) of
[multiplication gates](crate::notes::r1cs_proof#multiplication-gates)
rounded up to a power of two.

The verifier appends the commitments \\(V\_i\\) to the transcript and
[builds the constraints](crate::notes::r1cs_proof#building-constraints)
in the same two phases as the prover. It has no values to assign.

In the first phase it allocates the \\(n\'\\) gates and records the
constraints that need no challenges. The number \\(m\\) and the
commitments \\(A\_I\', A\_O\', S\'\\) of the proof are then appended to
the transcript, and the same domain separator as on the prover's side.
This is the Fiat-Shamir transform: the challenges of the second phase
depend on everything that the prover had committed to when it received
them.

In the second phase the callbacks run with these challenges. They allocate
the remaining \\(n\'\'\\) gates and add the remaining constraints.

The other challenges are obtained by appending the rest of the proof to
the transcript in the order in which the prover made it:

1. \\(A\_I\'\', A\_O\'\', S\'\'\\) are appended and the challenges
   \\(y,z \in {\mathbb Z\_p}\\) are read,
2. \\(T\_1, T\_3, T\_4, T\_5, T\_6\\) are appended and the challenges
   \\(u,x \in {\mathbb Z\_p}\\) are read,
3. \\(t(x), {\tilde{t}}(x), \tilde{e}\\) are appended and the challenge
   \\(w \in {\mathbb Z\_p}\\) is read.

A proof in which \\(A\_I\'\\), \\(A\_O\'\\), \\(S\'\\), one of the
\\(T\_i\\) or one of the \\(L\_j, R\_j\\) is the identity element is
refused. The commitments of the second phase may be the identity: they
are, whenever that phase has no gates.

The verifier flattens the constraints:

\\[
\begin{aligned}
\mathbf{w}\_L &\gets z \mathbf{z}^q \cdot \mathbf{W}\_L, \\\\
\mathbf{w}\_R &\gets z \mathbf{z}^q \cdot \mathbf{W}\_R, \\\\
\mathbf{w}\_O &\gets z \mathbf{z}^q \cdot \mathbf{W}\_O, \\\\
\mathbf{w}\_V &\gets z \mathbf{z}^q \cdot \mathbf{W}\_V, \\\\
         w\_c &\gets \langle z \mathbf{z}^q, \mathbf{c} \rangle,
\end{aligned}
\\]
where \\(\mathbf{w}\_L, \mathbf{w}\_R, \mathbf{w}\_O\\) have length
\\(n\\) and \\(\mathbf{w}\_V\\) has length \\(m\\). Unlike the prover, the
verifier needs the constant terms \\(w\_c\\).

It accounts for the
[padding](crate::notes::r1cs_proof#padding-mathbflx-and-mathbfrx-for-the-inner-product-proof)
by taking \\(n^{+}\\) generators and \\(n^{+}\\) powers of \\(y\\):

\\[
\begin{aligned}
              n^{+} &\gets 2^{\lceil \log\_2 n \rceil} \\\\
\mathbf{G}^{+}      &\gets \mathbf{G}   \hspace{0.1cm} \Vert \hspace{0.1cm} \[G\_n,\dots,G\_{n^{+}-1}\] \\\\
\mathbf{H}^{+}      &\gets \mathbf{H}   \hspace{0.1cm} \Vert \hspace{0.1cm} \[H\_n,\dots,H\_{n^{+}-1}\] \\\\
\mathbf{y}^{n^{+}}  &\gets \mathbf{y}^n \hspace{0.1cm} \Vert \hspace{0.1cm} \[y^n,\dots,y^{n^{+}-1}\] \\\\
\end{aligned}
\\]

From the rest of the transcript it computes the scalars of the
[inner product argument](crate::inner_product_proof#verifiers-algorithm):

\\[
	\\{u\_{1}^{2}, \dots, u\_{k}^{2}, u\_{1}^{-2}, \dots, u\_{k}^{-2}, s\_0, \dots, s\_{n^{+}-1}\\}
\\]
This fails if the proof does not have exactly \\(\log\_2 n^{+}\\) pairs
\\(L\_j, R\_j\\).

Two equations remain to be checked.

**First**, the coefficient \\(t\_2\\) of the polynomial \\(t(x)\\) is what
the constraints require (see the
[notes](crate::notes::r1cs_proof#proving-that-t_2-is-correct)):

\\[
\begin{aligned}
t(x) B + {\tilde{t}}(x) {\widetilde{B}}
&\stackrel{?}{=}
x^2 \langle \mathbf{w}\_V, \mathbf{V} \rangle + x^2 \big(w\_c + \delta(y,z)\big) B + \sum\_{i = 1,3,4,5,6} x^i T\_{i},\\\\
\delta(y, z) &= \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R, \mathbf{w}\_L \rangle \\\\
\end{aligned}
\\]

As a comparison with the identity element:
\\[
0 \stackrel{?}{=} x^2 \langle \mathbf{w}\_V, \mathbf{V} \rangle + x^2 \big(w\_c + \delta(y,z)\big) B + \sum\_{i = 1,3,4,5,6} x^i T\_{i} - t(x) B - {\tilde{t}}(x) {\widetilde{B}}
\\]

**Second**, the inner product argument holds for the vectors
\\(\mathbf{l}(x), \mathbf{r}(x)\\) that make up \\(t(x)\\) (see the
[inner product protocol](crate::inner_product_proof#verification-equation)):

\\[
P\' \overset ? = {\langle a \cdot \mathbf{s}, \hat{\mathbf{G}}^{+} \rangle} + {\langle b/\mathbf{s}, \hat{\mathbf{H}}^{+} \rangle} + abQ - \sum\_{j=1}^{k} \left( L\_{j} u\_{j}^{2} + u\_{j}^{-2} R\_{j} \right),
\\]
where
\\[
\begin{aligned}
   \hat{\mathbf{G}}^{+}  &= \mathbf{G}\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \mathbf{G}\'\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \[G\_n,\dots,G\_{n^{+}-1}\] \\\\
   \hat{\mathbf{H}}^{+}  &= \mathbf{y}^{-n^{+}} \circ \big( \mathbf{H}\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \mathbf{H}\'\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \[H\_n,\dots,H\_{n^{+}-1}\]\big) \\\\
\end{aligned}
\\]

As a comparison with the identity element, with \\(Q = wB\\) and
\\(P\' = P^{+} + t(x) wB\\) written out (see the
[inner product proof notes](crate::notes::inner_product_proof) for where
they come from):

\\[
0 \overset ? = P^{+} + t(x) wB - {\langle a \cdot \mathbf{s}, \hat{\mathbf{G}}^{+} \rangle} - {\langle b/\mathbf{s}, \hat{\mathbf{H}}^{+} \rangle} - abwB + \sum\_{j=1}^{k} \left( L\_{j} u\_{j}^{2} + u\_{j}^{-2} R\_{j} \right).
\\]
The point \\(P^{+}\\) is
[defined](crate::notes::r1cs_proof#padding-mathbflx-and-mathbfrx-for-the-inner-product-proof)
as

\\[
\begin{aligned}
  P^{+}   = &-{\widetilde{e}} {\widetilde{B}} + x \cdot (A\_I\' + u \cdot A\_I\'\') + x^2 \cdot (A\_O\' + u \cdot A\_O\'\') \\\\
            &-\langle \mathbf{1}, \mathbf{H}\' \rangle - u \cdot \langle \mathbf{1}, {\mathbf{H}\'\'} \rangle - u \cdot \langle \mathbf{1}, \[H\_n,\dots,H\_{n^{+}-1}\] \rangle \\\\
            &+x \cdot \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R,  \hat{\mathbf{G}} \rangle + \langle x \cdot \mathbf{w}\_L + \mathbf{w}\_O,  \hat{\mathbf{H}} \rangle +
            x^3 \cdot (S\' + u \cdot S\'\')
\end{aligned}
\\]
with \\(\hat{\mathbf{G}}\\) and \\(\hat{\mathbf{H}}\\) the first \\(n\\)
entries of \\(\hat{\mathbf{G}}^{+}\\) and \\(\hat{\mathbf{H}}^{+}\\).

The verifier does not check the two equations one after the other. It
draws a random factor \\(r \; {\xleftarrow{\\$}} \; {\mathbb Z\_p}\\),
multiplies the first equation by \\(r\\) and adds it to the second. If
either equation fails, the sum fails for all but one value of \\(r\\).

Collecting the scalars that multiply each point leaves a single
multiscalar multiplication:

\\[
\begin{aligned}
0 \quad \stackrel{?}{=} & \quad x       \cdot A\_I\' \\\\
                  {}+{} & \quad x^2     \cdot A\_O\' \\\\
                  {}+{} & \quad x^3     \cdot S\' \\\\
                  {}+{} & \quad u \cdot x     \cdot A\_I\'\' \\\\
                  {}+{} & \quad u \cdot x^2   \cdot A\_O\'\' \\\\
                  {}+{} & \quad u \cdot x^3   \cdot S\'\' \\\\
                  {}+{} & \quad \langle r \cdot x^2 \cdot \mathbf{w}\_V, \mathbf{V} \rangle \\\\
                  {}+{} & \quad \sum\_{i = 1,3,4,5,6} r \cdot x^i \cdot T\_{i} \\\\
                  {}+{} & \quad \Big(w \cdot \big(t(x) - a \cdot b\big) + r \cdot \big(x^2 \cdot (w\_c + \delta(y,z)) - t(x)\big) \Big) \cdot B \\\\
                  {}+{} & \quad (-{\widetilde{e}} - r \cdot {\tilde{t}}(x)) \cdot \widetilde{B} \\\\
                  {}+{} & \quad {\langle x \cdot \mathbf{y}^{-n^{+}}\_{\[0:n\'\]} \circ \mathbf{w}\_R\' - a \cdot \mathbf{s}\_{\[0:n\'\]}, \mathbf{G}^{+}\_{\[0:n\'\]} \rangle}\\\\
                  {}+{} & \quad {\langle u \cdot \big( x \cdot \mathbf{y}^{-n^{+}}\_{\[n\':n\]} \circ \mathbf{w}\_R\'\' - a \cdot \mathbf{s}\_{\[n\':n\]} \big), \mathbf{G}^{+}\_{\[n\':n\]} \rangle}\\\\
                  {}+{} & \quad {\langle -u \cdot a \cdot \mathbf{s}\_{\[n:n^{+}\]}, \mathbf{G}^{+}\_{\[n:n^{+}\]} \rangle}\\\\
                  {}+{} & \quad {\langle -\mathbf{1} + \mathbf{y}^{-n^{+}}\_{\[0:n\'\]} \circ (x \mathbf{w}\_L\' + \mathbf{w}\_O\' - b /\mathbf{s}\_{\[0:n\'\]} ), \mathbf{H}^{+}\_{\[0:n\'\]} \rangle}\\\\
                  {}+{} & \quad {\langle u \cdot \big(-\mathbf{1} + \mathbf{y}^{-n^{+}}\_{\[n\':n\]} \circ (x \mathbf{w}\_L\'\' + \mathbf{w}\_O\'\' - b /\mathbf{s}\_{\[n\':n\]} ) \big), \mathbf{H}^{+}\_{\[n\':n\]} \rangle}\\\\
                  {}+{} & \quad {\langle u \cdot \big(-\mathbf{1} + \mathbf{y}^{-n^{+}}\_{\[n:n^{+}\]} \circ ( -b /\mathbf{s}\_{\[n:n^{+}\]} ) \big), \mathbf{H}^{+}\_{\[n:n^{+}\]} \rangle}\\\\
                  {}+{} & \quad {\langle \[u\_{1}^2,    \dots, u\_{k}^2    \], \[L\_1, \dots, L\_{k}\] \rangle}\\\\
                  {}+{} & \quad {\langle \[u\_{1}^{-2}, \dots, u\_{k}^{-2} \], \[R\_1, \dots, R\_{k}\] \rangle}
\end{aligned}
\\]
The vector \\(1/{\mathbf{s}}\\) of the inverses is
[\\(\mathbf{s}\\) read backwards](crate::inner_product_proof#verifiers-algorithm).
A subscript \\(\[i:j\]\\) selects the entries \\(i, \dots, j-1\\) of a
vector.

The proof is accepted if the result is the identity element. If a point of
the proof or a commitment \\(V\_i\\) is not the encoding of a group
element, the proof is refused.
