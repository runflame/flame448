Notes on how and why range proofs work.

Range proof from inner product
==============================

A *range proof* lets a prover convince a verifier that a secret value
\\(v\\) lies in a given range, and lets the verifier learn nothing else
about \\(v\\).

The verifier holds a commitment \\(V = \operatorname{Com}(v)\\) that the
prover made. The claim is
\\[
\begin{aligned}
  v &\in \[0, 2^{n}).
\end{aligned}
\\]
The plan is to turn this claim, step by step, into the claim that one
inner product of two vectors has a certain value. Each step replaces the
statement by another one that implies it. The last statement is in the
form that the [inner product proof](crate::notes::inner_product_proof) can
handle, and that proof is what keeps the range proof short.

Proving range statements with bit vectors
-----------------------------------------

Write \\(v\\) in binary and let \\({\mathbf{a}}\\) be the vector of its
\\(n\\) bits. With the vector of the powers of two,
\\({\mathbf{2}}^{n} = (1,2,4,\ldots,2^{n-1})\\), the value is an inner
product:
\\[
\begin{aligned}
  v &= {\langle {\mathbf{a}}, {\mathbf{2}}^{n} \rangle}  \\\\
    &= a\_{0}\cdot 2^0 + \dots + a\_{n-1}\cdot 2^{n-1}.
\end{aligned}
\\]
This says something about the range of \\(v\\) only if the entries of
\\({\mathbf{a}}\\) really are bits. A scalar is \\(0\\) or \\(1\\) exactly
when its product with itself minus one is zero, so the condition on the
whole vector is
\\[
{\mathbf{a}} \circ ({\mathbf{a}} - {\mathbf{1}}) = {\mathbf{0}},
\\]
where \\({\mathbf{x}} \circ {\mathbf{y}}\\) is the vector of the products
of corresponding entries. (This is how an "or" is written as an equation:
\\(x = 0\\) or \\(y = 0\\) holds exactly when \\(x \cdot y = 0\\).)

The range condition \\(v \in \[0, 2^{n})\\) is therefore equivalent to the
two conditions
\\[
\begin{aligned}
  {\langle {\mathbf{a}}, {\mathbf{2}}^{n} \rangle} &= v,  \\\\
  {\mathbf{a}} \circ ({\mathbf{a}} - {\mathbf{1}}) &= {\mathbf{0}}.
\end{aligned}
\\]
Later the prover will have to commit to \\({\mathbf{a}}\\) and to
\\({\mathbf{a}} - {\mathbf{1}}\\) separately. They get names of their own,
\\({\mathbf{a}}\_{L} = {\mathbf{a}}\\) and
\\({\mathbf{a}}\_{R} = {\mathbf{a}} - {\mathbf{1}}\\), and the relation
between the two becomes a third condition:
\\[
\begin{aligned}
  {\langle {\mathbf{a}}\_{L}, {\mathbf{2}}^{n} \rangle} &= v, \\\\
  {\mathbf{a}}\_{L} \circ {\mathbf{a}}\_{R} &= {\mathbf{0}}, \\\\
  ({\mathbf{a}}\_{L} - {\mathbf{1}}) - {\mathbf{a}}\_{R} &= {\mathbf{0}}.
\end{aligned}
\\]

Proving vectors of statements with a single statement
-----------------------------------------------------

Two of the three conditions say that a vector is zero, which is \\(n\\)
statements each, one for every entry. They are to become one statement.

A vector \\({\mathbf{b}}\\) is zero exactly when
\\({\langle {\mathbf{b}}, {\mathbf{y}}^{n} \rangle} = 0\\) for every
\\(y\\): the inner product is a polynomial in \\(y\\) whose coefficients
are the entries of \\({\mathbf{b}}\\), and a polynomial that is not zero
has few roots. So the verifier picks \\(y\\) at random, after the prover
has committed to everything the vector is made of. If the vector is not
zero, the inner product vanishes for at most \\(n - 1\\) of the \\(p\\)
possible challenges, which is a negligible fraction. (This is how an "and"
of many equations is written as one equation.)

With the verifier's \\(y\\), the three conditions are implied by
\\[
\begin{aligned}
  {\langle {\mathbf{a}}\_{L}, {\mathbf{2}}^{n} \rangle} &= v, \\\\
  {\langle {\mathbf{a}}\_{L} - {\mathbf{1}} - {\mathbf{a}}\_{R}, {\mathbf{y}}^{n} \rangle} &= 0, \\\\
  {\langle {\mathbf{a}}\_{L}, {\mathbf{a}}\_{R} \circ {\mathbf{y}}^{n} \rangle} &= 0.
\end{aligned}
\\]
The same idea, with a second challenge \\(z\\), merges these three into
one. The three equations are the coefficients of \\(z^{2}\\), \\(z\\) and
\\(1\\):
\\[
\begin{aligned}
z^{2} v
&=
   z^{2} {\langle {\mathbf{a}}\_{L}, {\mathbf{2}}^{n} \rangle}
     + z {\langle {\mathbf{a}}\_{L} - {\mathbf{1}} - {\mathbf{a}}\_{R}, {\mathbf{y}}^{n} \rangle}
         +   {\langle {\mathbf{a}}\_{L}, {\mathbf{a}}\_{R} \circ {\mathbf{y}}^{n} \rangle}
\end{aligned}
\\]

Combining inner products
------------------------

The right-hand side is a sum of three inner products. It is to become a
single inner product in which \\({\mathbf{a}}\_{L}\\) appears only in the
left argument and \\({\mathbf{a}}\_{R}\\) only in the right one. Whatever
does not depend on the secrets is moved to the other side of the equation
and collected in a term \\(\delta(y, z)\\), which the verifier can compute.

Split the middle inner product into its three parts and move the part
without secrets to the left:
\\[
\begin{aligned}
z^{2} v
{}+{} z {\langle {\mathbf{1}}, {\mathbf{y}}^{n} \rangle}
&=
z^2 {\langle {\mathbf{a}}\_{L}, {\mathbf{2}}^n \rangle}
{}+{} z {\langle {\mathbf{a}}\_{L}, {\mathbf{y}}^n \rangle}
{}-{} z {\langle {\mathbf{a}}\_{R}, {\mathbf{y}}^n \rangle}
{}+{} {\langle {\mathbf{a}}\_{L}, {\mathbf{a}}\_{R} \circ {\mathbf{y}}^n \rangle}
\end{aligned}
\\]
Gather the three terms that have \\({\mathbf{a}}\_{L}\\) on the left, and
write the remaining one with \\(-z{\mathbf{1}}\\) on the left:
\\[
\begin{aligned}
z^{2} v
{}+{} z {\langle {\mathbf{1}}, {\mathbf{y}}^{n} \rangle}
&=
{\langle {\mathbf{a}}\_{L}, z^{2} {\mathbf{2}}^n + z {\mathbf{y}}^{n} + {\mathbf{a}}\_{R} \circ {\mathbf{y}}^{n} \rangle}
{}+{} {\langle -z {\mathbf{1}} , {\mathbf{a}}\_{R} \circ {\mathbf{y}}^n \rangle}
\end{aligned}
\\]
The two inner products on the right would have the same right argument if
the second one had \\(z^2 {\mathbf{2}}^n + z {\mathbf{y}}^n\\) in it as
well. That is a term without secrets, so add
\\({\langle -z {\mathbf{1}}, z^2 {\mathbf{2}}^n + z {\mathbf{y}}^n \rangle}\\)
to both sides:
\\[
\begin{aligned}
z^{2} v
{}+{} z {\langle {\mathbf{1}}, {\mathbf{y}}^{n} \rangle}
{}-{} {\langle z {\mathbf{1}}, z^2 {\mathbf{2}}^n + z {\mathbf{y}}^n \rangle}
&=
{\langle {\mathbf{a}}\_{L} - z{\mathbf{1}}, z^{2} {\mathbf{2}}^n + z {\mathbf{y}}^{n} + {\mathbf{a}}\_{R} \circ {\mathbf{y}}^{n} \rangle}
\end{aligned}
\\]
The left-hand side, multiplied out, is
\\(z^2 v + (z - z^2) {\langle {\mathbf{1}}, {\mathbf{y}}^n \rangle} - z^3 {\langle {\mathbf{1}}, {\mathbf{2}}^n \rangle}\\).
Everything in it but \\(z^{2} v\\) is public. Call that part
\\[
 \delta(y,z) = (z - z^{2}) {\langle {\mathbf{1}}, {\mathbf{y}}^{n} \rangle} - z^{3} {\langle {\mathbf{1}}, {\mathbf{2}}^{n} \rangle}
\\]
and the statement is
\\[
 z^{2}v + \delta(y,z) = {\langle {\mathbf{a}}\_{L} - z {\mathbf{1}}, {\mathbf{y}}^{n} \circ ({\mathbf{a}}\_{R} + z {\mathbf{1}}) + z^{2} {\mathbf{2}}^{n} \rangle}.
\\]
It is the same statement as before, now with a single inner product,
\\({\mathbf{a}}\_{L}\\) on the left and \\({\mathbf{a}}\_{R}\\) on the
right. The two arguments of the inner product are called the *unblinded*
\\({\mathbf{l}}(x)\\) and \\({\mathbf{r}}(x)\\):
\\[
\begin{aligned}
\text{unblinded } \mathbf{l}(x) &= {\mathbf{a}}\_{L} - z {\mathbf{1}} \\\\
\text{unblinded } \mathbf{r}(x) &= {\mathbf{y}}^{n} \circ ({\mathbf{a}}\_{R} + z {\mathbf{1}}) + z^{2} {\mathbf{2}}^{n} \\\\
z^{2}v + \delta(y,z) &= {\langle \text{unblinded } \mathbf{l}(x), \text{unblinded } \mathbf{r}(x) \rangle}
\end{aligned}
\\]

Blinding the inner product
--------------------------

The prover cannot show these two vectors to the verifier, since the bits
of \\(v\\) can be read off them. It cannot feed them to the inner product
argument either, because that argument hides nothing about its inputs.

So the prover picks two vectors of blinding factors,
\\[
{\mathbf{s}}\_{L}, {\mathbf{s}}\_{R} \\;{\xleftarrow{\\$}}\\; {\mathbb Z\_p}^{n},
\\]
and puts \\({\mathbf{a}}\_{L} + {\mathbf{s}}\_{L} x\\) in the place of
\\({\mathbf{a}}\_{L}\\) and \\({\mathbf{a}}\_{R} + {\mathbf{s}}\_{R} x\\)
in the place of \\({\mathbf{a}}\_{R}\\). The two vectors turn into vector
polynomials in a new variable \\(x\\):
\\[
\begin{aligned}
  {\mathbf{l}}(x) &= {\mathbf{l}}\_{0} + {\mathbf{l}}\_{1} x = ({\mathbf{a}}\_{L} + {\mathbf{s}}\_{L} x) - z {\mathbf{1}} & \in {\mathbb Z\_p}\[x\]^{n}  \\\\
  {\mathbf{r}}(x) &= {\mathbf{r}}\_{0} + {\mathbf{r}}\_{1} x = {\mathbf{y}}^{n} \circ \left( ({\mathbf{a}}\_{R} + {\mathbf{s}}\_{R} x)  + z {\mathbf{1}} \right) + z^{2} {\mathbf{2}}^{n} &\in {\mathbb Z\_p}\[x\]^{n}
\end{aligned}
\\]
Here \\({\mathbf{l}}\_{0}\\) and \\({\mathbf{r}}\_{0}\\) are the terms of
degree zero in \\(x\\), and \\({\mathbf{l}}\_{1}\\) and
\\({\mathbf{r}}\_{1}\\) the terms of degree one. Only the blinding factors
are multiplied by \\(x\\). The terms of degree zero are therefore the
unblinded vectors, and
\\[
 {\langle {\mathbf{l}}\_{0}, {\mathbf{r}}\_{0} \rangle} = z^{2}v + \delta(y,z).
\\]
The inner product of the two vector polynomials is a polynomial of degree
two,
\\[
  t(x) = {\langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle} = t\_{0} + t\_{1} x + t\_{2} x^{2},
\\]
and its coefficients can be had with three inner products by Karatsuba's
method:
\\[
\begin{aligned}
  t\_{0} &= {\langle {\mathbf{l}}\_{0}, {\mathbf{r}}\_{0} \rangle},  \\\\
  t\_{2} &= {\langle {\mathbf{l}}\_{1}, {\mathbf{r}}\_{1} \rangle},  \\\\
  t\_{1} &= {\langle {\mathbf{l}}\_{0} + {\mathbf{l}}\_{1}, {\mathbf{r}}\_{0} + {\mathbf{r}}\_{1} \rangle} - t\_{0} - t\_{2}
\end{aligned}
\\]
The statement to prove is about the constant term:
\\[
\begin{aligned}
  t\_{0} &= {\langle {\mathbf{a}}\_{L} - z {\mathbf{1}}, {\mathbf{y}}^{n} \circ ({\mathbf{a}}\_{R} + z {\mathbf{1}}) + z^{2} {\mathbf{2}}^{n} \rangle}.
\end{aligned}
\\]
The prover has to convince the verifier of two things. The first is that
the constant term \\(t\_{0}\\) of \\(t(x)\\) equals
\\(z^{2} v + \delta(y,z)\\). The second is that this \\(t(x)\\) is the
right polynomial: that \\({\mathbf{l}}(x)\\) and \\({\mathbf{r}}(x)\\) are
built as prescribed from the committed vectors, and that
\\(t(x) = {\langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle}\\). Both are
checked at one random point \\(x\\), which the verifier picks after the
prover has committed to the polynomials. At that point the prover can
reveal \\({\mathbf{l}}(x)\\) and \\({\mathbf{r}}(x)\\), or run the inner
product argument on them: the multiples of \\(x\\) hide the bits.

Proving that \\(t\_{0}\\) is correct
------------------------------------

The prover commits to the coefficients of \\(t(x)\\) before it learns
\\(x\\), and then opens the commitment to the value of the polynomial at
\\(x\\).

A commitment to \\(t\_{0}\\) exists already: \\(V = \operatorname{Com}(v)\\)
commits to \\(v\\), and \\(t\_{0}\\) is \\(z^{2} v\\) plus a public term.
The prover adds \\(T\_{1} = \operatorname{Com}(t\_{1})\\) and
\\(T\_{2} = \operatorname{Com}(t\_{2})\\) and sends them. The following
table shows how the three commitments and \\(t(x)\\) hang together:
\\[
\begin{aligned}
  t(x) B                     &\quad &= \quad & z^{2}vB                     & \quad &+ \quad & \delta(y,z) B  & \quad &+ \quad& x t\_{1} B                     &\quad &+\quad & x^2 t\_{2} B \\\\
    +                        &\quad &  \quad &  +                          & \quad &  \quad &  +             & \quad &  \quad& +                             &\quad & \quad & +   \\\\
  {\tilde{t}}(x) {\widetilde{B}} &\quad &= \quad & z^2 {\widetilde{v}} {\widetilde{B}} & \quad &+ \quad & 0 {\widetilde{B}}  & \quad &+ \quad& x {\tilde{t}}\_{1} {\widetilde{B}} &\quad &+\quad & x^{2} {\tilde{t}}\_{2} {\widetilde{B}} \\\\
    \shortparallel           &\quad &  \quad & \shortparallel              & \quad &  \quad & \shortparallel & \quad &  \quad& \shortparallel                &\quad & \quad & \shortparallel   \\\\
                 &\quad &= \quad & z^2 V                         & \quad &+ \quad & \delta(y,z) B  & \quad &+ \quad& x T\_{1}                       &\quad &+\quad & x^{2} T\_{2}
\end{aligned}
\\]
Read a column from top to bottom: the first row holds a value times
\\(B\\), the second row its blinding factor times \\({\widetilde{B}}\\),
and their sum, in the last row, is the commitment to that value. Read the
first two rows from left to right: the first is the polynomial
\\(t(x)\\) term by term, the second is the same for the blinding factors.
The sum of all the columns is thus
\\(t(x) B + {\tilde{t}}(x) {\widetilde{B}}\\), a commitment to the value of
\\(t\\) at \\(x\\). Its blinding factor is
\\[
  {\tilde{t}}(x) = z^{2} {\tilde{v}} + x {\tilde{t}}\_{1} + x^{2} {\tilde{t}}\_{2},
\\]
which is called *synthetic* because nobody picked it: it is put together
from the blinding factors of the other commitments.

The prover sends the opening \\(t(x), {\tilde{t}}(x)\\). The verifier
computes the last row from the commitments it holds and checks
\\[
  t(x) B + {\tilde{t}}(x) {\widetilde{B}} \stackrel{?}{=} z^2 V + \delta(y,z) B + x T\_{1} + x^{2} T\_{2}.
\\]
If this holds at a random \\(x\\), then \\(t(x)\\) is the value at \\(x\\)
of the polynomial
\\(z^2v + \delta(y,z) + t\_{1} x + t\_{2} x^{2}\\) with the committed
\\(v\\), \\(t\_{1}\\) and \\(t\_{2}\\), whose constant term is the one
required.

Proving that \\({\mathbf{l}}(x)\\), \\({\mathbf{r}}(x)\\) are correct
---------------------------------------------------------------------

The vectors \\({\mathbf{l}}(x)\\) and \\({\mathbf{r}}(x)\\) have to be
tied to commitments to \\({\mathbf{a}}\_{L}\\), \\({\mathbf{a}}\_{R}\\),
\\({\mathbf{s}}\_{L}\\) and \\({\mathbf{s}}\_{R}\\). There is an obstacle:
\\[
\begin{aligned}
  {\mathbf{r}}(x) &= {\mathbf{y}}^{n} \circ \left( ({\mathbf{a}}\_{R} + {\mathbf{s}}\_{R} x)  + z {\mathbf{1}} \right) + z^{2} {\mathbf{2}}^{n}
\end{aligned}
\\]
contains \\({\mathbf{y}}^{n} \circ {\mathbf{a}}\_{R}\\) and
\\({\mathbf{y}}^{n} \circ {\mathbf{s}}\_{R}\\), and the prover has to
commit before the challenge \\(y\\) exists. It can only commit to
\\({\mathbf{a}}\_{R}\\) and \\({\mathbf{s}}\_{R}\\) themselves. The way out
is to move the powers of \\(y\\) from the vector to the generators:
\\[
\begin{aligned}
  \operatorname{Com}({\mathbf{a}}\_{L}, {\mathbf{a}}\_{R}, {\widetilde{a}})
  &=
  {\langle {\mathbf{a}}\_{L}, {\mathbf{G}} \rangle} + {\langle {\mathbf{a}}\_{R}, {\mathbf{H}} \rangle} + {\widetilde{a}} {\widetilde{B}} \\\\
  &=
  {\langle {\mathbf{a}}\_{L}, {\mathbf{G}} \rangle} + {\langle {\mathbf{y}}^{n} \circ {\mathbf{a}}\_{R}, {\mathbf{y}}^{-n} \circ {\mathbf{H}} \rangle} + {\widetilde{a}} {\widetilde{B}}.
\end{aligned}
\\]
The same point that commits to
\\(({\mathbf{a}}\_{L}, {\mathbf{a}}\_{R}, {\widetilde{a}})\\) over the
generators \\(({\mathbf{G}}, {\mathbf{H}}, {\widetilde{B}})\\) commits to
\\(({\mathbf{a}}\_{L}, {\mathbf{y}}^{n} \circ {\mathbf{a}}\_{R}, {\widetilde{a}})\\)
over the generators \\(({\mathbf{G}}, {\mathbf{H}}\', {\widetilde{B}})\\),
where \\({\mathbf{H}}\' = {\mathbf{y}}^{-n} \circ {\mathbf{H}}\\). The
verifier knows \\(y\\) and can work with \\({\mathbf{H}}\'\\). The same
holds for \\({\mathbf{s}}\_{R}\\).

The prover's commitments are
\\(A = \operatorname{Com}({\mathbf{a}}\_{L}, {\mathbf{a}}\_{R})\\) and
\\(S = \operatorname{Com}({\mathbf{s}}\_{L}, {\mathbf{s}}\_{R})\\). A second
table relates them to \\({\mathbf{l}}(x)\\) and \\({\mathbf{r}}(x)\\):
\\[
\begin{aligned}
  {\langle {\mathbf{l}}(x), {\mathbf{G}} \rangle}    &\quad &= \quad & {\langle {\mathbf{a}}\_L, {\mathbf{G}} \rangle}   & \quad &+ \quad & x {\langle {\mathbf{s}}\_L, {\mathbf{G}} \rangle} &\quad &+\quad & {\langle -z{\mathbf{1}}, {\mathbf{G}} \rangle} \\\\
    +                        &\quad &  \quad &  +                      & \quad &  \quad & +                       &\quad & \quad & +   \\\\
  {\langle {\mathbf{r}}(x), {\mathbf{H}}\' \rangle}   &\quad &= \quad & {\langle {\mathbf{a}}\_R, {\mathbf{H}} \rangle}   & \quad &+ \quad & x {\langle {\mathbf{s}}\_R, {\mathbf{H}} \rangle} &\quad &+\quad & {\langle z {\mathbf{y}}^n + z^2 {\mathbf{2}}^n, {\mathbf{H}}\' \rangle} \\\\
    +                        &\quad &  \quad &  +                      & \quad &  \quad & +                       &\quad & \quad &     \\\\
  {\widetilde{e}} {\widetilde{B}}    &\quad &= \quad & {\widetilde{a}} {\widetilde{B}} & \quad &+ \quad & x {\widetilde{s}} {\widetilde{B}} &\quad & \quad &               \\\\
    \shortparallel           &\quad &  \quad & \shortparallel          & \quad &  \quad & \shortparallel          &\quad & \quad & \shortparallel   \\\\
                             &\quad &= \quad & A                       & \quad &+ \quad & x S                     &\quad &+\quad & {\langle z {\mathbf{y}}^n + z^2 {\mathbf{2}}^n, {\mathbf{H}}\' \rangle} - z{\langle {\mathbf{1}}, {\mathbf{G}} \rangle}
\end{aligned}
\\]
It reads like the first table. In every column the first row is the left
half of a vector commitment, the second row the right half and the third
row the blinding term, and the last row is their sum. The sum of all the
columns is a vector Pedersen commitment to \\({\mathbf{l}}(x)\\) and
\\({\mathbf{r}}(x)\\), over the generators \\({\mathbf{G}}\\) and
\\({\mathbf{H}}\'\\), with the synthetic blinding factor
\\({\widetilde{e}} = {\widetilde{a}} + x {\widetilde{s}}\\).

The prover sends \\({\widetilde{e}}\\). The verifier computes the last row
and removes the blinding term:
\\[
\begin{aligned}
  P &= -{\widetilde{e}} {\widetilde{B}} + A + x S + {\langle z {\mathbf{y}}^n + z^2 {\mathbf{2}}^n, {\mathbf{H}}\' \rangle} - z{\langle {\mathbf{1}}, {\mathbf{G}} \rangle}\\\\
    &= -{\widetilde{e}} {\widetilde{B}} + A + x S + {\langle z {\mathbf{1}} + z^2 {\mathbf{y}^{-n}} \circ {\mathbf{2}}^n, {\mathbf{H}} \rangle} - z{\langle {\mathbf{1}}, {\mathbf{G}} \rangle}.
\end{aligned}
\\]
For an honest prover this is
\\(P = {\langle {\mathbf{l}}(x), {\mathbf{G}} \rangle} + {\langle {\mathbf{r}}(x), {\mathbf{H}}\' \rangle}\\).
What is left to show is that the vectors inside \\(P\\) have the inner
product \\(t(x)\\). That is the statement of the
[inner product proof](crate::notes::inner_product_proof), which takes
\\(P\\) and \\(t(x)\\) as its inputs.

Aggregated Range Proof
======================

An *aggregated range proof* is one proof for several values, each with a
commitment of its own and each in the range \\(\[0, 2^n)\\). The size of
the inner product argument grows with the logarithm of the length of its
vectors, so one proof for \\(m\\) values is much smaller than \\(m\\)
proofs: \\(2 \lg (n \cdot m) + 9\\) elements against
\\(m \cdot (2 \lg n + 9)\\).

The values need not belong to one prover. The proof can be made by
\\(m\\) parties, one for each value, and a dealer. A party sends
commitments to the dealer, the dealer answers with challenges, and at the
end each party sends a share of the proof, which the dealer combines with
the others. No party learns the value of another, and neither does the
dealer.

The Bulletproofs paper describes two ways to do this. In the first, the
parties send their blinded vectors to the dealer, and the dealer runs the
inner product argument alone. In the second, the inner product argument is
itself computed jointly, which sends less data and takes a round of
messages for every round of the argument. This crate implements the first:
three rounds whatever the size of the proof, at the price of two vectors
of \\(n\\) scalars from each party. The messages and the types that
carry them are described in the [protocol description](crate::range_proof).

Each party does what the prover of a single value does. Two things
change. The challenges come from the dealer, which derives them from the
commitments of all the parties. And the statement of each party is
shifted by powers of the challenges \\(y\\) and \\(z\\) that no other
party uses, so that the statements can be added up without getting in
each other's way.

The notes below follow one party \\(j\\) through the steps of the
single-value proof and show, at each step, how the \\(m\\) pieces fit
together.

New notation for aggregated proofs
----------------------------------

A subscript \\({(j)}\\) marks what belongs to party \\(j\\):
\\(v\_{(j)}\\) is its value, \\({\mathbf{a}}\_{L, (j)}\\) its vector
\\({\mathbf{a}}\_L\\), and \\({\mathbf{l}}\_{(0)}(x)\\) the polynomial
\\({\mathbf{l}}(x)\\) of party \\(0\\).

Slices of vectors are written as in Python:
\\({\mathbf{G}}\_{\[a:b\]} = \[{\mathbf{G}}\_{a}, {\mathbf{G}}\_{a+1}, \dots, {\mathbf{G}}\_{b-1} \]\\).

The generators are vectors of length \\(n \cdot m\\), and party \\(j\\)
owns a slice of length \\(n\\) of each:
\\({\mathbf{G}}\_{(j)} = {\mathbf{G}}\_{\[j\cdot n : (j+1) \cdot n\]}\\) and
\\({\mathbf{H}}\'\_{(j)} = {\mathbf{H}}\'\_{\[j\cdot n : (j+1) \cdot n\]}\\).

The offsets of party \\(j\\) are the scalar \\(z\_{(j)} = z^j\\) and the
vector
\\({\mathbf{y}}^n\_{(j)} = {\mathbf{y}}^{n \cdot m}\_{\[j \cdot n : (j+1) \cdot n\]}\\),
its slice of the powers of \\(y\\). The vector can also be written as
\\(y^{j \cdot n} \cdot {\mathbf{y}}^{n}\\).

Proving range statements with bit vectors
-----------------------------------------

Party \\(j\\) wants to show that \\(v\_{(j)} \in \[0, 2^n)\\) without
revealing \\(v\_{(j)}\\). It expresses the claim through the bits of the
value exactly as in the
[single-value proof](#proving-range-statements-with-bit-vectors):
\\[
\begin{aligned}
  {\langle {\mathbf{a}}\_{L, (j)}, {\mathbf{2}}^{n} \rangle} &= v\_{(j)} \\\\
  {\mathbf{a}}\_{L, (j)} \circ {\mathbf{a}}\_{R, (j)} &= {\mathbf{0}} \\\\
  ({\mathbf{a}}\_{L, (j)} - {\mathbf{1}}) - {\mathbf{a}}\_{R, (j)} &= {\mathbf{0}}
\end{aligned}
\\]

Proving vectors of statements with a single statement
-----------------------------------------------------

The three statements are merged into one as in the
[single-value proof](#proving-vectors-of-statements-with-a-single-statement),
with the offsets of the party in the place of the plain powers. The two
statements about vectors are combined with \\({\mathbf{y}}^n\_{(j)}\\):
\\[
\begin{aligned}
  {\langle {\mathbf{a}}\_{L, (j)}, {\mathbf{2}}^{n} \rangle} &= v\_{(j)} \\\\
  {\langle {\mathbf{a}}\_{L, (j)} - {\mathbf{1}} - {\mathbf{a}}\_{R, (j)}, {\mathbf{y}}^{n}\_{(j)} \rangle} &= 0 \\\\
  {\langle {\mathbf{a}}\_{L, (j)}, {\mathbf{a}}\_{R, (j)} \circ {\mathbf{y}}^{n}\_{(j)} \rangle} &= 0
\end{aligned}
\\]
The three results are combined with \\(z\\), and the statement about the
value gets the factor \\(z\_{(j)}\\) on top of \\(z^{2}\\):
\\[
\begin{aligned}
z^{2} z\_{(j)}  \cdot v\_{(j)}
&=
   z^{2} z\_{(j)}  \cdot {\langle {\mathbf{a}}\_{L, (j)}, {\mathbf{2}}^{n} \rangle} \\\\
     &{}+{} z \cdot {\langle {\mathbf{a}}\_{L, (j)} - {\mathbf{1}} - {\mathbf{a}}\_{R, (j)}, {\mathbf{y}}^{n}\_{(j)}  \rangle} \\\\
         &{}+{}   {\langle {\mathbf{a}}\_{L, (j)}, {\mathbf{a}}\_{R, (j)} \circ {\mathbf{y}}^{n}\_{(j)} \rangle}
\end{aligned}
\\]
This is why the statements of different parties do not collide. Add the
combined statements of all the parties and look at the sum as a polynomial
in \\(y\\) and \\(z\\). The statement about the value of party \\(j\\) is
the coefficient of \\(z^{j+2}\\). The statements about bit \\(i\\) of
party \\(j\\) are the coefficients of \\(z \cdot y^{j \cdot n + i}\\) and
of \\(y^{j \cdot n + i}\\). Every single statement has a monomial to
itself. So if the sum holds for random \\(y\\) and \\(z\\), then, up
to a negligible probability, every one of them holds. No further random
factors are needed to add the parties together.

Combining inner products
------------------------

The rearrangement into a single inner product is that of the
[single-value proof](#combining-inner-products), with
\\({\mathbf{y}}^{n}\_{(j)}\\) for \\({\mathbf{y}}^{n}\\) and
\\(z^{2} z\_{(j)}\\) for the \\(z^{2}\\) that multiplies the value. It
gives
\\[
\begin{aligned}
 \delta\_{(j)}(y,z) &= (z - z^{2}) \cdot {\langle {\mathbf{1}}, {\mathbf{y}}^{n}\_{(j)} \rangle} - z^{3} z\_{(j)} \cdot {\langle {\mathbf{1}}, {\mathbf{2}}^{n} \rangle}\\\\
 z^{2}z\_{(j)} \cdot v\_{(j)} + \delta\_{(j)}(y,z) &= {\langle {\mathbf{a}}\_{L, (j)} - z {\mathbf{1}}, {\mathbf{y}}^{n}\_{(j)} \circ ({\mathbf{a}}\_{R, (j)} + z {\mathbf{1}}) + z^{2} z\_{(j)} \cdot {\mathbf{2}}^{n} \rangle}
\end{aligned}
\\]

Blinding the inner product
--------------------------

The party blinds the two arguments of its inner product with vectors
\\({\mathbf{s}}\_{L, (j)}, {\mathbf{s}}\_{R, (j)}\\) of its own choice, as in
the [single-value proof](#blinding-the-inner-product):
\\[
\begin{aligned}
  {\mathbf{l}}\_{(j)}(x) &= ({\mathbf{a}}\_{L, (j)} + {\mathbf{s}}\_{L, (j)} x) - z {\mathbf{1}} & \in {\mathbb Z\_p}\[x\]^{n}  \\\\
  {\mathbf{r}}\_{(j)}(x) &= {\mathbf{y}}^{n}\_{(j)} \circ \left( ({\mathbf{a}}\_{R, (j)} + {\mathbf{s}}\_{R, (j)} x)  + z {\mathbf{1}} \right) + z^{2} z\_{(j)} {\mathbf{2}}^{n} &\in {\mathbb Z\_p}\[x\]^{n}
\end{aligned}
\\]

Proving that \\(t(x)\\) is correct
----------------------------------

For party \\(j\\), the polynomial
\\(t\_{(j)}(x) = {\langle {\mathbf{l}}\_{(j)}(x), {\mathbf{r}}\_{(j)}(x) \rangle}\\)
is correct if the two vector polynomials are built as prescribed and
\\(t\_{(j)}(x)\\) is their inner product.

The pieces of the \\(m\\) parties are put together like this:
\\[
\begin{aligned}
  t(x) &= \sum\_{j=0}^{m-1} t\_{(j)}(x)\\\\
  {\mathbf{l}}(x) &= {\mathbf{l}}\_{(0)}(x) \Vert {\mathbf{l}}\_{(1)}(x) \Vert \dots \Vert {\mathbf{l}}\_{(m-1)}(x) \\\\
  {\mathbf{r}}(x) &= {\mathbf{r}}\_{(0)}(x) \Vert {\mathbf{r}}\_{(1)}(x) \Vert \dots \Vert {\mathbf{r}}\_{(m-1)}(x)
\end{aligned}
\\]
The inner product of two vectors that are joined end to end from pieces is
the sum of the inner products of the pieces. The \\(m\\) equations
\\(t\_{(j)}(x) = {\langle {\mathbf{l}}\_{(j)}(x), {\mathbf{r}}\_{(j)}(x) \rangle}\\)
therefore add up to a single one,
\\[
\begin{aligned}
  t(x) \stackrel{?}{=} {\langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle},
\end{aligned}
\\]
and the plain sum is enough, because the offsets have already separated
the parties. This one equation, for vectors of length \\(n \cdot m\\), is
proved with the
[inner product proof](crate::notes::inner_product_proof), in the way the
single-value proof does it for vectors of length \\(n\\).

Proving that \\(t\_0\\) is correct
---------------------------------

Party \\(j\\) commits to the coefficients of its polynomial and opens the
commitment at \\(x\\), as described for the
[single-value proof](#proving-that-t_0-is-correct). Its statement is
\\[
\begin{aligned}
  t\_{(j)}(x) B + {\tilde{t}}\_{(j)}(x) {\widetilde{B}} &\stackrel{?}{=} z^2 z\_{(j)} V\_{(j)} + \delta\_{(j)}(y,z) B + x T\_{1, (j)} + x^{2} T\_{2, (j)}\\\\
  \delta\_{(j)}(y,z) &= (z - z^{2}) \cdot {\langle {\mathbf{1}}, {\mathbf{y}}^{n}\_{(j)} \rangle} - z^{3} z\_{(j)} \cdot {\langle {\mathbf{1}}, {\mathbf{2}}^{n} \rangle}
\end{aligned}
\\]
with the synthetic blinding factor
\\({\tilde{t}}\_{(j)}(x) = z^{2} z\_{(j)} {\tilde{v}}\_{(j)} + x {\tilde{t}}\_{1, (j)} + x^{2} {\tilde{t}}\_{2, (j)}\\).

The sum of these statements over all the parties is
\\[
\begin{aligned}
  \sum\_{j=0}^{m-1}t\_{(j)}(x) B + \sum\_{j=0}^{m-1}{\tilde{t}}\_{(j)}(x) {\widetilde{B}} \stackrel{?}{=} z^2 \sum\_{j=0}^{m-1} z\_{(j)} V\_{(j)} + \sum\_{j=0}^{m-1} \delta\_{(j)}(y,z) B + x \sum\_{j=0}^{m-1} T\_{1, (j)} + x^{2} \sum\_{j=0}^{m-1} T\_{2, (j)}.
\end{aligned}
\\]
Again nothing but addition is needed. The dealer adds up what the parties
send,
\\[
\begin{aligned}
  t(x) &= \sum\_{j=0}^{m-1} t\_{(j)}(x)\\\\
  {\tilde{t}}(x) &= \sum\_{j=0}^{m-1}{\tilde{t}}\_{(j)}(x)\\\\
  T\_1 &= \sum\_{j=0}^{m-1} T\_{1, (j)}\\\\
  T\_2 &= \sum\_{j=0}^{m-1} T\_{2, (j)}
\end{aligned}
\\]
and the verifier computes the sum of the public terms,
\\[
\begin{aligned}
  \delta(y,z) &= \sum\_{j=0}^{m-1} \delta\_{(j)}(y,z)\\\\
  &= (z - z^{2}) \cdot \sum\_{j=0}^{m-1} {\langle {\mathbf{1}}, {\mathbf{y}}^{n}\_{(j)} \rangle} - z^{3} \sum\_{j=0}^{m-1} z\_{(j)} \cdot {\langle {\mathbf{1}}, {\mathbf{2}}^{n} \rangle}.
\end{aligned}
\\]
The vectors \\({\mathbf{y}}^n\_{(j)}\\) are the consecutive slices of
\\({\mathbf{y}}^{n \cdot m}\\), so the sums of their entries add up to the
sum of the entries of the whole vector:
\\[
\begin{aligned}
  \delta(y, z) &= (z - z^{2}) \cdot \left(
    {\langle {\mathbf{1}}, {\mathbf{y}}^{n \cdot m}\_{\[0 : n\]} \rangle} +
    {\langle {\mathbf{1}}, {\mathbf{y}}^{n \cdot m}\_{\[n : 2 \cdot n\]} \rangle} +
    \dots +
    {\langle {\mathbf{1}}, {\mathbf{y}}^{n \cdot m}\_{\[(m-1) \cdot n : m \cdot n\]} \rangle} \right) -
  z^{3} \sum\_{j=0}^{m-1} z\_{(j)} \cdot {\langle {\mathbf{1}}, {\mathbf{2}}^{n} \rangle} \\\\
  &= (z - z^{2}) \cdot {\langle {\mathbf{1}}, {\mathbf{y}}^{n \cdot m} \rangle} - z^{3} \sum\_{j=0}^{m-1} z\_{(j)} \cdot {\langle {\mathbf{1}}, {\mathbf{2}}^{n} \rangle}
\end{aligned}
\\]
One check with the combined values now stands for the \\(m\\) checks of
the parties. With \\(z\_{(j)} = z^j\\) written out, it is
\\[
\begin{aligned}
  t(x) B + {\tilde{t}}(x) {\widetilde{B}} &\stackrel{?}{=} \sum\_{j=0}^{m-1} z^{j+2} V\_{(j)} + \delta(y,z) B + x T\_{1} + x^{2} T\_{2},\\\\
  \delta(y,z) &= (z - z^{2}) \cdot {\langle {\mathbf{1}}, {\mathbf{y}}^{n \cdot m} \rangle} - \sum\_{j=0}^{m-1} z^{j+3} \cdot {\langle {\mathbf{1}}, {\mathbf{2}}^{n} \rangle}.
\end{aligned}
\\]

Proving that \\({\mathbf{l}}(x)\\), \\({\mathbf{r}}(x)\\) are correct
---------------------------------------------------------------------

Party \\(j\\) commits to its vectors with \\(A\_{(j)}\\) and \\(S\_{(j)}\\)
and reveals the synthetic blinding factor \\({\widetilde{e}}\_{(j)}\\), as
described for the
[single-value proof](#proving-that-mathbflx-mathbfrx-are-correct). Its
statement is
\\[
\begin{aligned}
  {\langle {\mathbf{l}}\_{(j)}(x), {\mathbf{G}\_{(j)}} \rangle} + {\langle {\mathbf{r}}\_{(j)}(x), {\mathbf{H}\'}\_{(j)} \rangle} \stackrel{?}{=} -{\widetilde{e}\_{(j)}} {\widetilde{B}} + A\_{(j)} + x S\_{(j)} - z{\langle {\mathbf{1}}, {\mathbf{G}\_{(j)}} \rangle} + {\langle z {\mathbf{y}}^{n}\_{(j)}  + z^2 z\_{(j)} {\mathbf{2}}^n, {\mathbf{H}\'}\_{(j)} \rangle}
\end{aligned}
\\]
where \\({\mathbf{H}}\' = {\mathbf{y}}^{-n \cdot m} \circ {\mathbf{H}}\\)
is now a vector of length \\(n \cdot m\\).

The sum of these statements over all the parties is
\\[
\begin{aligned}
  \sum\_{j=0}^{m-1}{\langle {\mathbf{l}}\_{(j)}(x), {\mathbf{G}\_{(j)}} \rangle} +
  \sum\_{j=0}^{m-1}{\langle {\mathbf{r}}\_{(j)}(x), {\mathbf{H}\'}\_{(j)} \rangle} \stackrel{?}{=}
  -\sum\_{j=0}^{m-1}{\widetilde{e}\_{(j)}} {\widetilde{B}} +
  \sum\_{j=0}^{m-1}A\_{(j)} + x \sum\_{j=0}^{m-1}S\_{(j)} -
  z \sum\_{j=0}^{m-1}{\langle {\mathbf{1}}, {\mathbf{G}\_{(j)}} \rangle} +
  \sum\_{j=0}^{m-1}{\langle z {\mathbf{y}^n\_{(j)}} + z^2 z\_{(j)} {\mathbf{2}}^n, {\mathbf{H}\'\_{(j)}} \rangle}.
\end{aligned}
\\]
Each of its sums has a simpler form. All four vectors are joined from the
pieces of the parties,
\\[
\begin{aligned}
  &{\mathbf{l}}(x)     &{}&=&{}& {\mathbf{l}}\_{(0)}(x) & {} &\Vert& {} & {\mathbf{l}}\_{(1)}(x) & {} &\Vert& {} & \dots & {} &\Vert& {} & {\mathbf{l}}\_{(m-1)}(x) \\\\
  &{\mathbf{r}}(x)     &{}&=&{}& {\mathbf{r}}\_{(0)}(x) & {} &\Vert& {} & {\mathbf{r}}\_{(1)}(x) & {} &\Vert& {} & \dots & {} &\Vert& {} & {\mathbf{r}}\_{(m-1)}(x) \\\\
  &{\mathbf{G}}        &{}&=&{}& {\mathbf{G}}\_{(0)}    & {} &\Vert& {} & {\mathbf{G}}\_{(1)}    & {} &\Vert& {} & \dots & {} &\Vert& {} & {\mathbf{G}}\_{(m-1)} \\\\
  &{\mathbf{H}\'}       &{}&=&{}& {\mathbf{H}\'}\_{(0)}   & {} &\Vert& {} & {\mathbf{H}\'}\_{(1)}   & {} &\Vert& {} & \dots & {} &\Vert& {} & {\mathbf{H}\'}\_{(m-1)}
\end{aligned}
\\]
so the two sums on the left are inner products of the joined vectors:
\\[
\begin{aligned}
  \sum\_{j=0}^{m-1}{\langle {\mathbf{l}}\_{(j)}(x), {\mathbf{G}\_{(j)}} \rangle} &= {\langle {\mathbf{l}}\_{(0)}(x), {\mathbf{G}}\_{(0)} \rangle} +
    {\langle {\mathbf{l}}\_{(1)}(x), {\mathbf{G}}\_{(1)} \rangle} +
    \dots +
    {\langle {\mathbf{l}}\_{(m-1)}(x), {\mathbf{G}}\_{(m-1)} \rangle}\\\\
  &= {\langle {\mathbf{l}}\_{(0)}(x) \Vert {\mathbf{l}}\_{(1)}(x) \Vert \dots \Vert {\mathbf{l}}\_{(m-1)}(x), {\mathbf{G}}\_{(0)} \Vert {\mathbf{G}}\_{(1)} \Vert \dots \Vert {\mathbf{G}}\_{(m-1)} \rangle} \\\\
  &= {\langle {\mathbf{l}}(x), {\mathbf{G}} \rangle} \\\\
  \sum\_{j=0}^{m-1}{\langle {\mathbf{r}}\_{(j)}(x), {\mathbf{H}\'}\_{(j)} \rangle}
  &= {\langle {\mathbf{r}}\_{(0)}(x), {\mathbf{H}\'}\_{(0)} \rangle} +
    {\langle {\mathbf{r}}\_{(1)}(x), {\mathbf{H}\'}\_{(1)} \rangle} +
    \dots +
    {\langle {\mathbf{r}}\_{(m-1)}(x), {\mathbf{H}\'}\_{(m-1)} \rangle} \\\\
  &= {\langle {\mathbf{r}}\_{(0)}(x) \Vert {\mathbf{r}}\_{(1)}(x) \Vert \dots \Vert {\mathbf{r}}\_{(m-1)}(x), {\mathbf{H}\'}\_{(0)} \Vert {\mathbf{H}\'}\_{(1)} \Vert \dots \Vert {\mathbf{H}\'}\_{(m-1)}  \rangle}\\\\
  &= {\langle  {\mathbf{r}}(x), {\mathbf{H}\'} \rangle}
\end{aligned}
\\]
The same goes for the sums on the right that involve the generators, with
the offsets written out:
\\[
\begin{aligned}
  {\mathbf{y}}^n\_{(j)} &= {\mathbf{y}}^{n \cdot m}\_{\[j \cdot n : (j+1) \cdot n\]} \\\\
  z\_{(j)}             &= z^j
\end{aligned}
\\]
The dealer adds up the commitments and the blinding factors of the
parties:
\\[
\begin{aligned}
  {\widetilde{e}} &= \sum\_{j=0}^{m-1} {\widetilde{e}\_{(j)}} \\\\
  A &= \sum\_{j=0}^{m-1} A\_{(j)} \\\\
  S &= \sum\_{j=0}^{m-1} S\_{(j)}
\end{aligned}
\\]
Together this turns the \\(m\\) statements about the vectors of the
parties into one statement about \\({\mathbf{l}}(x)\\) and
\\({\mathbf{r}}(x)\\):
\\[
\begin{aligned}
  {\langle {\mathbf{l}}(x), {\mathbf{G}} \rangle} + {\langle {\mathbf{r}}(x), {\mathbf{H}\'} \rangle} \stackrel{?}{=} -{\widetilde{e}} {\widetilde{B}} + A + x S - z{\langle {\mathbf{1}}, {\mathbf{G}} \rangle} + z{\langle {\mathbf{y}^{n \cdot m}}, {\mathbf{H}\'} \rangle} + \sum\_{j=0}^{m-1} {\langle z^{j+2} \cdot {\mathbf{2}}^n, {\mathbf{H}\'}\_{\[j \cdot n : (j+1) \cdot n\]} \rangle}
\end{aligned}
\\]
The right-hand side is the point \\(P\\) that the verifier computes. The
[protocol description](crate::range_proof#verifiers-algorithm) takes it
from here.
