Notes on how and why the inner product proof protocol works.

Inner product proof
===================

The protocols built on top of this one, the range proof and the constraint
system proof, each end at the same point. The prover holds two vectors of
scalars, \\({\mathbf{l}}(x)\\) and \\({\mathbf{r}}(x)\\). The verifier holds
a commitment \\(P\\) to them and a scalar \\(t(x)\\) that is claimed to be
their inner product. Both vectors are already blinded, so the prover could
simply send them and let the verifier recompute the commitment and the inner
product. That costs \\(2n\\) scalars for vectors of length \\(n\\).

The inner product argument gives the verifier the same assurance for
\\(O(\log n)\\) group elements and two scalars. It does not hide the
vectors and does not have to. What it proves is that the prover *knows*
vectors that match \\(t(x)\\) and \\(P\\):
\\[
\begin{aligned}
t(x) &= {\langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle} \\\\
P    &= {\langle {\mathbf{l}}(x), {\mathbf{G}} \rangle} + {\langle {\mathbf{r}}(x), {\mathbf{H}}\' \rangle}
\end{aligned}
\\]

The statement
-------------

The argument is a protocol in its own right, and from here on it gets
notation of its own. The names below have nothing to do with the same names
in the parent protocols:
\\[
\begin{aligned}
{\mathbf{a}}, {\mathbf{b}}  &\in {\mathbb Z\_{p}^{n}}\\\\
{\mathbf{G}}, {\mathbf{H}}  &\in {\mathbb G^{n}}\\\\
c  &= {\langle {\mathbf{a}}, {\mathbf{b}} \rangle}\\\\
P  &= {\langle {\mathbf{a}}, {\mathbf{G}} \rangle} + {\langle {\mathbf{b}}, {\mathbf{H}} \rangle}
\end{aligned}
\\]
The prover has to show knowledge of \\({\mathbf{a}}\\) and
\\({\mathbf{b}}\\) for which both of these hold:
\\[
\begin{aligned}
    P &{}={}&& {\langle {\mathbf{a}}, {\mathbf{G}} \rangle} + {\langle {\mathbf{b}}, {\mathbf{H}} \rangle} \hspace{0.2cm} \wedge\\\\
    c &{}={}&& {\langle {\mathbf{a}}, {\mathbf{b}} \rangle}
\end{aligned}
\\]

One equation instead of two
---------------------------

The first equation is between group elements and the second between
scalars. Multiplying the second by a group element makes them of one kind.
Take a generator \\(B \in {\mathbb G}\\) that is orthogonal to
\\({\mathbf{G}}\\) and \\({\mathbf{H}}\\), meaning that nobody knows a
linear relation between it and them, and a scalar
\\(w \in {\mathbb Z\_{p}^{\times}}\\). Then add:
\\[
\begin{aligned}
    P &{}={}&& {\langle {\mathbf{a}}, {\mathbf{G}} \rangle} + {\langle {\mathbf{b}}, {\mathbf{H}} \rangle}\\\\
      &{}+{}&&\\\\
    c w B &{}={}&&  {\langle {\mathbf{a}}, {\mathbf{b}} \rangle} w B
\end{aligned}
\\]
With the abbreviations
\\[
\begin{aligned}
    k &= \lg n \\\\
    P\' &= P + cwB \\\\
    Q &= wB
\end{aligned}
\\]
the sum reads
\\[
    P\' = {\langle {\mathbf{a}}, {\mathbf{G}} \rangle} + {\langle {\mathbf{b}}, {\mathbf{H}} \rangle} + {\langle {\mathbf{a}}, {\mathbf{b}} \rangle} Q.
\\]
Nothing is lost by adding, provided that \\(w\\) is chosen at random after
\\(P\\) and \\(c\\) are fixed. A prover who can open \\(P\'\\) in this form
for every \\(w \in {\mathbb Z\_{p}^{\times}}\\), with respect to the
generators \\({\mathbf{G}}\\), \\({\mathbf{H}}\\) and \\(Q\\), must be
using vectors that satisfy the two original equations. With any other
vectors the part of \\(P\'\\) that lies along \\(B\\) could come out right
for one value of \\(w\\) at most.

The single equation has a useful property. It can be turned into an equation
of the same form about vectors of half the length. Doing that \\(k\\) times
leaves vectors with one entry each, short enough to send.

Halving the vectors
-------------------

Let \\(u\_k \in {\mathbb Z\_{p}^{\times}}\\) be another scalar. Each vector
is folded in two: the low half and the high half are added, one of them
multiplied by \\(u\_k\\) and the other by its inverse.
\\[
\begin{aligned}
  {\mathbf{a}}^{(k-1)} &= {\mathbf{a}}\_{\operatorname{lo}} \cdot u\_k        + u^{-1}\_k \cdot {\mathbf{a}}\_{\operatorname{hi}} \\\\
  {\mathbf{b}}^{(k-1)} &= {\mathbf{b}}\_{\operatorname{lo}} \cdot u^{-1}\_k   + u\_k \cdot {\mathbf{b}}\_{\operatorname{hi}} \\\\
  {\mathbf{G}}^{(k-1)} &= {\mathbf{G}}\_{\operatorname{lo}} \cdot u^{-1}\_k   + u\_k \cdot {\mathbf{G}}\_{\operatorname{hi}} \\\\
  {\mathbf{H}}^{(k-1)} &= {\mathbf{H}}\_{\operatorname{lo}} \cdot u\_k        + u^{-1}\_k \cdot {\mathbf{H}}\_{\operatorname{hi}}
\end{aligned}
\\]
The exponents are opposite in \\({\mathbf{a}}\\) and \\({\mathbf{G}}\\), in
\\({\mathbf{b}}\\) and \\({\mathbf{H}}\\), and in \\({\mathbf{a}}\\) and
\\({\mathbf{b}}\\). These are the three pairs of which the statement takes
inner products. As a result the products of matching halves come out with
no power of \\(u\_k\\), as the expansion below shows.

Write \\(P\_k\\) for \\(P\'\\), and let \\(P\_{k-1}\\) be what the same
formula gives for the folded vectors:
\\[
    P\_{k-1} = {\langle {\mathbf{a}}^{(k-1)}, {\mathbf{G}}^{(k-1)} \rangle} + {\langle {\mathbf{b}}^{(k-1)}, {\mathbf{H}}^{(k-1)} \rangle} + {\langle {\mathbf{a}}^{(k-1)}, {\mathbf{b}}^{(k-1)} \rangle} \cdot Q
\\]
In terms of the vectors before folding this is
\\[
\begin{aligned}
    P\_{k-1} &{}={}& &{\langle {\mathbf{a}}\_{\operatorname{lo}} \cdot u\_k   + u\_k^{-1} \cdot {\mathbf{a}}\_{\operatorname{hi}}, {\mathbf{G}}\_{\operatorname{lo}} \cdot u^{-1}\_k + u\_k \cdot {\mathbf{G}}\_{\operatorname{hi}}      \rangle} + \\\\
             &&  &{\langle {\mathbf{b}}\_{\operatorname{lo}} \cdot u^{-1}\_k  + u\_k \cdot {\mathbf{b}}\_{\operatorname{hi}},      {\mathbf{H}}\_{\operatorname{lo}} \cdot u\_k      + u^{-1}\_k \cdot {\mathbf{H}}\_{\operatorname{hi}} \rangle} + \\\\
             &&  &{\langle {\mathbf{a}}\_{\operatorname{lo}} \cdot u\_k       + u^{-1}\_k \cdot {\mathbf{a}}\_{\operatorname{hi}},      {\mathbf{b}}\_{\operatorname{lo}} \cdot u^{-1}\_k + u\_k \cdot {\mathbf{b}}\_{\operatorname{hi}}      \rangle} \cdot Q
\end{aligned}
\\]
and, multiplied out,
\\[
\begin{aligned}
    P\_{k-1} &{}={}& &{\langle {\mathbf{a}}\_{\operatorname{lo}}, {\mathbf{G}}\_{\operatorname{lo}} \rangle} + {\langle {\mathbf{a}}\_{\operatorname{hi}}, {\mathbf{G}}\_{\operatorname{hi}} \rangle} &{}+{}& u\_k^2 {\langle {\mathbf{a}}\_{\operatorname{lo}}, {\mathbf{G}}\_{\operatorname{hi}} \rangle} + u^{-2}\_k {\langle {\mathbf{a}}\_{\operatorname{hi}}, {\mathbf{G}}\_{\operatorname{lo}} \rangle} + \\\\
       &&      &{\langle {\mathbf{b}}\_{\operatorname{lo}}, {\mathbf{H}}\_{\operatorname{lo}} \rangle} + {\langle {\mathbf{b}}\_{\operatorname{hi}}, {\mathbf{H}}\_{\operatorname{hi}} \rangle} &{}+{}& u^2\_k {\langle {\mathbf{b}}\_{\operatorname{hi}}, {\mathbf{H}}\_{\operatorname{lo}} \rangle} + u^{-2}\_k {\langle {\mathbf{b}}\_{\operatorname{lo}}, {\mathbf{H}}\_{\operatorname{hi}} \rangle} + \\\\
       &&      &({\langle {\mathbf{a}}\_{\operatorname{lo}}, {\mathbf{b}}\_{\operatorname{lo}} \rangle} + {\langle {\mathbf{a}}\_{\operatorname{hi}}, {\mathbf{b}}\_{\operatorname{hi}} \rangle})\cdot Q &{}+{}& (u^2\_k {\langle {\mathbf{a}}\_{\operatorname{lo}}, {\mathbf{b}}\_{\operatorname{hi}} \rangle} + u^{-2}\_k {\langle {\mathbf{a}}\_{\operatorname{hi}}, {\mathbf{b}}\_{\operatorname{lo}} \rangle}) \cdot Q
\end{aligned}
\\]
The two columns on the left add up to \\(P\_k\\): each inner product over
the full length is the sum of the one over the low halves and the one over
the high halves. The columns on the right hold the products of a low half
with a high half. Every one of these cross terms carries either
\\(u^2\_k\\) or \\(u^{-2}\_k\\). Collect the first kind in \\(L\_k\\) and
the second in \\(R\_k\\):
\\[
\begin{aligned}
    P\_{k-1} &= P\_k + u^2\_k \cdot L\_k + u^{-2}\_k \cdot R\_k\\\\
    L\_k  &= {\langle {\mathbf{a}}\_{\operatorname{lo}}, {\mathbf{G}}\_{\operatorname{hi}} \rangle} + {\langle {\mathbf{b}}\_{\operatorname{hi}}, {\mathbf{H}}\_{\operatorname{lo}} \rangle} + {\langle {\mathbf{a}}\_{\operatorname{lo}}, {\mathbf{b}}\_{\operatorname{hi}} \rangle} \cdot Q\\\\
    R\_k  &= {\langle {\mathbf{a}}\_{\operatorname{hi}}, {\mathbf{G}}\_{\operatorname{lo}} \rangle} + {\langle {\mathbf{b}}\_{\operatorname{lo}}, {\mathbf{H}}\_{\operatorname{hi}} \rangle} + {\langle {\mathbf{a}}\_{\operatorname{hi}}, {\mathbf{b}}\_{\operatorname{lo}} \rangle} \cdot Q
\end{aligned}
\\]
\\(L\_k\\) and \\(R\_k\\) do not depend on \\(u\_k\\). So the prover can
send them first, and the verifier can pick \\(u\_k\\) afterwards. Both
sides then know \\(P\_{k-1}\\), and what is left to prove is the statement
for the folded vectors, which are half as long. Because \\(u\_k\\) was not
known when \\(L\_k\\) and \\(R\_k\\) were fixed, a prover who can prove the
folded statement must, except with negligible probability, also know
vectors that satisfy the statement before folding.

Down to one entry
-----------------

The folded statement has the same form, so it can be folded again with a
fresh \\(u\_{k-1}\\), and so on. After \\(k\\) rounds the vectors
\\({\mathbf{a}}^{(0)}, {\mathbf{b}}^{(0)}, {\mathbf{G}}^{(0)}, {\mathbf{H}}^{(0)}\\)
have one entry each, and \\(P\_0\\) is \\(P\_k\\) plus the cross terms of
every round:
\\[
\begin{aligned}
    P\_0 &= a^{(0)}\_0 G^{(0)}\_0 + b^{(0)}\_0 H^{(0)}\_0 + a^{(0)}\_0 b^{(0)}\_0 Q\\\\
    P\_0 &= P\_k + \sum\_{j=1}^{k} \left( L\_{j} u\_{j}^{2} + u\_{j}^{-2} R\_{j} \right)
\end{aligned}
\\]
Putting back \\(P\_k = P\' = P + cwB\\) and \\(Q = wB\\) gives the equation
that the verifier checks in the end:
\\[
    P + c w B = a^{(0)}\_0 G^{(0)}\_0 + b^{(0)}\_0 H^{(0)}\_0 + a^{(0)}\_0 b^{(0)}\_0 wB - \sum\_{j=1}^{k} \left( L\_{j} u\_{j}^{2} + u\_{j}^{-2} R\_{j} \right)
\\]
The prover sends the two scalars \\(a^{(0)}\_0\\) and \\(b^{(0)}\_0\\), and
the verifier evaluates both sides.

In total the protocol has \\(\lg n\\) rounds, numbered \\(j = k\dots1\\).
In each round the prover sends the pair \\((L\_j,R\_j)\\) and receives
\\(u\_j\\). After the last round the prover sends
\\((a^{(0)}\_0,b^{(0)}\_0)\\). A proof for vectors of length \\(n\\) is
therefore \\(2 \lg n\\) group elements and two scalars. With `decaf448`
that is \\(56 \cdot (2 \lg n + 2)\\) bytes, for example 784 bytes for
\\(n = 64\\).

How the implementation carries this out, and how the verifier avoids
folding the generators, is described in the documentation of the
[`inner_product_proof`](crate::inner_product_proof) module.
