Notes on how and why constraint system proofs work.

Constraint system
=================

A **constraint system** is a set of arithmetic equations over a set of
variables. A proof for a constraint system shows that the prover knows
values of the variables for which every equation holds, and shows nothing
else about these values.

The systems of this crate are **rank-1 constraint systems**, R1CS for
short. Such a system has equations of two kinds,
[multiplication gates](#multiplication-gates) and
[linear constraints](#linear-constraints), over
[variables](#variables) of two kinds.

## Variables

1. The \\(m\\) **high-level** variables are the secret inputs
   \\(\mathbf{v}\\) of the statement. Each of them has a Pedersen
   commitment of its own.
2. The **low-level** variables are the wires of the \\(n\\)
   [multiplication gates](#multiplication-gates): the left inputs
   \\(\mathbf{a}\_L\\), the right inputs \\(\mathbf{a}\_R\\) and the
   outputs \\(\mathbf{a}\_O\\), three vectors of length \\(n\\).

## Multiplication gates

A multiplication gate has two input wires and one output wire, and it
states that the output is the product of the inputs. For the \\(n\\) gates
together these are \\(n\\) equations:

\\[
\mathbf{a}\_L \circ \mathbf{a}\_R = \mathbf{a}\_O,
\\]
where

* \\(\mathbf{a}\_L\\) holds the first input of every gate,
* \\(\mathbf{a}\_R\\) holds the second input of every gate,
* \\(\mathbf{a}\_O\\) holds the product that every gate puts out.

## Linear constraints

A linear constraint states that a linear combination of the
[variables](#variables) equals a constant. The \\(q\\) linear constraints
of a system are written with matrices of weights:

\\[
\mathbf{W}\_L \cdot \mathbf{a}\_L +
\mathbf{W}\_R \cdot \mathbf{a}\_R +
\mathbf{W}\_O \cdot \mathbf{a}\_O =
\mathbf{W}\_V \cdot \mathbf{v} +
\mathbf{c},
\\]
where

* \\(\mathbf{W}\_L, \mathbf{W}\_R, \mathbf{W}\_O\\) are the weights of
  the inputs and outputs of the
  [multiplication gates](#multiplication-gates), that is, of the
  low-level [variables](#variables); each has \\(q\\) rows and \\(n\\)
  columns,
* \\(\mathbf{W}\_V\\) are the weights of the high-level
  [variables](#variables) \\(\mathbf{v}\\), in \\(q\\) rows and \\(m\\)
  columns,
* \\(\mathbf{c}\\) is the vector of the \\(q\\) constant terms.

## Building constraints

A Bulletproofs constraint system is not fixed in advance by a trusted
setup. It is built while the proof is made, by a program that the prover
and the verifier both run. The program may depend on public values and on
the commitments to the secret inputs, so what it describes is a whole
_family_ of constraint systems, and running it picks one member. Seen this
way, the constraint system itself is a challenge that the verifier puts to
the prover.

The prover begins by committing to its secret inputs \\(\mathbf{v}\\),
which gives it \\(m\\) variables that stand for them. After that the
program is a sequence of three operations:

1. **Allocate a multiplier.** This adds a
   [multiplication gate](#multiplication-gates) and yields three
   [low-level variables](#variables) \\(a\_L, a\_R, a\_O\\) for its left
   input, its right input and its output.
2. **Add a constraint.** A [linear combination](#linear-constraints) of
   any of the [variables](#variables) is required to be zero. It becomes a
   new row of the matrices
   \\(\mathbf{W}\_L, \mathbf{W}\_R, \mathbf{W}\_O, \mathbf{W}\_V\\) and a
   new entry of \\(\mathbf{c}\\).
3. **Ask for a challenge scalar.** The answer is a random scalar that
   depends on everything committed so far.

The verifier runs the same sequence. It has the commitments in place of
the secret inputs and no values for the wires.

## Gadgets

A gadget is a reusable piece of a constraint system that stands for some
function of the protocol built on top. It is handed some
[variables](#variables), may [allocate](#building-constraints) more for
its own use, and adds constraints over all of them.

Two examples:

* a **shuffle gadget** makes the constraints that hold exactly when two
  lists of variables are equal up to a permutation;
* a **range proof gadget** makes the constraints that hold exactly when a
  value can be written with a given number of bits.

## Low-level variables

A [gadget](#gadgets) often needs a variable that has no commitment
\\(V\_i\\) of its own, to pass a value on to another gadget or to hold an
intermediate result. Such a variable is taken from an extra multiplication
gate: its left wire \\(a\_L\\) and its right wire \\(a\_R\\) can each be
assigned freely. The output wire \\(a\_O\\) cannot serve this purpose,
because the [gate](#multiplication-gates) already fixes it as the product
of the other two.

**Important:** these variables are sometimes called _uncommitted_, which
only means that they lack individual commitments \\(V\_i\\). They are
committed all the same, together with all the other
[low-level variables](#variables), in the single vector Pedersen
commitment \\(A\_I\\) that the proof protocol requires. The difference
matters once [challenges](#gadget-as-a-challenge) are used to
[build constraints](#building-constraints): a challenge is bound to the
variables that were committed before it was drawn, and to no others.

## Gadget as a challenge

Some [gadgets](#gadgets) get much cheaper when they may use a random
scalar that the prover could not predict.

A shuffle gadget (a "proof of permutation") is the standard example. Two
pairs of values are equal up to their order exactly when the two
polynomials that have these values as roots are the same polynomial, and
two different polynomials rarely agree at a random point:

\\[
 \\{a,b\\} = \\{c,d\\}  \iff  (a-x)\cdot(b-x) = (c-x)\cdot(d-x),
\\]
where \\(x\\) is a challenge drawn after \\(a,b,c,d\\) have all been
committed.

Without a challenge the same statement needs something like a
[sorting network][sorting_network], which takes many more multiplication
gates.

**Important:** a challenge is bound to the
[high-level variables](#variables) and to those
[low-level variables](#low-level-variables) that were committed before it
was drawn. The low-level variables allocated afterwards are chosen by a
prover who knows the challenge. A gadget is _locally sound_ only if these
later variables are determined completely by the committed variables and
the challenges. To help with this, the
[constraint system API](../../r1cs/index.html) hands out challenges only
in a second phase, after the variables of the first phase have been
committed.

[sorting_network]: https://en.wikipedia.org/wiki/Sorting_network

## Representation of constraints

Most constraints involve only a few variables, so the matrices
\\(\mathbf{W}\_L, \mathbf{W}\_R, \mathbf{W}\_O, \mathbf{W}\_V\\) are
sparse. The implementation never builds them. A constraint is stored as a
short list of pairs \\((i, w)\\), where \\(i\\) names a variable and
\\(w\\) is its weight.

The product of a matrix and a vector is computed by going through these
lists and multiplying each weight \\(w\\) with the entry of the vector
that \\(i\\) names. The entries of the matrix that are zero are never
visited.

The implementation keeps all the terms of a constraint on one side, as a
linear combination that has to be zero. The weights of the high-level
variables and the constant terms therefore enter \\(\mathbf{W}\_V\\) and
\\(\mathbf{c}\\) with their signs reversed.


Constraint system proof
=======================

In a constraint system proof the **verifier** lays down the constraints
and the **prover** shows that it knows values that satisfy them. The
constraints are known to both. The proof is zero-knowledge: it tells the
verifier nothing about the values of the variables.

The proof rests on the
[inner product protocol](crate::inner_product_proof). All the constraints
are folded into one statement about a single inner product, and that
statement is proved with a proof of logarithmic size. The rest of these
notes derives that statement step by step.

Constraint system notation
--------------------------

The sizes of the system are:

* \\(m\\), the number of secret values \\({\mathbf{v}}\\),
* \\(n\\), the number of multiplication gates, whose wires are
  \\(\mathbf{a}\_L, \mathbf{a}\_R, \mathbf{a}\_O\\),
* \\(q\\), the number of linear constraints, the rows of
  \\(\mathbf{W}\_L, \mathbf{W}\_R, \mathbf{W}\_O, \mathbf{W}\_V\\).

The names \\(\mathbf{W}\_L, \mathbf{W}\_R, \mathbf{W}\_O, \mathbf{W}\_V\\)
are those of the [Bulletproofs paper][bp_website]. They are matrices of
scalars, although elsewhere in these notes a bold capital letter is a
vector of group elements.

Everything else follows the general [notation](crate::notes#notation). Two
more names of the paper are changed to fit it:
\\[
\begin{aligned}
    \beta         &\xrightarrow{} \tilde{o} \\\\
    Q             &\xrightarrow{} q \\\\
\end{aligned}
\\]

[bp_website]: https://crypto.stanford.edu/bulletproofs/

Combining statements using challenge variables
----------------------------------------------

The \\(n\\) equations of the multiplication gates can be replaced by one
equation with a challenge \\(y\\). A vector \\({\mathbf{b}}\\) that was
fixed before \\(y\\) was drawn is \\({\mathbf{0}}\\) if and only
if[^1] \\({\langle {\mathbf{b}}, {\mathbf{y}}^{n} \rangle} = 0\\). So
\\(\mathbf{a}\_L \circ \mathbf{a}\_R = \mathbf{a}\_O\\) becomes

\\[
\langle \mathbf{a}\_L \circ \mathbf{a}\_R - \mathbf{a}\_O ,
\mathbf{y}^n \rangle = 0.
\\]

The \\(q\\) linear constraints are combined in the same way with a second
challenge \\(z\\). The equation
\\(
\mathbf{W}\_L \cdot \mathbf{a}\_L +
\mathbf{W}\_R \cdot \mathbf{a}\_R +
\mathbf{W}\_O \cdot \mathbf{a}\_O =
\mathbf{W}\_V \cdot \mathbf{v} +
\mathbf{c}
\\)
becomes

\\[
\langle z \mathbf{z}^q,
\mathbf{W}\_L \cdot \mathbf{a}\_L +
\mathbf{W}\_R \cdot \mathbf{a}\_R +
\mathbf{W}\_O \cdot \mathbf{a}\_O -
\mathbf{W}\_V \cdot \mathbf{v} -
\mathbf{c}
\rangle = 0.
\\]

The powers of \\(z\\) here run from \\(z^1\\) to \\(z^q\\). That leaves
\\(z^0\\) for the equation of the gates, and the two equations can be
added without one hiding a failure of the other:

\\[
\langle \mathbf{a}\_L \circ \mathbf{a}\_R - \mathbf{a}\_O ,
\mathbf{y}^n \rangle +
\langle z \mathbf{z}^q,
\mathbf{W}\_L \cdot \mathbf{a}\_L +
\mathbf{W}\_R \cdot \mathbf{a}\_R +
\mathbf{W}\_O \cdot \mathbf{a}\_O -
\mathbf{W}\_V \cdot \mathbf{v} -
\mathbf{c}
\rangle = 0.
\\]

The challenge \\(z\\) meets the weights and nothing else, so the two can
be multiplied out once and for all. The results are the "flattened
constraints":

\\[
\langle \mathbf{a}\_L \circ \mathbf{a}\_R - \mathbf{a}\_O ,
\mathbf{y}^n \rangle +
\langle \mathbf{w}\_L, \mathbf{a}\_L \rangle +
\langle \mathbf{w}\_R, \mathbf{a}\_R \rangle +
\langle \mathbf{w}\_O, \mathbf{a}\_O \rangle -
\langle \mathbf{w}\_V, \mathbf{v}    \rangle - w\_c = 0
\\]
\\[
\begin{aligned}
\mathbf{w}\_L &= z \mathbf{z}^q \cdot \mathbf{W}\_L, \\\\
\mathbf{w}\_R &= z \mathbf{z}^q \cdot \mathbf{W}\_R, \\\\
\mathbf{w}\_O &= z \mathbf{z}^q \cdot \mathbf{W}\_O, \\\\
\mathbf{w}\_V &= z \mathbf{z}^q \cdot \mathbf{W}\_V, \\\\
w\_c          &= \langle z \mathbf{z}^q, \mathbf{c} \rangle, \\\\
\end{aligned}
\\]
where \\(\mathbf{w}\_L, \mathbf{w}\_R, \mathbf{w}\_O\\) have length
\\(n\\) and \\(\mathbf{w}\_V\\) has length \\(m\\).

[^1]: The inner product is a polynomial in \\(y\\) whose coefficients are
the entries of \\({\mathbf{b}}\\). A polynomial that is not zero has few
roots, so it vanishes at a random point with negligible probability. The
prover has to commit to everything that goes into \\({\mathbf{b}}\\)
before the verifier draws \\(y\\). This is how any number of equations is
joined by a logical `AND`.

Rearranging into a single inner product statement
-------------------------------------------------

The aim is a statement about one inner product, because that is what the
[inner product argument](crate::notes::inner_product_proof) can prove
compactly. The equation above has to be sorted so that

* \\({\mathbf{a}}\_{L}\\) and \\({\mathbf{a}}\_{O}\\) occur only in the
  left argument of an inner product,
* \\({\mathbf{a}}\_{R}\\) occurs only in the right argument, and
* everything that is not secret, which the verifier can compute by
  itself, is gathered in a term \\(\delta(y, z)\\).

In that shape the inner product, its two arguments and the commitments to
the high-level and low-level [variables](#variables) can be checked
against each other.

Putting \\({\mathbf{a}}\_{O}\\) on the side of \\({\mathbf{a}}\_{L}\\) is
a free choice. The proof would work as well with \\({\mathbf{a}}\_{O}\\)
on the right.

Move the terms without secrets of the low-level kind to the left-hand
side:

\\[
w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle =
\langle \mathbf{a}\_L \circ \mathbf{a}\_R, \mathbf{y}^n \rangle -
\langle \mathbf{a}\_O, \mathbf{y}^n \rangle +
\langle \mathbf{w}\_L, \mathbf{a}\_L \rangle +
\langle \mathbf{w}\_R, \mathbf{a}\_R \rangle +
\langle \mathbf{w}\_O, \mathbf{a}\_O \rangle
\\]

Join the two terms with \\(\mathbf{a}\_O \\):

\\[
w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle =
\langle \mathbf{a}\_L \circ \mathbf{a}\_R, \mathbf{y}^n \rangle +
\langle \mathbf{a}\_L, \mathbf{w}\_L                    \rangle +
\langle \mathbf{a}\_O, -\mathbf{y}^n + \mathbf{w}\_O    \rangle +
\langle \mathbf{a}\_R, \mathbf{w}\_R                    \rangle
\\]

Write \\(\langle \mathbf{a}\_L \circ \mathbf{a}\_R, \mathbf{y}^n \rangle\\)
as \\(\langle \mathbf{a}\_L, \mathbf{y}^n \circ \mathbf{a}\_R \rangle\\):

\\[
w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle =
\langle \mathbf{a}\_L, \mathbf{y}^n \circ \mathbf{a}\_R \rangle +
\langle \mathbf{a}\_L, \mathbf{w}\_L                    \rangle +
\langle \mathbf{a}\_O, -\mathbf{y}^n + \mathbf{w}\_O    \rangle +
\langle \mathbf{a}\_R, \mathbf{w}\_R                    \rangle
\\]

In \\( \langle \mathbf{a}\_R, \mathbf{w}\_R \rangle \\), multiply one
argument by \\(\mathbf{y}^n\\) and the other by \\(\mathbf{y}^{-n}\\),
which does not change the value:

\\[
w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle =
\langle \mathbf{a}\_L,                    \mathbf{y}^n \circ \mathbf{a}\_R    \rangle +
\langle \mathbf{a}\_L,                    \mathbf{w}\_L                       \rangle +
\langle \mathbf{a}\_O,                   -\mathbf{y}^n + \mathbf{w}\_O        \rangle +
\langle \mathbf{y}^n \circ \mathbf{a}\_R, \mathbf{y}^{-n} \circ \mathbf{w}\_R \rangle
\\]

Join the two terms with \\(\mathbf{y}^n \circ \mathbf{a}\_R\\):

\\[
w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle =
\langle \mathbf{a}\_L + \mathbf{y}^{-n} \circ \mathbf{w}\_R, \mathbf{y}^n \circ \mathbf{a}\_R \rangle +
\langle \mathbf{a}\_L,                                       \mathbf{w}\_L                    \rangle +
\langle \mathbf{a}\_O,                                      -\mathbf{y}^n + \mathbf{w}\_O     \rangle
\\]

Add
\\(\delta(y, z) = \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R, \mathbf{w}\_L \rangle \\)
to both sides:

\\[
\begin{aligned}
w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle +
\delta(y, z)
&=
\langle \mathbf{a}\_L + \mathbf{y}^{-n} \circ \mathbf{w}\_R, \mathbf{y}^n \circ \mathbf{a}\_R \rangle +
\langle \mathbf{a}\_L,                       \mathbf{w}\_L                \rangle \\\\
&+
\langle \mathbf{a}\_O,                      -\mathbf{y}^n + \mathbf{w}\_O \rangle +
\langle \mathbf{y}^{-n} \circ \mathbf{w}\_R, \mathbf{w}\_L                \rangle
\end{aligned}
\\]

Join the two terms with \\(\mathbf{w}\_L\\):

\\[
\begin{aligned}
w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle + \delta(y, z)
&= \langle \mathbf{a}\_L + \mathbf{y}^{-n} \circ \mathbf{w}\_R,
\mathbf{y}^n \circ \mathbf{a}\_R \rangle +
\langle \mathbf{a}\_L + \mathbf{y}^{-n} \circ \mathbf{w}\_R,
\mathbf{w}\_L \rangle +
\langle \mathbf{a}\_O,
-\mathbf{y}^n + \mathbf{w}\_O \rangle
\end{aligned}
\\]

Join the two terms with
\\(\mathbf{a}\_L + \mathbf{y}^{-n} \circ \mathbf{w}\_R\\):

\\[
w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle + \delta(y, z) =
\langle \mathbf{a}\_L + \mathbf{y}^{-n} \circ \mathbf{w}\_R,
\mathbf{y}^n \circ \mathbf{a}\_R +
\mathbf{w}\_L \rangle +
\langle \mathbf{a}\_O,
-\mathbf{y}^n + \mathbf{w}\_O \rangle
\\]

Two inner products are left, and one is wanted. A sum
\\(\langle a, b \rangle + \langle c, d \rangle\\) appears as a
coefficient of a product of two polynomials: the coefficient of \\(x^2\\)
in \\(\langle a \cdot x + c \cdot x^2, b \cdot x + d \rangle\\) is
\\( \langle a, b \rangle + \langle c, d \rangle\\). Here the four vectors
are

\\[
\begin{aligned}
a &= \mathbf{a}\_L + \mathbf{y}^{-n} \circ \mathbf{w}\_R \\\\
b &= \mathbf{y}^n \circ \mathbf{a}\_R +
\mathbf{w}\_L\\\\
c &= \mathbf{a}\_O \\\\
d &= -\mathbf{y}^n + \mathbf{w}\_O
\end{aligned}
\\]

and the equation becomes a statement about one coefficient of one inner
product:

\\[
w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle + \delta(y, z) =
\text{2nd degree of }
\langle (\mathbf{a}\_L + \mathbf{y}^{-n} \circ \mathbf{w}\_R) \cdot x +
\mathbf{a}\_O \cdot x^2,
(\mathbf{y}^n \circ \mathbf{a}\_R +
\mathbf{w}\_L) \cdot x +
(-\mathbf{y}^n + \mathbf{w}\_O) \rangle
\\]

With the factors \\(x\\) multiplied out:

\\[
w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle + \delta(y, z) =
\text{2nd degree of }
\langle \mathbf{a}\_L \cdot x + \mathbf{y}^{-n} \circ \mathbf{w}\_R \cdot x +
\mathbf{a}\_O \cdot x^2,
\mathbf{y}^n \circ \mathbf{a}\_R \cdot x +
\mathbf{w}\_L \cdot x -
\mathbf{y}^n + \mathbf{w}\_O \rangle
\\]

This says the same as the equation at the start of the section. It has
one inner product, with \\({\mathbf{a}}\_{L}\\) and
\\({\mathbf{a}}\_{O}\\) on the left and \\({\mathbf{a}}\_{R}\\) on the
right, and the terms without secrets stand apart.

Blinding the inner product
--------------------------

The two arguments of this inner product cannot be shown to the verifier.
They are made of \\({\mathbf{a}}\_{L}\\), \\({\mathbf{a}}\_{R}\\) and
\\({\mathbf{a}}\_{O}\\), from which the values \\(\mathbf{v}\\) follow.
They cannot be given to the inner product argument either, which is not
zero-knowledge. So the prover picks two vectors of blinding factors

\\[
{\mathbf{s}}\_{L}, {\mathbf{s}}\_{R} \;{\xleftarrow{\\$}}\; {\mathbb Z\_p}^{n},
\\]

and uses them to hide \\(\mathbf{a}\_L\\) in the left argument and
\\(\mathbf{a}\_R\\) in the right one:

\\[
\begin{aligned}
\mathbf{a}\_{L} &\leftarrow \mathbf{a}\_{L} + \mathbf{s}\_{L} \cdot x^2 \\\\
\mathbf{a}\_{R} &\leftarrow \mathbf{a}\_{R} + \mathbf{s}\_{R} \cdot x^2
\end{aligned}
\\]

The factor \\(x^2\\) puts \\({\mathbf{s}}\_{L}\\) into the coefficient of
\\(x^3\\) of the left argument and \\({\mathbf{s}}\_{R}\\) into the
coefficient of \\(x^3\\) of the right argument. Every term of the
product that contains a blinding factor then has degree three or more, and
the coefficient of \\(x^2\\), which carries the statement, stays as it
was.

The outputs \\(\mathbf{a}\_O\\) need no blinding vector of their own. They
stand in the left argument next to \\(\mathbf{a}\_L\\), and
\\(\mathbf{s}\_{L}\\) hides the whole of that argument.

The two arguments are now vector polynomials, \\({\mathbf{l}}(x)\\) for
the left and \\({\mathbf{r}}(x)\\) for the right:
\\[
\begin{aligned}
  {\mathbf{l}}(x) &= (\mathbf{a}\_L + \mathbf{s}\_L \cdot x^2) \cdot x + \mathbf{y}^{-n} \circ \mathbf{w}\_R \cdot x + \mathbf{a}\_O \cdot x^2 \\\\
                  &= \mathbf{a}\_L \cdot x + \mathbf{s}\_L \cdot x^3 + \mathbf{y}^{-n} \circ \mathbf{w}\_R \cdot x + \mathbf{a}\_O \cdot x^2 \\\\
  {\mathbf{r}}(x) &= \mathbf{y}^n \circ (\mathbf{a}\_R + \mathbf{s}\_R \cdot x^2) \cdot x + \mathbf{w}\_L \cdot x - \mathbf{y}^n + \mathbf{w}\_O \\\\
                  &= \mathbf{y}^n \circ \mathbf{a}\_R \cdot x + \mathbf{y}^n \circ \mathbf{s}\_R \cdot x^3 + \mathbf{w}\_L \cdot x - \mathbf{y}^n + \mathbf{w}\_O
\end{aligned}
\\]

Their inner product is a polynomial of degree six without a constant
term, because \\({\mathbf{l}}(x)\\) has none:

\\[
\begin{aligned}
  t(x) &= {\langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle} \\\\
       &= t\_{1} x + t\_{2} x^{2} + t\_{3} x^{3} + t\_{4} x^{4} + t\_{5} x^{5} + t\_{6} x^{6} \\\\
       &= \sum\_{i=1}^{6} t\_i x^i
\end{aligned}
\\]

Its coefficient \\(t\_2\\) is free of blinding factors. It is the
right-hand side of the equation of the previous section, and the
constraint system is satisfied exactly when it equals the left-hand side:

\\[
\begin{aligned}
t\_2 &= \text{2nd degree of } \langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle
\\\\
&=
\langle \mathbf{a}\_L \circ \mathbf{a}\_R, \mathbf{y}^n \rangle -
\langle \mathbf{a}\_O, \mathbf{y}^n \rangle +
\langle \mathbf{w}\_L, \mathbf{a}\_L \rangle +
\langle \mathbf{w}\_R, \mathbf{a}\_R \rangle +
\langle \mathbf{w}\_O, \mathbf{a}\_O \rangle +
\delta(y, z) \\\\
&\stackrel{?}{=} w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle + \delta(y, z)
\end{aligned}
\\]

Proving that \\(t\_2\\) is correct
---------------------------------

The prover has to show that the polynomial \\(t(x)\\) it works with has
the coefficient
\\[
t\_2 = w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle + \delta(y, z).
\\]
It commits to the other coefficients and then opens the polynomial at a
point \\(x\\) that the verifier chooses afterwards. The coefficient
\\(t\_2\\) gets no commitment from the prover. The verifier puts one
together from what it already has.

Let \\(\mathbf{V}\\) be the vector of the Pedersen commitments to
\\(\mathbf{v}\\), and let \\(T\_i\\) be a Pedersen commitment to
\\(t\_i\\) for each \\(i\\) other than \\(2\\):

\\[
\begin{aligned}
V\_j &= v\_j \cdot B + \tilde{v}\_j \cdot \widetilde{B} \quad \forall j \in \[1, m\] \\\\
T\_i &= t\_i \cdot B +  \tilde{t}\_i \cdot \widetilde{B} \quad \forall i \in \\{1, 3, 4, 5, 6\\} \\\\
\end{aligned}
\\]

The prover sends the \\(T\_i\\). The following table shows how all these
commitments hang together with \\(t(x)\\):

\\[
\begin{aligned}
  t(x) B                         &\quad &= \quad & x^2 \langle \mathbf{w}\_V, \mathbf{v} \rangle \cdot B                      & \quad &+ \quad & x^2 \big(w\_c + \delta(y,z)\big) B   &\quad &+\quad & \sum\_{i = 1,3,4,5,6} &x^i t\_{i} B                       \\\\
    +                            &\quad &  \quad &  +                                                                         & \quad &  \quad &  +                                   &\quad & \quad &                                     &         +           \\\\
  {\tilde{t}}(x) {\widetilde{B}} &\quad &= \quad & x^2 \langle \mathbf{w}\_V, \tilde{\mathbf{v}} \rangle \cdot \widetilde{B}  & \quad &+ \quad & 0 {\widetilde{B}}                    &\quad &+\quad & \sum\_{i = 1,3,4,5,6} &x^i \tilde{t\_{i}} {\widetilde{B}} \\\\
  \shortparallel                 &\quad &  \quad & \shortparallel                                                             & \quad &  \quad & \shortparallel                       &\quad & \quad &                                     &    \shortparallel   \\\\
                                 &\quad &= \quad & x^2 \langle \mathbf{w}\_V, \mathbf{V} \rangle                              & \quad &+ \quad & x^2 \big(w\_c + \delta(y,z)\big) B   &\quad &+\quad & \sum\_{i = 1,3,4,5,6} &x^i T\_{i}
\end{aligned}
\\]

Read a column from top to bottom: a value times \\(B\\), its blinding
factor times \\({\widetilde{B}}\\), and in the last row their sum, which
is a commitment to the value. The first two columns together are the term
\\(x^2 t\_2\\), provided that \\(t\_2\\) is what it should be. The sum of
all the columns is \\(t(x) B + {\tilde{t}}(x) {\widetilde{B}}\\), a
commitment to the value of \\(t\\) at \\(x\\) with the synthetic blinding
factor[^2]
\\[
  {\tilde{t}}(x) = x^2 \langle \mathbf{w}\_V, \tilde{\mathbf{v}} \rangle + \sum\_{i = 1,3,4,5,6} x^i \tilde{t}\_{i}.
\\]

The prover sends the opening \\(t(x), {\tilde{t}}(x)\\). The verifier
computes the last row of the table and checks that the opening fits it:
\\[
  t(x) B + {\tilde{t}}(x) {\widetilde{B}} \stackrel{?}{=} x^2 \langle \mathbf{w}\_V, \mathbf{V} \rangle + x^2 \big(w\_c + \delta(y,z)\big) B + \sum\_{i = 1,3,4,5,6} x^i T\_{i}
\\]
The \\(T\_i\\) were fixed before \\(x\\) was drawn. If the check passes
for a random \\(x\\), the value \\(t(x)\\) belongs to a polynomial
without a constant term whose coefficient of \\(x^2\\) is
\\(w\_c + \langle \mathbf{w}\_V, \mathbf{v} \rangle + \delta(y, z)\\).

[^2]: Synthetic because nobody chose it: it is put together from the
    blinding factors of the other commitments.

Proving that \\(\mathbf{l}(x)\\), \\(\mathbf{r}(x)\\) are correct
-----------------------------------------------------------------

The value \\(t(x)\\) also has to be the inner product of the right
vectors. This takes a commitment to \\({\mathbf{l}}(x)\\) and
\\({\mathbf{r}}(x)\\) that the verifier can derive from commitments to
\\({\mathbf{a}}\_{L}\\), \\({\mathbf{a}}\_{R}\\), \\({\mathbf{a}}\_{O}\\),
\\({\mathbf{s}}\_{L}\\) and \\({\mathbf{s}}\_{R}\\). The right argument
\\[
{\mathbf{r}}(x) = \mathbf{y}^n \circ \mathbf{a}\_R \cdot x + \mathbf{y}^n \circ \mathbf{s}\_R \cdot x^3 + \mathbf{w}\_L \cdot x - \mathbf{y}^n + \mathbf{w}\_O
\\]
contains \\({\mathbf{y}}^{n} \circ {\mathbf{a}}\_{R}\\) and
\\({\mathbf{y}}^{n} \circ {\mathbf{s}}\_{R}\\). The prover cannot commit
to these: its commitments have to be made before the verifier draws
\\(y\\). It commits to \\({\mathbf{a}}\_{R}\\) and
\\({\mathbf{s}}\_{R}\\), and the verifier reinterprets the commitments.

The reinterpretation costs nothing, because
\\[
\begin{aligned}
  \text{commitment to }({\mathbf{a}}\_{L}, {\mathbf{a}}\_{R}, {\widetilde{a}})
  &=
  {\langle {\mathbf{a}}\_{L}, {\mathbf{G}} \rangle} + {\langle {\mathbf{a}}\_{R}, {\mathbf{H}} \rangle} + {\widetilde{a}} {\widetilde{B}} \\\\
  &=
  {\langle {\mathbf{a}}\_{L}, {\mathbf{G}} \rangle} + {\langle {\mathbf{y}}^{n} \circ {\mathbf{a}}\_{R}, {\mathbf{y}}^{-n} \circ {\mathbf{H}} \rangle} + {\widetilde{a}} {\widetilde{B}}.
\end{aligned}
\\]
The same group element that commits to
\\(({\mathbf{a}}\_{L}, {\mathbf{a}}\_{R}, {\widetilde{a}})\\) over the
generators \\(({\mathbf{G}}, {\mathbf{H}}, {\widetilde{B}})\\) commits to
\\(({\mathbf{a}}\_{L}, {\mathbf{y}}^{n} \circ {\mathbf{a}}\_{R}, {\widetilde{a}})\\)
over the generators
\\(({\mathbf{G}}, \hat{\mathbf{H}}, {\widetilde{B}})\\), where
\\(\hat{\mathbf{H}} = {\mathbf{y}}^{-n} \circ {\mathbf{H}}\\).

The parts of \\({\mathbf{l}}(x)\\) and \\({\mathbf{r}}(x)\\) get these
commitments:

\\[
\begin{aligned}
A\_I &= \widetilde{B} \cdot \tilde{a} + \langle \mathbf{G} , \mathbf{a}\_L \rangle + \langle \mathbf{H}, \mathbf{a}\_R \rangle \\\\
A\_O &= \widetilde{B} \cdot \tilde{o} + \langle \mathbf{G} , \mathbf{a}\_O \rangle \\\\
W\_L &= \langle \mathbf{y}^{-n} \circ \mathbf{w}\_L, \mathbf{H} \rangle \\\\
W\_R &= \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R, \mathbf{G} \rangle \\\\
W\_O &= \langle \mathbf{y}^{-n} \circ \mathbf{w}\_O, \mathbf{H} \rangle \\\\
S   &= \widetilde{B} \cdot \tilde{s} + \langle \mathbf{G} , \mathbf{s}\_L \rangle + \langle \mathbf{H}, \mathbf{s}\_R \rangle
\end{aligned}
\\]

The prover makes and sends \\(A\_I\\), \\(A\_O\\) and \\(S\\). The points
\\(W\_L\\), \\(W\_R\\) and \\(W\_O\\) contain nothing secret, and the
verifier computes them.

For comparison with the table below, here are \\({\mathbf{l}}(x)\\) and
\\({\mathbf{r}}(x)\\) once more, the second one multiplied by
\\(\mathbf{y}^{-n}\\):

\\[
\begin{aligned}
                        \mathbf{l}(x)  &= \mathbf{a}\_L \cdot x + \mathbf{s}\_L \cdot x^3 + \mathbf{y}^{-n} \circ \mathbf{w}\_R \cdot x + \mathbf{a}\_O \cdot x^2 \\\\
  \mathbf{y}^{-n} \circ \mathbf{r}(x)  &= \mathbf{a}\_R \cdot x + \mathbf{s}\_R \cdot x^3 + \mathbf{y}^{-n} \circ \mathbf{w}\_L \cdot x - \mathbf{1}^n + \mathbf{y}^{-n} \circ \mathbf{w}\_O
\end{aligned}
\\]

The table relates the commitments to \\({\mathbf{l}}(x)\\) and
\\({\mathbf{r}}(x)\\):

\\[
\begin{aligned}
  {\langle {\mathbf{l}}(x), {\mathbf{G}} \rangle}      &\quad &= \quad & {\langle {\mathbf{a}}\_L \cdot x, {\mathbf{G}} \rangle}      & \quad &+ \quad & {\langle {\mathbf{a}}\_O \cdot x^2, {\mathbf{G}} \rangle}  & \quad &+ \quad& \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R \cdot x , \mathbf{G} \rangle                     &\quad &+\quad & \langle \mathbf{s}\_L \cdot x^3 , \mathbf{G} \rangle \\\\
                                                +      &\quad &  \quad &  +                                                           & \quad &  \quad &  +                                                         & \quad &  \quad& +                                                                                            &\quad & \quad & +   \\\\
  {\langle {\mathbf{r}}(x), \hat{\mathbf{H}} \rangle}  &\quad &= \quad & \langle \mathbf{a}\_R \cdot x, {\mathbf{H}} \rangle          & \quad &+ \quad & - \langle \mathbf{1}, \mathbf{H} \rangle                   & \quad &+ \quad& \langle \mathbf{y}^{-n} \circ (\mathbf{w}\_L \cdot x + \mathbf{w}\_O), \mathbf{H} \rangle    &\quad &+\quad & \langle \mathbf{s}\_R \cdot x^3 , \mathbf{H} \rangle \\\\
                                                +      &\quad &  \quad &  +                                                           & \quad &  \quad &  +                                                         & \quad &  \quad& +                                                                                            &\quad & \quad & +   \\\\
  \tilde{e} \cdot \widetilde{B}                        &\quad &= \quad & \tilde{a} \cdot x \cdot \widetilde{B}                        & \quad &+ \quad & \tilde{o} \cdot x^2 \cdot \widetilde{B}                    & \quad &+ \quad& 0                                                                                            &\quad &+\quad & \tilde{s} \cdot x^3 \cdot \widetilde{B} \\\\
                                    \shortparallel     &\quad &  \quad & \shortparallel                                               & \quad &  \quad & \shortparallel                                             & \quad &  \quad& \shortparallel                                                                               &\quad & \quad & \shortparallel   \\\\
                                                       &\quad &= \quad & x \cdot A\_I                                                  & \quad &+ \quad & x^2 \cdot A\_O - \langle \mathbf{1}, \mathbf{H} \rangle     & \quad &+ \quad& W\_L \cdot x + W\_R \cdot x + W\_O                                                              &\quad &+\quad & x^3 \cdot S
\end{aligned}
\\]

It reads like the previous table. In every column the first row is the
left half of a vector commitment, the second row its right half and the
third row its blinding term, and the last row is their sum. The sum of all
the columns is a vector Pedersen commitment to \\({\mathbf{l}}(x)\\) and
\\({\mathbf{r}}(x)\\) over the generators \\({\mathbf{G}}\\) and
\\(\hat{\mathbf{H}}\\), with the synthetic blinding factor
\\({\widetilde{e}} = \tilde{a} x + \tilde{o} x^2 + \tilde{s} x^3\\).

The prover sends \\({\widetilde{e}}\\). The verifier takes the last row
and removes the blinding term:
\\[
\begin{aligned}
  P &= -{\widetilde{e}} {\widetilde{B}} + x \cdot A\_I + x^2 \cdot A\_O - \langle \mathbf{1}, \mathbf{H} \rangle + W\_L \cdot x + W\_R \cdot x + W\_O + x^3 \cdot S \\\\
\end{aligned}
\\]
For an honest prover this is
\\(P = {\langle {\mathbf{l}}(x), {\mathbf{G}} \rangle} + {\langle {\mathbf{r}}(x), \hat{\mathbf{H}} \rangle}\\).
So \\(P\\) and \\(t(x)\\) are the inputs of an
[inner product proof](crate::notes::inner_product_proof) that
\\(t(x) = {\langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle}\\).

Verifying challenge-based constraints
-------------------------------------

A [gadget](#gadgets) may need a [challenge](#gadget-as-a-challenge) while
the constraint system is being built. A shuffle of \\(k\\) values, for
instance, takes only \\(2(k-1)\\) multipliers when it compares two
polynomials at a random point. This is sound only if the roots of the
polynomials, the inputs and outputs of the shuffle, were fixed before the
point was chosen.

For this purpose the gates are divided into two phases. The \\(n\'\\)
gates of the first phase are allocated and committed before any challenge
is given out. The \\(n\'\'\\) gates of the second phase are allocated by
code that has seen the challenges. The vectors of the wires and of their
blinding factors split accordingly:

\\[
\begin{aligned}
 n                &= n\' + n\'\'                              \\\\
 {\mathbf{a}}\_L  &= {\mathbf{a}}\_L\' \Vert {\mathbf{a}}\_L\'\' \\\\
 {\mathbf{a}}\_R  &= {\mathbf{a}}\_R\' \Vert {\mathbf{a}}\_R\'\' \\\\
 {\mathbf{a}}\_O  &= {\mathbf{a}}\_O\' \Vert {\mathbf{a}}\_O\'\' \\\\
 {\mathbf{s}}\_L  &= {\mathbf{s}}\_L\' \Vert {\mathbf{s}}\_L\'\' \\\\
 {\mathbf{s}}\_R  &= {\mathbf{s}}\_R\' \Vert {\mathbf{s}}\_R\'\' \\\\
\end{aligned}
\\]

So do the flattened weights:

\\[
\begin{aligned}
 \mathbf{w}\_L  &= {\mathbf{w}}\_L\' \Vert {\mathbf{w}}\_L\'\' \\\\
 \mathbf{w}\_R  &= {\mathbf{w}}\_R\' \Vert {\mathbf{w}}\_R\'\' \\\\
 \mathbf{w}\_O  &= {\mathbf{w}}\_O\' \Vert {\mathbf{w}}\_O\'\' \\\\
\end{aligned}
\\]

The powers of \\(y\\) that belong to the second phase are
\\(y^{n\'}, \dots, y^{n-1}\\), which is the vector
\\(y^{n\'} \mathbf{y}^{n\'\'}\\). With that, the two parts of
\\(\mathbf{l}(x)\\) and of \\(\mathbf{r}(x)\\) are:

\\[
\begin{aligned}
                                 \mathbf{l}\'(x) &= \mathbf{a}\_L\' \cdot x  + \mathbf{s}\_L\' \cdot x^3  +        \mathbf{y}^{-n\'}  \circ \mathbf{w}\_R\'  \cdot x + \mathbf{a}\_O\' \cdot x^2\\\\
                                \mathbf{l}\'\'(x) &= \mathbf{a}\_L\'\' \cdot x + \mathbf{s}\_L\'\' \cdot x^3 + y^{-n\'}\mathbf{y}^{-n\'\'} \circ \mathbf{w}\_R\'\' \cdot x + \mathbf{a}\_O\'\' \cdot x^2\\\\
          \mathbf{y}^{-n\'} \circ \mathbf{r}\'(x) &= \mathbf{a}\_R\' \cdot x  + \mathbf{s}\_R\' \cdot x^3  +        \mathbf{y}^{-n\'}  \circ \mathbf{w}\_L\' \cdot x  - \mathbf{1}^{n\'}  +        \mathbf{y}^{-n\'}  \circ \mathbf{w}\_O\'\\\\
y^{-n\'} \mathbf{y}^{-n\'\'} \circ \mathbf{r}\'\'(x) &= \mathbf{a}\_R\'\' \cdot x + \mathbf{s}\_R\'\' \cdot x^3 + y^{-n\'}\mathbf{y}^{-n\'\'} \circ \mathbf{w}\_L\'\' \cdot x - \mathbf{1}^{n\'\'} + y^{-n\'}\mathbf{y}^{-n\'\'} \circ \mathbf{w}\_O\'\'\\\\
\end{aligned}
\\]

The wires of the first phase must be committed before the challenges that
shape the second phase exist. The wires of the second phase can only be
committed afterwards. So each phase gets commitments of its own, over its
own part of the generators:

\\[
\begin{aligned}
\mathbf{G} &= \mathbf{G}\' \Vert \mathbf{G}\'\' \\\\
\mathbf{H} &= \mathbf{H}\' \Vert \mathbf{H}\'\' \\\\
\end{aligned}
\\]

\\[
\begin{aligned}
  A\_I\'  &= \langle \mathbf{G}\'  , \mathbf{a}\_L\'  \rangle + \langle \mathbf{H}\', \mathbf{a}\_R\' \rangle + \widetilde{B} \cdot \tilde{a}\'  \\\\
  A\_I\'\' &= \langle \mathbf{G}\'\' , \mathbf{a}\_L\'\' \rangle + \langle \mathbf{H}\'\', \mathbf{a}\_R\'\' \rangle + \widetilde{B} \cdot \tilde{a}\'\' \\\\
  A\_O\'  &= \langle \mathbf{G}\'  , \mathbf{a}\_O\'  \rangle + \widetilde{B} \cdot \tilde{o}\'  \\\\
  A\_O\'\' &= \langle \mathbf{G}\'\' , \mathbf{a}\_O\'\' \rangle + \widetilde{B} \cdot \tilde{o}\'\' \\\\
  S\'    &= \langle \mathbf{G}\'  , \mathbf{s}\_L\'  \rangle + \langle \mathbf{H}\', \mathbf{s}\_R\' \rangle + \widetilde{B} \cdot \tilde{s}\'  \\\\
  S\'\'   &= \langle \mathbf{G}\'\' , \mathbf{s}\_L\'\' \rangle + \langle \mathbf{H}\'\', \mathbf{s}\_R\'\' \rangle + \widetilde{B} \cdot \tilde{s}\'\' \\\\
\end{aligned}
\\]

Each phase now satisfies an equation like the bottom row of the table of
the previous section, restricted to its own part of the vectors. For the
first phase:

\\[
\begin{aligned}
{\langle \mathbf{l}\'(x), {\mathbf{G}\'} \rangle} + {\langle  \mathbf{y}^{-n\'} \circ \mathbf{r}\'(x), {\mathbf{H}\'} \rangle} + (\tilde{a}\' x + \tilde{o}\' x^2 + \tilde{s}\' x^3) \widetilde{B}
= {} & x \cdot A\_I\' + x^2 \cdot A\_O\' + x^3 \cdot S\' - \langle \mathbf{1}, \mathbf{H}\' \rangle \\\\
   & + \langle x \cdot \mathbf{y}^{-n\'} \circ \mathbf{w}\_R\', \mathbf{G}\' \rangle + \langle \mathbf{y}^{-n\'} \circ (x \cdot \mathbf{w}\_L\'  + \mathbf{w}\_O\'), \mathbf{H}\' \rangle
\end{aligned}
\\]

For the second phase:

\\[
\begin{aligned}
{\langle \mathbf{l}\'\'(x), {\mathbf{G}\'\'} \rangle} + {\langle  y^{-n\'} \mathbf{y}^{-n\'\'} \circ \mathbf{r}\'\'(x), {\mathbf{H}\'\'} \rangle} + (\tilde{a}\'\' x + \tilde{o}\'\' x^2 + \tilde{s}\'\' x^3) \widetilde{B}
= {} & x \cdot A\_I\'\' + x^2 \cdot A\_O\'\' + x^3 \cdot S\'\' - \langle \mathbf{1}, \mathbf{H}\'\' \rangle \\\\
   & + \langle x \cdot y^{-n\'} \mathbf{y}^{-n\'\'} \circ \mathbf{w}\_R\'\', \mathbf{G}\'\' \rangle + \langle y^{-n\'} \mathbf{y}^{-n\'\'} \circ (x \cdot \mathbf{w}\_L\'\'  + \mathbf{w}\_O\'\'), \mathbf{H}\'\' \rangle
\end{aligned}
\\]

One statement about the complete vectors \\(\mathbf{l}(x)\\) and
\\(\mathbf{r}(x)\\) is needed, not two about their parts. The verifier
draws one more challenge \\(u \in {\mathbb Z\_{p}^{\times}}\\), multiplies
the second equation by \\(u\\) and adds it to the first. The factor
\\(u\\) is drawn after all six commitments, so the sum holds for a random
\\(u\\) only if both equations hold. On the left-hand side the factor is
moved into the generators:
\\[
\begin{aligned}
\hat{\mathbf{G}} &= \mathbf{G}\' \Vert (u \cdot \mathbf{G}\'\'), \\\\
\hat{\mathbf{H}} &= \mathbf{y}^{-n} \circ \big( \mathbf{H}\' \Vert (u \cdot \mathbf{H}\'\') \big). \\\\
\end{aligned}
\\]

With these generators the sum of the two equations is the following
table:

\\[
\begin{aligned}
{\langle {\mathbf{l}}(x), \hat{\mathbf{G}} \rangle}     &\quad &= \quad & x \cdot \big( {\langle \mathbf{a}\_L\', \mathbf{G}\' \rangle} + u \cdot {\langle \mathbf{a}\_L\'\', \mathbf{G}\'\' \rangle} \big)      & \quad &+ \quad x^2 \cdot \big( {\langle \mathbf{a}\_O\', \mathbf{G}\' \rangle}  +  u \cdot {\langle \mathbf{a}\_O\'\', \mathbf{G}\'\' \rangle} \big)         & \quad &+ \quad x \cdot \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R, \hat{\mathbf{G}} \rangle                                    &\quad &+\quad  x^3 \cdot \big( \langle \mathbf{s}\_L\' , \mathbf{G}\' \rangle + u \cdot \langle \mathbf{s}\_L\'\' , \mathbf{G}\'\' \rangle \big) \\\\
                                                 +      &\quad &  \quad &  +                                                                                                                               & \quad &  \quad \quad  +                                                                                                                                & \quad &  \quad \quad +                                                                                                          &\quad & \quad  \quad +   \\\\
{\langle {\mathbf{r}}(x), \hat{\mathbf{H}} \rangle}     &\quad &= \quad & x \cdot \big( {\langle \mathbf{a}\_R\', \mathbf{H}\' \rangle} + u \cdot {\langle \mathbf{a}\_R\'\', \mathbf{H}\'\' \rangle} \big)      & \quad &- \quad \langle \mathbf{1}, \mathbf{H}\' \rangle -  u \cdot \langle \mathbf{1}, \mathbf{H}\'\' \rangle                                             & \quad &+ \quad \langle x \cdot \mathbf{w}\_L + \mathbf{w}\_O, \hat{\mathbf{H}} \rangle                                          &\quad &+\quad  x^3 \cdot \big( \langle \mathbf{s}\_R\' , \mathbf{H}\' \rangle + u \cdot \langle \mathbf{s}\_R\'\' , \mathbf{H}\'\' \rangle \big) \\\\
                                                 +      &\quad &  \quad &  +                                                                                                                               & \quad &  \quad \quad +                                                                                                                                 & \quad &  \quad \quad +                                                                                                          &\quad & \quad  \quad +   \\\\
                     \tilde{e} \cdot \widetilde{B}      &\quad &= \quad & x \cdot \big( \tilde{a}\' \cdot \widetilde{B} + u \tilde{a}\'\' \cdot \widetilde{B} \big)                                           & \quad &+ \quad x^2 \cdot \big( \tilde{o}\' \cdot \widetilde{B} + u \cdot \tilde{o}\'\' \cdot \widetilde{B} \big)                                          & \quad &+ \quad 0                                                                                                                &\quad &+\quad  x^3 \cdot \big( \tilde{s}\' \cdot \widetilde{B} + u \tilde{s}\'\' \cdot \widetilde{B} \big) \\\\
                                     \shortparallel     &\quad &  \quad & \shortparallel                                                                                                                   & \quad &  \quad \quad \shortparallel                                                                                                                    & \quad &  \quad \quad \shortparallel                                                                                             &\quad & \quad  \quad \shortparallel   \\\\
                                                        &\quad &= \quad & x \cdot \big(A\_I\' + u \cdot A\_I\'\')                                                                                               & \quad &+ \quad x^2 \cdot \big(A\_O\' + u \cdot A\_O\'\' \big) - \langle \mathbf{1}, \mathbf{H}\' \rangle - u \cdot \langle \mathbf{1}, \mathbf{H}\'\' \rangle  & \quad &+ \quad x \cdot \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R,  \hat{\mathbf{G}} \rangle + \langle x \cdot \mathbf{w}\_L + \mathbf{w}\_O,  \hat{\mathbf{H}} \rangle     &\quad &+\quad  x^3 \cdot (S\' + u \cdot S\'\')
\end{aligned}
\\]

As before, each column is a vector Pedersen commitment: left half in the
first row, right half in the second, blinding term in the third, their sum
in the last. The sum of all the columns is a vector Pedersen commitment to
\\({\mathbf{l}}(x)\\) and \\({\mathbf{r}}(x)\\) over
\\(\hat{\mathbf{G}}\\) and \\(\hat{\mathbf{H}}\\), with the synthetic
blinding factor
\\(\widetilde{e} = (\tilde{a}\' + u \tilde{a}\'\') \cdot x + (\tilde{o}\' + u \tilde{o}\'\') \cdot x^2 + (\tilde{s}\' + u \tilde{s}\'\') \cdot x^3\\).

The prover could now send \\(\mathbf{l}(x)\\), \\(\mathbf{r}(x)\\) and
\\(\tilde{e}\\), and the verifier could check them against the last row:

\\[
\begin{aligned}
{\langle {\mathbf{l}}(x), \hat{\mathbf{G}} \rangle} + {\langle {\mathbf{r}}(x), \hat{\mathbf{H}} \rangle} \stackrel{?}{=}
&-{\widetilde{e}} {\widetilde{B}} + x \cdot (A\_I\' + u \cdot A\_I\'\') + x^2 \cdot (A\_O\' + u \cdot A\_O\'\')\\\\
&- \langle \mathbf{1}, \mathbf{H}\' \rangle - u \cdot \langle \mathbf{1}, \mathbf{H}\'\' \rangle +
x \cdot \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R,  \hat{\mathbf{G}} \rangle + \langle x \cdot \mathbf{w}\_L + \mathbf{w}\_O,  \hat{\mathbf{H}} \rangle +
x^3 \cdot (S\' + u \cdot S\'\') \\\\
\end{aligned}
\\]

A constraint system without challenges is the case \\(n\'\' = 0\\). The
commitments of the second phase are then the identity element, and the
table turns into the one of the previous section.

Compressing the proof with an inner product argument
----------------------------------------------------

A verifier that holds \\(\mathbf{l}(x)\\) and \\(\mathbf{r}(x)\\) and has
checked them as above can compute their inner product and compare it with
\\(t(x)\\). But sending the two vectors takes \\(2n\\) scalars of 56 bytes
each.

The prover sends an
[inner product proof](crate::notes::inner_product_proof) in their place.
It shows that the vectors committed in
\\(P = {\langle {\mathbf{l}}(x), \hat{\mathbf{G}} \rangle} + {\langle {\mathbf{r}}(x), \hat{\mathbf{H}} \rangle}\\)
have the inner product \\(t(x)\\), and it takes a number of group
elements that grows with the logarithm of \\(n\\).

The verifier does not receive \\(P\\). It computes \\(P\\) from the last
row of the table,
\\[
\begin{aligned}
P = &-{\widetilde{e}} {\widetilde{B}} + x \cdot (A\_I\' + u \cdot A\_I\'\') + x^2 \cdot (A\_O\' + u \cdot A\_O\'\') \\\\
    &- \langle \mathbf{1}, \mathbf{H}\' \rangle - u \cdot \langle \mathbf{1}, \mathbf{H}\'\' \rangle +
    x \cdot \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R,  \hat{\mathbf{G}} \rangle + \langle x \cdot \mathbf{w}\_L + \mathbf{w}\_O,  \hat{\mathbf{H}} \rangle +
    x^3 \cdot (S\' + u \cdot S\'\'), \\\\
\end{aligned}
\\]
and checks the inner product proof against this \\(P\\). If the proof is
accepted, the verifier knows two things at once: the vectors behind
\\(P\\) are \\(\mathbf{l}(x)\\) and \\(\mathbf{r}(x)\\) as the commitments
define them, and
\\(t(x) = {\langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle}\\).

Padding \\(\mathbf{l}(x)\\) and \\(\mathbf{r}(x)\\) for the inner product proof
-------------------------------------------------------------------------------

Nothing so far restricts \\(n\\). The
[inner product argument](crate::notes::inner_product_proof), however,
halves its vectors in every round and needs a length that is a power of
two, \\(n^{+} = 2^k\\). The vectors \\(\mathbf{l}(x)\\) and
\\(\mathbf{r}(x)\\) and the commitments that go with them have to be
padded.

The padding should be applied to the _data of the proof_ and not to the
_constraint system_. The constraint system then stays as small as its
author made it, and the prover and the verifier do less work.

The notation for the padding is

\\[
\begin{aligned}
                           n^{+} &= 2^{\lceil \log\_2 n \rceil} \\\\
                      \mathbf{0} &= \[0,\dots,0\]
\end{aligned}
\\]

Imagine first that the constraint system itself is padded with gates that
nothing refers to. Their wires \\(a\_{L,j}, a\_{R,j}, a\_{O,j}\\) are
zero, their blinding factors \\(s\_{L,j}, s\_{R,j}\\) are zero, and their
weights \\(W\_{L,i,j}, W\_{R,i,j}, W\_{O,i,j}\\) are zero in every
constraint \\(i \in \[0, q)\\), for all the added gates
\\(j \in \[n,n^{+})\\):

\\[
\begin{aligned}
\mathbf{a}\_L^{+} &= \mathbf{a}\_L \hspace{0.1cm} \Vert \hspace{0.1cm} \mathbf{0} \\\\
\mathbf{a}\_R^{+} &= \mathbf{a}\_R \hspace{0.1cm} \Vert \hspace{0.1cm} \mathbf{0} \\\\
\mathbf{a}\_O^{+} &= \mathbf{a}\_O \hspace{0.1cm} \Vert \hspace{0.1cm} \mathbf{0} \\\\
\mathbf{s}\_L^{+} &= \mathbf{s}\_L \hspace{0.1cm} \Vert \hspace{0.1cm} \mathbf{0} \\\\
\mathbf{s}\_R^{+} &= \mathbf{s}\_R \hspace{0.1cm} \Vert \hspace{0.1cm} \mathbf{0} \\\\
\mathbf{W}\_L^{+} &= \mathbf{W}\_L \hspace{0.1cm} \Vert \hspace{0.1cm} \[\mathbf{0}, \dots, \mathbf{0}\] \\\\
\mathbf{W}\_R^{+} &= \mathbf{W}\_R \hspace{0.1cm} \Vert \hspace{0.1cm} \[\mathbf{0}, \dots, \mathbf{0}\] \\\\
\mathbf{W}\_O^{+} &= \mathbf{W}\_O \hspace{0.1cm} \Vert \hspace{0.1cm} \[\mathbf{0}, \dots, \mathbf{0}\] \\\\
\end{aligned}
\\]

The longer vectors need more generators and more powers of the challenge
\\(y\\):

\\[
\begin{aligned}
\mathbf{G}^{+}     &= \mathbf{G}   \hspace{0.1cm} \Vert \hspace{0.1cm} \[G\_n,\dots,G\_{n^{+}-1}\] \\\\
\mathbf{H}^{+}     &= \mathbf{H}   \hspace{0.1cm} \Vert \hspace{0.1cm} \[H\_n,\dots,H\_{n^{+}-1}\] \\\\
\mathbf{y}^{n^{+}} &= \mathbf{y}^n \hspace{0.1cm} \Vert \hspace{0.1cm} \[y^n,\dots,y^{n^{+}-1}\] \\\\
\end{aligned}
\\]

The padding stands at the end of the vectors, after the gates of the
second phase, and is counted as part of the second phase. If there are no
gates in the second phase, its vectors have length zero before the padding
and consist of the padding alone. The first phase is never padded, so
\\(A\_I\', A\_O\', S\'\\) are not affected.

The commitments of the second phase do not change either, because the
padding contributes zero scalars:

\\[
\begin{aligned}
{A\_I\'\'}^{+} &= \widetilde{B} \cdot \tilde{a}\'\' + \langle {\mathbf{G}\'\'}^{+}, {\mathbf{a}\_L\'\'}^{+} \rangle + \langle {\mathbf{H}\'\'}^{+}, {\mathbf{a}\_R\'\'}^{+} \rangle \\\\
            &= \widetilde{B} \cdot \tilde{a}\'\' + \langle {\mathbf{G}\'\'}, \mathbf{a}\_L\'\' \rangle + \langle {\mathbf{H}\'\'}, \mathbf{a}\_R\'\' \rangle +
               \langle \[G\_n, \dots, G\_{n^{+}-1}\], \mathbf{0} \rangle + \langle \[H\_n, \dots, H\_{n^{+}-1}\], \mathbf{0} \rangle \\\\
            &= \widetilde{B} \cdot \tilde{a}\'\' + \langle {\mathbf{G}}\'\', \mathbf{a}\_L\'\' \rangle + \langle {\mathbf{H}}\'\', \mathbf{a}\_R\'\' \rangle + 0 \\\\
            &= A\_I\'\' \\\\
\end{aligned}
\\]

and in the same way

\\[
\begin{aligned}
{A\_O\'\'}^{+} &= A\_O\'\' \\\\
{S\'\'}^{+}   &= S\'\'
\end{aligned}
\\]

The flattened weights get zeros at the end, because the weights do:
\\[
\begin{aligned}
\mathbf{w}\_L^{+} &= z \mathbf{z}^q \cdot \mathbf{W}\_L^{+}  &{}={}& (z \mathbf{z}^q \cdot \mathbf{W}\_L) \Vert (z \mathbf{z}^q \cdot \mathbf{0}) &{}={}& \mathbf{w}\_L \Vert \mathbf{0}, \\\\
\mathbf{w}\_R^{+} &= z \mathbf{z}^q \cdot \mathbf{W}\_R^{+}  &{}={}& (z \mathbf{z}^q \cdot \mathbf{W}\_R) \Vert (z \mathbf{z}^q \cdot \mathbf{0}) &{}={}& \mathbf{w}\_R \Vert \mathbf{0}, \\\\
\mathbf{w}\_O^{+} &= z \mathbf{z}^q \cdot \mathbf{W}\_O^{+}  &{}={}& (z \mathbf{z}^q \cdot \mathbf{W}\_O) \Vert (z \mathbf{z}^q \cdot \mathbf{0}) &{}={}& \mathbf{w}\_O \Vert \mathbf{0}. \\\\
\end{aligned}
\\]

The term \\(\delta(y,z)\\) keeps its value, because the added weights are
zero:

\\[
\begin{aligned}
\delta(y, z)^{+} &= \langle \mathbf{y}^{-n^{+}} \circ \mathbf{w}\_R^{+}, \mathbf{w}\_L^{+} \rangle \\\\
                 &= \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R, \mathbf{w}\_L \rangle      +     \langle \[y^{-n},\dots,y^{-(n^{+}-1)}\] \circ \mathbf{0}, \mathbf{0} \rangle \\\\
                 &= \langle \mathbf{y}^{-n} \circ \mathbf{w}\_R, \mathbf{w}\_L \rangle      +     0 \\\\
                 &= \delta(y, z)
\end{aligned}
\\]

The vector polynomial \\(\mathbf{l}(x)\\) gets zeros at the end:

\\[
\begin{aligned}
\mathbf{l}(x)^{+} &= \mathbf{a}\_L^{+} \cdot x + \mathbf{s}\_L^{+} \cdot x^3 + \mathbf{y}^{-n^{+}} \circ \mathbf{w}\_R^{+} \cdot x + \mathbf{a}\_O^{+} \cdot x^2 \\\\
                  &= \mathbf{a}\_L \cdot x + \mathbf{s}\_L \cdot x^3 + \mathbf{y}^{-n} \circ \mathbf{w}\_R \cdot x + \mathbf{a}\_O \cdot x^2 \\\\
                  &  \hspace{0.5cm} \Vert \hspace{0.1cm} \mathbf{0} \cdot x + \mathbf{0} \cdot x^3 + \[y^{-n},\dots,y^{-(n^{+}-1)}\] \circ \mathbf{0} \cdot x + \mathbf{0} \cdot x^2 \\\\
                  &= \mathbf{l}(x) \Vert \mathbf{0} \\\\
\end{aligned}
\\]

The vector polynomial \\(\mathbf{r}(x)\\) does not. Its constant term
\\(-\mathbf{y}^{n}\\) has no factor that is zero in the padding, so the
padding of \\(\mathbf{r}(x)\\) consists of negated powers of \\(y\\):

\\[
\begin{aligned}
\mathbf{r}(x)^{+} &= \mathbf{y}^{n^{+}} \circ \mathbf{a}\_R^{+} \cdot x + \mathbf{y}^{n^{+}} \circ \mathbf{s}\_R^{+} \cdot x^3 + \mathbf{w}\_L^{+} \cdot x - \mathbf{y}^{n^{+}} + \mathbf{w}\_O^{+} \\\\
                  &= \mathbf{y}^n \circ \mathbf{a}\_R \cdot x + \mathbf{y}^n \circ \mathbf{s}\_R \cdot x^3 + \mathbf{w}\_L \cdot x - \mathbf{y}^n + \mathbf{w}\_O \\\\
                  &  \hspace{0.5cm} \Vert \hspace{0.1cm} \[y^n,\dots,y^{n^{+}-1}\] \circ \mathbf{0} \cdot x + \[y^n,\dots,y^{n^{+}-1}\] \circ \mathbf{0} \cdot x^3 + \mathbf{0} \cdot x - \[y^n,\dots,y^{n^{+}-1}\] + \mathbf{0} \\\\
                  &= \mathbf{r}(x) \Vert \[-y^n,\dots,-y^{n^{+}-1}\]
\end{aligned}
\\]

The generators of the padding belong to the second phase and carry the
factor \\(u\\):

\\[
\begin{aligned}
   \hat{\mathbf{G}}^{+}  &= \mathbf{G}\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \mathbf{G}\'\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \[G\_n,\dots,G\_{n^{+}-1}\] \\\\
   \hat{\mathbf{H}}^{+}  &= \mathbf{y}^{-n^{+}} \circ \big( \mathbf{H}\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \mathbf{H}\'\' \hspace{0.1cm} \Vert \hspace{0.1cm} u \cdot \[H\_n,\dots,H\_{n^{+}-1}\]\big) \\\\
\end{aligned}
\\]

The commitment \\(P\\) changes by the term that the padding of
\\(\mathbf{r}(x)\\) brings in:

\\[
\begin{aligned}
P^{+} &=& &-{\widetilde{e}} {\widetilde{B}} + x \cdot (A\_I\' + u \cdot A\_I\'\') + x^2 \cdot (A\_O\' + u \cdot A\_O\'\') \\\\
      &&  &- \langle \mathbf{1}, \mathbf{H}\' \rangle - u \cdot \langle \mathbf{1}, {\mathbf{H}\'\'}^{+} \rangle +
          x \cdot \langle \mathbf{y}^{-n^{+}} \circ (\mathbf{w}\_R \Vert \mathbf{0}),  \hat{\mathbf{G}}^{+} \rangle + \langle x \cdot (\mathbf{w}\_L \Vert \mathbf{0}) + (\mathbf{w}\_O \Vert \mathbf{0}),  \hat{\mathbf{H}}^{+} \rangle +
          x^3 \cdot (S\' + u \cdot S\'\') \\\\
      &=& &P - u \cdot \langle \mathbf{1}, \[H\_n,\dots,H\_{n^{+}-1}\] \rangle
\end{aligned}
\\]

The inner product \\(t(x)\\) keeps its value. The padding of the right
vector is not zero, but it meets the zeros of the left vector:

\\[
\begin{aligned}
t(x)^{+} &= {\langle {\mathbf{l}}(x)^{+}, {\mathbf{r}}(x)^{+} \rangle} \\\\
         &= {\langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle} + {\langle \mathbf{0}, \[-y^n,\dots,-y^{n^{+}-1}\] \rangle} \\\\
         &= {\langle {\mathbf{l}}(x), {\mathbf{r}}(x) \rangle} + 0 \\\\
         &= t(x)
\end{aligned}
\\]

It follows that none of the coefficients \\(t\_1, \dots, t\_6\\) changes.

In short: the prover appends zeros to \\(\mathbf{l}(x)\\) and the values
\\(-y^{i}\\) to \\(\mathbf{r}(x)\\), both sides use \\(n^{+}\\) generators
and scale the added ones by \\(u\\), and everything else is computed for
\\(n\\) gates.

Aggregated Constraint System Proof
==================================

This crate does not implement aggregation for constraint system proofs.
The section only records what it could mean.

Range proofs aggregate naturally, because the statements of the parties
are independent of each other. For constraint systems there are two
different things one may want:

1. every party proves that **its own constraint system** is satisfied,
   and the systems may differ;
2. the parties prove together that **one constraint system** is
   satisfied, without showing their secrets to one another.

The first is close to the aggregation of range proofs and has the same
single benefit: the combined proof is smaller than the separate proofs.

The second needs a different protocol. It is the more interesting one,
because it lets parties compute on their joint inputs, for example mix
them, while each keeps its inputs to itself.
