# Spacesuit: cloaked transactions over decaf448

A pure-Rust implementation of [Cloak][spec], a protocol for confidential
assets built on the [Bulletproofs][bp_website] zero-knowledge proof system.
A _cloaked transaction_ exchanges values of different asset types, which the
protocol calls flavors, without showing the quantities or the flavors. The
proof convinces a verifier that the values of each flavor are neither
created nor destroyed, and that no output quantity is negative.

The crate is a port of the Spacesuit crate over Ristretto to the group
`decaf448`, the prime-order group that [RFC 9496] builds from the curve
edwards448. It uses the constraint system proofs of the
[`bulletproofs`][bp_crate] crate of this workspace. The gadgets, their
order, the transcript labels and the API are those of the original. What
changes is the group, and with it the sizes:

| | over `ristretto255` | this crate |
|---|---|---|
| commitment to a quantity or to a flavor | 32 bytes | 56 bytes |
| committed value: two commitments | 64 bytes | 112 bytes |
| scalar | 32 bytes, below `2^253` | 56 bytes, below `2^446` |
| transcript output behind a challenge | 64 bytes | 112 bytes |
| proof of a transaction with `n` multipliers | `1 + 32 * (2 lg n + 16)` bytes | `1 + 56 * (2 lg n + 16)` bytes |

In the last row `n` is rounded up to a power of two. A transaction with `K`
inputs and `K` outputs, `K > 1`, takes `81 * K - 12` multipliers: the proof
of a transaction with two or three inputs and outputs is 1793 bytes long,
and with four it is 1905 bytes long. A transaction with one input and one
output has no randomization phase, and its proof takes 1401 bytes.

Quantities are unchanged: an output quantity lies in the range `[0, 2^64)`,
and a `SignedInteger` in `[-(2^64 - 1), 2^64 - 1]`. A negative quantity
`-x` is the scalar `l - x`, where `l` is the order of the group.

## Security level

`decaf448` offers about 224 bits of security against attacks on the
discrete logarithm. The proofs are bound to [Merlin] transcripts, and Merlin
is built on STROBE-128, so the Fiat-Shamir transform, and with it every
proof of a cloaked transaction, is limited to roughly the 128-bit level.

## Example

The transaction below merges two values of one flavor and passes a value of
another flavor along.

```rust
use bulletproofs::r1cs::{Prover, Verifier};
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::thread_rng;
use spacesuit::{cloak, ProverCommittable, Value, VerifierCommittable};

// A flavor is a scalar.  An application derives it from the identity of
// the asset; the example takes two small numbers.
let (dollar, yuan) = (Scalar::from(1u64), Scalar::from(2u64));

let inputs = vec![
    Value { q: 6u64.into(), f: dollar },
    Value { q: 8u64.into(), f: yuan },
    Value { q: 4u64.into(), f: dollar },
];
let outputs = vec![
    Value { q: 8u64.into(), f: yuan },
    Value { q: 10u64.into(), f: dollar },
];

// Three inputs and two outputs take 161 multipliers, which the proof
// rounds up to 256.
let pc_gens = PedersenGens::default();
let bp_gens = BulletproofGens::new(256, 1);

// The prover commits to the values, states the transaction over the
// committed variables and makes the proof.
let (proof, in_commitments, out_commitments) = {
    let mut prover = Prover::new(&pc_gens, Transcript::new(b"doctest example"));
    let mut rng = thread_rng();

    let (in_commitments, in_vars) = inputs.commit(&mut prover, &mut rng);
    let (out_commitments, out_vars) = outputs.commit(&mut prover, &mut rng);

    cloak(&mut prover, in_vars, out_vars).expect("A real program could handle errors");
    let proof = prover.prove(&bp_gens).expect("A real program could handle errors");

    (proof, in_commitments, out_commitments)
};

// The verifier sees the commitments and the proof, nothing else.
assert_eq!(in_commitments[0].q.as_bytes().len(), 56);
assert_eq!(proof.to_bytes().len(), 1793);

// The verifier states the same transaction over the commitments, starting
// from a transcript in the same state.
let mut verifier = Verifier::new(Transcript::new(b"doctest example"));

let in_vars = in_commitments.commit(&mut verifier);
let out_vars = out_commitments.commit(&mut verifier);

cloak(&mut verifier, in_vars, out_vars).expect("A real program could handle errors");
assert!(verifier.verify(&proof, &pc_gens, &bp_gens).is_ok());
```

## What the crate provides

* `cloak`, the gadget of a whole transaction: it takes the allocated inputs
  and outputs and adds the constraints of the protocol to a constraint
  system;

* `range_proof`, the gadget that keeps a quantity in the range `[0, 2^n)`,
  and `BitRange`, a width `n` of at most 64 bits;

* `Value`, a quantity with its flavor; `CommittedValue`, the pair of
  commitments to the two; `AllocatedValue`, the pair of variables that stand
  for them in a constraint system;

* `SignedInteger`, an integer whose absolute value fits in 64 bits, with
  arithmetic that reports results out of that range instead of wrapping;

* `ProverCommittable` and `VerifierCommittable`, which commit values, or
  vectors of values, to a prover or to a verifier.

## Documentation

The protocol is specified in [`spec.md`][spec]. The API documentation is
built with `cargo doc -p spacesuit --no-deps`.

## Limitations

These are the behaviours of the original, kept as they are:

* `cloak` panics if the list of inputs or the list of outputs is empty.
  The caller has to rule that out.

* `cloak` returns the error "Overflow adding quantities" if the quantities
  of two neighbouring values, in the order in which the merge and the split
  arrange them, do not add up to a `SignedInteger`, even if the two are of
  different flavors and would never be added. A transaction is not affected
  if its quantities are all non-negative and add up to less than `2^64` on
  each side, all flavors taken together.

* That error is not the prover's alone. The merge adds up the quantities
  whenever all the inputs carry assignments, and the split whenever all the
  outputs do. A verifier that passes such assignments, as a caller with
  public values may, gets the error for a transaction that a verifier
  without assignments can accept, when the proof comes from a prover that
  does not compute these sums. Verifiers that have to agree with each other
  must pass assignments for the same values.

* The guarantees are about non-zero quantities. The prover of this crate
  cannot prove a transaction in which a flavor with a zero quantity is on
  one side only, but the verifier is not promised that: see the note on
  padding in the specification.

* The proofs are randomized: proving the same transaction twice gives two
  different proofs.

One behaviour is not that of the original. Reading a `SignedInteger` with
serde checks its range and fails for an `i128` outside it. The original
reads any `i128`, and the negation of `i128::MIN`, which only reading can
produce, overflows. What is written, and what is read for an integer in
the range, is the same as before.

## WARNING

This code is still research-quality. It is not (yet) suitable for deployment.

## Tests

Run the tests from the directory of the `flame448` workspace:

```text
cargo test -p spacesuit
```

## Benchmarks

This crate uses [criterion.rs][criterion] for benchmarks. They measure the
creation and the verification of proofs for 2, 8, 16, 32 and 64 inputs and
outputs:

```text
cargo bench -p spacesuit
```

## About

Spacesuit began as a research project sponsored by Interstellar,
developed by Henry de Valence, Cathie Yun, and Oleg Andreev. This crate
carries their design over to `decaf448`.

[spec]: spec.md
[bp_website]: https://crypto.stanford.edu/bulletproofs/
[bp_crate]: ../bulletproofs
[RFC 9496]: https://www.rfc-editor.org/rfc/rfc9496
[Merlin]: https://merlin.cool
[criterion]: https://github.com/bheisler/criterion.rs
