# Bulletproofs

[Bulletproofs][bp_website] over `decaf448`, the prime-order group that
[RFC 9496] builds from the curve edwards448.

The crate is a port of the pure-Rust [Bulletproofs implementation over
Ristretto][bp_ristretto] to the group of the [`decaf448`][decaf448] crate.
The protocols, the transcript labels, the order of the messages and the
API are those of the original. What changes is the group, and with it the
sizes:

| | over `ristretto255` | this crate |
|---|---|---|
| group element on the wire | 32 bytes | 56 bytes |
| scalar on the wire | 32 bytes | 56 bytes |
| transcript output behind a challenge scalar | 64 bytes | 112 bytes |
| hash output behind a generator | 64 bytes, SHA3-512 or SHAKE256 | 112 bytes, SHAKE256 |
| inner product proof for vectors of length `n` | `32 * (2 lg n + 2)` bytes | `56 * (2 lg n + 2)` bytes |
| linear proof for vectors of length `n` | `32 * (2 lg n + 3)` bytes | `56 * (2 lg n + 3)` bytes |
| range proof for `m` values of `n` bits | `32 * (2 lg(n m) + 9)` bytes | `56 * (2 lg(n m) + 9)` bytes |
| constraint system proof with `n` multipliers | `1 + 32 * (2 lg n + 13)` bytes | `1 + 56 * (2 lg n + 13)` bytes |

In the last row `n` is rounded up to a power of two, and a proof with
multipliers in its randomization phase carries three more elements.

A program that uses the Ristretto crate moves to this one by changing the
path of the dependency and the names of the group types:
`curve25519_dalek::ristretto::RistrettoPoint` becomes
`decaf448::decaf::DecafPoint`, `CompressedRistretto` becomes
`CompressedDecaf`, and `Scalar` keeps its name.

This crate provides:

* `RangeProof`, a proof that a committed value lies in the range
  `[0, 2^n)` for `n` = 8, 16, 32 or 64, and the aggregated proof of the
  same for several values at once;

* `range_proof_mpc`, the multiparty protocol in which each value of an
  aggregated range proof belongs to a different party and stays secret
  from the others; the states of the protocol are types, so the compiler
  rejects a protocol run in the wrong order;

* `PedersenGens` and `BulletproofGens`, the generators that the proofs are
  made with;

* `LinearProof`, a proof that a committed secret vector has a given inner
  product with a public vector;

* the inner product argument that the other proofs are built on, which is
  internal to the crate;

* with the `yoloproofs` feature, the `r1cs` module: an API for stating
  arbitrary relations as rank-1 constraint systems and for proving and
  verifying them with `Prover`, `Verifier` and `R1CSProof`. A constraint
  system may use challenges, and may be rolled back to a checkpoint. This
  API is **experimental and not fit for deployment as it stands**: read
  [Features](#features) before turning it on.

The proofs are written against [Merlin transcripts][merlin]. A proof is
bound to whatever its transcript has absorbed before, so the proofs compose
with each other and with the protocols around them without changes to
their code.

## Security level

`decaf448` offers about 224 bits of security against attacks on the
discrete logarithm. Merlin is built on STROBE-128, so the Fiat-Shamir
transform, and with it every proof of this crate, is limited to roughly the
128-bit level.

## Example

The following example shows how to create and verify a 32-bit range proof.

```rust
use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::thread_rng;

// The generators of the commitment to the value.  They do not depend on
// the generators of the proof.
let pc_gens = PedersenGens::default();

// The generators of the proof: enough for one value of up to 64 bits.
let bp_gens = BulletproofGens::new(64, 1);

// The secret value, to be shown to lie in the range [0, 2^32).
let secret_value = 1037578891u64;

// The blinding factor of the commitment to the value.
let blinding = Scalar::random(&mut thread_rng());

// A proof continues a transcript.  This one holds nothing but a domain
// separator for the example.
let mut prover_transcript = Transcript::new(b"doctest example");

// The prover makes the proof and the commitment that goes with it.
let (proof, committed_value) = RangeProof::prove_single(
    &bp_gens,
    &pc_gens,
    &mut prover_transcript,
    secret_value,
    &blinding,
    32,
)
.expect("A real program could handle errors");

// Four group elements, three scalars, five rounds of the inner product
// argument with two group elements each, and two more scalars: nineteen
// times 56 bytes.
assert_eq!(proof.to_bytes().len(), 1064);

// The verifier starts from a transcript in the same state.
let mut verifier_transcript = Transcript::new(b"doctest example");
assert!(proof
    .verify_single(&bp_gens, &pc_gens, &mut verifier_transcript, &committed_value, 32)
    .is_ok());
```

The next example creates and verifies a linear proof for vectors of
length 4.

```rust
# #![allow(non_snake_case)]
use bulletproofs::{BulletproofGens, LinearProof, PedersenGens};
use decaf448::decaf::DecafPoint;
use decaf448::scalar::Scalar;
use decaf448::traits::MultiscalarMul;
use merlin::Transcript;
use rand::thread_rng;

// One generator for each entry of the secret vector, one for the inner
// product and one for the blinding factor.
let n = 4;
let bp_gens = BulletproofGens::new(n, 1);
let G: Vec<DecafPoint> = bp_gens.share(0).G(n).cloned().collect();
let pc_gens = PedersenGens::default();
let (F, B) = (pc_gens.B, pc_gens.B_blinding);

// A secret vector a, a public vector b and their inner product c.
let a: Vec<Scalar> = [3u64, 1, 4, 1].into_iter().map(Scalar::from).collect();
let b: Vec<Scalar> = [2u64, 7, 1, 8].into_iter().map(Scalar::from).collect();
let c = Scalar::from(3u64 * 2 + 1 * 7 + 4 * 1 + 1 * 8);

// The commitment C = <a, G> + r * B + c * F hides a and c.
let r = Scalar::random(&mut thread_rng());
let C = DecafPoint::multiscalar_mul(
    a.iter().chain([r, c].iter()),
    G.iter().chain([B, F].iter()),
)
.compress();

// The proof can be chained to an existing transcript.
// Here we create a transcript with a doctest domain separator.
let mut prover_transcript = Transcript::new(b"doctest example");

let proof = LinearProof::create(
    &mut prover_transcript,
    &mut thread_rng(),
    &C,
    r,
    a,
    b.clone(),
    G.clone(),
    &F,
    &B,
)
.expect("A real program could handle errors");

// Two rounds, each with two group elements, then one more element and
// two scalars: seven times 56 bytes.
let bytes = proof.to_bytes();
assert_eq!(bytes.len(), 392);

// Verification requires a transcript with identical initial state:
let proof = LinearProof::from_bytes(&bytes).expect("A real program could handle errors");
let mut verifier_transcript = Transcript::new(b"doctest example");
assert!(proof
    .verify(&mut verifier_transcript, &C, &G, &F, &B, b)
    .is_ok());
```

The last example needs the `yoloproofs` feature. It proves that the product
of two committed values is a third committed value.

```rust
# #[cfg(feature = "yoloproofs")]
# fn main() {
use bulletproofs::r1cs::{ConstraintSystem, Prover, Variable, Verifier};
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::thread_rng;

// The statement, written once for the prover and the verifier: a gate
// multiplies a and b, and its output is constrained to equal c.
fn product_gadget<CS: ConstraintSystem>(cs: &mut CS, a: Variable, b: Variable, c: Variable) {
    let (_, _, product) = cs.multiply(a.into(), b.into());
    cs.constrain(product - c);
}

let pc_gens = PedersenGens::default();

// One multiplication gate takes one generator of each kind.
let bp_gens = BulletproofGens::new(1, 1);

// The prover commits to its values, states the relation and proves it.
let (proof, commitments) = {
    let mut rng = thread_rng();
    let mut prover = Prover::new(&pc_gens, Transcript::new(b"doctest example"));

    let (a_commitment, a) = prover.commit(Scalar::from(6u64), Scalar::random(&mut rng));
    let (b_commitment, b) = prover.commit(Scalar::from(7u64), Scalar::random(&mut rng));
    let (c_commitment, c) = prover.commit(Scalar::from(42u64), Scalar::random(&mut rng));
    product_gadget(&mut prover, a, b, c);

    let proof = prover
        .prove(&bp_gens)
        .expect("A real program could handle errors");
    (proof, [a_commitment, b_commitment, c_commitment])
};

// A version byte and thirteen elements of 56 bytes.  With a single gate
// the inner product argument has no rounds.
assert_eq!(proof.to_bytes().len(), 729);

// The verifier has the commitments and states the same relation.
let mut verifier = Verifier::new(Transcript::new(b"doctest example"));
let [a, b, c] = commitments.map(|commitment| verifier.commit(commitment));
product_gadget(&mut verifier, a, b, c);
assert!(verifier.verify(&proof, &pc_gens, &bp_gens).is_ok());
# }
# #[cfg(not(feature = "yoloproofs"))]
# fn main() {}
```

The documentation of the `r1cs` module builds a larger statement, a proof
that one list of commitments is a shuffle of another.

## Features

The `std` feature is on by default. It adds `std::error::Error` for the
error types and brings in the `rand` crate. Without it the crate is
`no_std` and needs `alloc`.

The `yoloproofs` feature adds the `r1cs` module with the rank-1 constraint
system proofs. The module needs `std` as well.

**The constraint system API is experimental.** The original provides it
for experiments only, calls it unstable and unsuitable for deployment, and
leaves it out of its published releases; the name of the feature is meant
as a warning. The port moves the code to another group and changes nothing
about its status:

* the API is not covered by any promise of stability and may change
  without notice;
* as of version 0.1.0 neither the constraint system code nor the rest of
  this port has had an independent security review;
* a proof is bound to its statement only through the gadget code that the
  prover and the verifier both run: the constraints themselves are not
  hashed into the transcript;
* a proof without second-phase commitments has two encodings, so the
  bytes of a proof do not identify it;
* a mistake in gadget code, such as a variable that the constraint system
  never allocated, a rollback across the phase boundary or a rollback to
  a checkpoint of another constraint system, makes proving and
  verification panic.

Whoever turns the feature on takes these on. The `spacesuit` crate of this
workspace does; that is a decision of the Flame project and no statement
about the maturity of the API.

## Differences from the Ristretto original

The port follows the fork of `bulletproofs` 2.0.0 that the Flame project
uses over `ristretto255`. Beyond the group and the sizes of the table at
the top, it differs from it in the following. The file `CHANGELOG.md` in
the sources of the crate has the full list, with the changes that cannot
be seen from outside.

* **Hashing to the group.** Every generator comes from 112 bytes of
  SHAKE256 output. That includes `PedersenGens::B_blinding`, which the
  original derives with SHA3-512.

* **Features.** `nightly` and `docs` are gone. They only passed on nightly
  features of `curve25519-dalek` and `subtle`, which have no counterpart
  here.

* **A checkpoint is good for one constraint system and for one phase.**
  In the original, `rollback` takes any checkpoint, and two kinds of
  checkpoint bring a transcript that the challenges of the proof must not
  be read from. A callback of `specify_randomized_constraints` may roll
  back to a checkpoint that was taken before the randomization phase: its
  transcript has not absorbed the commitments `A_I1`, `A_O1` and `S1` to
  the variables of the first phase. And any constraint system may roll
  back to a checkpoint of another one, of an earlier verification for
  instance: its transcript holds the commitments of another proof, which
  a prover may have chosen as it liked. Either way no challenge depends
  on the commitments of the proof at hand any more, and a verifier whose
  circuit makes such a call accepts proofs of false statements. Here both
  calls panic, in the prover and in the verifier, as other mistakes of
  circuit code do: a `Prover` and a `Verifier` have an identity, which
  their checkpoints carry, and a checkpoint records its phase. Rollbacks
  inside one phase of one constraint system work as in the original and
  give the same proofs. The signatures of
  `CheckpointableConstraintSystem` are unchanged. The number of
  multipliers of the randomization phase is computed with a checked
  subtraction, and proving and verification return
  `R1CSError::GadgetError` where the original overflows, if a callback
  leaves fewer gates than the first phase had; with the two refusals no
  call leads there any more. One door stays open, as in the original:
  `ConstraintSystem::transcript` hands out the transcript for writing,
  and circuit code that overwrites it by hand, with an earlier copy or
  with the transcript of another constraint system, does what `rollback`
  now refuses. Nothing checks for that.

* **The range proof verifier keys its random factor with the
  transcript.** The verifier checks its two equations as one sum, with a
  random factor on one of them. The original draws the factor from the
  generator that the caller passes to `verify_single_with_rng` and
  `verify_multiple_with_rng`, and through them to the dealer's
  `receive_shares_with_rng`. A prover that can predict that generator can
  make a proof in which each equation is false and only the sum holds:
  the verifier with that generator accepts it, and every other verifier
  refuses it. Here the factor comes from a generator that is keyed with
  the transcript, once the transcript has absorbed the proof, and that is
  reseeded from the generator of the caller. This is how the constraint
  system verifier of the original draws its own factor. The proofs, the
  transcripts and the signatures are unchanged. The caller still has to
  pass a generator that the prover cannot predict, and the documentation
  of these functions now says so.

* **`LinearProof::create` is constant-time in its secrets.** The original
  computes the points `L` and `R` of every round with a variable-time
  multiscalar multiplication, although their scalars are the secret
  vector and the blinding factors of the round. Here the multiplication
  is the constant-time one. The points are the same, and so are the bytes
  of the proof.

* **Test vectors.** Every proof and generator that the tests hold as a
  hexadecimal string was generated again for `decaf448`, from fixed seeds.

* **Documents and figures.** The documents in the `docs/` directory of the
  crate are written anew, and the mistakes found in the formulas of the
  original are corrected. The two figures of the original are drawn again
  as SVG files: an overview of the range proof,
  `docs/assets/bulletproofs-diagram.svg`, and the messages of the
  aggregation protocol, `docs/assets/aggregated-range-proof.svg`. The
  original embeds the second one in the documentation of
  `range_proof_mpc`; here that page shows the same diagram as text.

* **No table of comparative timings.** See [Performance](#performance).

## Performance

The README of the original has a table that compares it, over
`ristretto255`, with implementations over other curves. Nothing in that
table applies to this crate, and no comparison with another implementation
has been made for it. The field under `decaf448` has
448 bits where the field under `ristretto255` has 255, so a group operation
costs more here.

What has been measured is this crate by itself, on one machine, with the
benchmark that the table of the original is about: a range proof for one
64-bit value.

```text
cargo bench -p bulletproofs --all-features --bench range_proof -- "Aggregated 64-bit rangeproof (creation|verification)/1$"
```

On an Apple M3 with Rust 1.90.0, creating the proof took about 20 ms and
verifying it about 2.5 ms. The processor is an aarch64 one, on which
`decaf448` runs its portable `serial` backend. The machine was busy with
other work during the measurement: the figures are criterion's estimates
from the least disturbed of several runs, rounded, and are an indication
and no more. The other benchmarks in `benches/` have not been recorded.

## Documentation

The public documentation describes the API. The crate also carries notes on
how and why the proofs work, with all the formulas, as documentation of its
private items:

```text
make doc            # the public API
make doc-internal   # the same with the private items and the notes
```

Both commands add KaTeX to the pages, which typesets the formulas. The
sources of the notes are in the `docs/` directory of the crate:

* how Bulletproofs work, and the notation: `notes-intro.md`;
* why the range proof is sound and what it hides: `notes-rp.md`;
* what the range proof protocol does: `range-proof-protocol.md`;
* how the parties of an aggregated range proof talk to the dealer:
  `aggregation-api.md`;
* why the inner product proof is sound: `notes-ipp.md`;
* what the inner product protocol does: `inner-product-protocol.md`;
* what a constraint system is and why its proof is sound: `notes-r1cs.md`;
* what the constraint system protocol does: `cs-proof.md`;
* how to write a gadget, with a proof of shuffle as the example:
  `r1cs-docs-example.md`.

The last two belong to the `r1cs` module and are built only with the
`yoloproofs` feature, which the two `make` commands turn on.

Two figures go with the documents, in `docs/assets/`:
`bulletproofs-diagram.svg` shows on one page how a range statement becomes
the equation that the verifier checks, and `aggregated-range-proof.svg`
shows the messages that a party and the dealer of an aggregated proof
exchange.

## Tests and benchmarks

Run from the `flame448` workspace:

```text
cargo test -p bulletproofs --all-features
cargo bench -p bulletproofs --all-features
```

The benchmarks use [criterion]. The tests and the benchmarks need the `std`
feature. The tests of the constraint system proofs and the `r1cs` benchmark
are built only with `yoloproofs`, which `--all-features` turns on. A single
benchmark is run with, for example,

```text
cargo bench -p bulletproofs --all-features --bench r1cs
```

Proofs that are fixed in the tests as hexadecimal strings are produced by
ignored tests of the same modules. The comment above each string names the
test that prints it.

A change to the crate is expected to pass the following, again from the
`flame448` workspace:

```text
cargo fmt -p bulletproofs -- --check
cargo clippy -p bulletproofs --all-targets --all-features -- -D warnings
cargo test -p bulletproofs --all-features
cargo doc -p bulletproofs --all-features --no-deps
cargo bench -p bulletproofs --all-features --no-run
```

The file `CONTRIBUTING.md` in the sources of the crate says what else a
change has to keep.

## About

The original implementation is the work of Henry de Valence, Cathie Yun and
Oleg Andreev. This crate is its port to `decaf448` for the Flame project.

The crate is distributed under the MIT license of the original, whose
copyright notice and terms are in the file `LICENSE.txt` in the sources of
the crate.

[bp_website]: https://crypto.stanford.edu/bulletproofs/
[bp_ristretto]: https://github.com/dalek-cryptography/bulletproofs
[RFC 9496]: https://www.rfc-editor.org/rfc/rfc9496
[merlin]: https://merlin.cool
[criterion]: https://github.com/bheisler/criterion.rs

<!-- The directory of the crate in the repository.  On the rustdoc page
     `src/lib.rs` defines this label first, as `../decaf448/index.html`. -->
[decaf448]: ../decaf448
