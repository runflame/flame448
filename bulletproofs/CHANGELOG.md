# Changelog

Entries are listed in reverse chronological order.

## 0.1.0

The first version of the port. Its source is the fork of `bulletproofs`
2.0.0 that the Flame project uses over `ristretto255`; this crate is that
library written again for `decaf448`, the prime-order group that RFC 9496
builds from edwards448. The version numbers of the original are not
continued.

### Kept

* The modules and the public API, name for name, with the group types
  renamed: `RangeProof`, `range_proof_mpc`, `PedersenGens`,
  `BulletproofGens`, `BulletproofGensShare`, `LinearProof`, `ProofError`
  and, behind `yoloproofs`, the `r1cs` module.
* The protocols, the Merlin transcript labels and the order of the
  messages.
* The error types, their variants and their messages.
* The features `std` (on by default) and `yoloproofs`.

### Changed with the group

* `curve25519-dalek` is replaced by `decaf448`: `RistrettoPoint` and
  `CompressedRistretto` become `DecafPoint` and `CompressedDecaf`.
* A group element and a scalar take 56 bytes on the wire, where they took
  32. The proofs grow in proportion:
  * inner product proof, `56 * (2 lg n + 2)` bytes;
  * linear proof, `56 * (2 lg n + 3)` bytes;
  * range proof, `56 * (2 lg(n m) + 9)` bytes: 1064 bytes for one 32-bit
    value, 1176 bytes for one 64-bit value;
  * constraint system proof, `1 + 56 * (2 lg n + 13)` bytes, and three
    elements more if the randomization phase has multipliers.
* A challenge scalar is 112 bytes of transcript output reduced modulo the
  group order, where it was 64.
* A generator is made from 112 bytes of SHAKE256 output, where it was made
  from 64. `PedersenGens::B_blinding` is derived with SHAKE256 as well;
  the original uses SHA3-512 for it.
* All the proofs and generators that the tests hold as hexadecimal strings
  are generated again, from fixed seeds. Each one names the ignored test
  that prints it.
* The security level is stated in the README: about 224 bits for the
  group, about 128 bits for every proof, because Merlin is built on
  STROBE-128.

### Changed in behaviour

* **A checkpoint of a constraint system is good for that constraint
  system and for the phase it was taken in.** A `Prover` and a `Verifier`
  have an identity, which their checkpoints carry, and `Checkpoint`
  records the phase it was taken in. `rollback` panics in two cases in
  which the original carries the rollback out:
  * in either phase, when the checkpoint was taken from another
    constraint system. Its transcript holds the commitments of another
    proof, or of none;
  * in the constraint system that a callback of
    `specify_randomized_constraints` receives, when the checkpoint was
    taken before the randomization phase. Its transcript has not absorbed
    the commitments `A_I1`, `A_O1` and `S1`.

  In both cases the challenges stop depending on the commitments of the
  proof at hand, and a verifier whose circuit makes the call accepts
  proofs of false statements. Rollbacks inside one phase of one
  constraint system are unchanged, and so are the signatures of
  `CheckpointableConstraintSystem`. The check covers `rollback` only:
  circuit code can still overwrite the transcript by hand through
  `ConstraintSystem::transcript`, with an earlier copy or with the
  transcript of another constraint system. The documentation of that
  method warns against it; this is the one way left to do what `rollback`
  refuses.
* Proving and verification return `R1CSError::GadgetError` if the
  randomization phase ends with fewer multipliers than the first phase
  had. The original computes the difference without a check. With the
  refusals of `rollback` no call of the public API leads there.
* **The range proof verifier keys its random factor with the
  transcript.** `verify_multiple_with_rng`, and with it
  `verify_single_with_rng`, `verify_single`, `verify_multiple` and the
  dealer's `receive_shares` and `receive_shares_with_rng`, draws the
  factor that joins its two equations from a generator that is keyed
  with the transcript, after the proof has been absorbed, and reseeded
  from `rng`. The original draws the factor from `rng` as it comes, and a
  verifier whose `rng` the prover can predict then accepts proofs in
  which each of the two equations is false and only their sum holds,
  which every other verifier refuses. The constraint system verifier has
  drawn its factor in this way all along.
  Proofs, transcripts and signatures are unchanged; the number of bytes
  read from `rng` is not.
* **`LinearProof::create` uses the constant-time multiscalar
  multiplication for the points `L` and `R`**, whose scalars are the
  secret vector and the blinding factors of the round. The original uses
  the variable-time one. The proofs are the same.
* The features `nightly` and `docs` are removed. They passed on nightly
  features of `curve25519-dalek` and `subtle`.
* Not visible from outside the crate:
  * `util::add_vec` panics when its arguments differ in length; the
    original has an empty branch there and goes on;
  * the iterator over the generators of several parties yields nothing
    when asked for zero generators per party; the original yields one
    generator for every party but the first, and its `size_hint`
    underflows;
  * `util::scalar_exp_vartime` leaves out a last squaring whose result
    is not used;
  * `Prover::prove_with_rng` is new: the proving code with the source of
    randomness as an argument, so that the tests can make proofs that do
    not change. `prove` and `prove_and_return_transcript` call it with
    `thread_rng()`, as before;
  * the crate compiles without `std` and with `yoloproofs`.

### Documentation

* The README, the rustdoc and the documents in `docs/` are written anew
  for `decaf448`.
* The README is the front page of the rustdoc as well, where a link to a
  file of the crate leads nowhere. It names `CHANGELOG.md`,
  `CONTRIBUTING.md`, `LICENSE.txt` and the files in `docs/` without
  linking to them; every link of the original README is an absolute URL.
  The link to the `decaf448` crate is `../decaf448`, its directory in the
  repository. `src/lib.rs` puts a second definition of that link before
  the README, so that the rustdoc page leads to `../decaf448/index.html`,
  the front page of that crate's documentation in the same output
  directory.
* Mistakes in the formulas and the text of the original documents are
  corrected. Among them: the fold of **b** in the inner product protocol;
  `delta` of the aggregated range proof, which the code computes with
  `<1, 2^n>`; the description of how a dealer checks single proof shares;
  the factor `y^-n` on `w_R` in the two-phase constraint system proof and
  several signs of exponents there; the size of a constraint system
  proof.
* The two figures of the original are drawn again as SVG files in
  `docs/assets/`: `bulletproofs-diagram.svg`, an overview of the range
  proof (a PNG file in the original), and `aggregated-range-proof.svg`,
  the messages between a party and the dealer (a Sketch file in the
  original, embedded in `docs/aggregation-api.md` as an image). That
  document now shows the diagram as text, and has a two-party example
  and a table of message sizes in addition.
* The README warns about the experimental state of the constraint system
  API in the words of this port, and lists the differences from the
  original.
* Two things that the original leaves unsaid are documented. The `rng`
  of the range proof verifier must be a generator that the prover cannot
  predict. And the dealer's `MPCError::MalformedProofShares` comes with
  an empty list of parties when a sum of the parties' commitments is the
  identity element: the proof is refused although every share is right.
* The table of comparative timings of the original README is not carried
  over: its figures are for `ristretto255` and other curves. The README
  says what was measured with this crate and how to measure again.
* `CONTRIBUTING.md` is written for the port. The branches, the labels
  and the pinned nightly compiler that the original describes belong to
  the repository of the original; the new text says what a change to
  this crate has to keep and which commands check it.
* The CI workflows of the original (`check-develop.yml` and
  `check-main.yml`: formatting, tests, a build of the benchmarks) have
  their counterpart outside the crate, in `ci/flame448.yml` of the
  `flame448` workspace, which covers all five crates. The crate has no
  repository of its own, and GitHub runs only the workflows at the root
  of a repository: the file takes effect once it is copied there, and
  has not run yet.
* `rust-toolchain.disabled` of the original, an unused pin of a nightly
  compiler, has no counterpart: the repository pins a stable toolchain.

### Tooling

* Rust edition 2021. The benchmarks use criterion 0.5.
