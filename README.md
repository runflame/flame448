# flame448

The cryptography of the Flame project over decaf448.

The crates in the repository root (`starsig`, `musig`, `spacesuit`, and the
`bulletproofs` fork that `flamevm` pulls in) compute in ristretto255, the
prime-order group that `curve25519-dalek` builds on Curve25519. This
workspace holds the same protocols over [decaf448], the prime-order group
that [RFC 9496] builds on Mike Hamburg's Ed448-Goldilocks curve: a group of
a 446-bit order where ristretto255 has a 253-bit one.

Every crate here was written anew for decaf448, with the Ristretto crate
beside it as the model: the same modules, the same public names, the same
protocols, transcript labels and order of messages. What changes is the
group, and with it every size on the wire.

It is a workspace of its own because the packages keep the names of the
originals, and Cargo does not allow two packages of one name in a workspace.
Run every `cargo` command from this directory, not from the repository root.
Nothing in the repository depends on these crates yet: `flamevm` still uses
the Ristretto stack, and [Porting flamevm](#porting-flamevm) lists what
moving it would take.

All five crates are at version 0.1.0. None of them has been audited.

## The crates

```text
decaf448 ──► bulletproofs ──► spacesuit
    │
    └──────► starsig ───────► musig
```

An arrow points from a crate to the crate that depends on it; `spacesuit`
and `musig` use `decaf448` directly as well. Bottom-up:

**[`decaf448`](decaf448/README.md)** is the group: `DecafPoint`,
`CompressedDecaf` and `Scalar`, with addition, constant-time and
variable-time scalar multiplication, sums of products (Straus, Pippenger,
precomputed), a table of the generator, and the map from bytes to group
elements. It takes the place of the Ristretto half of `curve25519-dalek` 4
and has its API, so the crates above it are written as they were. It is
`no_std`, has a portable backend and an AVX2 one, and comes with a
specification of its internal representation, a reference model in Python
and the scripts that generate every constant in its sources.

**[`bulletproofs`](bulletproofs/README.md)** is the zero-knowledge proof
system: range proofs for one value and for several at once, the multiparty
protocol that aggregates them, the inner product proof, the linear proof and
the generators they are made with. Behind the `yoloproofs` feature it has
the `r1cs` module, proofs for rank-1 constraint systems with a randomization
phase and checkpoints. It is a port of the fork of `bulletproofs` 2.0.0 that
`flamevm` uses. Its notes on why the proofs work are in
[`bulletproofs/docs/`](bulletproofs/docs/), and
[`bulletproofs/CHANGELOG.md`](bulletproofs/CHANGELOG.md) lists what differs
from the original.

**[`starsig`](starsig/README.md)** is Schnorr signatures: signing a message
or the state of a Merlin transcript, verifying one signature, and verifying
many as a batch that can be rolled back to a checkpoint. A signature is 112
bytes. The specification is [`starsig/docs/spec.md`](starsig/docs/spec.md).

**[`musig`](musig/README.md)** is multi-signatures on top of `starsig`: key
aggregation, the three-round signing protocol between the holders of the
keys, written as a sequence of types so that a round cannot be skipped, and
signatures by several keys on a message each. Its signatures are `starsig`
signatures, and it re-exports the types of that crate. The specification is
[`musig/docs/musig-spec.md`](musig/docs/musig-spec.md).

**[`spacesuit`](spacesuit/README.md)** is the Cloak protocol for
confidential assets: a proof that a transaction neither creates nor destroys
value of any asset type and that no output is negative, without showing the
quantities or the types. It is a set of gadgets for the constraint system
proofs of `bulletproofs`, which it uses with `yoloproofs`. The specification
is [`spacesuit/spec.md`](spacesuit/spec.md).

## How the stack differs from the Ristretto one

A program moves from one stack to the other by changing the paths of its
dependencies, renaming the group types and widening its byte arrays. Proofs,
signatures, keys and commitments of the two stacks have nothing in common
and cannot be converted.

### Names

| Ristretto stack | flame448 |
|-----------------|----------|
| crate `curve25519_dalek` | crate `decaf448` |
| module `curve25519_dalek::ristretto` | module `decaf448::decaf` |
| `RistrettoPoint` | `DecafPoint` |
| `CompressedRistretto` | `CompressedDecaf` |
| `RistrettoBasepointTable` | `DecafBasepointTable` |
| `VartimeRistrettoPrecomputation` | `VartimeDecafPrecomputation` |
| `RISTRETTO_BASEPOINT_POINT`, `RISTRETTO_BASEPOINT_COMPRESSED`, `RISTRETTO_BASEPOINT_TABLE` | `DECAF_BASEPOINT_POINT`, `DECAF_BASEPOINT_COMPRESSED`, `DECAF_BASEPOINT_TABLE` |
| `Scalar`, the modules `scalar`, `constants`, `traits` and the traits in it | the same names |
| packages `bulletproofs`, `starsig`, `musig`, `spacesuit` and every public path in them | the same names |

`decaf448` has the group and nothing else of `curve25519-dalek`: no Edwards
or Montgomery points, and no `Scalar::from_bits`. Its README lists the
[differences](decaf448/README.md#differences-from-curve25519-dalek).

### Sizes

| | Ristretto stack | flame448 |
|---|---|---|
| group element on the wire | 32 bytes | 56 bytes |
| scalar on the wire | 32 bytes, below 2^253 | 56 bytes, below 2^446 |
| uniform bytes behind a scalar or a group element | 64 | 112 |
| verification key | 32 bytes | 56 bytes |
| Schnorr signature, `R` then `s` | 64 bytes | 112 bytes |
| Pedersen commitment | 32 bytes | 56 bytes |
| committed value of `spacesuit`: quantity and flavor | 64 bytes | 112 bytes |
| inner product proof, vectors of length `n` | `32 * (2 lg n + 2)` | `56 * (2 lg n + 2)` |
| linear proof, vectors of length `n` | `32 * (2 lg n + 3)` | `56 * (2 lg n + 3)` |
| range proof, `m` values of `n` bits | `32 * (2 lg(n m) + 9)`: 672 bytes for one 64-bit value | `56 * (2 lg(n m) + 9)`: 1176 bytes for one 64-bit value |
| constraint system proof, `n` multipliers | `1 + 32 * (2 lg n + 13)`, three elements more with a randomization phase | `1 + 56 * (2 lg n + 13)`, three elements more with a randomization phase |
| cloaked transaction, 2 inputs and 2 outputs | 1025 bytes | 1793 bytes |

Sizes that do not come from the group are as they were: the bit widths of
range proofs (8, 16, 32, 64), quantities in `u64`, the `SignedInteger` of
`spacesuit`, and the 32-byte hash that a `musig` party sends as its nonce
precommitment.

### Transcripts

| | Ristretto stack | flame448 |
|---|---|---|
| Fiat-Shamir transform | Merlin 3 transcripts | the same, from the same fork of `merlin` that the repository root pins |
| labels, domain separators, order of messages | | unchanged, protocol by protocol |
| a group element in a transcript | its 32-byte encoding | its 56-byte encoding |
| a scalar in a transcript | 32 bytes, canonical | 56 bytes, canonical |
| a challenge scalar | 64 bytes of transcript output, reduced modulo the group order | 112 bytes, reduced with `Scalar::from_bytes_mod_order_wide` |

### Hashing to the group

| | Ristretto stack | flame448 |
|---|---|---|
| map from uniform bytes | `RistrettoPoint::from_uniform_bytes(&[u8; 64])` | `DecafPoint::from_uniform_bytes(&[u8; 112])`, the element derivation of RFC 9496, section 5.3.4 |
| `hash_from_bytes`, `from_hash`, for points and for scalars | generic over a hash function with 64 bytes of output | generic over an extendable-output function, of which 112 bytes are read |
| `PedersenGens::B_blinding` | SHA3-512 of the encoding of the generator | SHAKE256 of the encoding of the generator, 112 bytes |
| generators of `BulletproofGens` | SHAKE256 of `"GeneratorsChain"` and a label, 64 bytes for each generator | the same input, 112 bytes for each generator |

In code, `RistrettoPoint::hash_from_bytes::<Sha3_512>(msg)` becomes
`DecafPoint::hash_from_bytes::<Shake256>(msg)`.

### Behaviour

Where the original has a defect that a port should not carry over, the port
differs on purpose. Each crate documents its own cases; in short:

* `bulletproofs`: a checkpoint of a constraint system cannot be rolled back
  across the boundary of the randomization phase, nor used on another
  constraint system (in the original either lets a verifier accept false
  statements); `LinearProof::create` computes with its secrets in constant
  time; the verifier of range proofs derives the factor that joins its two
  equations from the transcript as well as from its generator, so a
  generator that the prover can predict no longer helps the prover.
  See [the README](bulletproofs/README.md#differences-from-the-ristretto-original).
* `starsig`: a `SingleVerifier` that is given several statements accepts
  only if all of them hold, where the original lets the last one decide.
  See [the README](starsig/README.md#notes-for-callers).
* `musig`: a signer refuses rounds of the wrong length and messages that
  contradict its own; `sign_multi` derives its nonce from everything it
  signs and from every key; a nonce commitment is printed as its encoding.
  See [the README](musig/README.md#differences-from-the-ristretto-crate).
* `spacesuit`: reading a `SignedInteger` with serde refuses an integer
  outside the range of the type. Its gadgets, their order, its labels and
  its public items are those of the original.

The manifests keep the dependencies of the originals at the same major
versions, with `decaf448` in place of `curve25519-dalek`, and the licenses
and authors of the originals: MIT for `bulletproofs` and `starsig`,
Apache-2.0 for `musig`, `spacesuit` and `decaf448`. One thing is missing
from all four: the feature `nightly`, and with it `docs` of `bulletproofs`.
They passed on features of `curve25519-dalek` and `subtle` that have no
counterpart here, so a dependent that names `nightly` has to drop it. The
other features are as they were: `std` and `yoloproofs` of `bulletproofs`.

## Security level

decaf448 gives about 224 bits of security against attacks on the discrete
logarithm. The protocols of this workspace take their challenges from Merlin
transcripts, and Merlin is built on STROBE-128, so the Fiat-Shamir transform
caps signatures and proofs at roughly the 128-bit level. Nothing in the code
tries to work around that. A stack that is to exceed the 128-bit level needs
a different transcript construction, which is a change of every protocol
here.

## Backends

`decaf448` has two implementations of its scalar multiplications, which
give the same results:

* `serial`: portable 64-bit code, on every target;
* `avx2`: four field elements to a 256-bit vector, on x86_64 only.

The crate chooses by itself. On x86_64 it asks the processor once, at run
time, so one binary serves machines with and without AVX2. A build that
enables AVX2 for everything does not ask and calls the vector code
unconditionally. Other architectures have the serial backend only. The
choice can be forced with compiler flags, never with Cargo features, so no
dependency can change it behind the back of the final binary:

```sh
# the vector backend, without the run-time check; the binary needs AVX2
RUSTFLAGS="-C target-feature=+avx2" cargo build --release

# the serial backend, on x86_64 too
RUSTFLAGS='--cfg decaf448_backend="serial"' cargo build --release
```

The upper crates know nothing of backends. In a build of the workspace they
all link the one `decaf448` that the flags select, so their test suites
exercise whichever backend that is. [The README of
`decaf448`](decaf448/README.md#backends) says what exactly the vector
backend runs, and [`decaf448/docs/avx2-notes.md`](decaf448/docs/avx2-notes.md)
how it works.

### Testing each backend

The tests cannot tell from the answers which backend produced them, so each
configuration is a separate run, and the suite asserts which backend it is
on: `decaf448/tests/backend_selection.rs` fails in a build for AVX2 that
runs serial code. On an x86_64 machine, with the target triple of the
machine in place of the one shown:

```sh
# 1. backend chosen at run time
cargo test --workspace --all-features --target x86_64-apple-darwin

# 2. AVX2 enabled at compile time: the vector backend
CARGO_TARGET_DIR=target/x86-avx2 RUSTFLAGS="-C target-feature=+avx2" \
    cargo test --workspace --all-features --target x86_64-apple-darwin

# 3. the serial backend forced
CARGO_TARGET_DIR=target/x86-serial RUSTFLAGS='--cfg decaf448_backend="serial"' \
    cargo test --workspace --all-features --target x86_64-apple-darwin
```

The second is the one that tests the vector code: the unit tests of that
code are compiled only there, and every other test of the workspace then
goes through it. The separate target directories keep the configurations
from throwing away each other's build.

The first follows the processor, so on a machine that has no AVX2, or does
not report it, the run passes on the serial code. A run that is meant for
one backend names it in the environment, and `backend_selection.rs` then
fails on any other:

```sh
DECAF448_EXPECT_BACKEND=avx2 cargo test --workspace --all-features
```

The value is `avx2` or `serial`; without the variable that check asks for
nothing.

### On Apple Silicon

An Apple Silicon Mac can run all of the above. Install the target with
`rustup target add x86_64-apple-darwin` and Rosetta 2 with
`softwareupdate --install-rosetta`; the x86_64 test binaries then run
directly. Three things to know:

* Rosetta 2 executes AVX2 instructions, but it does not report AVX2 in the
  way the run-time check requires. Configuration 1 therefore runs the serial
  code there, exactly like a native build, and only configuration 2 reaches
  the vector code.
* The branch that picks the vector backend at run time is never taken under
  Rosetta. It needs a processor with AVX2. With `ROSETTA_ADVERTISE_AVX=1`
  in the environment Rosetta sets the AVX and AVX2 bits of CPUID, but not
  the bit by which an operating system says that it keeps the 256-bit
  registers (OSXSAVE), and without that bit both `cpufeatures` and the
  standard library answer no, as they should.
* Time measured under Rosetta says nothing about a real processor. Do not
  tune by it and do not quote it.

The branch can be taken in an experiment, with a `cpufeatures` that does
not ask for that bit. It is not a configuration of the workspace, and
[What has not been verified](#what-has-not-been-verified) says what it
showed. To repeat it:

1. copy the workspace, without `target`, to a scratch directory;
2. beside the copy, put the sources of `cpufeatures` 0.2.17 from the Cargo
   registry (`~/.cargo/registry/src/*/cpufeatures-0.2.17`) as
   `cpufeatures-patched`, and in its `src/x86.rs` make the macro
   `__xgetbv` answer `true` where it answers `false`, which is where CPUID
   has no OSXSAVE;
3. add `cpufeatures = { path = "../cpufeatures-patched" }` under
   `[patch.crates-io]` in the `Cargo.toml` of the copy;
4. run the tests of the copy, with the toolchain of the repository, which a
   directory outside it does not select by itself:

```sh
RUSTUP_TOOLCHAIN=1.90.0 ROSETTA_ADVERTISE_AVX=1 DECAF448_EXPECT_BACKEND=avx2 \
    cargo test --workspace --all-features --target x86_64-apple-darwin --no-fail-fast
```

## Constants, tables and test vectors

No long constant and no expected value in this workspace was typed by hand.

### decaf448

The scripts in [`decaf448/tools/`](decaf448/tools/README.md) need Python 3.9
or later and nothing but its standard library.

| Script | What it produces |
|--------|------------------|
| `decaf448_ref.py` | nothing: it is the reference model of the group, on the curve of the RFC and on the curve the crate computes on, with a self-test against RFC 9496 |
| `rfc9496_extract.py` | `rfc9496_vectors.py`, the constants and test vectors of the RFC, lifted from its text |
| `gen_field_constants.py` | the constants of the field arithmetic, the addition chain of the square root, the limb bounds |
| `gen_scalar_vectors.py` | the constants of the scalar arithmetic and `tests/vectors/scalar_*.txt` |
| `gen_curve_constants.py` | the generator, the group order and the tables of `tests/rfc9496.rs` |
| `gen_vectors.py` | `tests/vectors/field_*.txt` and `tests/vectors/decaf_*.txt` |
| `gen_tables.py` | `src/backend/serial/u64/basepoint_tables.rs`, the tables of the generator |
| `gen_avx2_tables.py` | `src/backend/vector/avx2/basepoint_tables.rs`, the table of the generator for the vector backend |
| `check_spec.py` | nothing: it runs the pseudo-code of `docs/decaf448-twisted.md` against the model |

The two `basepoint_tables.rs` files are the only generated Rust sources; do
not edit them. To regenerate anything, run its script without arguments. To
verify that what is on disk is what the scripts produce:

```sh
cd decaf448
for g in gen_field_constants gen_scalar_vectors gen_curve_constants \
         gen_vectors gen_tables gen_avx2_tables; do
    python3 tools/$g.py --check || echo "STALE: $g"
done
python3 tools/check_spec.py
```

A second model, `decaf448/tests/conformance_rfc9496_model.py`, shares no
code with the first. It transcribes section 5 of the RFC and writes
`tests/vectors/conformance_rfc9496_model.txt`; it has a `--check` mode too.

The scripts that compare with the text of the RFC look for it in
`$RFC9496_TXT`, then in `target/ref/rfc9496.txt` of this workspace, and say
so when they do not find it. The file is
<https://www.rfc-editor.org/rfc/rfc9496.txt>. It is not part of the sources,
and `cargo clean` removes the copy under `target/`.

### The upper crates

The proofs, signatures, keys and generators that the tests hold as
hexadecimal strings were produced by the crates themselves, from fixed
seeds. Each one is printed by an ignored test, and the comment above each
string names it:

```sh
cargo test -p bulletproofs --all-features -- --ignored --nocapture print_golden
cargo test -p bulletproofs --all-features --test range_proof -- --ignored --nocapture generate_test_vectors
cargo test -p starsig -- --ignored --nocapture print_frozen_signatures
cargo test -p musig -- --ignored --nocapture print_frozen_vectors
cargo test -p spacesuit --test spacesuit -- --ignored --nocapture print_frozen_proof
cargo test -p decaf448 --all-features --test avx2_parity_digest -- --ignored --nocapture print_the_digests
```

The last one prints the digests that pin the output of the scalar
multiplications to the same bytes on every backend. A frozen value changes
only when the bytes of a protocol change, which is a break of compatibility
and should be a decision, never a way to make a failing test pass.

## Tests, benchmarks and documentation

```sh
# everything, on the backend of this machine
cargo test --workspace --all-features

# one crate
cargo test -p musig

# the library builds without `std`
cargo build -p decaf448 --no-default-features
cargo build -p bulletproofs --no-default-features

# benchmarks (criterion); `--no-run` only compiles them
cargo bench -p decaf448
cargo bench -p bulletproofs --all-features
cargo bench -p spacesuit
cargo bench --workspace --all-features --no-run

# documentation
cargo doc --workspace --all-features --no-deps --open
```

The workspace compiles `decaf448` and `bulletproofs` with optimizations in
the dev profile as well, because proving is too slow without them. Debug
assertions and overflow checks stay on there, and the tests of the limb
bounds rely on them.

`cargo bench -p decaf448` prints the name of the backend before its
figures. The documentation of the vector backend exists for x86_64 targets
only (`cargo doc --target x86_64-…`). The notes of `bulletproofs` contain
formulas; `make doc` and `make doc-internal` in the directory of that crate
build its documentation with KaTeX in the page header, which typesets them.

A change is expected to pass all of the following:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
cargo bench --workspace --all-features --no-run
cargo build -p decaf448 --no-default-features
cargo build -p bulletproofs --no-default-features
```

and a change to `decaf448` the tests and clippy in the x86_64 configurations
of [Testing each backend](#testing-each-backend) as well.

### Continuous integration

No continuous integration runs these checks yet. The workflows of the
repository call `cargo` at its root, which is another workspace, and do not
reach this one.

[`ci/flame448.yml`](ci/flame448.yml) is a workflow for GitHub Actions that
does. It runs clippy and the tests of all five crates in the three x86_64
configurations, each with `DECAF448_EXPECT_BACKEND` set, and then the
formatting check, the documentation, the builds of the benchmarks and of
the libraries without `std`, and the generator scripts with `--check`. A
hosted runner is expected to have a processor with AVX2, and a step of the
workflow fails if it has not. So this is where the vector backend would
first run on such a processor, and first be chosen at run time by the check
that an ordinary build makes. Started by hand, the workflow also times
`decaf448` on both backends.

The file does nothing where it lies: GitHub reads workflows from
`.github/workflows` at the root of a repository and from nowhere else. To
turn it on, copy it there; that changes what the repository runs on every
push, and is left to its owner. GitHub has never run the file. Its commands
have been run by hand on an Apple Silicon Mac, those of the tests for
x86_64 under Rosetta 2, where the configuration that chooses at run time
ends on the serial backend. Nothing has run on Linux.

## What has been verified

* **The group against the RFC.** `decaf448` passes every decaf448 test
  vector of RFC 9496, Appendix B, and agrees with two Python models that
  were written independently of each other, on vectors that cover the edges
  of the field, of the encoding and of every scalar recoding.
* **The constants.** Every generator script confirms with `--check` that
  the sources hold what it computes, and unit tests build the tables of the
  generator again at run time and compare.
* **The two backends against each other.** The vector code is compared with
  the serial code operation by operation, and the digests of
  `tests/avx2_parity_digest.rs` are the same in every configuration.
* **The whole workspace in four configurations**, with all features, on an
  Apple Silicon Mac with Rust 1.90.0: natively (1064 tests), for x86_64 with
  the backend chosen at run time (1064 tests, on the serial backend, which
  is what Rosetta 2 leads to), for x86_64 with AVX2 enabled at compile time
  (1171 tests, the additional ones being the tests of the vector code,
  which are compiled only there), and for x86_64 with the serial backend
  forced (1064 tests). The third run is the upper crates on the vector
  backend. Each of the x86_64 runs named the backend it was meant for in
  `DECAF448_EXPECT_BACKEND`.
  Clippy passes with `-D warnings` in the four configurations.
* **The protocols.** Each upper crate has the tests of its original and
  more. `bulletproofs` compares its verifiers of range proofs, linear
  proofs and constraint system proofs with verifiers that the tests write
  out step by step and that share no code with the crate, on valid proofs
  and on tampered ones (`tests/soundness_*.rs`), and gives its parsers
  bytes that nobody vouches for (`tests/fidelity_wire.rs`). `starsig` and
  `musig` test the public API as a consumer sees it, recompute the vectors
  of their specifications step by step, and give the verifiers and the
  signers what an adversary would send (`tests/fidelity_*.rs`,
  `tests/security_*.rs`). `spacesuit` proves and verifies transactions
  through its public API and checks each gadget by itself.

## What has not been verified

* **The AVX2 backend has never run on a processor with AVX2.** All of its
  code has been executed under Rosetta 2 only. It is tested for correctness
  there and nowhere else. The workflow of
  [Continuous integration](#continuous-integration) would run it on one,
  and has not been turned on.
* **There are no performance figures for the AVX2 backend**, and no claim
  that it is faster than the serial one. The point at which the
  variable-time sums switch from Straus's method to Pippenger's, and the
  digit widths of the latter, were measured for the serial backend and are
  used unchanged for the vector one. The job `bench` of that workflow times
  both backends on one machine, which is enough to see which is faster and
  not enough to choose thresholds.
* **The run-time choice of the vector backend is not covered by a test run
  of this workspace**, because Rosetta 2 never answers yes. What is covered
  is the vector code itself, through the build that enables AVX2 at compile
  time. That build compiles everything for AVX2. An ordinary x86_64 build
  compiles each vector function for AVX2 by itself and calls it from code
  that is not, and on the vector backend that has run in one experiment
  only, the one of [On Apple Silicon](#on-apple-silicon): under Rosetta 2,
  with a `cpufeatures` changed to believe CPUID. There the workspace
  selects the vector backend at run time, and 1009 of the 1012 tests that
  the workspace had when the experiment was made pass on it: the tests of `decaf448/src/backend/mod.rs` that check where each
  scalar multiplication ran, the digests of `tests/avx2_parity_digest.rs`
  and every test of the four upper crates among them. The three that fail
  compare the choice with the detection of the standard library, which the
  change does not reach: `the_selected_backend_is_the_best_one_there_is`,
  `the_run_time_query_agrees_with_the_standard_library` and
  `on_x86_64_the_processor_decides`. Without `ROSETTA_ADVERTISE_AVX` the
  same binaries select the serial backend and all of them pass. So the
  dispatch and the vector code work together the way an ordinary build
  joins them. It is still emulation, and the question that decides on a
  real machine, whether processor and operating system have AVX2, is the
  part that the experiment took out.
* **The tests have run on macOS only**: aarch64 natively and x86_64 under
  Rosetta 2. Nothing has run on Linux, on Windows or on a 32-bit processor.
  The libraries of `decaf448` and `bulletproofs` compile without `std` for
  the host and for `wasm32-unknown-unknown`; no target without an operating
  system was tried.
* **Nothing outside this workspace confirms the upper crates.** No other
  implementation of Bulletproofs, MuSig or Cloak over decaf448 exists to
  compare with. The frozen proofs and signatures were produced by these
  crates: they detect a change, not a mistake that prover and verifier
  share. For `starsig` and `musig` a Python implementation written from the
  specifications reproduced the frozen vectors during development; it is
  not part of the sources.
* **Timings** exist for the serial backend on one Apple M-series machine
  (the table in the README of `decaf448`, one benchmark in that of
  `bulletproofs`). Nothing else has been measured.
* **Constant-time behaviour** is a property of the sources. Nobody has
  examined the machine code or measured it.
* **No audit.** Neither the group crate nor any protocol above it has had
  an independent security review.

## Known limitations

Kept from the originals, so that the port behaves as they do:

* **The identity is accepted as a verification key** by `starsig` and
  `musig`, and it is what `VerificationKey::default()` gives. Anyone can
  sign for it. A caller that takes a signature for an authorization must
  reject that key, and an empty list of keys in `verify_multi`, itself.
* **`musig` names the party at fault only if every party saw the same
  messages.** A party that sends different messages to different signers
  gets no signature, but the honest signers then name each other and never
  the cheater. The blame is good with a broadcast channel or a round in
  which the parties compare what they received; building that in is a
  change of the protocol. The messages of the signing rounds
  (`NoncePrecommitment`, `NonceCommitment`) have no serialization, so the
  protocol can only be driven inside one process as it stands.
* **A `BatchVerifier` does not check each statement's lengths.** A
  statement with more scalars than points, followed by one with as many
  more points than scalars, is not noticed; the terms are paired wrongly.
  Callers must pass as many scalars as points in every statement.
* **Constraint system proofs are experimental**, as the name of the
  `yoloproofs` feature says. A proof is bound to its statement only through
  the gadget code that prover and verifier both run, a proof without
  second-phase commitments has two encodings, and a mistake in gadget code
  makes proving and verification panic. So does a `BulletproofGens` with a
  party capacity of zero. `spacesuit` builds on this API.
* **`prove_single` and `prove_multiple` do not report a value outside the
  range.** They return a proof that does not verify.
* **`spacesuit`**: `cloak` panics on an empty list of inputs or outputs,
  and its guarantees are about non-zero quantities. See
  [its README](spacesuit/README.md#limitations).
* **Secrets held by the protocols are not wiped**: the nonces and keys in
  the signer states of `musig`, and the nonce of a `starsig` signature.
  `decaf448` wipes what it owns.
* **Multiplications by the generator in `starsig` and `musig` do not use
  the precomputed table.** `DecafPoint::mul_base` would give the same
  points three to four times faster.

Of the port:

* **Two versions of `hex` are in the lock file.** `starsig` keeps the
  requirement `^0.3` of its original, which a test of its manifest pins;
  the tests of the other crates use 0.4. (The two versions of `syn` come
  from the procedural macros of third-party crates.)
* **The shuffle gadget exists in three copies** that are kept in step by
  hand: `bulletproofs/tests/r1cs.rs`, `bulletproofs/benches/r1cs.rs` and
  `bulletproofs/docs/r1cs-docs-example.md`. The document is compiled as a
  doctest, so a copy that stops building is noticed.
* **`make doc` in `bulletproofs` loads KaTeX from a content delivery
  network**, so the typeset formulas need network access when the pages
  are read. Plain `cargo doc` shows them as TeX source.
* **Building a `DecafBasepointTable` at run time is slow**, a few
  milliseconds, and a static table of `VartimeDecafPrecomputation` takes
  16 kB for each point on the vector backend against 12 kB on the serial
  one.
* **The bounds of the vector field arithmetic are debug assertions.** A
  release build that broke a precondition would compute a wrong product
  without a signal. The preconditions are internal to the crate and the
  tests run with the assertions on.

## Porting flamevm

`flamevm` is the main consumer of the Ristretto stack and has not been
ported. This section lists every kind of change it would need, from a
search of `flamevm/src` for whatever names the group or depends on its
sizes. Paths are relative to the repository root, and line numbers are
those of the tree this was written against: take them as places to start
reading.

One warning before the list. Every item below changes a byte format or a
hash input: transaction ids, contract ids, the layout of cells, the gas
schedule. A ported `flamevm` is a different chain, not an upgrade of the
running one.

The list was checked against the compiler. A copy of `flamevm` with the
names of section 2 changed, its dependencies pointed at this workspace and
nothing else done does not build, and this is all that stops it:

* Cargo refuses the manifest twice, for the features `bulletproofs/nightly`
  and `legacy_compatibility` (section 1);
* the library then has 25 errors, each an array of 32 or 64 bytes where
  one of 56 or 112 is due (sections 3 and 4): `contract.rs:148,415`,
  `crypto.rs:36,62`, `encoding.rs:61,62`, `scalar.rs:38,54,220`,
  `script.rs:871`, `token.rs:235,250`, `tx.rs:156,308,879,880,883,884`,
  `verifier.rs:138` and `vm.rs:1271,2064,2683,3153,3362,3463`;
* its tests have 104, of the same kind but for the one call of
  `Scalar::from_bits` (section 2).

Nothing else is reported: no import, trait or method is missing. (The
benchmark cannot be checked while the library does not build.) The
compiler finds an array where it meets a type of this stack, and nothing
that depends on a size in another way: the limbs of the scalar arithmetic,
the length of a dictionary key, the gas schedule and the capacity of a
cell (sections 6 and 7) are not in its list.

### 1. Manifest and workspace

`flamevm/Cargo.toml`:

* line 11, `curve25519-dalek` with `serde`, `legacy_compatibility` and
  `rand_core`: becomes `decaf448` by path with `serde` and `rand_core`.
  There is no `legacy_compatibility`;
* lines 20-25, `bulletproofs` from the git fork with `yoloproofs`: becomes
  `flame448/bulletproofs` by path, with the same feature;
* lines 27-31, `spacesuit` and `musig`: become the crates of this
  workspace;
* line 36, the feature `nightly = ["curve25519-dalek/alloc",
  "bulletproofs/nightly"]`: goes, since neither dependency has it;
* the other dependencies stay, `merlin` with `dynamic-labels` among them:
  both workspaces patch it to the same fork.

The root workspace cannot hold both stacks. Its members `musig` and
`spacesuit` have the names and the version of the crates here, and Cargo
refuses two packages of one name in a workspace; with `flame448` excluded
from the workspace it still refuses, because the lock file cannot tell the
two apart. Either the Ristretto crates leave the root workspace together
with the port of `flamevm`, or the ported `flamevm` and the crates above it
move into this one. The root manifest's dev-profile override for
`curve25519-dalek` becomes one for `decaf448`.

### 2. Names

Rename as in the table of [Names](#names). The imports are in:

* `flamevm/src/constraints.rs:5-6`, `contract.rs:8-10`, `crypto.rs:1`,
  `encoding.rs:6`, `message.rs:169`, `msm.rs:23-26`, `prover.rs:7,131`,
  `scalar.rs:11`, `token.rs:3`, `tx.rs:8`, `value.rs:307,418-419`,
  `verifier.rs:7`, `vm.rs:12-13`, and in full paths at
  `vm.rs:2784-2799,3153,3462,3922,4116-4117`;
* `flamevm/benches/gas.rs:7-10`;
* the tests `flamevm/src/tests/test_authorization.rs`,
  `test_commitments.rs`, `test_confidential_value.rs`, `test_constraints.rs`,
  `test_helpers.rs`, `test_msm.rs` and `test_tokens.rs`.

By item:

* `CompressedRistretto` to `CompressedDecaf`: every file above. It is the
  type of commitments, predicates and verification keys throughout
  (`constraints.rs:85,286,335,469-476`, `contract.rs:20-122`,
  `tx.rs:429,440,671,676`, `vm.rs:101,105,156,176`);
* `RistrettoPoint` to `DecafPoint`: `msm.rs:24`, `vm.rs:2786`,
  `benches/gas.rs:8`;
* `RISTRETTO_BASEPOINT_TABLE` to `DECAF_BASEPOINT_TABLE`:
  `contract.rs:8,115`, re-exported by `tests/test_helpers.rs`;
  `RISTRETTO_BASEPOINT_COMPRESSED` to `DECAF_BASEPOINT_COMPRESSED`:
  `value.rs:418` and the tests; `RISTRETTO_BASEPOINT_POINT` to
  `DECAF_BASEPOINT_POINT`: `tests/test_msm.rs`, `benches/gas.rs:7`;
* `curve25519_dalek::traits::VartimeMultiscalarMul` to
  `decaf448::traits::VartimeMultiscalarMul`: `msm.rs:26`,
  `benches/gas.rs:10`. The sums of `decaf448` panic unless both iterators
  report the same exact length;
* `Scalar::from_bits` does not exist: the test
  `legacy_dalek_input_is_canonicalized` (`scalar.rs:350-358`) goes, and the
  defensive reduction in `From<DalekScalar>` (`scalar.rs:216-221`) has
  nothing left to do, because every `decaf448::Scalar` is canonical.

The API of `musig`, `bulletproofs` and `spacesuit` that `flamevm` calls
(`VerificationKey::from_compressed`, `Signature::{sign, sign_multi,
from_bytes}`, `Multisignature`, `BatchVerifier`, `BatchVerification::append`,
`BatchCheckpoint`, `BatchSnapshot`, `r1cs`, `PedersenGens`, `cloak`,
`range_proof`, `AllocatedValue`, `SignedInteger`, `BitRange`) has the same
names and shapes.

### 3. Group elements and scalars: 32 bytes become 56

* The scalar of the VM, `flamevm/src/scalar.rs`: the storage `[u8; 32]`
  and `from_bytes`, `to_bytes`, `as_bytes` (lines 20-59), `From<u128>`
  (line 193), and the tests that write `[0xff; 32]` or set bit 255.
* The point of the VM, `flamevm/src/crypto.rs:8-61`: `Point::from_bytes`
  and `to_bytes`, and the comment that says 32 bytes.
* Decoding from cells: `encoding.rs:26,43,61-62` (scalar, point, the two
  commitments of a value), `contract.rs:148` (predicate),
  `tx.rs:879-884` (the commitments of `IssuePriv` and `Retire`).
* Bytecode: `ops.rs:518-522` (`OP_PUSHPOINT` reads 32 bytes),
  `ops.rs:670-685` and `765-768` (the full form of `pushint` is a 32-byte
  scalar), `script.rs:279` (`push_point(bytes: [u8; 32])`).
* Instructions: `vm.rs:1570-1581` (`readscalar` and `writescalar` are
  `readuint` and `writeuint` with 32 bytes, and 32 is the largest count
  those take), `vm.rs:2353-2355` (the buffer of `op_read_uint`),
  `vm.rs:2396-2417` (`op_read_point`, `op_write_point`), `vm.rs:2058-2075`
  (a commitment from bytes), `vm.rs:3149-3153` (`op_issueprivflv`),
  `vm.rs:3462-3463` (the refund predicate), and the allocation charges
  `charge_alloc_bytes(32)` at `vm.rs:2075,2417`.
* `cell_value.rs:131`, `array32`, and `vm.rs:2902`, `pop_bytes_32`, serve
  two kinds of data: encodings of points (`vm.rs:2058,2403,3152,3463`),
  which become 56 bytes, and identifiers (`vm.rs:3134`), which stay 32.
  They have to be split.

What stays at 32 bytes, because it is a hash and not a group element:
`Anchor` (`vm.rs:51-88`, `contract.rs:368,402`), `MessageID`
(`message.rs:15`), `ActorID` (`actor.rs:21`, `flamevm/actor.ctl:1`), the
ids of transactions and effects (`tx.rs:608,613`), contract ids, which are
cell ids (`contract.rs:16`, `verifier.rs:160`), the blinding key and salt
of a predicate tree (`contract.rs:158-222`), state and code roots
(`actor.rs:301,375`), and the message of `signcall` (`vm.rs:3172`).

### 4. Signatures and wide reductions: 64 bytes become 112

* Signatures: `vm.rs:107` (`DeferredSig::Explicit { signature: [u8; 64] }`),
  `vm.rs:3333`, `tx.rs:155` (`signature_bytes() -> Option<[u8; 64]>`),
  `tx.rs:252-253,298,305-308`, and the wire schema `flamevm/tx.ctl:5`,
  `signature: [U8; 64]`, from which the build script generates the codec.
  The tests at `tx.rs:1146-1153` index the root cell by these offsets.
* Scalars from 64 bytes of transcript output, which become 112 bytes for
  `Scalar::from_bytes_mod_order_wide`: `contract.rs:409-417`
  (`taproot_tweak`), `token.rs:233-235` and `248-250` (the flavor of an
  asset, from an actor and from a predicate).
* The instruction `mod252`: `vm.rs:2674-2686` reduces up to 64 bytes
  modulo the group order. Its name is the bit length of the Ristretto
  order and its limit the wide input of that group; both appear in
  `ops.rs:225,355,562`, `script.rs:460-461` and `errors.rs:99-100`. Here
  the order has 446 bits and the wide input 112 bytes.

### 5. Hashing to the group

`flamevm` has no call of `hash_from_bytes` or `from_uniform_bytes` of its
own. The one hashed point that it names comes from `bulletproofs`:
`Predicate::unspendable_key` (`contract.rs:103-105`) is
`PedersenGens::default().B_blinding`, which in this stack is derived with
SHAKE256. The code stays, the point changes.

### 6. What depends on the size of the scalar field

* **Integer arithmetic on scalars**, `scalar.rs:96-116` and `237-300`.
  Division works on the centered magnitudes of scalars as four 64-bit
  limbs: `bytes_to_limbs`, `limbs_to_bytes`, `ge_u256`,
  `sub_in_place_u256`, and `divmod_u256` with a loop over 256 bits. The
  comment at line 237 relies on a magnitude below 2^252. With a 446-bit
  order the magnitudes are below 2^445: seven limbs and 448 iterations.
  `to_u64`, `to_u128` and the conversions from integers are unaffected.
* **Dictionary keys**, `dict.rs:679-689`: a key is a scalar, and its path
  in the trie is its 32 bytes, most significant first. `Trie::new(32)`
  (`dict.rs:504,631`) and the 32-byte buffer at `dict.rs:133` follow. The
  trie itself limits a key to `MAX_TRIE_KEY_BYTES = 32`
  (`cells/src/trie.rs:13`), so the `cells` crate has to change as well.
* **The compact forms of `pushint`**, `ops.rs:670-690`, are chosen by
  whether a scalar or its negation fits 128 bits. The rule holds for any
  order; only the full form grows.
* **Gas**, `vm.rs:196-208`: `GAS_POINT_DECOMPRESS`, `GAS_SIGNATURE_VERIFY`,
  `GAS_R1CS_ITEM`, `GAS_MSM_VERIFY_BASE` and `GAS_MSM_VERIFY_TERM` are
  timings of Ristretto operations in units of 100 ns. Every one has to be
  measured again with `flamevm/benches/gas.rs`: the operations of this
  group cost more. Decompression is priced at 2.5 µs there, and the table
  in the README of `decaf448` has 8.7 µs for it on the serial backend.

### 7. Sizes of serialized proofs and signatures

* The root cell of a transaction (`flamevm/tx.ctl`, `tx.rs:250-310`) holds
  the reference to the body, the signature, a 16-bit length and the
  constraint system proof. The signature grows from 64 to 112 bytes and
  the proof from `1 + 32 * (2k + 16)` to `1 + 56 * (2k + 16)` bytes for
  `2^k` multipliers.
* The tests bound a proof by 2497 bytes, `1 + 32 * (2 * 31 + 16)`
  (`tx.rs:1156,1164` and `tests/test_cell_ops.rs`,
  `test_cell_transforms.rs`, `test_program_cells.rs`). The same bound here
  is 4369 bytes, which does not fit into a cell beside the signature: a
  cell carries at most 4095 bytes (`cells/src/cell.rs:7`). Either the bound
  comes down, to 3921 bytes for at most `2^27` multipliers, or the proof
  moves to cells of its own.
* Every frozen value has to be made again: the proof at `tx.rs:1346`, the
  ids and encodings of `tests/test_golden.rs`, and the expected bytes of
  the tests that index cells by 32 and 64.

### 8. Above flamevm

The crates that depend on `flamevm` (`flamechain`, `flamepayments`,
`flamed`, `flame-storage`, `flame-minting`, `flamebench`, the wallets, the
demos) see its types, and several name the Ristretto crates in their own
manifests: `flamepayments`, `flamed`, `flamebench`, `btc-integration`,
`flamewallet-ffi`, `flamewallet-wasm` and `demos/dex`. So does `flamekd`,
the key derivation, which does not depend on `flamevm`. They are outside
this list; a search of each for the names of section 2 and for the sizes
32 and 64 is the way to start.

## Licenses

Each crate carries the license of the crate it is a port of: MIT for
`bulletproofs` (with the copyright notice of the original in
[`bulletproofs/LICENSE.txt`](bulletproofs/LICENSE.txt)) and `starsig`,
Apache-2.0 for `musig`, `spacesuit` and `decaf448`.

[decaf448]: https://www.rfc-editor.org/rfc/rfc9496#section-5
[RFC 9496]: https://www.rfc-editor.org/rfc/rfc9496
