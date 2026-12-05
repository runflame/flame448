# Contributing

Changes to the code and to the documents are welcome. This crate is a port:
it is the `bulletproofs` fork of the Flame project written again for
`decaf448`, and it is meant to stay the same library as its original with
the group exchanged. Read the list of differences in the
[README](README.md#differences-from-the-ristretto-original) and the
[changelog](CHANGELOG.md) before proposing a change of behaviour, and talk
about such a change before writing it: an issue costs less than a pull
request that goes the wrong way.

# Workflow

## Branches

The crate has no repository of its own. It is a member of the `flame448`
workspace of the Flame repository, which has one long-lived branch, `main`.
Pull requests are made against `main`.

Run every `cargo` command from the directory of the workspace, `flame448`,
not from this one and not from the root of the repository: the root is
another workspace, with the Ristretto crate of the same name.

## What a change has to keep

* **The protocols.** Transcript labels, the order of the messages and the
  encodings are those of the original. A change to any of them changes the
  bytes of every proof, and no proof made before it verifies after it.
* **The public API**, name for name. Programs move between the two stacks
  by renaming the group types.
* **The frozen proofs.** The tests hold proofs as hexadecimal strings, each
  under a comment that names the ignored test that prints it. A string is
  replaced when the bytes of a protocol were changed on purpose, and for
  no other reason: a frozen value that no longer matches is a finding.
* **The changelog.** Whatever makes the port differ from its original gets
  an entry in [CHANGELOG.md](CHANGELOG.md), with the reason.
* **The notes.** The documents in [`docs/`](docs/) are included in the
  rustdoc of the modules they describe, public and internal, and derive
  what the code computes. A change to a formula in the code is a change to
  the notes as well; `make doc-internal` shows them typeset.

## Checks

The repository pins its toolchain in `rust-toolchain.toml`, a stable
release with `rustfmt` and `clippy`; nothing here needs a nightly compiler.
Style is what `cargo fmt` makes of the code. A change is expected to pass

```text
cargo fmt -p bulletproofs -- --check
cargo clippy -p bulletproofs --all-targets --all-features -- -D warnings
cargo test -p bulletproofs --all-features
cargo doc -p bulletproofs --all-features --no-deps
cargo bench -p bulletproofs --all-features --no-run
cargo build -p bulletproofs --no-default-features
```

The last one is the library without `std`. `spacesuit` is built on the
constraint system API of this crate, so a change to the `r1cs` module
should pass `cargo test -p spacesuit` too.

This crate knows nothing of the backends of `decaf448`, and its tests must
pass on each of them. The [README of the workspace](../README.md#testing-each-backend)
has the commands.

## CI

No continuous integration runs these checks yet. The workspace keeps a
workflow for GitHub Actions in [`ci/flame448.yml`](../ci/flame448.yml),
which runs the tests of all five crates on each backend, clippy, the
formatting check, the documentation and the build of the benchmarks. It
takes effect once it is copied to `.github/workflows` at the root of the
repository. Until then the commands above are run by hand.
