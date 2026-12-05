# Starsig: Schnorr signatures on decaf448

A simple Schnorr signature protocol over the [decaf448](https://www.rfc-editor.org/rfc/rfc9496) group,
the prime-order group of RFC 9496 built on Ed448-Goldilocks, with [Merlin transcripts](https://merlin.cool) for the Fiat-Shamir transform.

* [Specification](docs/spec.md)

This is the decaf448 counterpart of the Ristretto-based `starsig` crate in the repository root.
The protocol, the transcript labels and the API are the same; the group, and with it every size, is different.
One behaviour differs on purpose: what `SingleVerifier` makes of [several statements](#notes-for-callers).

## Features

* Simple message-based API.
* Flexible [transcript](https://merlin.cool)-based API.
* Single signature verification.
* Batch signature verification, with checkpoints for rolling a batch back.
* Compatible with the [Musig](../musig) API.

## Sizes

| Item | Type | Bytes |
|------|------|-------|
| Signing key | `SigningKey`, an alias of `decaf448::Scalar` | 56 |
| Verification key | `VerificationKey` | 56 |
| Signature | `Signature` | 112: the nonce commitment `R`, then the scalar `s` |

## Usage

```rust
use decaf448::Scalar;
use merlin::Transcript;
use starsig::{BatchVerifier, Signature, VerificationKey};

// A key pair.
let privkey = Scalar::random(&mut rand::thread_rng());
let pubkey = VerificationKey::from_secret(&privkey);

// Sign a byte string under a label that says what it is.
let signature = Signature::sign_message(b"greeting", b"hello", privkey);
assert!(signature.verify_message(b"greeting", b"hello", pubkey).is_ok());
assert!(signature.verify_message(b"greeting", b"goodbye", pubkey).is_err());

// Or sign the state of a transcript, which can hold any structured message.
let mut transcript = Transcript::new(b"payment");
transcript.append_message(b"recipient", b"alice");
transcript.append_u64(b"amount", 100);
let payment = Signature::sign(&mut transcript.clone(), privkey);

// A signature travels as 112 bytes.
let bytes: [u8; 112] = payment.to_bytes();
let payment = Signature::from_bytes(bytes).expect("a canonical encoding");

// Verification of many signatures is cheaper as a batch.
let mut batch = BatchVerifier::new(rand::thread_rng());
signature.verify_message_batched(b"greeting", b"hello", pubkey, &mut batch);
payment.verify_batched(&mut transcript.clone(), pubkey, &mut batch);
assert!(batch.verify().is_ok());
```

The crate is a member of the `flame448` workspace and is used by path:

```toml
[dependencies]
starsig = { path = "../starsig" }
```

## Notes for callers

* The identity, 56 zero bytes, is accepted as a verification key, and it is what `VerificationKey::default()` gives.
  It is the key of the signing key zero, so anyone can make a signature that verifies against it.
  A caller that takes a valid signature for an authorization must reject this key itself.
* The generator given to a `BatchVerifier` supplies one secret factor for each statement.
  It must be seeded with entropy that the signers can neither know nor influence, such as `rand::thread_rng()`:
  whoever knows the factors beforehand can make invalid signatures cancel each other in the batch.
* `SingleVerifier` is meant for one statement. With one statement, and with none, which is an error, it behaves as in the Ristretto crate.
  If the closure given to `SingleVerifier::verify` appends several, the result is `Ok` only if every one of them holds.
  In the Ristretto crate the last statement decides, so there a statement that fails is accepted when one that holds comes after it.

## Security level

decaf448 gives about 224 bits of security against discrete-logarithm attacks.
The Merlin transcripts are built on STROBE-128, so the Fiat-Shamir transform caps the signature scheme at roughly the 128-bit level.

This port is based on work by [Oleg Andreev](https://github.com/oleganza) and
[Cathie Yun](https://github.com/cathieyun) on the original Starsig crate.
