# Musig: multi-signatures on decaf448

This is the engineering design document of a signature scheme over the [decaf448](https://www.rfc-editor.org/rfc/rfc9496) group,
the prime-order group of RFC 9496 built on Ed448-Goldilocks, with [Merlin transcripts](https://merlin.cool) for the Fiat-Shamir transform.

It covers two ways of signing.
A single message is signed with one public key, which is either the key of one party
or an aggregation of the keys of several parties who can only sign together.
Several messages are signed with several public keys at once, each key signing a message of its own.
Key aggregation and multi-message signing are implemented from the paper
["Simple Schnorr Multi-Signatures with Applications to Bitcoin"](https://eprint.iacr.org/2018/068.pdf).

* [Specification](docs/musig-spec.md)

This port is based on work by Cathie Yun and Oleg Andreev on the original Ristretto-based `musig` crate.
The protocols, the transcript labels and the API are the same, but for the four [differences](#differences-from-the-ristretto-crate) listed below,
in which this crate is stricter or more careful than that one; the group, and with it the size of every scalar, key and signature, is different.
Plain signatures and their verification, alone and in batches, come from the [starsig](../starsig) crate, whose types this crate re-exports.

A possible extension, not designed here, is signing with keys that are themselves aggregations of keys.

## Definitions

### Scalar

A _scalar_ is an integer modulo the order of the decaf448 group,
`ℓ = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`.

Scalars are encoded as 56-byte strings in little-endian order.

Every scalar must be in canonical (reduced) form.

### Point

A _point_ is an element of the decaf448 group.

Points are encoded as 56-byte strings, as RFC 9496 defines. In the code the encoded form is a `CompressedDecaf` and the decoded form a `DecafPoint`.

### Base point

The decaf448 base point in encoded form:

```text
B = 6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333
```

### MusigContext

A public trait that tells the signing protocol what it signs for. Its functions:

- `commit(&self, &mut transcript)`: appends the context to the transcript.
- `challenge(&self, index, &mut transcript) -> Scalar`: takes the index of a public key and a transcript,
  and returns the challenge for that key, read from the transcript.
  The index is not checked: for one that is not below `len()`, both contexts of this crate return a scalar that is the challenge of no key.
- `len(&self) -> usize`: the number of public keys in the context.
- `is_empty(&self) -> bool`: tells whether the context has no public keys.
- `key(&self, index) -> VerificationKey`: the public key at `index`.
  Both contexts of this crate panic if `index` is not below `len()`, so an index that comes from somebody else must be checked first.

### Multikey

Implements `MusigContext`.

Fields:
- prf: `Option<Transcript>`. A transcript to which all the public keys of the multikey have been appended, and from which the factor of each key is derived. It is `None` if the multikey consists of a single public key.
- aggregated_key: `VerificationKey`
- public_keys: `Vec<VerificationKey>`

Functions:
- `Multikey::new(...) -> Result<Self, MusigError>`: described in the [key aggregation](#key-aggregation) section.
  The identity point is accepted as one of the keys, and it stands for nobody: see the [note on the identity](#the-identity-as-a-key).

- `Multikey::commit(&self, &mut transcript)`: appends to the `transcript` what a signature by a single key appends for its key:
  the domain separator of the single-key signature protocol, and `self.aggregated_key` with label "X".

- `Multikey::challenge(&self, i, &mut transcript) -> Scalar`:
  computes the challenge `c_i = a_i * c`, where `a_i = H_agg(<L>, i)` and `c = H_sig(X, R, m)`.

  For `c`, the function expects that the message `m`, the aggregated key `X` and the nonce commitment sum `R`
  have already been appended to the `transcript`. It reads the challenge scalar `c` from it with label "c".

  For `a_i`, it uses `self.prf`, to which `<L>` (the list of public keys that make up the aggregated key)
  was appended when the multikey was made. It clones that transcript, appends the index `i` with label "i",
  and reads the challenge scalar `a_i` with label "a_i". For a multikey of a single key, `a_i` is one.

  Returns `c_i = a_i * c`.

- `Multikey::aggregated_key(&self) -> VerificationKey`: returns the aggregated key, `self.aggregated_key`.

- `Multikey::aggregated_signing_key(&[SigningKey]) -> SigningKey`: aggregates signing keys with the same factors, into the signing key of the aggregated key.
  Parties do not share their signing keys, so this is of use in tests only.

- `Multikey::len(&self) -> usize`: returns the length of `self.public_keys`.

- `Multikey::key(&self, index) -> VerificationKey`: returns the public key at `index` of `self.public_keys`. Panics if there is none.

### Multimessage

Implements `MusigContext`.

Fields:
- pairs: `Vec<(VerificationKey, M)>`, where a message `M` is anything that can be read as a byte string.

Functions:
- `Multimessage::new(Vec<(VerificationKey, M)>) -> Self`: makes a multimessage context from the pairs.

- `Multimessage::commit(&self, &mut transcript)`:
  appends the domain separator of the multi-message protocol and the number of pairs, with label "n".
  It then goes through `self.pairs` in order and appends, for each pair,
  the `VerificationKey` with label "X" and the message with label "m".

- `Multimessage::challenge(&self, i, &mut transcript) -> Scalar`:
  computes the challenge `c_i = H(R, <S>, i)`, where `i` is the index of the public key the challenge is for.
  The function expects that the pairs `<S>` and the nonce commitment sum `R` have already been appended to the `transcript`.

  It forks the transcript by cloning it, appends `i` to the fork with label "i",
  and reads the challenge scalar `c_i` from the fork with label "c". The `transcript` itself does not change.

- `Multimessage::len(&self) -> usize`: returns the length of `self.pairs`.

- `Multimessage::key(&self, index) -> VerificationKey`: returns the key of the pair at `index` in `self.pairs`. Panics if there is none.

### Signature

A signature consists of a scalar `s` and a point `R` in encoded form. It is the `Signature` type of `starsig` and takes 112 bytes on the wire: `R`, then `s`.
In a plain Schnorr signature, `s` is the response of the signer and `R` is the nonce commitment.
In a Musig signature, `s` is the sum of the responses of all the parties, `s = sum_i (s_i)`,
and `R` is the sum of their nonce commitments, `R = sum_i (R_i)`.

Functions:
- `Signature::sign(...) -> Signature`
- `Signature::sign_multi(...) -> Result<Signature, MusigError>`

For more detail, see the [signing](#signing) section.

- `Signature::verify(...) -> Result<(), StarsigError>` and `Signature::verify_batched(...)`
- `Signature::verify_multi(...) -> Result<(), StarsigError>` and `Signature::verify_multi_batched(...)`

For more detail, see the [verification](#verifying) section.

`sign`, `verify` and `verify_batched` are defined by `starsig`. `sign_multi`, `verify_multi` and `verify_multi_batched` are added by the `Multisignature` trait of this crate.

## Operations

### Key Aggregation

Key aggregation happens in the `Multikey::new(...)` function.

Input:
- pubkeys: `Vec<VerificationKey>`. The list of public keys to aggregate, in encoded form. The order matters.

Operation:
- Fail if the list is empty.
- If there is one key, it is the aggregated key. It gets no factor and is not decoded.
- Create a new transcript with the label "Musig.aggregated-key".
- Append the number of public keys with the label "n".
- Append each public key with the label "X".
  The state of the transcript now stands for the commitment `<L>` of the Musig paper: `<L> = H(X_1 || X_2 || ... || X_n)`.
- Create `aggregated_key = sum_i ( a_i * X_i )`:
  go through the public keys, compute the factor `a_i = H(<L>, i)`, decode `X_i`, and add `a_i * X_i` to the aggregated key.
  Fail if a public key does not decode.

Output:
- a new `Multikey`, with the transcript and the aggregated key described above.

### Signing

There are several ways to sign:

1. Make a Schnorr signature with one public key, derived from one private key.

    Function: `Signature::sign(...)`, from `starsig`.

    Input:
    - transcript: `&mut Transcript` - a transcript to which the message to be signed has already been appended.
    - privkey: `Scalar`

    Operation:
    - Fork the transcript, and mix the fork with the privkey and with the system's random number generator to generate the nonce `r`.
      This binds the nonce to the message and to the private key,
      and also makes it non-deterministic, which protects against fault attacks such as "rowhammer".
    - Use the nonce to create the nonce commitment `R = r * G`.
    - Make `c = H(X, R, m)`. The message `m` is in the transcript already,
      so this means appending the domain separator of the protocol, `X = privkey * G` with label "X" and `R` with label "R",
      and reading the challenge scalar `c` with label "c".
    - Make `s = r + c * x`, where `x = privkey`.

    Output:
    - Signature { `s`, `R` }

2. Make a Schnorr signature with one aggregated key (`Multikey`), derived from several public keys
   that belong to several signing parties (signers).
    - Create a `Multikey`. See the [key aggregation](#key-aggregation) section.

    Each signer starts, and makes and shares its nonce precommitment.
    - Call `Signer::start(transcript, position, x_i, multikey)`.
    - Get back `SignerAwaitingPrecommitments` and a `NoncePrecommitment`.
    - Share your `NoncePrecommitment`, and receive the `NoncePrecommitment`s of the other signers.

    Each signer receives and stores the precommitments of the other signers, and shares its nonce commitment.
    - Call `receive_precommitments(precommitments)` on your `SignerAwaitingPrecommitments` state,
      with a vector of the precommitments of all the signers.
    - Get back `SignerAwaitingCommitments` and a `NonceCommitment`.
    - Share your `NonceCommitment`, and receive the `NonceCommitment`s of the other signers.

    Each signer receives and validates the commitments of the other signers, and shares its signature share.
    - Call `receive_commitments(commitments)` on your `SignerAwaitingCommitments` state,
      with a vector of the commitments of all the signers.
    - Get back `SignerAwaitingShares` and a share, which is a `Scalar`.
    - Share your share, and receive the shares of the other signers.

    Each signer receives and validates the signature shares of the other signers, and returns a signature.
    - Call `receive_shares(shares)` on your `SignerAwaitingShares` state.
    - Get back a `Signature`. You are done!

    For more on each of these states and steps, see the [protocol for signer state transitions](#protocol-for-signer-state-transitions).

3. Make a Schnorr signature with several public keys and several messages, in a way that is safe from Russell's attack.
    - Create a `Multimessage` context by calling `Multimessage::new(...)`.
      See the [multimessage](#multimessage) section for more details.

    For each signer that takes part in the signing:
    - Call `Signer::start(transcript, position, x_i, multimessage)`.
    - All the following steps are the same as in protocol #2.

    A signer who holds all the private keys does not need the rounds and calls `Signature::sign_multi(...)` instead.

    Function: `Signature::sign_multi(...)`

    Input:
    - privkeys: the private keys, in the order of the pairs.
    - messages: `Vec<(VerificationKey, M)>` - the pairs of a public key and its message.
    - transcript: `&mut Transcript` - a transcript to which whatever all the keys sign in common has already been appended.

    Operation:
    - Fail if there are no private keys, or if their number differs from the number of pairs.
    - Make a `Multimessage` from `messages` and call `commit()` on it, which appends the pairs to the transcript.
    - Fork the transcript as it now stands, and mix the fork with every private key, in order,
      and with the system's random number generator to generate one nonce `r`.
      This binds the nonce to what all the keys sign in common, to every pair and to every private key:
      if the system's generator ever repeats itself, a nonce is used again only for the same signature.
    - Make `R = r * G` and append it to the transcript with label "R".
    - Make `s = r + sum{c_i * x_i}`, with `c_i = multimessage.challenge(i, &mut transcript)`.

    Output:
    - `Result<Signature, MusigError>`

### Verifying

There are several ways to verify:

1. Normal Schnorr signature verification (covers cases #1 and #2 in the [signing section](#signing)).

    Function: `Signature::verify(...)`, from `starsig`.

    Input:
    - `&self`
    - transcript: `&mut Transcript` - a transcript to which the signed message has already been appended.
    - X: `VerificationKey`

    Operation:
    - Make `c = H(X, R, m)`. The transcript already holds the message `m`,
      so the function only has to append the domain separator of the protocol, `X` with label "X" and `R` with label "R",
      and then read the challenge scalar `c` with label "c".
    - Check that `s * G == R + c * X`, where `G` is the [base point](#base-point).
      The check is expressed as a sum of products that must be the identity, `0 == (-s * G) + R + (c * X)`,
      and handed to a `BatchVerification` collector.

    Output:
    - `Ok(())` if the signature is valid, and `StarsigError::InvalidSignature` otherwise.

    `Signature::verify_batched(...)` takes a `BatchVerification` collector as one more input, hands the same check to it and returns nothing.
    The collector, for example a `BatchVerifier`, decides all the checks it has been given at once.

2. Multi-message Schnorr signature verification (covers case #3 in the [signing section](#signing)).

    Function: `Signature::verify_multi(...)`

    Input:
    - `&self`
    - transcript: `&mut Transcript` - a transcript to which whatever all the keys sign in common has already been appended.
    - messages: `Vec<(VerificationKey, M)>`

    Operation:
    - Make a `Multimessage` instance from `messages`, and call `commit()` on it to append its state to the transcript.
    - Append `self.R` to the transcript with label "R".
    - Use `multimessage.challenge(i, &mut transcript)` to get the challenge `c_i` of each public key.
    - Check the linear combination `s * G == R + sum{c_i * X_i}`,
      expressed as `0 == (-s * G) + R + sum{c_i * X_i}` and handed to a `BatchVerification` collector.

    Output:
    - `Ok(())` if the signature is valid, and `StarsigError::InvalidSignature` otherwise.

    `Signature::verify_multi_batched(...)` takes a `BatchVerification` collector as one more input, hands the same check to it and returns nothing.

    A list of no pairs is signed by nobody: the check is then `s * G == R`, which anyone can satisfy.
    A caller that may end up with an empty list must not take the result for an authorization.
    The same holds for a pair whose key is the identity: see the next section.

### The identity as a key

The identity point, whose encoding is 56 zero bytes and which is what `VerificationKey::default()` gives, is the public key of the private key zero.
No function of this crate or of `starsig` rejects it, and nobody has to know a secret to sign for it:

- `Signature::verify(...)` with the identity as `X` checks `s * G == R`, which anyone can satisfy.
- In `Signature::verify_multi(...)`, a pair whose key is the identity adds nothing to the check.
  The owners of the other keys, or anyone at all if there are none, can make the signature whatever the message of that pair is.
- In a `Multikey`, the identity adds nothing to the aggregated key, and anyone can play the party that holds it.

A caller that takes a signature for the consent of the owner of every key must reject the identity itself,
and must not leave a key at its default value.

## Protocol for signer state transitions

Each step of a signer in the multi-party protocol has a struct of its own, which stands for the state of the signer between two steps.
A step consumes its state and returns the next one,
so the Rust type system makes sure that the steps of the protocol are taken in the right order, and each only once.

Signer state transitions overview:
```text
Signer{}
  ↓
.start(transcript, position, x_i, context) → NoncePrecommitment([u8; 32])
  ↓
SignerAwaitingPrecommitments{transcript, context, position, x_i, r_i, R_i, Vec<Counterparty>}
  ↓
.receive_precommitments(self, Vec<precommitment>) → NonceCommitment(DecafPoint)
  ↓
SignerAwaitingCommitments{transcript, context, position, x_i, r_i, R_i, precommitments_len, Vec<CounterpartyPrecommitted>}
  ↓
.receive_commitments(self, Vec<commitment>) → share: Scalar
  ↓
SignerAwaitingShares{transcript, context, R, Vec<CounterpartyCommitted>}
  ↓
.receive_shares(self, Vec<share>) → Signature{s, R}

```

Notes:

The messages are redundant: each signer receives and verifies its own messages along with those of its counterparties.
This makes the protocol slightly simpler, at some cost in performance.
(Future work: possibly remove this redundancy.)

The messages passed to each signer state are assumed to arrive in the same order, that of the keys in the context,
so that the message of each signer is always at the same index. This saves the step of ordering them.
(Future work: allow unordered inputs, and have the signers sort them.)

The vectors of messages must have one item for each key of the context.
A signer refuses a vector of any other length with `MusigError::BadArguments`, before it looks at any item and without blaming a party.
Otherwise a key could go without its check, and a surplus nonce commitment, which belongs to no key and which nobody precommitted to, would still be added to the nonce commitment sum.
`receive_precommitments(...)` cannot fail, so the number of precommitments is checked by `receive_commitments(...)`, together with the number of commitments;
`receive_shares(...)` checks the number of shares. `receive_trusted_shares(...)` checks nothing.

A signer also checks its own part before it gives out a signature share.
`receive_commitments(...)` fails with `MusigError::BadArguments`, again without blaming a party, unless
the signer's `position` is that of a key of the context, that key is the public key of its private key `x_i`,
and the precommitment and the commitment at that position are the ones the signer itself sent.
With the messages of somebody else in its place, the nonce of the signer would be left out of the nonce commitment sum,
and its share would answer a challenge that its nonce had no part in.
`Signer::start(...)` cannot fail either, which is why a wrong position or private key is found only in this step.

What the blame is worth: a `MusigError::ShareError` names the signer whose message was the first to fail a check.
That is the signer at fault only if all the signers were given the same vectors in every round,
which is up to the caller: a broadcast channel will do, or a step in which the signers compare what they received before they go on.
A signer that shows different nonce commitments (and the precommitments that go with them) to different signers passes every check of the commitment round.
The honest signers then sign for different nonce commitment sums, each of them finds the share of another honest signer invalid and names it,
and nobody names the signer that caused it. No signature comes out in either case.

### Signer

Fields: none

Function: `start<'t, C: MusigContext>(...)`

Input:
- transcript: `&'t mut Transcript` - a transcript to which the message to be signed has already been appended.
- position: `usize` - the index in the context of the key that this signer signs for.
- x_i: `Scalar` - the private key of that key.
- context: `C`

Operation:
- Use the transcript to generate a random scalar (the nonce `r_i`), by forking it and mixing the fork with the private key and with the system's random number generator.
  The fork holds the message but not the context, and no fork could hold the nonces of the other parties, on which the challenge depends as well:
  in this protocol the safety of the nonce rests on the system's generator.
- Use the nonce to create the nonce commitment `R_i = r_i * G` and its precommitment `H(R_i)`.
- Create a vector of `Counterparty`s by calling `Counterparty::new(...)` with each of the positions and public keys in the context.
- Nothing is checked: whether `position` and `x_i` fit the context is found out by `receive_commitments(...)`.

Output:
- The next state in the protocol: `SignerAwaitingPrecommitments`
- The nonce precommitment: `NoncePrecommitment`

### SignerAwaitingPrecommitments<'t, C: MusigContext>

Fields:
- transcript: `&'t mut Transcript`
- context: `C`
- position: `usize`
- x_i: `Scalar`
- r_i: `Scalar`
- R_i: `NonceCommitment`
- counterparties: `Vec<Counterparty>`

Function: `receive_precommitments(...)`

Input:
- `self`
- nonce_precommitments: `Vec<NoncePrecommitment>`

Operation:
- Note the number of `nonce_precommitments`, for the next step to check.
- Call `precommit_nonce(...)` on each of `self.counterparties`, with the received `nonce_precommitments`.
  This returns `CounterpartyPrecommitted`s.

Output:
- The next state in the protocol: `SignerAwaitingCommitments`
- The nonce commitment: `self.R_i`

### SignerAwaitingCommitments<'t, C: MusigContext>

Fields:
- transcript: `&'t mut Transcript`
- context: `C`
- position: `usize`
- x_i: `Scalar`
- r_i: `Scalar`
- R_i: `NonceCommitment` - the signer's own nonce commitment, to be found again among the commitments it receives.
- precommitments_len: `usize` - the number of precommitments received in the previous step.
- counterparties: `Vec<CounterpartyPrecommitted>`

Function: `receive_commitments(...)`

Input:
- `self`
- nonce_commitments: `Vec<NonceCommitment>`

Operation:
- Fail with `MusigError::BadArguments` unless `self.precommitments_len` and the number of `nonce_commitments`
  are both the number of keys in the context.
- Fail with `MusigError::BadArguments` unless `self.position` is below the number of keys in the context
  and the key at that position is `x_i * G`.
- Fail with `MusigError::BadArguments` unless the precommitment stored for `self.position` is that of `self.R_i`
  and the commitment received for that position is `self.R_i`.
- Make `nonce_sum` = sum(`nonce_commitments`).
- Call `verify_nonce(...)` on each of `self.counterparties`, with the received `nonce_commitments`.
  This checks that the stored precommitments match the received commitments.
  If it succeeds, it returns `CounterpartyCommitted`s.
- Append the context to `self.transcript` by calling `MusigContext::commit(...)`.
- Append `nonce_sum` to `self.transcript` with label "R".
- Keep a copy of the transcript in this state for the next step, which needs it to compute the challenges of the other signers.
- Make `c_i` = `context.challenge(self.position, &mut transcript)`.
- Make `s_i` = `r_i + c_i * x_i`.

Output:
- `Result<(SignerAwaitingShares, Scalar), MusigError>`: the next state in the protocol and the signature share `s_i`,
  or a `MusigError::BadArguments` for a wrong number of precommitments or commitments,
  for a position or private key that does not fit the context, or for a round without the signer's own precommitment and commitment in place,
  or a `MusigError::ShareError` with the public key of the signer whose commitment does not match its precommitment.

### SignerAwaitingShares<C: MusigContext>

Fields:
- transcript: `Transcript`
- context: `C`
- R: `DecafPoint`
- counterparties: `Vec<CounterpartyCommitted>`

Function: `receive_shares(...)`

Input:
- `self`
- shares: `Vec<Scalar>`

Operation:
- Fail with `MusigError::BadArguments` unless the number of `shares` is the number of keys in the context.
- Call `verify_share(...)` on each of `self.counterparties`, with the received `shares`.
  This checks that the shares are valid, using the information in the `CounterpartyCommitted`.
  (Calling `receive_trusted_shares(...)` skips these two steps.)
- Make `s` = sum(`shares`).

Output:
- `Result<Signature, MusigError>`: `Ok(Signature)` if all the shares verify,
  or a `MusigError::BadArguments` for a wrong number of shares,
  or a `MusigError::ShareError` with the public key of the signer whose share fails to verify.
  The signer's own share is checked like the others, so that key is its own if the share at its position is not the one it sent.

Function: `receive_trusted_shares(...)`

This function does what `receive_shares(...)` does, except that it checks neither
the number of the shares nor their validity before it sums them up and returns the signature.
It therefore returns a `Signature` and not a `Result`, since it cannot fail.

## Protocol for counterparty state transitions

Counterparties are states that a signer keeps internally, one for each party of the protocol, the signer itself included.
They stand for the messages received from that party so far.

Counterparty state transitions overview:
```text
Counterparty{position, pubkey}
  ↓
.precommit_nonce(precommitment)
  ↓
CounterpartyPrecommitted{precommitment, position, pubkey}
  ↓
.verify_nonce(commitment)
  ↓
CounterpartyCommitted{commitment, position, pubkey}
  ↓
.verify_share(share, context, transcript)
  ↓
 s_i

s_total = sum{s_i}
R_total = sum{R_i}
Signature = {s: s_total, R: R_total}
```

### Counterparty

Fields:
- position: `usize`
- pubkey: `VerificationKey`

Function: `new(...)`

Input:
- position: `usize`
- pubkey: `VerificationKey`

Operation:
- Create a new `Counterparty` instance with the inputs.

Output:
- The new `Counterparty` instance.

Function: `precommit_nonce(...)`

Input:
- `self`
- precommitment: `NoncePrecommitment`

Operation:
- Create a new `CounterpartyPrecommitted` instance with the input precommitment.
- Future work: receive the public key (or the index) together with the precommitment in this function,
  and match it against the stored counterparties to make sure that the public key corresponds.
  This would allow messages to arrive out of order, and to be sorted on the party's end.

Output:
- `CounterpartyPrecommitted`

### CounterpartyPrecommitted

Fields:
- precommitment: `NoncePrecommitment`
- position: `usize`
- pubkey: `VerificationKey`

Function: `precommitted_to(...)`

Input:
- `&self`
- commitment: `&NonceCommitment`

Operation:
- Tell whether `self.precommitment = commitment.precommit()`.
  The precommitment of a commitment is a 32-byte hash of it: 32 challenge bytes with label "precommitment",
  read from a new transcript with the label "Musig.nonce-precommit" to which the commitment has been appended with label "R".

Output:
- `bool`. A signer uses it to find its own precommitment at its own position, and `verify_nonce(...)` uses it for every counterparty.

Function: `verify_nonce(...)`

Input:
- `self`
- commitment: `NonceCommitment`

Operation:
- Verify that `self.precommitment = commitment.precommit()`, by calling `precommitted_to(...)`.
- If verification succeeds, create a new `CounterpartyCommitted` with the input commitment.
- Else, return `Err(MusigError::ShareError)` with the public key of the counterparty.

Output:
- `Result<CounterpartyCommitted, MusigError>`.

### CounterpartyCommitted

Fields:
- commitment: `NonceCommitment`
- position: `usize`
- pubkey: `VerificationKey`

Function: `verify_share<C: MusigContext>(...)`

Input:
- `self`
- share: `Scalar`
- context: `&C`
- transcript: `&Transcript`

Operation:
- Verify that `s_i * G == R_i + c_i * X_i`, where
  `s_i` = share, `G` = [base point](#base-point), `R_i` = self.commitment,
  `c_i` = `context.challenge(self.position, &mut transcript.clone())`, `X_i` = self.pubkey.
- If verification succeeds, return `Ok(share)`.
- Else, return `Err(MusigError::ShareError)` with the public key of the counterparty.
  If the public key does not decode, return `Err(MusigError::InvalidPoint)`.

Output:
- `Result<Scalar, MusigError>`

## Modifications from the paper

### Using Merlin transcripts for hashing and randomness

The paper uses several hash functions: `H_agg` and `H_sig` in the multikey protocol, and `H` in the multimessage protocol.
We use Merlin transcripts in their place: what the paper feeds to a hash function is appended to a transcript,
and a challenge is read from the transcript where the paper takes a hash output.
The benefits of transcripts are described in this [blog post about Merlin transcripts](https://medium.com/@hdevalence/merlin-flexible-composable-transcripts-for-zero-knowledge-proofs-28d9fda22d9a).

A challenge scalar is 112 bytes read from the transcript and reduced modulo `ℓ`.
Points and scalars enter a transcript as their 56-byte encodings.

### Changing challenge definition for Multikey case

To have one multi-party signing protocol for both the Multikey and the Multimessage case,
the definition of the hash function `H_agg` in the Multikey case is changed from `a_i = H_agg(<L>, X_i)` to `a_i = H_agg(<L>, i)`.
This way the `.challenge(...)` functions of both cases depend on the index `i` of the public key, and not on the public key itself.
The safety of the protocol is not affected: `H_agg` also takes `<L>`, the encoding of the list of public keys, as an input,
so its output is bound to one particular public key of the list whether it takes `i` or `X_i`.

## Differences from the Ristretto crate

Apart from the group and its sizes, this crate behaves like the Ristretto-based `musig` in all but four places, where it differs on purpose.
None of them changes what a verifier computes or what goes into a transcript that a verifier sees.

1. **A round of the wrong length is refused.**
   `receive_commitments(...)` and `receive_shares(...)` return `MusigError::BadArguments` unless there is exactly one precommitment, one nonce commitment and one share for each key of the context.
   The Ristretto crate pairs the items with the keys and ignores what is left over on either side, so there the same calls return `Ok`:
   a key goes without its check, and a surplus nonce commitment is added to the nonce commitment sum.
   Code that relied on the lenient lengths gets the error here.

2. **A signer checks its own part.**
   `receive_commitments(...)` also returns `MusigError::BadArguments` if the signer's `position` is not that of a key of the context,
   if the key there is not the public key of the signer's private key,
   or if the precommitment or the nonce commitment at that position is not the one the signer sent.
   The Ristretto crate checks none of this and gives out a signature share.
   What comes of it there depends on the case:
   - A party that signs with a wrong private key shows up in the last round, as a `MusigError::ShareError` that names it.
   - So does a party that signs for a position other than that of its key, whether that is the position of another key or of none.
     The only key of a `Multikey` is the exception: its challenge does not depend on the position, and the signature comes out valid.
   - A signer whose own precommitment and nonce commitment were replaced signs for a nonce commitment sum that leaves its own nonce out.
     Its share then fails in the last round. If every party was given the replaced messages, every party names that signer, and so does the signer itself.
   - A signer that is not a party at all is not reported in any round.
     Started at a position beyond the last key and given the messages of the parties that hold the keys, it verifies them, adds up the shares and returns the signature of those parties.
     Here such an onlooker is refused like every other signer whose position is not that of its key.

3. **`sign_multi` draws its nonce later, and from every key.**
   The Ristretto crate forks the nonce generator off the transcript before the pairs are appended to it, and keys it with the first private key only.
   Here the generator is forked after the pairs have been appended, and is keyed with every private key, in the order of the pairs.
   A signature is verified in the same way; only the nonce is derived differently.

4. **A nonce commitment is printed as its encoding.**
   The `Debug` form of a `NonceCommitment` shows the 56-byte encoding of the point, which is what the other parties learn of it.
   The Ristretto crate derives `Debug`, which prints the coordinates the point is held in.
   Those are the coordinates that the multiplication by the secret nonce ended with, and they tell more about the nonce than the point does, so they should not reach a log.

## Security level

decaf448 gives about 224 bits of security against discrete-logarithm attacks.
The Merlin transcripts are built on STROBE-128, so the Fiat-Shamir transform caps the scheme at roughly the 128-bit level.
