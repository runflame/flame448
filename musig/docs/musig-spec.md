# MuSig specification

This is a technical specification of the single-message and multi-message signature protocols,
of key aggregation and of multi-party signing,
implemented with the [decaf448](https://www.rfc-editor.org/rfc/rfc9496) group and [Merlin transcripts](https://merlin.cool).

* [Definitions](#definitions)
* [Single-message signature](#single-message-signature)
* [Multi-message signature](#multi-message-signature)
* [Key aggregation](#key-aggregation)
* [Multi-party signing](#multi-party-signing)
* [Security level](#security-level)
* [Test vectors](#test-vectors)

## Definitions

### Scalar

A _scalar_ is an integer modulo the order of the decaf448 group,

```
ℓ = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885
```

A scalar is encoded as a 56-byte string, the little-endian form of its representative in the range `[0, ℓ)`.

Every scalar is required to be in this canonical (reduced) form.

### Point

A _point_ is an element of the decaf448 group of [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496), section 5.
The group has prime order `ℓ`.

A point is encoded as a 56-byte string by the Encode function of RFC 9496, section 5.3.2.
Every point has exactly one encoding, and the Decode function of section 5.3.1 rejects every other string.

### Base point

The decaf448 base point in encoded form:

```
B = 6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333
```

### Verification key

A [point](#point) that stands for a key against which a [signature](#signature) is verified.

A verification key is the [base point](#base-point) `B` multiplied by a secret [scalar](#scalar) `x`, the _signing key_:

```
X = x·B
```

A verification key is encoded as the 56-byte encoding of that point.

The identity point, whose encoding is 56 zero bytes, is the verification key of the signing key `0`, which is no secret.
None of the protocols rejects it, and it stands for nobody: a term `c·X` with `X` the identity vanishes from every relation a verifier checks.
An application that takes a signature for the consent of the owner of every key must reject this key itself.

### Signature

A pair of a [point](#point) `R` and a [scalar](#scalar) `s` that proves knowledge of the signing key
for a given message and [verification key](#verification-key).
A signature is _bound_ to the message and to the verification key, but they are not part of the signature data.

```
(R,s)
```

A signature is encoded as a 112-byte string: the 56-byte encoding of `R` followed by the 56-byte encoding of `s`.

### Transcript

The [workspace fork of Merlin](../../merlin/README.md) initializes
[STROBE-256/1600](https://strobe.sourceforge.io/specs/) with cSHAKE256,
the customization string `STROBEv1.0.2` and the protocol label `Merlin v1.0`.

The signature protocols use a transcript to perform the Fiat-Shamir transform.

A transcript has the following operations, each of which takes a label for domain separation:

1. **Initialize** a transcript:
    ```
    T := Transcript(label)
    ```
2. **Append bytes** of arbitrary length:
    ```
    T.append(label, bytes)
    ```
3. **Challenge bytes**:
    ```
    T.challenge_bytes<size>(label) -> bytes
    ```
4. **Challenge scalar** is defined as 112 challenge bytes, reduced as an 896-bit little-endian integer modulo the group order `ℓ`:
    ```
    T.challenge_scalar(label) -> scalar
    T.challenge_scalar(label) == T.challenge_bytes<112>(label) mod ℓ
    ```

Points and scalars are appended as their 56-byte encodings.
An integer is appended as `LE64(n)`, its 8-byte little-endian encoding.

`copy(T)` is a transcript in the same state as `T`. Operations on the copy do not affect `T`.

## Single-message signature

A single-message signature is a Schnorr proof of knowledge of a secret [scalar](#scalar) `x`
that corresponds to some [verification key](#verification-key), in the context of some _message_.

The protocol is the following:

1. Prover and verifier obtain a [transcript](#transcript) `T` that is assumed to be already bound to the _message_ being signed.
2. Prover and verifier both append the domain separator of the protocol and the verification key `X` (computed by the prover as `X = x·B`):
    ```
    T.append("dom-sep", "starsig v1")
    T.append("X", X)
    ```
3. Prover creates a _secret nonce_: a randomly sampled [scalar](#scalar) `r` (see [nonce generation](#nonce-generation)).
4. Prover commits to its nonce:
    ```
    R = r·B
    ```
5. Prover sends `R` to the verifier.
6. Prover and verifier write the nonce commitment `R` to the transcript:
    ```
    T.append("R", R)
    ```
7. Prover and verifier compute a Fiat-Shamir challenge scalar `c` using the transcript:
    ```
    c = T.challenge_scalar("c")
    ```
8. Prover blinds the secret scalar `x` using the nonce and the challenge:
    ```
    s = r + c·x
    ```
9. Prover sends `s` to the verifier.
10. Verifier decodes `X` and `R`, rejects the signature if either fails to decode, and checks the relation:
    ```
    s·B  ==  R + c·X
    ```

This is the protocol of the `starsig` crate, whose specification covers it in more detail.

### Nonce generation

The nonce `r` must be unpredictable, and must never be used with two different challenges: either failure reveals the signing key.
A verifier cannot tell how a nonce was made, so this section binds signers only.

The signer draws the nonce from the transcript's own random number generator, as Merlin defines it.
The generator is forked off the transcript `T`, then keyed with a signing key
and with 32 bytes from the system's random number generator:

```
rng = T.build_rng()
       .rekey_with_witness_bytes(label, x)
       .finalize(system_rng)
r = rng.bytes<112>() mod ℓ
```

Here `x` is the 56-byte encoding of the signing key, and the 112 bytes are reduced as an 896-bit little-endian integer.
Where `T` is forked, and what the generator is keyed with, depends on the protocol:

* In the single-message protocol, `T` is forked as it stands at step 1, before the protocol appends anything to it.
  The label is `"x"`.
* In the [multi-message](#multi-message-signature) protocol, `T` is forked as it stands after step 2 of that protocol,
  when it holds every key and every submessage. The generator is keyed with all the signing keys, in the order of the keys,
  each under the label `"x_i"`:
    ```
    rng = T.build_rng()
           .rekey_with_witness_bytes("x_i", x[0])
           ...
           .rekey_with_witness_bytes("x_i", x[n-1])
           .finalize(system_rng)
    ```
* In [multi-party signing](#multi-party-signing), each party forks its `T` as it stands at step 1 of that protocol,
  and keys the generator with its own signing key `x[i]` under the label `"x_i"`.

The nonce of a prover that signs alone therefore depends on everything that its challenges depend on, on all of its signing keys and on fresh entropy.
If the system's generator is weak or repeats itself, such a prover uses a nonce again only to make the same signature again,
and the nonce stays unpredictable to anyone who lacks even one of the signing keys.
Multi-party signing has no such second line of defence: the challenge of a party also depends on the nonces of the other parties,
which its own nonce cannot be bound to, so there the system's generator must not fail.

## Multi-message signature

A multi-message signature is a Schnorr proof of knowledge of a set of secret [scalars](#scalar)
that correspond to a set of [verification keys](#verification-key), in the context of some _message_
and of a list of per-key _submessages_. The goal of the protocol is to let each signer safely verify
only its own submessage and ignore the submessages of the other signers.

1. Prover and verifier obtain a [transcript](#transcript) `T` that is assumed to be already bound to the _message_ being signed.
2. Prover and verifier both append the domain separator of the protocol, and the `n` verification keys `X[i]` and submessages `m[i]` in order:
    ```
    T.append("dom-sep", "musig-multimessage v1")
    T.append("n", LE64(n))
    T.append("X", X[0])
    T.append("m", m[0])
    ...
    T.append("X", X[n-1])
    T.append("m", m[n-1])
    ```
3. Prover creates a _secret nonce_: a randomly sampled [scalar](#scalar) `r` (see [nonce generation](#nonce-generation)).
4. Prover commits to its nonce:
    ```
    R = r·B
    ```
5. Prover sends `R` to the verifier.
6. Prover and verifier write the nonce commitment `R` to the transcript:
    ```
    T.append("R", R)
    ```
7. Prover and verifier compute a Fiat-Shamir challenge scalar `c[i]` for each `i`th key, using a _copy_ of the transcript `T`:
    ```
    T’ = copy(T)
    T’.append("i", LE64(i))
    c[i] = T’.challenge_scalar("c")
    ```
8. Prover blinds the secret scalars `x[i]` using the nonce and the challenges `c[i]`:
    ```
    s = r + sum{c[i]·x[i]}
    ```
9. Prover sends `s` to the verifier.
10. Verifier decodes `R` and every `X[i]`, rejects the signature if any of them fails to decode, and checks the relation:
    ```
    s·B  ==  R + sum{c[i]·X[i]}
    ```

The transcript `T` itself is left in the state of step 6.

A prover needs at least one key. A verifier that is given no keys (`n = 0`) checks `s·B == R`, a relation that anyone can satisfy:
such a signature authorizes nothing.
Likewise a key `X[i]` that is the identity point adds nothing to the relation of step 10:
the owners of the other keys, or anyone if there are none, can make the signature whatever the submessage `m[i]` is.

## Key aggregation

Key aggregation turns an ordered list of `n` [verification keys](#verification-key) `X[i]` into one verification key `X`,
for which the owners of the keys can sign only together (see [multi-party signing](#multi-party-signing)).
It is done offline: all it takes is the list of keys.

1. If the list is empty, aggregation fails.
2. If the list has one key, that key is the aggregated key, and its _factor_ `a[0]` is one:
    ```
    X = X[0]
    ```
   The key is not decoded.
3. Otherwise, a transcript is bound to the whole list of keys:
    ```
    L := Transcript("Musig.aggregated-key")
    L.append("n", LE64(n))
    L.append("X", X[0])
    ...
    L.append("X", X[n-1])
    ```
4. The factor `a[i]` of each `i`th key is a challenge scalar read from a _copy_ of the transcript `L`:
    ```
    L’ = copy(L)
    L’.append("i", LE64(i))
    a[i] = L’.challenge_scalar("a_i")
    ```
5. Every `X[i]` is decoded, and aggregation fails if any of them fails to decode. The aggregated key is
    ```
    X = sum{a[i]·X[i]}
    ```

The signing key of the aggregated key is `x = sum{a[i]·x[i]}`. Nobody is meant to hold it.

A key `X[i]` that is the identity point is aggregated like any other. It adds nothing to the sum of step 5,
and anyone can take the place of its owner in [multi-party signing](#multi-party-signing), with the signing key `0`.

A signature for an aggregated key is a [single-message signature](#single-message-signature) and is verified as one.
The verifier does not need to know that the key is aggregated.

## Multi-party signing

When the prover consists of several independent parties, each of the signature protocols above
is amended with a multi-round computation of the nonce commitment, which keeps any one of the signers
from choosing its nonce with the nonces of the others in view.

The parties sign in a _context_ that is known to all of them and is one of the following:

* an aggregated key `X` with the list of keys `X[i]` it is [made of](#key-aggregation), for a [single-message signature](#single-message-signature);
* a list of pairs of a key `X[i]` and a submessage `m[i]`, for a [multi-message signature](#multi-message-signature).

There are `n` parties. The `i`th party holds the signing key `x[i]` of the `i`th key of the context.
Each party sends three messages to all the others, and each message is processed together with the messages
of the same round from all the parties, in the order of the keys.
Every round takes exactly `n` messages, one from each party.
A party that is given more or fewer precommitments or nonce commitments does not send a signature share,
and a party that is given more or fewer shares does not output a signature: it stops without blaming anyone.
Otherwise a key could go without its check, or a nonce commitment that no precommitment stands for could enter the sum of step 7.

A party also stops without blaming anyone, before it sends a signature share, in each of these cases:

* its position `i` is not that of a key of the context, or the key `X[i]` is not `x[i]·B`;
* the precommitment it was given for its own position is not the `h[i]` it sent, or the nonce commitment is not the `R[i]` it sent.

Otherwise the party would sign for a key that is not its own,
or for a sum of nonce commitments that leaves its own out, with a challenge that its nonce had no part in.

1. Each party obtains a [transcript](#transcript) `T` that is assumed to be already bound to the _message_ being signed.
2. Each party creates a _secret nonce_ `r[i]`, as in [nonce generation](#nonce-generation), and commits to it:
    ```
    R[i] = r[i]·B
    ```
3. Each party computes a _precommitment_ `h[i]`, a 32-byte hash of its nonce commitment:
    ```
    P := Transcript("Musig.nonce-precommit")
    P.append("R", R[i])
    h[i] = P.challenge_bytes<32>("precommitment")
    ```
4. Each party sends `h[i]` to the other parties, and waits until it has the precommitments of all the parties.
5. Each party sends `R[i]` to the other parties, and waits until it has the nonce commitments of all the parties.
6. Each party checks that every received `R[j]` hashes, as in step 3, to the precommitment `h[j]` that it received before.
   If one does not, the party stops and blames the `j`th party.
7. Each party adds up the nonce commitments:
    ```
    R = sum{R[j]}
    ```
8. Each party appends the context to its transcript, as step 2 of the respective signature protocol does.
   For an aggregated key:
    ```
    T.append("dom-sep", "starsig v1")
    T.append("X", X)
    ```
   For a multi-message signature:
    ```
    T.append("dom-sep", "musig-multimessage v1")
    T.append("n", LE64(n))
    T.append("X", X[0])
    T.append("m", m[0])
    ...
    T.append("X", X[n-1])
    T.append("m", m[n-1])
    ```
9. Each party writes the sum of the nonce commitments to the transcript:
    ```
    T.append("R", R)
    ```
10. The challenge `c[j]` of the `j`th key is now defined for every `j`.
    For an aggregated key, it is the challenge of the single-message signature multiplied by the factor of the key:
    ```
    c = T.challenge_scalar("c")
    c[j] = c·a[j]
    ```
    For a multi-message signature, it is the challenge of step 7 of that protocol:
    ```
    T’ = copy(T)
    T’.append("i", LE64(j))
    c[j] = T’.challenge_scalar("c")
    ```
11. Each party blinds its signing key using its nonce and its own challenge, into its _signature share_:
    ```
    s[i] = r[i] + c[i]·x[i]
    ```
12. Each party sends `s[i]` to the other parties, and waits until it has the shares of all the parties.
13. Each party checks every received share against the nonce commitment and the key of its sender:
    ```
    s[j]·B  ==  R[j] + c[j]·X[j]
    ```
    If one does not pass, the party stops and blames the `j`th party.
14. Each party adds up the shares:
    ```
    s = sum{s[j]}
    ```

The signature is the pair `(R, s)`, and every party arrives at the same one.
It satisfies the relation of step 10 of the respective signature protocol,
because `sum{c[j]·X[j]}` is `c·X` for an aggregated key `X = sum{a[j]·X[j]}`.

At the end, the transcript of every party is in the state in which the verifier of the signature leaves its own.

A party that holds all the signing keys may skip the checks of step 13.

The blame of steps 6 and 13 falls on the first party whose message fails a check.
That is the party at fault only if all the parties were given the same messages in every round,
which this protocol does not see to: it takes a broadcast channel, or a round in which the parties compare what they received.
A party that sends different nonce commitments, with the precommitments that go with them, to different parties passes step 6 everywhere.
The honest parties then arrive at different sums `R` and so at different challenges,
each finds at step 13 that the share of another honest party does not pass, and blames it; nobody blames the party that caused it.
No signature comes out, and the shares that party has collected do not add up to one.

## Security level

The decaf448 group offers about 224 bits of security against the computation of discrete logarithms.
Merlin uses STROBE-256/1600 for Fiat-Shamir challenges.

## Test vectors

All byte strings are in hex.

The signing keys are the scalars `x[0] = 1`, `x[1] = 2`, `x[2] = 3` and `x[3] = 4`. Their verification keys are

```
X[0] = 6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333
X[1] = c898eb4f87f97c564c6fd61fc7e49689314a1f818ec85eeb3bd5514ac816d38778f69ef347a89fca817e66defdedce178c7cc709b2116e75
X[2] = a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc
X[3] = b46f1836aa287c0a5a5653f0ec5ef9e903f436e21c1570c29ad9e5f596da97eeaf17150ae30bcb3174d04bc2d712c8c7789d7cb4fda138f4
```

The nonces were drawn as [nonce generation](#nonce-generation) says, with a fixed stand-in for the system's random number generator.
A signer is not expected to arrive at the same nonces. They are listed so that everything that follows from them can be computed again.

1. [Key aggregation](#key-aggregation) of the four keys gives the factors and the aggregated key
    ```
    a[0] = ac143ea50523dfed8a2226e4ac90f166eba866c9c5692dd6befd773afe2fa47cbf2006248aaa0d0679957bcc8fdf11fff14118a51823e11d
    a[1] = 6705367f9a80f4632c191d1403ceb2968109e3302596b9dae2e6e3ec5bd1b7f09c1012c3f87c6e005df9b4afffc1021d2c7da06c34a5e007
    a[2] = 0355b6866b27d22467a530f4d2eb2d35e0d3edfb9147fb5d49ebb36d5e1bb73df74eaf2cb94faa42124e989042f0b5fcb06255770c5a5216
    a[3] = 7a99e2cf49aa9bbe6ca7e7756a8794406680705f133637d4e9cf072ed2c236c6d8da3da6d4a32bc7795743c97c2df1c621b9979e0294bf3e

    X = 168a8c026b4995efb2318e43a3660c43242d412cfe120b48c9f7e551de7d6394c08dfdcc155a52832b7671241d59035cf42f8d80ca563abb
    ```
2. [Multi-party signing](#multi-party-signing) with that aggregated key, where the message is the label of the transcript:
    ```
    T := Transcript("example transcript")
    ```
   The nonces, precommitments, nonce commitments and signature shares of the four parties are
    ```
    r[0] = bef270ac8f079bae1b6bb1bb0ab09778c82358ec83e5fb5edaaf91743977f8fb177cd6d81438d186a70a44a7199e5c341afdc3e92f681e23
    h[0] = cf70c3f2dd30d63a4cd1d1b659244b681698b224a4f57ef4592fcb66f40f6943
    R[0] = faf828ec6713061ce528de621c3add7a6f660775adf0af2dfe3cc0c30bd9ab8dc0a8d7a58a4cb79796de1fe8c95969d3cd59f5f1a7681bf4
    s[0] = 45de15f0e269d6cdd3287b1c4e815ef2666b36f4535827ebf86101fa7508aa9907f6f6cba599b7a14202d101600a12978abc13c64a3e2030

    r[1] = 6f23709f788c8c927fa7d03fcd4f4499476c647ad34c25e09cfdda50ec49df91702ea0c6d7a10f46ab7443e4151da208d0d482577bb1f319
    h[1] = b60a2b9bdad92fa53e34bef8d6f956ae8ec2e3e64ee3e65a464241882bdcff15
    R[1] = c68060febaa1bfe16e446b2304eabb4dd16d5dba336b65986b7d2a34a6041080669529db478698988d432f2c8f2ed86d4b598b0514f7a13f
    s[1] = 3518e8c7db848d6e59f5021ad0a23036c8e9d894c3ae69b581edd99eb869a6ff75d32e684c03365222af25797196e527bf0c78384497e236

    r[2] = cfbce870ca8eba4234e0d63ef1659e147ab2c01868768288ea201407d50586cf52721a3c7e4534469b30e37d330f6c9cfd8232c0ae95e206
    h[2] = 4f9444fea34dbae3f119ec6b14695edd3a47b2a9982b8a027e1071733a417a15
    R[2] = cc700a0d7b33c49bf1a3a6830fab50e96cd01a5f914031cfbc46afd2e4bb6c578ad87a4faa71d157b31cfb7aec4bb87e0553212318b3b8cf
    s[2] = f2f6acfa61dd8830b735fb8e3acfac87ff640f9f3a3ffdf38a981e82321aa2475038d16785802da21e3178d0a813c4316d3b845d18eb4626

    r[3] = bfa7db81a98394d376b8c95f3c74c0b7389df57fc84aa0900a4f9cc8f73c9adbce0b98828efce816cfa0e41d6ac2b091cff7c0c97b1d1338
    h[3] = 0118b07383f1121fb0dc5c88f285e9d46862e63c2458e523fbbf9f8ae88fb148
    R[3] = f255955d284a4dd7381d0c3167e34cacc46b878b6459bba5c7c4ee1536550e2f3dbcce019262682f9263508e6e78aa4e042c989b5a553a18
    s[3] = da304b2e5e2200ee4efb61b037f874caa3e92b4f2a0312e45116cae4993ba3468087c77bba112bdee0a3edc8534126b8b3529270339cf826
    ```
   and the signature, a single-message signature for the aggregated key `X`, is
    ```
    R = e2d319aa67697a13b90e545ce01ba2446e866828c20461d60c8ba80308e80afe42b5688c0401c937e9132300b351b656ee04658cb14a31fa
    s = 6094458a5969fb138930505aab66d737b2369e19e99202f083b62f06fcc795274e89be17322f467464865c14cef5e1a86a57a2ccda5c4234
    ```
3. A [multi-message signature](#multi-message-signature) by a prover that holds the four signing keys.
   The message is again the label of the transcript, and the submessages are the 8-byte ASCII strings shown:
    ```
    T := Transcript("example transcript")

    m[0] = "message1"
    m[1] = "message2"
    m[2] = "message3"
    m[3] = "message4"
    ```
   The nonce and the signature are
    ```
    r = c4e1d194374e89decf6a6065910774158d621dbb53eaa2b2ab7f08565c761afee1eaa149f007f5ba5b9bb0ed10736a6713b23e26d9d18802
    R = 442f15c0207239a1ac5207293e8579afae77fcf43320f2b05ef019ca492e9ea29e545ccae692ffab8598f1d123a746aba41e92782a564cf7
    s = 4e153b6cf86adcd75e96da94f539c0469c5ded4b3808c91a65da5e5a5ebe548b9a6e92dd86e0996adac2ce8a2a910d18609e5bd67265161f
    ```
