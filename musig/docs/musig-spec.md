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

A transcript is an instance of the [Merlin](https://merlin.cool) construction,
which is itself based on [STROBE](https://strobe.sourceforge.io/) and [Keccak-f](https://keccak.team/keccak.html)
with a 128-bit security parameter.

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
The Merlin transcript is built on STROBE-128, whose security level is 128 bits,
so the Fiat-Shamir transform limits the protocols as a whole to roughly the 128-bit level.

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
    a[0] = ff0b0a5bfe15779b4be775c9ae233088d50eec0fc684fbb211a5689e6b45c735c7b922b2c7311cff69b9c1f59e53cf474df3d964dd5a273c
    a[1] = 0f629dd3bf7bfb9005016ad4d5bc5e26b13177a49e8ff437a5ce4be1be6d0c3da062656f6085fc220b92615b8279e784e6d6853f5eb76710
    a[2] = 606407b121edf2e1e867561e449fee38fd5d92de2c0e0227b5aaa8303d4882139e2088a8faeec9b0da377d85f8aaf008dc700c91059cd73d
    a[3] = 0363d22631e8667ae6d391aa2690f3d1ce09a56d9c8dd159314f282de7a032a30936aa829c2667b59bd01565164bc8e5a465f313e511e801

    X = 545ad1b1f57ffb13127de6ded094bfe7bfa1296e597842f30a1c6418527fe863057ae6a0a7a6f62be1903f3cbfced43cfdacb3b85303a805
    ```
2. [Multi-party signing](#multi-party-signing) with that aggregated key, where the message is the label of the transcript:
    ```
    T := Transcript("example transcript")
    ```
   The nonces, precommitments, nonce commitments and signature shares of the four parties are
    ```
    r[0] = 4290fadfe6bcfd594f73cc3100a7c4bf513989445b2c3683b8038d65e388215ccababc0c50e8690c64ecc36f56b87869d708f57a4dfbd911
    h[0] = 23d50234c0eb7b69b102e024483d97aa236d411a08786e61b28eb5529d6786c9
    R[0] = 5cf6a0c30660a63aeb8e717a7bf5526484fe92e5e379cda17712dc75a4aa238ba16443cb762586d74dbfda98c9f9683170a87a1e4a3e57e8
    s[0] = 1791a2a6e746e7b547282118ea34610a4765154a0b428b77890cb6086957d03179eb8ab90204b5ae09b3dd39232684ac7b4efee99cf18724

    r[1] = 3d38d33b5c8b9c403ecb5fc0401b9b57b7cc079dec5e7bd0147eaf1c41ccdd299aff33d43c6d5990cda020f1db55e2d8f1dbe611b165b53b
    h[1] = 2a6e27a8d2e453db52b09c403608c1380fce9ac101fb962675f13e2c7ee2868a
    R[1] = 443bdde8a83191748fe7cfdaaf45034ea7d6d29f100f6e812fc555459ef17b70c8beac631851914b81bacd3977e0d008a9472a40ff284a81
    s[1] = 1f9d8ffdae3f424ecb0ac9019a407e1e4fd31dab996572f69b7a4ab4cdc90d02411944d45d542773852449bb0708b0afebe706cf439b371f

    r[2] = f5e3f4c74eb40b1664167594ea9cf1263527d2b5a83857f6638045b92cc0564492b14f6cb1230c62d75d677aa93e2c5f38c3d9d882c38f1b
    h[2] = 1fdff07e5bb52200505a6c07820a9917d6425b36fa5291a67f6363ed2dcab033
    R[2] = 5a0226d1456ddc84cfe974f0b136ece7b7923ecff36daabcf371ca3774b8b6019138dc901aa41f7f4251f71e18743f848c4970528746c8d2
    s[2] = 5e4149c79f0f6bee2128dc8161e5ca9de5a28b2586ae4606885297f82c307e82431b76b4987e718aee8ac60f3259770ff3d6465c29a2b508

    r[3] = 2052c16eec660c227298eb3a6bff75c99faf9f140bd11ba1324074d1bc583f12b6d8b3f63753de1517f6d30546a502d6699acb962556c50b
    h[3] = 2fb600aa321528808a902701046897787ed29f53ffec1b71b20150851d586323
    R[3] = 6c0d60a6a4d801f37a193edc9c423bb2f9012ce9f0ae3a6e52d77d2ca30fec3f5f1c7e905ffff2472fa2b725ca8d35cbb66e6e0f87d16e11
    s[3] = 1723c8779ee6ccaed0c86b6398620138ab7c21469d808f7c783c9dd52126b05ac0dc294247d53797b3a2745c180fd481f456b6f5f493eb15
    ```
   and the signature, a single-message signature for the aggregated key `X`, is
    ```
    R = 64b461954810fe44c36a0724a4bcfb334927f0d49f052be5d4b413485fb5fc2bc6fe51a4e5089fd2e2d70121642c67ed228587b802824263
    s = b84deb3742bae87db0946c710bfb3edd96210ab27efb842c3cf26a0e86770c11befc6e8440ac85433105626175967fed4e64020bffc26022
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
    r = cb710612f093f5a59c6b9482a60e571fad4e953a2f99c5159a79419de25d2a3f6e260afa3b326a7cfca6c7b13a78978a748f509c9d329b18
    R = 18937d0b7541afcc7de4a04c76683702a41007a1b628ed617f5822813ae0d1559e09ae3cd1bdef068501dc055cbfcd97b4f1c4ae0a238140
    s = 2352e810edafcc0bba7de331bb8137a99f8979ed249f51c32a306320814a9cc93d3b17d46f21933b4a8dc7f459e876871cf926b990b23c36
    ```
