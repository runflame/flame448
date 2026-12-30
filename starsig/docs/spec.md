# Starsig specification

Starsig is a Schnorr signature protocol over the [decaf448](https://www.rfc-editor.org/rfc/rfc9496) group.
The message, the verification key and the nonce commitment are bound to the signature
through a [Merlin transcript](https://merlin.cool).

* [Scalar](#scalar)
* [Point](#point)
* [Base point](#base-point)
* [Signing key](#signing-key)
* [Verification key](#verification-key)
* [Signature](#signature)
* [Transcript](#transcript)
* [Signature protocol](#signature-protocol)
* [Nonce generation](#nonce-generation)
* [Signing a byte string](#signing-a-byte-string)
* [Batch verification](#batch-verification)
* [Security level](#security-level)
* [Test vectors](#test-vectors)

### Scalar

A _scalar_ is an integer modulo the order of the decaf448 group,

```
ℓ = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885
```

A scalar is encoded as a 56-byte string, the little-endian form of its representative in the range `[0, ℓ)`.

This canonical encoding is the only valid one. A decoder rejects 56 bytes that stand for a number of `ℓ` or more.

### Point

A _point_ is an element of the decaf448 group of [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496), section 5.
The group has prime order `ℓ`, so there is no cofactor to account for.

A point is encoded as a 56-byte string by the Encode function of RFC 9496, section 5.3.2.
Every point has exactly one encoding, and the Decode function of section 5.3.1 rejects every other string.

### Base point

The canonical generator of decaf448, in encoded form:

```
B = 6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333
```

### Signing key

A [scalar](#scalar) `x`, kept secret by the signer. Its encoding is 56 bytes long.

### Verification key

A [point](#point) against which a [signature](#signature) is verified.
It is the [base point](#base-point) `B` multiplied by the [signing key](#signing-key) `x`:

```
X = x·B
```

A verification key is encoded as the 56-byte encoding of that point.
Keys are handled in the encoded form; a key whose bytes are not the encoding of a point is not rejected up front, but no signature verifies against it.

The identity point, whose encoding is 56 zero bytes, is the verification key of the signing key `0`.
The protocol does not reject it, and anyone can sign for it: with `X` the identity, the relation of step 10 of the [signature protocol](#signature-protocol)
is `s·B == R`, which `R = r·B` and `s = r` satisfy for any `r` and any message.
An application that takes a signature for an authorization must reject this key itself.

### Signature

A pair of a [point](#point) `R` and a [scalar](#scalar) `s`:

```
(R, s)
```

It proves knowledge of the signing key behind a [verification key](#verification-key) in the context of a message.
The signature is bound to the key and to the message, but contains neither.

A signature is encoded as a 112-byte string: the 56-byte encoding of `R` followed by the 56-byte encoding of `s`.

A decoder rejects strings of any other length and strings in which `s` is not canonical.
It does not decode `R`. That happens during verification, which fails if `R` is not the encoding of a point.

### Transcript

The [workspace fork of Merlin](../../merlin/README.md) initializes
[STROBE-256/1600](https://strobe.sourceforge.io/specs/) with cSHAKE256,
the customization string `STROBEv1.0.2` and the protocol label `Merlin v1.0`.

The protocol uses a transcript for the Fiat-Shamir transform: everything that the challenge must depend on is appended to it, and the challenge is read from it.

The operations on a transcript are these. Each takes a label for domain separation.

1. **Initialize** a transcript:
    ```
    T := Transcript(label)
    ```
2. **Append bytes** of any length:
    ```
    T.append(label, bytes)
    ```
3. **Challenge bytes**: read a string of the given size that depends on everything appended so far:
    ```
    T.challenge_bytes<size>(label) -> bytes
    ```
4. **Challenge scalar**: read 112 challenge bytes and reduce them, as an 896-bit little-endian integer, modulo the group order `ℓ`:
    ```
    T.challenge_scalar(label) -> scalar
    T.challenge_scalar(label) == T.challenge_bytes<112>(label) mod ℓ
    ```

Points and scalars are appended as their 56-byte encodings.

### Signature protocol

A signature is a Schnorr proof of knowledge of the [signing key](#signing-key) `x`
behind a [verification key](#verification-key) `X`, made non-interactive with a transcript that holds the _message_.

1. Prover and verifier each have a [transcript](#transcript) `T` to which the message being signed has already been appended.
   The protocol does not say how: any sequence of transcript operations that both sides perform alike is a message.
2. Both append the domain separator of the protocol and the verification key `X`, which the prover computes as `X = x·B`:
    ```
    T.append("dom-sep", "starsig v1")
    T.append("X", X)
    ```
3. The prover chooses a secret _nonce_, a [scalar](#scalar) `r` (see [nonce generation](#nonce-generation)).
4. The prover commits to the nonce:
    ```
    R = r·B
    ```
5. The prover sends `R` to the verifier.
6. Both append the nonce commitment:
    ```
    T.append("R", R)
    ```
7. Both read the challenge scalar `c`:
    ```
    c = T.challenge_scalar("c")
    ```
8. The prover computes the response, which blinds the signing key with the nonce:
    ```
    s = r + c·x
    ```
9. The prover sends `s` to the verifier.
10. The verifier decodes `X` and `R`, rejects the signature if either fails to decode, and checks the relation:
    ```
    s·B  ==  R + c·X
    ```

The signature is the pair `(R, s)` of steps 5 and 9.

### Nonce generation

The nonce `r` must be unpredictable, and the same nonce must never be used with two different challenges:
either failure reveals the signing key.
A verifier cannot tell how a nonce was made, so this section binds signers only.

The signer draws the nonce from the transcript's own random number generator, as Merlin defines it.
The generator is forked off the transcript `T` of step 1, as it stands before step 2,
then keyed with the signing key and with 32 bytes from the system's random number generator:

```
rng = T.build_rng()
       .rekey_with_witness_bytes("x", x)
       .finalize(system_rng)
r = rng.bytes<112>() mod ℓ
```

Here `x` is the 56-byte encoding of the signing key, and the 112 bytes are reduced as an 896-bit little-endian integer.

The nonce therefore depends on the message, on the signing key and on fresh entropy.
If the system's generator is weak or repeats itself, different messages still get unrelated nonces, and the nonce stays unpredictable to anyone without the signing key.

### Signing a byte string

When the message is a single byte string, it is signed under a label chosen by the application.
The transcript of step 1 is then:

```
T := Transcript("Starsig.sign_message")
T.append(label, message)
```

### Batch verification

The check of step 10 can be written as a sum of products that must be the identity point:

```
(-s)·B + 1·R + c·X  ==  0
```

A _statement_ is any equation of that shape, with one coefficient for the base point and any number of other terms:

```
a·B + b_1·P_1 + … + b_k·P_k  ==  0
```

To check `n` statements at once, the verifier draws a random scalar `z_i` for each statement, multiplies the statement by it, and checks the sum of them all:

```
(z_1·a_1 + … + z_n·a_n)·B + Σ_i Σ_j (z_i·b_ij)·P_ij  ==  0
```

Each `z_i` is 112 bytes from a cryptographically secure random number generator, reduced modulo `ℓ`.
The factors must not be known to whoever supplies the statements, so a verifier never reuses them and never derives them from public data alone.

The batch is rejected if the sum is not the identity or if any point of any statement fails to decode.
An empty batch is accepted.

If every statement holds, the batch is accepted.
If at least one does not, the batch is accepted only if the factors happen to cancel the errors, which has a probability of about 2^-446.
Without the factors, statements that are false one by one could be chosen to cancel each other.

A batch verification says whether all statements hold. When it fails, it does not say which statement is to blame.

For `n` signatures the sum has `2n + 1` terms: one for the base point, and `R` and `X` of each signature.
The same form takes the statements of other protocols, such as multi-key signatures with one term for each key, so that they can share a batch with plain signatures.

A verifier that collects statements over time may record how many it has collected and later return to that state,
which discards the statements added in between and nothing else.
The factors drawn for the discarded statements are not used again.

### Security level

The decaf448 group offers about 224 bits of security against the computation of discrete logarithms.
Merlin uses STROBE-256/1600 for Fiat-Shamir challenges.

### Test vectors

Each vector gives a signing key, the transcript of step 1, the verification key `X`, and a signature as its two halves `R` and `s`.
The 112-byte encoding of the signature is `R` followed by `s`. All byte strings are in hex.

The signatures were made with a fixed stand-in for the system's random number generator, so a signer is not expected to reproduce them.
A verifier must accept each of them.

1. The signing key is `1`, and the message is the label of the transcript:
    ```
    T := Transcript("example transcript")

    X = 6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333
    R = 44e3e98c1a01d2c74c35ba8722410c68c7fdf21b80e21a4a8622a8e84d8f7d7e5f880786f6be07185b11b5ca6a8686fee999a614309b3297
    s = 2714e2edf23628067da8146468920ed125f07ecc80fc70c179762495270cf80228cf7242ea025be9d20ea759d3102273146bcc41adea1616
    ```
2. The signing key is the 112-byte string of bytes `0x42`, reduced modulo `ℓ` as a little-endian integer.
   The message is a [byte string](#signing-a-byte-string):
    ```
    T := Transcript("Starsig.sign_message")
    T.append("note", "decaf448 starsig test vector")

    X = 2463a79b320fbdb793438d838936fc65c922e4e132f26a93ffe5972c1f281ca15f6ce618bd975a0d539d0c0cd2a3d228eec6cdb7ffcdb29e
    R = e6a510fc60719795b88a959b59d1481ead247b14bd4560e4c1e1d432b8de7645776d395b0e8b5011125aa9c117e757fb425dd3336b131463
    s = 671a97f0511679eea61035c69eff103544ea73838fb02c97414070d47c8484ce33260acd41f7283f09d18853be098cbef1a7593922d55e3c
    ```
3. The signing key is `ℓ - 1`, and the message is the empty byte string:
    ```
    T := Transcript("Starsig.sign_message")
    T.append("empty", "")

    X = 00000000000000000000000000000000000000000000000000000000fdffffffffffffffffffffffffffffffffffffffffffffffffffffff
    R = 140a1e33e4e079e2a84daf7d7f5e2991d2598cfb0c8cb18d3c2e7451a364bb417563cab3526f89014b99973ddff86467addbae196d609108
    s = 2748ed949edb7a109c4ff5d6b88aaf63ea85974a21fddb00841bb1c24bca1839a8ed386f6758a2f6d920f0d758bb612d30727137445f4402
    ```
