The `range_proof_mpc` module contains the API of the multiparty computation protocol in which several parties jointly create one aggregated range proof.

Range proofs are the only proofs that can be aggregated this way. There is
no aggregation of constraint system proofs.

API for the aggregated multiparty computation protocol
------------------------------------------------------

An aggregated range proof for \\(m\\) values is created by \\(m\\) parties
and one dealer. Each party holds one secret value and tells it to nobody.
The dealer holds no secrets: it collects the messages of the parties,
derives the challenges from them and puts the proof together. The parties
and the dealer may be parts of one program or sit on different machines.
In both cases the protocol is driven through the types of three modules:
the states of a party are in [`party`](crate::range_proof_mpc::party), the states of the dealer in
[`dealer`](crate::range_proof_mpc::dealer), and what they send to each other in [`messages`](crate::range_proof_mpc::messages).

```text
    Party j, one of m                                      Dealer

    Party::new(v, v_blinding, n)                           Dealer::new(n, m)
      |                                                      |
      | assign_position(j)                                   |
      |                                                      |
      |------------ BitCommitment (V_j, A_j, S_j) ---------->|
      |                                                      | receive_bit_commitments
      |<----------- BitChallenge (y, z) ---------------------|
      |                                                      |
      | apply_challenge                                      |
      |                                                      |
      |------------ PolyCommitment (T_1_j, T_2_j) ---------->|
      |                                                      | receive_poly_commitments
      |<----------- PolyChallenge (x) -----------------------|
      |                                                      |
      | apply_challenge                                      |
      |                                                      |
      |------------ ProofShare ----------------------------->|
                                                             | receive_shares
                                                             v
                                                           RangeProof
```

The same exchange is drawn as a figure, with the contents of every
message, in `docs/assets/aggregated-range-proof.svg` in the sources of the
crate.

The protocol begins with \\(m\\) parties and a dealer.
[`Party::new`](crate::range_proof_mpc::party::Party::new) takes the secret value of the party, the
blinding factor of its commitment and the bitsize \\(n\\) of the range.
[`Dealer::new`](crate::range_proof_mpc::dealer::Dealer::new) takes \\(n\\), \\(m\\) and the
transcript that the proof continues. The dealer gives every party a
position \\(j\\) between \\(0\\) and \\(m-1\\), each position to one party.

In the first round, each party commits to its value, to the bits of the
value and to the factors that will blind the bits. The three commitments
\\(V\_{(j)}, A\_{(j)}, S\_{(j)}\\) are a
[`BitCommitment`](crate::range_proof_mpc::messages::BitCommitment). The dealer takes the
`BitCommitment`s of all the parties, in the order of their positions, and
answers every party with the same
[`BitChallenge`](crate::range_proof_mpc::messages::BitChallenge), the challenges \\(y\\) and
\\(z\\).

In the second round, each party builds its polynomials from the challenges
and commits to two of the coefficients. The commitments
\\(T\_{1,(j)}, T\_{2,(j)}\\) are a
[`PolyCommitment`](crate::range_proof_mpc::messages::PolyCommitment). The dealer takes the
`PolyCommitment`s of all the parties and answers with a
[`PolyChallenge`](crate::range_proof_mpc::messages::PolyChallenge), the challenge \\(x\\).

In the third round, each party evaluates its polynomials at \\(x\\) and
sends the result as a [`ProofShare`](crate::range_proof_mpc::messages::ProofShare). The dealer
combines the \\(m\\) shares, runs the inner product argument on the
combined vectors and returns the aggregated
[`RangeProof`](crate::RangeProof).

The dealer verifies the proof before it returns it. If the proof is wrong,
the dealer checks every share against the commitments that its party sent
in the first two rounds, and the error
[`MPCError::MalformedProofShares`](crate::range_proof_mpc::MPCError::MalformedProofShares) lists the positions of the parties
whose shares do not pass. The list is empty if every share passes and the
proof is refused all the same, which happens when the commitments of all
the parties add up to the identity element: see
[`receive_shares_with_rng`](crate::range_proof_mpc::dealer::DealerAwaitingProofShares::receive_shares_with_rng).
A dealer that plays all the parties itself has
nobody to blame and can skip the verification with
[`receive_trusted_shares`](crate::range_proof_mpc::dealer::DealerAwaitingProofShares::receive_trusted_shares).
A party, for its part, refuses the challenge \\(x = 0\\), which would
make it reveal its bits, with [`MPCError::MaliciousDealer`](crate::range_proof_mpc::MPCError::MaliciousDealer).

The verifier of the proof needs the commitments \\(V\_{(j)}\\) to the
values, in the order of the positions. The contents of the messages are
not public, so each party publishes its commitment itself.

The example runs the protocol for two parties in one program.

```rust
use bulletproofs::range_proof_mpc::dealer::Dealer;
use bulletproofs::range_proof_mpc::party::Party;
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::thread_rng;

let pc_gens = PedersenGens::default();
// Generators for two parties and ranges of up to 64 bits.
let bp_gens = BulletproofGens::new(64, 2);
let (n, m) = (32, 2);

let mut transcript = Transcript::new(b"doctest example");
let dealer = Dealer::new(&bp_gens, &pc_gens, &mut transcript, n, m).unwrap();

// Each party has a value and commits to it.
let values = [1037578891u64, 271828182];
let blindings = [
    Scalar::random(&mut thread_rng()),
    Scalar::random(&mut thread_rng()),
];
let value_commitments: Vec<_> = (0..m)
    .map(|j| pc_gens.commit(Scalar::from(values[j]), blindings[j]).compress())
    .collect();

// First round: the bit commitments and the challenges y, z.
let (parties, bit_commitments): (Vec<_>, Vec<_>) = (0..m)
    .map(|j| {
        Party::new(&bp_gens, &pc_gens, values[j], blindings[j], n)
            .and_then(|party| party.assign_position(j))
            .unwrap()
    })
    .unzip();
let (dealer, bit_challenge) = dealer.receive_bit_commitments(bit_commitments).unwrap();

// Second round: the polynomial commitments and the challenge x.
let (parties, poly_commitments): (Vec<_>, Vec<_>) = parties
    .into_iter()
    .map(|party| party.apply_challenge(&bit_challenge))
    .unzip();
let (dealer, poly_challenge) = dealer.receive_poly_commitments(poly_commitments).unwrap();

// Third round: the proof shares and the proof.
let proof_shares: Vec<_> = parties
    .into_iter()
    .map(|party| party.apply_challenge(&poly_challenge).unwrap())
    .collect();
let proof = dealer.receive_shares(&proof_shares).unwrap();

// The verifier starts from the transcript that the dealer started from.
let mut transcript = Transcript::new(b"doctest example");
assert!(proof
    .verify_multiple(&bp_gens, &pc_gens, &mut transcript, &value_commitments, n)
    .is_ok());
```

The size of the messages
------------------------

Every message implements `Serialize` and `Deserialize` of `serde`. A group
element and a scalar are 56 bytes each, written without a length. The
vectors of a `ProofShare` are sequences, and the encoding decides how it
marks their length.

| message | contents | bytes |
|---|---|---|
| `BitCommitment` | 3 group elements | 168 |
| `BitChallenge` | 2 scalars | 112 |
| `PolyCommitment` | 2 group elements | 112 |
| `PolyChallenge` | 1 scalar | 56 |
| `ProofShare` | 3 scalars and 2 vectors of \\(n\\) scalars | \\(56 \cdot (2n + 3)\\) and the lengths of the vectors |

The scalars of a message and its group elements are checked when the
message is deserialized. The one exception is the commitment
\\(V\_{(j)}\\), which stays in its encoded form: if it is not the encoding
of a group element, the proof does not verify and the dealer blames the
party. A share with vectors of the wrong length is reported by the dealer
like any other bad share.

Party and Dealer state machines
-------------------------------

The API is built so that the protocol cannot be run in a wrong order. A
party and the dealer are state machines, and every state is a type of its
own. The function that performs a step takes the state by value and
returns the next state together with the message to send.

The compiler does the rest. A step cannot be done twice, because the
state it starts from is gone after the first call. A step cannot be
skipped or taken early, because the function for it exists only on the
type of the state that precedes it. The secrets that a state of a party
holds are wiped when the state is dropped.
