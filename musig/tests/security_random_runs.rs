//! Security review tests, third round: runs of the signing protocol with
//! several things wrong at once, through the public API only.
//!
//! The other tests break a run in one place at a time. Here each run draws
//! its faults at random: parties that start at a position or with a signing
//! key that is not theirs, and rounds in which messages are missing, added,
//! replaced by those of another run, exchanged or repeated. A model that
//! knows only which message came from whom says what every party must
//! answer, and the test compares. Whatever happens, nothing panics, nobody
//! is blamed who sent what it should, and a signature that comes out of
//! `receive_shares` verifies.
//!
//! The faults are drawn from a seeded generator, so the runs are the same
//! every time; only the nonces differ, and no outcome depends on them.

#![allow(non_snake_case)]

use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use musig::{
    Multikey, Multimessage, Multisignature, MusigContext, MusigError, Signature, Signer,
    VerificationKey,
};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;

fn transcript() -> Transcript {
    Transcript::new(b"security review: random runs")
}

/// Where a message comes from: the party of that index in the run under
/// test, or in another run of the same parties.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
enum Origin {
    Run(usize),
    OtherRun(usize),
}

/// The messages of one round, as they reach every party, with their
/// origins. The messages themselves cannot be compared, so the origins
/// stand for them.
#[derive(Clone)]
struct Round<T> {
    messages: Vec<T>,
    origins: Vec<Origin>,
}

impl<T: Copy> Round<T> {
    fn new(messages: Vec<T>, origin: fn(usize) -> Origin, senders: &[usize]) -> Self {
        Round {
            messages,
            origins: senders.iter().map(|i| origin(*i)).collect(),
        }
    }

    /// Does one of the things a network or a party could do to a round of
    /// `n` messages, in one case out of three. A round that is short
    /// because some party sent nothing is, half of the time, filled up with
    /// messages of the other run instead.
    fn disturb(&mut self, rng: &mut ChaCha20Rng, other: &Round<T>, n: usize) {
        let len = self.messages.len();
        if len < n && rng.random_ratio(1, 2) {
            for k in len..n {
                self.messages.push(other.messages[k]);
                self.origins.push(other.origins[k]);
            }
            return;
        }
        match rng.random_range(0..18) {
            0 => {
                self.messages.pop();
                self.origins.pop();
            }
            1 if !other.messages.is_empty() => {
                let k = rng.random_range(0..other.messages.len());
                self.messages.push(other.messages[k]);
                self.origins.push(other.origins[k]);
            }
            2 if len > 0 && !other.messages.is_empty() => {
                let j = rng.random_range(0..len);
                let k = rng.random_range(0..other.messages.len());
                self.messages[j] = other.messages[k];
                self.origins[j] = other.origins[k];
            }
            3 if len > 1 => {
                let (j, k) = (rng.random_range(0..len), rng.random_range(0..len));
                self.messages.swap(j, k);
                self.origins.swap(j, k);
            }
            4 if len > 1 => {
                let (j, k) = (rng.random_range(0..len), rng.random_range(0..len));
                self.messages[j] = self.messages[k];
                self.origins[j] = self.origins[k];
            }
            5 => {
                self.messages.clear();
                self.origins.clear();
            }
            _ => {}
        }
    }
}

/// What a party was started with.
#[derive(Copy, Clone)]
struct Party {
    position: usize,
    x: Scalar,
}

/// How often each answer was given, so that the test can tell that every
/// one of them was met.
#[derive(Default, Debug)]
struct Tally {
    shares_given: usize,
    commitments_bad_arguments: usize,
    commitments_blamed: usize,
    signatures: usize,
    shares_bad_arguments: usize,
    shares_blamed: usize,
    shares_invalid_point: usize,
}

fn share_error(key: VerificationKey) -> MusigError {
    MusigError::ShareError {
        pubkey: key.to_bytes(),
    }
}

/// One run of the protocol with random faults, checked against the model.
fn run<C: MusigContext + Clone>(
    rng: &mut ChaCha20Rng,
    case: usize,
    privkeys: &[Scalar],
    context: &C,
    verifies: &dyn Fn(&Signature) -> bool,
    tally: &mut Tally,
) {
    let n = context.len();
    assert_eq!(privkeys.len(), n);
    let keys: Vec<VerificationKey> = (0..n).map(|i| context.key(i)).collect();

    // Another run of the same parties, for messages that do not belong:
    // every message of it is well formed, and none fits the run under test.
    let clean = Multikey::new(privkeys.iter().map(VerificationKey::from_secret).collect())
        .expect("keys that decode");
    let all: Vec<usize> = (0..n).collect();
    let mut other_transcripts: Vec<Transcript> = (0..n).map(|_| transcript()).collect();
    let (others, other_precommitments): (Vec<_>, Vec<_>) = other_transcripts
        .iter_mut()
        .enumerate()
        .map(|(i, t)| Signer::start(t, i, privkeys[i], clean.clone()))
        .unzip();
    let (others, other_commitments): (Vec<_>, Vec<_>) = others
        .into_iter()
        .map(|party| party.receive_precommitments(other_precommitments.clone()))
        .unzip();
    let other_shares: Vec<Scalar> = others
        .into_iter()
        .map(|party| {
            let (_, share) = party
                .receive_commitments(other_commitments.clone())
                .expect("an honest run");
            share
        })
        .collect();
    let other_precommitments = Round::new(other_precommitments, Origin::OtherRun, &all);
    let other_commitments = Round::new(other_commitments, Origin::OtherRun, &all);
    let other_shares = Round::new(other_shares, Origin::OtherRun, &all);

    // The parties of the run under test. One in eight starts at a position
    // drawn at random, which may lie outside the context, and one in eight
    // with a signing key drawn at random.
    let parties: Vec<Party> = (0..n)
        .map(|i| Party {
            position: if rng.random_ratio(1, 8) {
                rng.random_range(0..n + 2)
            } else {
                i
            },
            x: if rng.random_ratio(1, 8) {
                Scalar::random(rng)
            } else {
                privkeys[i]
            },
        })
        .collect();
    let describe = |round: &str, i: usize| {
        let positions: Vec<usize> = parties.iter().map(|party| party.position).collect();
        let own_keys: Vec<bool> = (0..n).map(|k| parties[k].x == privkeys[k]).collect();
        format!(
            "case {}, {} round, party {}; positions {:?}, own signing keys {:?}",
            case, round, i, positions, own_keys
        )
    };

    let mut transcripts: Vec<Transcript> = (0..n).map(|_| transcript()).collect();
    let (signers, precommitments): (Vec<_>, Vec<_>) = transcripts
        .iter_mut()
        .zip(&parties)
        .map(|(t, party)| Signer::start(t, party.position, party.x, context.clone()))
        .unzip();

    let mut precommitments = Round::new(precommitments, Origin::Run, &all);
    precommitments.disturb(rng, &other_precommitments, n);
    let (signers, commitments): (Vec<_>, Vec<_>) = signers
        .into_iter()
        .map(|signer| signer.receive_precommitments(precommitments.messages.clone()))
        .unzip();

    let mut commitments = Round::new(commitments, Origin::Run, &all);
    commitments.disturb(rng, &other_commitments, n);

    // The commitment round. A party goes on only if both rounds had one
    // message for each key, its position and signing key fit the context,
    // its own two messages are in its own place, and every commitment came
    // from the sender of the precommitment in the same place.
    let mut waiting = Vec::new();
    let mut shares = Vec::new();
    let mut senders = Vec::new();
    for (i, signer) in signers.into_iter().enumerate() {
        let Party { position, x } = parties[i];
        // In this order: each check relies on the ones before it.
        let own_part_fits = precommitments.origins.len() == n
            && commitments.origins.len() == n
            && position < n
            && keys[position] == VerificationKey::from_secret(&x)
            && precommitments.origins[position] == Origin::Run(i)
            && commitments.origins[position] == Origin::Run(i);
        let expected = if !own_part_fits {
            Err(MusigError::BadArguments)
        } else {
            match (0..n).find(|j| precommitments.origins[*j] != commitments.origins[*j]) {
                Some(j) => Err(share_error(keys[j])),
                None => Ok(()),
            }
        };
        match signer.receive_commitments(commitments.messages.clone()) {
            Ok((signer, share)) => {
                assert_eq!(expected, Ok(()), "{}", describe("commitments", i));
                waiting.push((i, signer));
                shares.push(share);
                senders.push(i);
                tally.shares_given += 1;
            }
            Err(error) => {
                match error {
                    MusigError::BadArguments => tally.commitments_bad_arguments += 1,
                    MusigError::ShareError { .. } => tally.commitments_blamed += 1,
                    _ => {}
                }
                assert_eq!(expected, Err(error), "{}", describe("commitments", i));
            }
        }
    }

    let mut shares = Round::new(shares, Origin::Run, &senders);
    shares.disturb(rng, &other_shares, n);

    // The share round. The share that fits position j is the one of the
    // party that signed for that position: it went on in the round before,
    // so its key and its commitment are the ones in that place. A key that
    // does not decode is reported before its share is looked at.
    for (i, signer) in waiting {
        let expected = if shares.origins.len() != n {
            Err(MusigError::BadArguments)
        } else {
            (0..n)
                .find_map(|j| {
                    if keys[j].as_point().decompress().is_none() {
                        return Some(MusigError::InvalidPoint);
                    }
                    let fits = match shares.origins[j] {
                        Origin::Run(k) => parties[k].position == j,
                        Origin::OtherRun(_) => false,
                    };
                    (!fits).then(|| share_error(keys[j]))
                })
                .map_or(Ok(()), Err)
        };
        match signer.receive_shares(shares.messages.clone()) {
            Ok(signature) => {
                assert_eq!(expected, Ok(()), "{}", describe("shares", i));
                assert!(verifies(&signature), "{}", describe("signature", i));
                tally.signatures += 1;
            }
            Err(error) => {
                match error {
                    MusigError::BadArguments => tally.shares_bad_arguments += 1,
                    MusigError::ShareError { .. } => tally.shares_blamed += 1,
                    MusigError::InvalidPoint => tally.shares_invalid_point += 1,
                    _ => {}
                }
                assert_eq!(expected, Err(error), "{}", describe("shares", i));
            }
        }
    }
}

#[test]
fn runs_with_random_faults_end_as_the_model_says() {
    let mut rng = ChaCha20Rng::from_seed([0x5e; 32]);
    let mut tally = Tally::default();
    for case in 0..250 {
        let n = rng.random_range(1..=4);
        let privkeys: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let mut keys: Vec<VerificationKey> =
            privkeys.iter().map(VerificationKey::from_secret).collect();

        if case % 2 == 0 {
            let multikey = Multikey::new(keys).expect("keys that decode");
            let aggregated = multikey.aggregated_key();
            let verifies =
                |signature: &Signature| signature.verify(&mut transcript(), aggregated).is_ok();
            run(&mut rng, case, &privkeys, &multikey, &verifies, &mut tally);
        } else {
            // Now and then a key that does not decode, the identity, or
            // one key in two places.
            if rng.random_ratio(1, 4) {
                let j = rng.random_range(0..n);
                keys[j] = VerificationKey::from_compressed(CompressedDecaf([0xff; 56]));
            }
            if rng.random_ratio(1, 8) {
                let j = rng.random_range(0..n);
                keys[j] = VerificationKey::default();
            }
            if rng.random_ratio(1, 8) {
                let j = rng.random_range(0..n);
                keys[j] = keys[0];
            }
            let pairs: Vec<(VerificationKey, Vec<u8>)> = keys
                .iter()
                .enumerate()
                .map(|(i, key)| (*key, vec![i as u8; i]))
                .collect();
            let multimessage = Multimessage::new(pairs.clone());
            let verifies = |signature: &Signature| {
                signature
                    .verify_multi(&mut transcript(), pairs.clone())
                    .is_ok()
            };
            run(
                &mut rng,
                case,
                &privkeys,
                &multimessage,
                &verifies,
                &mut tally,
            );
        }
    }

    // Every answer a party can give was met, and often enough to mean
    // something: the faults are neither so many that no run gets through
    // nor so few that the checks are idle.
    println!("{:?}", tally);
    let Tally {
        shares_given,
        commitments_bad_arguments,
        commitments_blamed,
        signatures,
        shares_bad_arguments,
        shares_blamed,
        shares_invalid_point,
    } = tally;
    assert!(shares_given > 100);
    assert!(commitments_bad_arguments > 100);
    assert!(commitments_blamed > 20);
    assert!(signatures > 50);
    assert!(shares_bad_arguments > 20);
    assert!(shares_blamed > 20);
    assert!(shares_invalid_point > 0);
}
