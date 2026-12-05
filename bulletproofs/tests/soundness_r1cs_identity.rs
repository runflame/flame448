//! Identity elements in a constraint system proof whose equations hold.
//!
//! The verifier refuses a proof in which one of the commitments `A_I1`,
//! `A_O1`, `S1`, `T_1`, `T_3`, `T_4`, `T_5`, `T_6` is the identity, as
//! the Ristretto original does, and it refuses it before it looks at an
//! equation.  A valid proof in which an element was replaced by the
//! identity cannot show that: it fails the equations as well.  The
//! proofs of this file can.  They are made here, with plain arithmetic,
//! by a prover that leaves out blinding factors of its choice, for a
//! constraint system in which every wire is zero.  Both equations of
//! `docs/cs-proof.md` hold for them, and whether such a proof is valid
//! is a rule on which all verifiers have to agree.
//!
//! The constraint system is one multiplication gate with the inputs
//! `0 * 0`, no committed variables, no constraints and no randomization
//! phase.  With `n = 1` the vector `y^n` is `(1)`, there is nothing to
//! pad, and the weights of the constraints are all zero, so that for the
//! blinding `s_L`, `s_R` of the two input wires
//!
//! ```text
//! l(x) = s_L x^3
//! r(x) = s_R x^3 - 1
//! t(x) = -s_L x^3 + s_L s_R x^6
//! ```
//!
//! and the inner product argument for one gate is the pair `l(x), r(x)`
//! itself.  The commitments are
//!
//! ```text
//! A_I1 = i B_blinding
//! A_O1 = o B_blinding
//! S1   = s B_blinding + s_L G_0 + s_R H_0
//! T_d  = t_d B + tau_d B_blinding        for d = 1, 3, 4, 5, 6
//! ```
//!
//! and the verifier's two equations are
//!
//! ```text
//! t(x) B + t_x_blinding B_blinding = sum_d x^d T_d
//! x A_I1 + x^2 A_O1 + x^3 S1 - e_blinding B_blinding - H_0 = a G_0 + b H_0
//! ```
//!
//! with `t(x) = a b`.

#![cfg(feature = "yoloproofs")]
#![allow(non_snake_case)]

mod soundness_support;

use bulletproofs::r1cs::{ConstraintSystem, Prover, R1CSError, R1CSProof, Verifier};
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use soundness_support::*;

const LABEL: &[u8] = b"identity elements";

/// The names of the eight commitments of a proof, in the order in which
/// the proof holds them.
const NAMES: [&str; 8] = ["A_I1", "A_O1", "S1", "T_1", "T_3", "T_4", "T_5", "T_6"];

/// The transcript labels of the commitments to the terms of `t(x)`, and
/// the degrees of the terms.
const T_LABELS: [(&[u8], usize); 5] = [
    (b"T_1", 1),
    (b"T_3", 3),
    (b"T_4", 4),
    (b"T_5", 5),
    (b"T_6", 6),
];

/// The constraint system: one gate whose wires are zero.
fn circuit<CS: ConstraintSystem>(cs: &mut CS) {
    cs.allocate_multiplier(Some((Scalar::ZERO, Scalar::ZERO)))
        .expect("the assignment is given");
}

/// The verdict of the crate.
fn verify(proof: &[u8]) -> Result<(), R1CSError> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(1, 1);
    let proof = R1CSProof::from_bytes(proof)?;
    let mut transcript = Transcript::new(LABEL);
    let mut verifier = Verifier::new(&mut transcript);
    circuit(&mut verifier);
    verifier.verify(&proof, &pc_gens, &bp_gens)
}

/// The challenge `x` of a proof with the given eight commitments: the
/// transcript of the verifier, written with literal labels.
fn challenge_x(points: &[CompressedDecaf]) -> Scalar {
    assert_eq!(points.len(), 8);
    let mut t = Transcript::new(LABEL);
    t.append_message(b"dom-sep", b"r1cs v1");
    t.append_u64(b"m", 0);
    t.append_message(b"A_I1", points[0].as_bytes());
    t.append_message(b"A_O1", points[1].as_bytes());
    t.append_message(b"S1", points[2].as_bytes());
    t.append_message(b"dom-sep", b"r1cs-1phase");
    // There is no second phase: its three commitments are the identity.
    for label in [b"A_I2" as &'static [u8], b"A_O2", b"S2"] {
        t.append_message(label, &[0u8; ELEMENT]);
    }
    let _y = challenge(&mut t, b"y");
    let _z = challenge(&mut t, b"z");
    for ((label, _), T) in T_LABELS.iter().zip(&points[3..]) {
        t.append_message(label, T.as_bytes());
    }
    let _u = challenge(&mut t, b"u");
    challenge(&mut t, b"x")
}

/// Whether the two equations of the verifier hold for a proof of the
/// constraint system of this file.  Identity elements are elements like
/// any other here.
fn equations_hold(proof: &[u8]) -> bool {
    // The version byte of a proof without second-phase commitments,
    // eight elements and five scalars.
    if proof.len() != 1 + 13 * ELEMENT || proof[0] != 0 {
        return false;
    }
    let elems = elements(&proof[1..]).expect("whole elements");
    let compressed: Vec<CompressedDecaf> = elems[..8].iter().map(|e| CompressedDecaf(*e)).collect();
    let mut points = Vec::new();
    for c in &compressed {
        match c.decompress() {
            Some(point) => points.push(point),
            None => return false,
        }
    }
    let mut scalars = Vec::new();
    for e in &elems[8..] {
        match scalar(e) {
            Some(s) => scalars.push(s),
            None => return false,
        }
    }
    let (t_x, t_x_blinding, e_blinding, a, b) =
        (scalars[0], scalars[1], scalars[2], scalars[3], scalars[4]);

    let (B, B_blinding) = pedersen_bases();
    let G = chain(b'G', 0, 1)[0];
    let H = chain(b'H', 0, 1)[0];
    let x = challenge_x(&compressed);
    let x_pow = powers(&x, 7);

    let mut t_commitments = DecafPoint::default();
    for ((_, degree), T) in T_LABELS.iter().zip(&points[3..]) {
        t_commitments += T * x_pow[*degree];
    }
    let t_equation = B * t_x + B_blinding * t_x_blinding == t_commitments;

    let P =
        points[0] * x + points[1] * x_pow[2] + points[2] * x_pow[3] - B_blinding * e_blinding - H;
    let p_equation = P == G * a + H * b;

    t_equation && p_equation && t_x == a * b
}

/// What the prover of this file would draw at random.
#[derive(Clone)]
struct Blinding {
    /// The blinding factor of `A_I1`.
    i: Scalar,
    /// The blinding factor of `A_O1`.
    o: Scalar,
    /// The blinding factor of `S1`.
    s: Scalar,
    /// The blinding of the left wire.
    s_L: Scalar,
    /// The blinding of the right wire.
    s_R: Scalar,
    /// The blinding factors of `T_1`, `T_3`, `T_4`, `T_5`, `T_6`.
    tau: [Scalar; 5],
}

impl Blinding {
    fn random(rng: &mut ChaCha20Rng) -> Self {
        let mut random = || Scalar::random(rng);
        Blinding {
            i: random(),
            o: random(),
            s: random(),
            s_L: random(),
            s_R: random(),
            tau: [random(), random(), random(), random(), random()],
        }
    }
}

/// The proof of the constraint system of this file with the given
/// blinding.
fn prove(k: &Blinding) -> Vec<u8> {
    let (B, B_blinding) = pedersen_bases();
    let G = chain(b'G', 0, 1)[0];
    let H = chain(b'H', 0, 1)[0];

    // The coefficients of t(x) at the degrees 1, 3, 4, 5, 6.
    let t = [
        Scalar::ZERO,
        -k.s_L,
        Scalar::ZERO,
        Scalar::ZERO,
        k.s_L * k.s_R,
    ];

    let mut points = vec![
        (B_blinding * k.i).compress(),
        (B_blinding * k.o).compress(),
        (B_blinding * k.s + G * k.s_L + H * k.s_R).compress(),
    ];
    for (t_d, tau_d) in t.iter().zip(&k.tau) {
        points.push((B * t_d + B_blinding * tau_d).compress());
    }

    let x = challenge_x(&points);
    let x_pow = powers(&x, 7);
    let l = k.s_L * x_pow[3];
    let r = k.s_R * x_pow[3] - Scalar::ONE;
    let t_x = l * r;
    let mut t_x_blinding = Scalar::ZERO;
    for ((_, degree), tau_d) in T_LABELS.iter().zip(&k.tau) {
        t_x_blinding += tau_d * x_pow[*degree];
    }
    let e_blinding = k.i * x + k.o * x_pow[2] + k.s * x_pow[3];

    let mut bytes = vec![0u8];
    for point in &points {
        bytes.extend_from_slice(point.as_bytes());
    }
    for s in [t_x, t_x_blinding, e_blinding, l, r] {
        bytes.extend_from_slice(s.as_bytes());
    }
    bytes
}

/// Which of the eight commitments of a proof are the identity.
fn identities(proof: &[u8]) -> Vec<&'static str> {
    let elems = elements(&proof[1..]).expect("whole elements");
    (0..8)
        .filter(|i| is_identity_encoding(&CompressedDecaf(elems[*i])))
        .map(|i| NAMES[i])
        .collect()
}

/// The plain equations are the equations of the crate: they hold for the
/// proofs of the crate's prover and for nothing that is made of them by
/// changing an element.
#[test]
fn the_equations_agree_with_the_crate_on_its_own_proofs() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(1, 1);
    for _ in 0..3 {
        let mut transcript = Transcript::new(LABEL);
        let mut prover = Prover::new(&pc_gens, &mut transcript);
        circuit(&mut prover);
        let proof = prover
            .prove(&bp_gens)
            .expect("there are enough generators")
            .to_bytes();

        assert_eq!(identities(&proof), Vec::<&str>::new());
        assert!(equations_hold(&proof));
        assert_eq!(verify(&proof), Ok(()));

        let body = &proof[1..];
        let scalars = [8, 9, 10, 11, 12];
        let points: Vec<usize> = (0..8).collect();
        for (what, bad_body) in mutations(body, &scalars, &points) {
            let mut bad = vec![proof[0]];
            bad.extend_from_slice(&bad_body);
            assert!(!equations_hold(&bad), "the equations hold: {what}");
            assert!(verify(&bad).is_err(), "accepted: {what}");
        }
    }
}

#[test]
fn a_proof_with_every_blinding_factor_is_accepted() {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    for _ in 0..3 {
        let proof = prove(&Blinding::random(&mut rng));
        assert_eq!(identities(&proof), Vec::<&str>::new());
        assert!(equations_hold(&proof));
        assert_eq!(verify(&proof), Ok(()));
    }
}

#[test]
fn identity_elements_are_refused_in_a_proof_whose_equations_hold() {
    type Case = (fn(&mut Blinding), &'static [&'static str]);
    const ZERO: Scalar = Scalar::ZERO;
    let cases: [Case; 9] = [
        // One identity element at a time.
        (|k| k.i = ZERO, &["A_I1"]),
        (|k| k.o = ZERO, &["A_O1"]),
        (|k| (k.s, k.s_L, k.s_R) = (ZERO, ZERO, ZERO), &["S1"]),
        (|k| k.tau[0] = ZERO, &["T_1"]),
        // t_3 = -s_L and t_6 = s_L s_R: the wire blinding has to go
        // before these two can be the identity.
        (|k| (k.s_L, k.tau[1]) = (ZERO, ZERO), &["T_3"]),
        (|k| k.tau[2] = ZERO, &["T_4"]),
        (|k| k.tau[3] = ZERO, &["T_5"]),
        (|k| (k.s_R, k.tau[4]) = (ZERO, ZERO), &["T_6"]),
        // No blinding at all.
        (
            |k| {
                *k = Blinding {
                    i: ZERO,
                    o: ZERO,
                    s: ZERO,
                    s_L: ZERO,
                    s_R: ZERO,
                    tau: [ZERO; 5],
                }
            },
            &NAMES,
        ),
    ];

    let mut rng = ChaCha20Rng::seed_from_u64(2);
    for (leave_out, expected) in cases {
        let mut k = Blinding::random(&mut rng);
        leave_out(&mut k);
        let proof = prove(&k);

        assert_eq!(identities(&proof), expected.to_vec());
        // The equations hold ...
        assert!(equations_hold(&proof), "{expected:?}");
        // ... and the proof is refused.
        assert_eq!(
            verify(&proof),
            Err(R1CSError::VerificationError),
            "{expected:?}"
        );
    }
}
