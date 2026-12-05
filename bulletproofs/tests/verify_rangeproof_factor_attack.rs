//! The range proof verifier against a prover that knows the verifier's
//! source of randomness.
//!
//! The verifier checks its two equations as one sum, the equation of
//! `t(x)` multiplied by a factor `c` (`docs/range-proof-protocol.md`).
//! The original takes `c` from the caller's generator as it comes.  This
//! crate draws it from a generator that is keyed with the transcript
//! after the inner product argument has been absorbed, and reseeded with
//! 32 bytes of the caller's generator.
//!
//! The prover of these tests knows every byte that the verifier's source
//! will give: the source is [`Fixed`].  Four things are shown.
//!
//! 1. What was at stake.  A verifier that takes `c` from such a source
//!    as it comes accepts a proof for a value outside the range, not
//!    only a proof that other verifiers refuse.  The vector `a_L` stands
//!    where the bits of the value stand.  That its entries are bits is
//!    what the constant term of `t(x)` is there to show: the difference
//!
//!    ```text
//!    t_0 - delta(y,z) - z^2 v
//!        = <a_L o a_R, y^n> + z <a_L - 1 - a_R, y^n> + z^2 (<a_L, 2^n> - v)
//!    ```
//!
//!    has to be zero for the `y` and `z` that the verifier draws after
//!    it has seen `A`.  The term of `y^0` is the constant
//!    `a_L[0] * a_R[0]`: it depends neither on `y` nor on `z`.
//!    A prover with `a_R = a_L - 1` and `v = <a_L, 2^n>`, and with any
//!    scalar it likes as `a_L[0]`, is left with the defect
//!    `e = a_L[0] * (a_L[0] - 1)` in the equation of `t(x)`, and it knows
//!    `e` before it sends anything.  It adds `c * e * B` to `A`.  The
//!    equation of the inner product argument is then false by
//!    `c * e * B`, the equation of `t(x)` by `-e * B`, and the sum with
//!    the factor `c` holds.  The value is `a_L[0]` plus whatever the
//!    other entries contribute: any scalar at all.
//!
//!    The tests compute the two equations with the helpers of
//!    `soundness_support` and nothing of the crate, so they show what
//!    the sum is worth for each factor; the crate refuses these proofs,
//!    under the very source they were made for.
//!
//! 2. What the prover still knows.  The scalars `a` and `b` that end the
//!    proof never enter the transcript.  A prover that knows the source
//!    therefore computes the verifier's factor when everything but `a`
//!    and `b` is fixed.  The test computes it and lets the crate confirm
//!    the value.
//!
//! 3. That this knowledge is of no use.  When the factor is known, the
//!    sum of the verifier is `P - a G - b H - a b Q` with four points
//!    that are fixed: `G` and `H` are the generators folded with the
//!    challenges of the rounds, `Q = w B`.  The scalar `a` multiplies a
//!    point of its own and so does `b`, so the two are settled by what
//!    was sent before.  A prover that puts the coefficient of `B` right
//!    by its choice of `b` moves the coefficient of `H` by as much.
//!
//! 4. That going round in circles is of no use either: a proof made for
//!    the factor of the last attempt has a factor of its own.

#![allow(non_snake_case)]

mod soundness_support;
mod verify_rangeproof_factor_kit;

use bulletproofs::{BulletproofGens, PedersenGens, ProofError, RangeProof};
use decaf448::scalar::Scalar;
use decaf448::traits::IsIdentity;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};

use verify_rangeproof_factor_kit::*;

const LABEL: &[u8] = b"a prover that knows the source";

/// The bitsize of most of the proofs.
const N: usize = 8;

/// The verdict of the crate for bases of the caller's choice.
fn verify_with<R: RngCore + CryptoRng>(
    pc_gens: &PedersenGens,
    n: usize,
    made: &Made,
    source: &mut R,
) -> Result<(), ProofError> {
    let proof = RangeProof::from_bytes(&made.proof).expect("a well-formed proof");
    proof.verify_single_with_rng(
        &BulletproofGens::new(n, 1),
        pc_gens,
        &mut Transcript::new(LABEL),
        &made.V,
        n,
        source,
    )
}

/// The verdict of the crate when its source of randomness is `source`.
fn verify<R: RngCore + CryptoRng>(n: usize, made: &Made, source: &mut R) -> Result<(), ProofError> {
    verify_with(&PedersenGens::default(), n, made, source)
}

/// Sources that a prover can predict.  The first gives the factor zero
/// to a verifier that takes its factor from the source as it comes.
fn sources() -> Vec<(&'static str, Fixed)> {
    let mut random = [0u8; 32];
    ChaCha20Rng::seed_from_u64(99).fill_bytes(&mut random);
    vec![
        ("zeros", Fixed([0u8; 32])),
        ("ones", Fixed([1u8; 32])),
        ("0xff", Fixed([0xff; 32])),
        ("fixed bytes", Fixed(random)),
    ]
}

/// `2^n` in the place of `n` bits: `2 + 2 + 4 + ... + 2^(n-1)`.
fn two_to_the(n: usize) -> Vec<Scalar> {
    let mut a_L = vec![Scalar::ONE; n];
    a_L[0] = Scalar::from(2u64);
    a_L
}

/// Vectors whose value is outside the range, with the value.
fn outside(n: usize) -> Vec<(&'static str, Vec<Scalar>, Scalar)> {
    let two_to_the_n = Scalar::from(u64::MAX >> (64 - n)) + Scalar::ONE;

    let mut minus_one = vec![Scalar::ZERO; n];
    minus_one[0] = -Scalar::ONE;

    let any = Scalar::random(&mut ChaCha20Rng::seed_from_u64(5));
    let mut any_scalar = vec![Scalar::ZERO; n];
    any_scalar[0] = any;

    vec![
        ("2^n", two_to_the(n), two_to_the_n),
        ("-1", minus_one, -Scalar::ONE),
        ("any scalar", any_scalar, any),
    ]
}

/// The defect that a vector leaves in the equation of `t(x)` when only
/// its first entry is not a bit.
fn defect(a_L: &[Scalar]) -> Scalar {
    a_L[0] * (a_L[0] - Scalar::ONE)
}

#[test]
fn the_prover_of_the_kit_makes_proofs_that_verify() {
    for n in [8usize, 16, 32, 64] {
        let made = prove(LABEL, &bits(0xa5a5_5a5a_1234_fedc, n), 1, &Cheat::none());
        let equations = Equations::of(LABEL, n, &made);
        assert!(equations.first_holds(), "n = {n}");
        assert!(equations.second_holds(), "n = {n}");
        for (name, source) in sources() {
            assert_eq!(verify(n, &made, &mut source.clone()), Ok(()), "{name}");
        }
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        assert_eq!(verify(n, &made, &mut rng), Ok(()), "n = {n}");
    }
}

// 1. A factor that is known before the proof begins proves any value.
#[test]
fn a_factor_known_in_advance_would_prove_a_value_outside_the_range() {
    let (B, _) = pedersen_bases();
    let mut rng = ChaCha20Rng::seed_from_u64(3);

    for n in [8usize, 64] {
        for (what, a_L, value) in outside(n) {
            // The larger proofs take longer; one value is enough there.
            if n == 64 && what != "2^n" {
                continue;
            }
            assert_eq!(dot(&a_L, &powers(&Scalar::from(2u64), n)), value);
            let e = defect(&a_L);
            assert_ne!(e, Scalar::ZERO);

            for (name, source) in sources() {
                // The factor of a verifier that asks the source for a
                // scalar, as the original does.
                let c = scalar_of(&source);
                let cheat = Cheat {
                    hidden_in_A: c * e,
                    ..Cheat::none()
                };
                let made = prove(LABEL, &a_L, 7, &cheat);

                // The equation of t(x) is false by -e B, the other one is
                // false unless c is zero, and the sum with the factor c
                // holds: that verifier accepts the value.
                let equations = Equations::of(LABEL, n, &made);
                assert_eq!(equations.first, B * (-e), "{what}, {name}");
                assert!(!equations.first_holds(), "{what}, {name}");
                assert_eq!(
                    equations.second_holds(),
                    c == Scalar::ZERO,
                    "{what}, {name}"
                );
                assert!(equations.sum_holds(c), "{what}, {name}");
                assert!(!equations.sum_holds(c + Scalar::ONE), "{what}, {name}");

                // The crate does not use that factor.  The one it uses
                // can be computed, and the sum does not hold with it.
                let factor = replay(LABEL, n, &[made.V], &made.proof).factor(&source);
                assert_ne!(factor, c, "{what}, {name}");
                assert!(!equations.sum_holds(factor), "{what}, {name}");
                assert_eq!(
                    verify(n, &made, &mut source.clone()),
                    Err(ProofError::VerificationError),
                    "n = {n}, value {what}, source {name}"
                );

                // No other source accepts it either.
                for (other, source) in sources() {
                    assert_eq!(
                        verify(n, &made, &mut source.clone()),
                        Err(ProofError::VerificationError),
                        "n = {n}, value {what}, made for {name}, verified with {other}"
                    );
                }
                assert_eq!(
                    verify(n, &made, &mut rng),
                    Err(ProofError::VerificationError),
                    "n = {n}, value {what}, made for {name}"
                );
            }
        }
    }
}

// Keying the generator of the factor with the transcript is not enough:
// it matters when.  A verifier that keyed it before it has absorbed A
// would be no better off than one that does not key it at all, because
// the prover computes that factor from the commitment alone.  The proof
// below is made for the factor of such a verifier.
#[test]
fn a_factor_from_the_transcript_before_the_proof_would_not_do() {
    let a_L = two_to_the(N);
    let e = defect(&a_L);

    for (name, source) in sources() {
        // The commitment does not depend on the cheat.
        let V = prove(LABEL, &a_L, 71, &Cheat::none()).V;
        let mut t = Transcript::new(LABEL);
        t.append_message(b"dom-sep", b"rangeproof v1");
        t.append_u64(b"n", N as u64);
        t.append_u64(b"m", 1);
        t.append_message(b"V", V.as_bytes());
        let early = Scalar::random(&mut t.build_rng().finalize(&mut source.clone()));

        let cheat = Cheat {
            hidden_in_A: early * e,
            ..Cheat::none()
        };
        let made = prove(LABEL, &a_L, 71, &cheat);
        assert_eq!(made.V, V, "{name}");

        let equations = Equations::of(LABEL, N, &made);
        assert!(!equations.first_holds(), "{name}");
        assert!(equations.sum_holds(early), "{name}");
        assert_eq!(
            verify(N, &made, &mut source.clone()),
            Err(ProofError::VerificationError),
            "{name}"
        );
    }
}

// 2. The prover knows the factor before it chooses a and b.
//
// The crate does not show its factor, so the test measures it.  The
// bases of the commitments are arguments of the verifier and not part of
// the transcript.  The proof has k taken away from t_x_blinding, so its
// sum under the bases (B, lambda B_blinding) comes to
//
//     (e + c t) B_blinding - (e + c (t - k)) lambda B_blinding
//
// where e and t are the blinding factors of the honest proof.  For a
// given lambda this is the identity for exactly one c.  The test takes
// the lambda of the factor it has computed: the verifier accepts if and
// only if that is the factor it uses.  This is a measuring device and
// not an attack: a real verifier has its bases before it sees a proof.
#[test]
fn the_factor_is_known_before_the_last_two_scalars() {
    let (B, B_blinding) = pedersen_bases();
    let k = Scalar::from(5u64);
    let cheat = Cheat { k, ..Cheat::none() };
    let made = prove(LABEL, &bits(0x5a, N), 21, &cheat);
    let r = replay(LABEL, N, &[made.V], &made.proof);
    let (e, t) = (r.e_blinding, r.t_x_blinding + k);

    let bases_for = |c: Scalar| PedersenGens {
        B,
        B_blinding: B_blinding * ((e + c * t) * (e + c * (t - k)).invert()),
    };

    for (name, source) in sources() {
        let c = r.factor(&source);

        // Neither a nor b went into the computation.
        let without = with_last_scalars(&made, Scalar::ZERO, Scalar::ZERO);
        assert_eq!(
            replay(LABEL, N, &[without.V], &without.proof).factor(&source),
            c
        );
        // And the factor is not the scalar that the source holds.
        assert_ne!(c, scalar_of(&source), "{name}");

        assert_eq!(
            verify_with(&bases_for(c), N, &made, &mut source.clone()),
            Ok(()),
            "the verifier does not use the factor that was computed: {name}"
        );

        // The device tells factors apart.
        assert_eq!(
            verify_with(&bases_for(c + Scalar::ONE), N, &made, &mut source.clone()),
            Err(ProofError::VerificationError),
            "{name}"
        );
        assert_eq!(
            verify_with(
                &bases_for(scalar_of(&source)),
                N,
                &made,
                &mut source.clone()
            ),
            Err(ProofError::VerificationError),
            "{name}"
        );
        // Another source, another factor.
        for (other, other_source) in sources() {
            if other != name {
                assert_eq!(
                    verify_with(&bases_for(c), N, &made, &mut other_source.clone()),
                    Err(ProofError::VerificationError),
                    "bases for {name}, source {other}"
                );
            }
        }
    }

    // Under its own bases the proof is refused, as it should be.
    for (name, source) in sources() {
        assert_eq!(
            verify(N, &made, &mut source.clone()),
            Err(ProofError::VerificationError),
            "{name}"
        );
    }
}

// 3. Knowing the factor before a and b are chosen does not help.
#[test]
fn the_last_two_scalars_cannot_repair_a_false_proof() {
    let (B, _) = pedersen_bases();
    let a_L = two_to_the(N);
    let e = defect(&a_L);

    for (name, source) in sources() {
        // The prover has to send A before it can compute the factor.
        // It hides a guess there; any guess will do for what follows.
        let guess = scalar_of(&source) + Scalar::ONE;
        let cheat = Cheat {
            hidden_in_A: guess * e,
            ..Cheat::none()
        };
        let made = prove(LABEL, &a_L, 41, &cheat);
        let r = replay(LABEL, N, &[made.V], &made.proof);

        // Now it knows the factor, and what its proof comes to.
        let c = r.factor(&source);
        let folded = Equations::of(LABEL, N, &made).folded(c);
        let missing = (guess - c) * e;
        assert_ne!(missing, Scalar::ZERO);
        assert_eq!(folded.left_over(r.a, r.b), B * missing, "{name}");
        assert_eq!(folded.Q, B * r.w);

        let refused = |a: Scalar, b: Scalar| {
            assert!(!folded.left_over(a, b).is_identity(), "{name}");
            assert_eq!(
                verify(N, &with_last_scalars(&made, a, b), &mut source.clone()),
                Err(ProofError::VerificationError),
                "{name}"
            );
        };
        refused(r.a, r.b);

        // The product a b multiplies Q = w B.  A change of b that makes
        // up for what is missing there leaves that much on H ...
        let shift = missing * (r.w * r.a).invert();
        assert_eq!(
            folded.left_over(r.a, r.b + shift),
            folded.H * (-shift),
            "{name}"
        );
        refused(r.a, r.b + shift);

        // ... a change of a leaves it on G ...
        let shift = missing * (r.w * r.b).invert();
        assert_eq!(
            folded.left_over(r.a + shift, r.b),
            folded.G * (-shift),
            "{name}"
        );
        refused(r.a + shift, r.b);

        // ... and a change of both leaves it on both.
        let a = r.a + Scalar::ONE;
        let b = (r.a * r.b + missing * r.w.invert()) * a.invert();
        assert_eq!(
            folded.left_over(a, b),
            folded.G * (r.a - a) + folded.H * (r.b - b),
            "{name}"
        );
        refused(a, b);

        // A proof that is right leaves nothing over with the factor that
        // was computed for it, and the crate accepts it.
        let honest = prove(LABEL, &bits(0x3c, N), 41, &Cheat::none());
        let r = replay(LABEL, N, &[honest.V], &honest.proof);
        let folded = Equations::of(LABEL, N, &honest).folded(r.factor(&source));
        assert!(folded.left_over(r.a, r.b).is_identity(), "{name}");
        assert_eq!(verify(N, &honest, &mut source.clone()), Ok(()), "{name}");
    }
}

// 4. A proof made for the factor of the last attempt has another factor.
#[test]
fn chasing_the_factor_leads_nowhere() {
    let a_L = two_to_the(N);
    let e = defect(&a_L);

    for (name, source) in sources() {
        let mut guess = scalar_of(&source);
        let mut seen = vec![guess];
        for round in 0..6 {
            let cheat = Cheat {
                hidden_in_A: guess * e,
                ..Cheat::none()
            };
            let made = prove(LABEL, &a_L, 51, &cheat);
            let equations = Equations::of(LABEL, N, &made);
            assert!(equations.sum_holds(guess), "{name}, round {round}");

            let c = replay(LABEL, N, &[made.V], &made.proof).factor(&source);
            assert!(!seen.contains(&c), "{name}, round {round}");
            assert!(!equations.sum_holds(c), "{name}, round {round}");
            assert_eq!(
                verify(N, &made, &mut source.clone()),
                Err(ProofError::VerificationError),
                "{name}, round {round}"
            );

            seen.push(c);
            guess = c;
        }
    }
}

// The cheat that the change of the verifier was made for, with the
// prover of the kit: k moved from t_x_blinding to e_blinding for the
// scalar that the source holds.
#[test]
fn blinding_moved_for_the_scalar_of_the_source_is_refused() {
    let (_, B_blinding) = pedersen_bases();
    for (name, source) in sources() {
        let c = scalar_of(&source);
        let k = Scalar::from(3u64);
        let cheat = Cheat {
            k,
            e_shift: c * k,
            ..Cheat::none()
        };
        let made = prove(LABEL, &bits(77, N), 61, &cheat);

        let equations = Equations::of(LABEL, N, &made);
        assert_eq!(equations.first, B_blinding * k, "{name}");
        assert!(equations.sum_holds(c), "{name}");
        assert_eq!(
            verify(N, &made, &mut source.clone()),
            Err(ProofError::VerificationError),
            "{name}"
        );
    }
}
