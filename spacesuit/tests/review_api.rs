//! Review tests of the public API as its main consumer uses it, and of
//! signed integers over the 446-bit order of the group.
//!
//! The first part goes through the calls that `flamevm` makes into the
//! Ristretto original (`flamevm/src/vm.rs`: `issuepriv`, `range`,
//! `borrow`, `fee`, `mix`), with the names of this stack.  A consumer
//! does not commit `Value`s through the traits of this crate: it builds
//! `AllocatedValue`s by hand, over variables that it committed or
//! allocated itself, with boxed assignments or with none.
//!
//! The second part checks `SignedInteger` against a model in plain
//! integers and against the bytes of the group order.

use bulletproofs::r1cs::{
    ConstraintSystem, LinearCombination, Prover, R1CSError, R1CSProof,
    RandomizableConstraintSystem, Variable, Verifier,
};
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::constants::BASEPOINT_ORDER;
use decaf448::decaf::CompressedDecaf;
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;

use spacesuit::{cloak, range_proof, AllocatedValue, BitRange, SignedInteger, Value};

const INVALID: Result<(), R1CSError> = Err(R1CSError::VerificationError);

// ---------------------------------------------------------------------
// The calls of flamevm.
// ---------------------------------------------------------------------

const FLAME: u64 = 1;
const GOLD: u64 = 77;

/// A value in the clear: what the prover knows about a commitment.
#[derive(Copy, Clone)]
struct Open {
    q: SignedInteger,
    f: Scalar,
}

fn open(q: u64, f: u64) -> Open {
    Open {
        q: q.into(),
        f: f.into(),
    }
}

/// A token of flamevm on its way into `mix`: committed variables, and the
/// assignment where the caller has it.
fn token(q: Variable, f: Variable, assignment: Option<Open>) -> AllocatedValue {
    AllocatedValue {
        q,
        f,
        assignment: assignment.map(|a| Box::new(Value { q: a.q, f: a.f })),
    }
}

/// `fee`: a debt of `qty` units of a public flavor, on two allocated
/// variables that are pinned to the public numbers.
fn fee<CS: ConstraintSystem>(
    cs: &mut CS,
    qty: u64,
    flavor: Scalar,
) -> Result<AllocatedValue, R1CSError> {
    let qty_scalar = Scalar::from(qty);
    let q_var = cs.allocate(Some(-qty_scalar))?;
    cs.constrain(q_var + qty_scalar);
    let f_var = cs.allocate(Some(flavor))?;
    cs.constrain(f_var - flavor);

    Ok(AllocatedValue {
        q: q_var,
        f: f_var,
        assignment: Some(Box::new(Value {
            q: -SignedInteger::from(qty),
            f: flavor,
        })),
    })
}

/// `borrow` with a secret quantity: a range proof for the quantity, and a
/// debt of the same quantity on a new variable.  Returns the debt and the
/// credit.
fn borrow<CS: ConstraintSystem>(
    cs: &mut CS,
    qty_var: Variable,
    flv_var: Variable,
    assignment: Option<Open>,
) -> Result<(AllocatedValue, AllocatedValue), R1CSError> {
    let qty_assignment = assignment.map(|a| a.q);
    let flv_assignment = assignment.map(|a| a.f);

    range_proof(cs, qty_var.into(), qty_assignment, BitRange::max())?;

    let neg_qty_assignment = qty_assignment.map(|q| -q);
    let neg_qty_var = cs.allocate(neg_qty_assignment.map(|q| q.to_scalar()))?;
    cs.constrain(qty_var + neg_qty_var);

    let debt = AllocatedValue {
        q: neg_qty_var,
        f: flv_var,
        assignment: match (neg_qty_assignment, flv_assignment) {
            (Some(q), Some(f)) => Some(Box::new(Value { q, f })),
            _ => None,
        },
    };
    Ok((debt, token(qty_var, flv_var, assignment)))
}

/// One transaction in the manner of flamevm.  A token of 50 FLAME pays a
/// fee; 20 GOLD are borrowed, and the debt is settled from the credit of
/// the loan and a token of 5 GOLD; the rest leaves in two outputs.
///
/// `vars` holds the committed variables of five values, quantity before
/// flavor: the FLAME token, the borrowed value, the GOLD token and the
/// two outputs.
fn transaction<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    vars: &[Variable],
    secrets: Option<&[Open; 5]>,
    fee_qty: u64,
) -> Result<(), R1CSError> {
    let secret = |i: usize| secrets.map(|s| s[i]);
    let committed = |i: usize| token(vars[2 * i], vars[2 * i + 1], secret(i));

    let flame_token = committed(0);
    let (debt, credit) = borrow(cs, vars[2], vars[3], secret(1))?;
    let gold_token = committed(2);
    let fee = fee(cs, fee_qty, Scalar::from(FLAME))?;

    let inputs = vec![flame_token, fee, debt, credit, gold_token];
    let outputs = vec![committed(3), committed(4)];
    cloak(cs, inputs, outputs)
}

fn prove_transaction(
    secrets: &[Open; 5],
    fee_qty: u64,
    rng: &mut ChaCha20Rng,
) -> Result<(R1CSProof, Vec<CompressedDecaf>), R1CSError> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(512, 1);
    let mut prover = Prover::new(&pc_gens, Transcript::new(b"ReviewFlamevm"));

    let mut commitments = Vec::new();
    let mut vars = Vec::new();
    for value in secrets {
        for scalar in [value.q.to_scalar(), value.f] {
            let (commitment, var) = prover.commit(scalar, Scalar::random(rng));
            commitments.push(commitment);
            vars.push(var);
        }
    }

    transaction(&mut prover, &vars, Some(secrets), fee_qty)?;
    Ok((prover.prove(&bp_gens)?, commitments))
}

fn verify_transaction(
    proof: &R1CSProof,
    commitments: &[CompressedDecaf],
    fee_qty: u64,
) -> Result<(), R1CSError> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(512, 1);
    let mut verifier = Verifier::new(Transcript::new(b"ReviewFlamevm"));

    let vars: Vec<Variable> = commitments.iter().map(|c| verifier.commit(*c)).collect();
    transaction(&mut verifier, &vars, None, fee_qty)?;
    verifier.verify(proof, &pc_gens, &bp_gens)
}

#[test]
fn review_flamevm_transaction() {
    let mut rng = ChaCha20Rng::from_seed([31u8; 32]);

    // FLAME: 50 - 3 = 47.  GOLD: -20 + 20 + 5 = 5.
    let secrets = [
        open(50, FLAME),
        open(20, GOLD),
        open(5, GOLD),
        open(47, FLAME),
        open(5, GOLD),
    ];
    let (proof, commitments) = prove_transaction(&secrets, 3, &mut rng).expect("a valid proof");
    assert_eq!(commitments.len(), 10);
    assert_eq!(verify_transaction(&proof, &commitments, 3), Ok(()));

    // The fee is public: a verifier with another fee has another
    // statement.
    assert_eq!(verify_transaction(&proof, &commitments, 4), INVALID);
    assert_eq!(verify_transaction(&proof, &commitments, 0), INVALID);

    // The outputs keep what the fee should have taken.
    let mut greedy = secrets;
    greedy[3] = open(50, FLAME);
    let (proof, commitments) = prove_transaction(&greedy, 3, &mut rng).expect("a proof");
    assert_eq!(verify_transaction(&proof, &commitments, 3), INVALID);

    // The loan is not repaid: 20 GOLD stay with the outputs.
    let mut unpaid = secrets;
    unpaid[4] = open(25, GOLD);
    let (proof, commitments) = prove_transaction(&unpaid, 3, &mut rng).expect("a proof");
    assert_eq!(verify_transaction(&proof, &commitments, 3), INVALID);

    // A fee of the whole token leaves a zero quantity of its flavor.
    let mut all = secrets;
    all[3] = open(0, FLAME);
    let (proof, commitments) = prove_transaction(&all, 50, &mut rng).expect("a valid proof");
    assert_eq!(verify_transaction(&proof, &commitments, 50), Ok(()));

    // A fee beyond the token would leave a negative output, for which
    // the prover has no bits.
    let mut overdrawn = secrets;
    overdrawn[3] = Open {
        q: -SignedInteger::from(1u64),
        f: FLAME.into(),
    };
    assert_eq!(
        prove_transaction(&overdrawn, 51, &mut rng).err(),
        Some(R1CSError::MissingAssignment)
    );
}

// `mix` on values in the clear: flamevm commits to them without a
// blinding factor, and its verifier knows their assignments as well as
// its prover.  A verifier that passes assignments builds the same
// constraint system as one that passes none.
#[test]
fn review_verifier_with_assignments() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(512, 1);
    let mut rng = ChaCha20Rng::from_seed([32u8; 32]);

    let inputs = [open(4, GOLD), open(3, FLAME), open(6, GOLD)];
    let outputs = [open(10, GOLD), open(3, FLAME)];

    // The prover: inputs in the clear, outputs blinded.
    let mut prover = Prover::new(&pc_gens, Transcript::new(b"ReviewClear"));
    let mut commitments = Vec::new();
    let mut commit = |values: &[Open], blinded: bool| -> Vec<AllocatedValue> {
        values
            .iter()
            .map(|v| {
                let mut blinding = || {
                    if blinded {
                        Scalar::random(&mut rng)
                    } else {
                        Scalar::ZERO
                    }
                };
                let (q_com, q) = prover.commit(v.q.to_scalar(), blinding());
                let (f_com, f) = prover.commit(v.f, blinding());
                commitments.extend([q_com, f_com]);
                token(q, f, Some(*v))
            })
            .collect()
    };
    let in_vars = commit(&inputs, false);
    let out_vars = commit(&outputs, true);
    cloak(&mut prover, in_vars, out_vars).expect("a valid transaction");
    let prover_metrics = prover.metrics();
    let proof = prover.prove(&bp_gens).expect("enough generators");

    // A commitment without a blinding factor is the value times the
    // base point.
    assert_eq!(commitments[0], (pc_gens.B * Scalar::from(4u64)).compress());

    // (assignments of the inputs, assignments of the outputs)
    for (inputs_known, outputs_known) in [(false, false), (true, false), (true, true)] {
        let mut verifier = Verifier::new(Transcript::new(b"ReviewClear"));
        let vars: Vec<Variable> = commitments.iter().map(|c| verifier.commit(*c)).collect();
        let value =
            |i: usize, assignment: Option<Open>| token(vars[2 * i], vars[2 * i + 1], assignment);

        let in_vars: Vec<AllocatedValue> = (0..3)
            .map(|i| value(i, inputs_known.then_some(inputs[i])))
            .collect();
        let out_vars: Vec<AllocatedValue> = (0..2)
            .map(|i| value(3 + i, outputs_known.then_some(outputs[i])))
            .collect();

        cloak(&mut verifier, in_vars, out_vars).expect("the verifier's gadget");
        let metrics = verifier.metrics();
        assert_eq!(metrics.multipliers, prover_metrics.multipliers);
        assert_eq!(metrics.constraints, prover_metrics.constraints);
        assert_eq!(
            verifier.verify(&proof, &pc_gens, &bp_gens),
            Ok(()),
            "inputs known: {}, outputs known: {}",
            inputs_known,
            outputs_known
        );
    }

    // Assignments that the verifier holds do not vouch for anything:
    // with wrong ones the proof still verifies, since the commitments
    // decide, and with wrong commitments it does not.
    let mut verifier = Verifier::new(Transcript::new(b"ReviewClear"));
    let vars: Vec<Variable> = commitments.iter().map(|c| verifier.commit(*c)).collect();
    let in_vars: Vec<AllocatedValue> = (0..3)
        .map(|i| token(vars[2 * i], vars[2 * i + 1], Some(open(1000 + i as u64, 5))))
        .collect();
    let out_vars: Vec<AllocatedValue> = (3..5)
        .map(|i| token(vars[2 * i], vars[2 * i + 1], None))
        .collect();
    cloak(&mut verifier, in_vars, out_vars).expect("the verifier's gadget");
    assert_eq!(verifier.verify(&proof, &pc_gens, &bp_gens), Ok(()));

    let mut verifier = Verifier::new(Transcript::new(b"ReviewClear"));
    let mut forged = commitments.clone();
    forged[0] = (pc_gens.B * Scalar::from(5u64)).compress();
    let vars: Vec<Variable> = forged.iter().map(|c| verifier.commit(*c)).collect();
    let all: Vec<AllocatedValue> = (0..5)
        .map(|i| token(vars[2 * i], vars[2 * i + 1], None))
        .collect();
    cloak(&mut verifier, all[..3].to_vec(), all[3..].to_vec()).expect("the verifier's gadget");
    assert_eq!(verifier.verify(&proof, &pc_gens, &bp_gens), INVALID);
}

/// The combination `3 * x + y - 2`, collected from terms as flamevm
/// collects the terms of an expression.
fn combination(x: Variable, y: Variable) -> LinearCombination {
    let terms = [
        (x, Scalar::from(3u64)),
        (y, Scalar::ONE),
        (Variable::One(), -Scalar::from(2u64)),
    ];
    terms.iter().cloned().collect()
}

// `issuepriv` and `range`: a range proof for a committed variable, and for
// a linear combination that is collected from terms, with every width
// that `BitRange` admits.
#[test]
fn review_range_proof_on_linear_combinations() {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(128, 1);
    let mut rng = ChaCha20Rng::from_seed([33u8; 32]);

    // Proves that 3 * x + y - 2 lies in [0, 2^n), with the assignment that
    // a prover has for the combination: its value as a signed integer, or
    // none if the value is no signed integer.
    let mut run = |x: u64, y: u64, n: usize| -> Result<(), R1CSError> {
        let bit_range = BitRange::new(n).expect("a width of at most 64 bits");
        let value = 3 * i128::from(x) + i128::from(y) - 2;
        let assignment = (value.unsigned_abs() <= u128::from(u64::MAX)).then(|| signed(value));

        let mut prover = Prover::new(&pc_gens, Transcript::new(b"ReviewRange"));
        let (x_com, x_var) = prover.commit(x.into(), Scalar::random(&mut rng));
        let (y_com, y_var) = prover.commit(y.into(), Scalar::random(&mut rng));
        range_proof(
            &mut prover,
            combination(x_var, y_var),
            assignment,
            bit_range,
        )?;
        let proof = prover.prove(&bp_gens)?;

        let mut verifier = Verifier::new(Transcript::new(b"ReviewRange"));
        let x_var = verifier.commit(x_com);
        let y_var = verifier.commit(y_com);
        range_proof(&mut verifier, combination(x_var, y_var), None, bit_range)?;
        verifier.verify(&proof, &pc_gens, &bp_gens)
    };

    // 3 * 5 + 1 - 2 = 14: four bits, not three.
    assert_eq!(run(5, 1, 4), Ok(()));
    assert_eq!(run(5, 1, 64), Ok(()));
    assert_eq!(run(5, 1, 3), INVALID);
    // 3 * 0 + 2 - 2 = 0: any width, and one bit is enough.
    assert_eq!(run(0, 2, 1), Ok(()));
    // 3 * 0 + 3 - 2 = 1 and 3 * 0 + 4 - 2 = 2: the ends of one bit.
    assert_eq!(run(0, 3, 1), Ok(()));
    assert_eq!(run(0, 4, 1), INVALID);
    // 3 * 0 + 1 - 2 = -1: the prover has no value to give.
    assert_eq!(run(0, 1, 64), Err(R1CSError::MissingAssignment));
    // 2^64 - 1 exactly, and one more.
    assert_eq!(run(0x5555_5555_5555_5555, 2, 64), Ok(()));
    assert_eq!(
        run(0x5555_5555_5555_5555, 3, 64),
        Err(R1CSError::MissingAssignment)
    );

    // Every width from 1 to 64, at both ends of its range.
    for n in 1..=64usize {
        let top = u64::MAX >> (64 - n);
        // y = top + 2 can pass 2^64 - 1 for n = 64; x carries a third.
        let (x, y) = (top / 3, top % 3 + 2);
        assert_eq!(run(x, y, n), Ok(()), "2^{} - 1", n);
        if n < 64 {
            assert_eq!(run(x, y + 1, n), INVALID, "2^{}", n);
        }
    }

    // flamevm turns a width of zero and a width above 64 away before it
    // comes to the gadget; `BitRange` has no value for the latter.
    assert!(BitRange::new(64).is_some());
    assert!(BitRange::new(65).is_none());
    assert_eq!(usize::from(BitRange::max()), 64);
    assert_eq!(u8::from(BitRange::max()), 64);
}

// What the consumer relies on in the types themselves.
#[test]
fn review_types_as_flamevm_holds_them() {
    // `WideToken` wraps an `AllocatedValue` and derives `Clone` and
    // `Debug`.
    #[derive(Clone, Debug)]
    struct WideToken(AllocatedValue);

    let value = Value {
        q: -SignedInteger::from(42u64),
        f: Scalar::from(7u64),
    };
    let wide = WideToken(AllocatedValue {
        q: Variable::MultiplierLeft(0),
        f: Variable::MultiplierRight(0),
        assignment: Some(Box::new(value)),
    });
    let copy = wide.clone();
    let assignment = copy.0.assignment.as_deref().expect("an assignment");
    assert_eq!(assignment.q, -SignedInteger::from(42u64));
    assert_eq!(assignment.f, Scalar::from(7u64));
    assert!(format!("{:?}", wide).contains("WideToken"));

    // The assignment is boxed: a value takes two variables and a
    // pointer, whatever the size of a scalar.  (docs/flamevm.md gives
    // 40 bytes for `WideToken` on a 64-bit build.)
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(std::mem::size_of::<AllocatedValue>(), 40);
        assert_eq!(std::mem::size_of::<WideToken>(), 40);
        // The value behind the pointer has grown with the scalar.
        assert!(std::mem::size_of::<Value>() >= 16 + 56);
    }

    // `Scalar::from(SignedInteger)` and `to_scalar` are one conversion.
    for integer in [
        SignedInteger::from(0u64),
        SignedInteger::from(u64::MAX),
        -SignedInteger::from(u64::MAX),
    ] {
        assert_eq!(Scalar::from(integer), integer.to_scalar());
    }

    // `Value` is plain data.
    let zero = Value::zero();
    let same = zero;
    assert_eq!(zero, same);
    assert_ne!(zero, value);
    assert!(format!("{:?}", value).contains("SignedInteger"));
}

// ---------------------------------------------------------------------
// Signed integers and the order of the group.
// ---------------------------------------------------------------------

/// The integer of the type for a number in its range.
fn signed(x: i128) -> SignedInteger {
    let magnitude = SignedInteger::from(u64::try_from(x.unsigned_abs()).expect("in range"));
    if x < 0 {
        -magnitude
    } else {
        magnitude
    }
}

/// The little-endian bytes of `l + x` for a negative `x` and of `x`
/// otherwise, computed on bytes alone.
fn expected_bytes(x: i128) -> [u8; 56] {
    let mut bytes = [0u8; 56];
    if x >= 0 {
        bytes[..16].copy_from_slice(&x.to_le_bytes());
        return bytes;
    }
    let magnitude = x.unsigned_abs().to_le_bytes();
    let mut borrow = 0i16;
    for i in 0..56 {
        let subtrahend = if i < 16 { i16::from(magnitude[i]) } else { 0 };
        let difference = i16::from(BASEPOINT_ORDER[i]) - subtrahend - borrow;
        borrow = i16::from(difference < 0);
        bytes[i] = (difference + 256 * borrow) as u8;
    }
    assert_eq!(borrow, 0);
    bytes
}

/// What flamevm does with the assignment of a quantity
/// (`scalar_to_signed_integer`): the scalar is read as the integer of
/// smallest absolute value in its class, which must fit in 64 bits.
fn from_scalar(scalar: Scalar) -> Option<SignedInteger> {
    let small = |s: &Scalar| -> Option<u64> {
        let bytes = s.as_bytes();
        bytes[8..]
            .iter()
            .all(|byte| *byte == 0)
            .then(|| u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes")))
    };
    // Whether the scalar is in the upper half of [0, l): above (l - 1) / 2.
    let negative = {
        let doubled = scalar + scalar;
        // 2s mod l is odd exactly when 2s wrapped around the odd l.
        doubled.as_bytes()[0] & 1 == 1
    };
    if negative {
        small(&-scalar).map(|magnitude| -SignedInteger::from(magnitude))
    } else {
        small(&scalar).map(SignedInteger::from)
    }
}

const EDGES: [i128; 17] = [
    0,
    1,
    -1,
    2,
    -2,
    255,
    -256,
    (1 << 32) - 1,
    -(1 << 32),
    1 << 63,
    -(1 << 63),
    (1 << 63) - 1,
    -(1 << 63) - 1,
    (1 << 64) - 2,
    -((1 << 64) - 2),
    (1 << 64) - 1,
    -((1 << 64) - 1),
];

#[test]
fn review_signed_integers_as_scalars() {
    // The order has 446 bits.
    assert_eq!(BASEPOINT_ORDER[55], 0x3f);
    assert_eq!(BASEPOINT_ORDER[0] & 1, 1);

    for x in EDGES {
        let integer = signed(x);
        let scalar = integer.to_scalar();

        assert_eq!(scalar.to_bytes(), expected_bytes(x), "{}", x);
        assert_eq!(scalar.to_bytes().len(), 56);

        // Back again, the way the consumer reads an assignment.
        assert_eq!(from_scalar(scalar), Some(integer), "{}", x);
        assert_eq!(integer.to_u64(), u64::try_from(x).ok(), "{}", x);

        // Opposite integers are opposite scalars, and only zero is its
        // own opposite.
        assert_eq!((-integer).to_scalar(), -scalar, "{}", x);
        assert_eq!((-integer).to_scalar() + scalar, Scalar::ZERO, "{}", x);
        assert_eq!(-integer == integer, x == 0, "{}", x);

        // A negative integer is far from every 64-bit number: its
        // scalar fills the top byte of the order.
        if x < 0 {
            assert_eq!(scalar.as_bytes()[55], 0x3f, "{}", x);
            assert!(
                scalar.as_bytes()[28..55].iter().all(|b| *b == 0xff),
                "{}",
                x
            );
        } else {
            assert!(scalar.as_bytes()[8..].iter().all(|b| *b == 0), "{}", x);
        }
    }

    // Distinct integers are distinct scalars.
    for a in EDGES {
        for b in EDGES {
            assert_eq!(
                signed(a).to_scalar() == signed(b).to_scalar(),
                a == b,
                "{} and {}",
                a,
                b
            );
            assert_eq!(signed(a) < signed(b), a < b, "{} and {}", a, b);
        }
    }

    // Just outside the range: 2^64 and -2^64 are scalars like any other,
    // but no integer of the type stands for them.
    let two_to_64 = Scalar::from(1u128 << 64);
    assert_eq!(from_scalar(two_to_64), None);
    assert_eq!(from_scalar(-two_to_64), None);
    assert_eq!(
        from_scalar(two_to_64 - Scalar::ONE),
        Some(signed((1 << 64) - 1))
    );
    assert_eq!(
        from_scalar(Scalar::ONE - two_to_64),
        Some(signed(-((1 << 64) - 1)))
    );
    // A scalar in the middle of the field is neither.
    let mut half = [0u8; 56];
    half[27] = 1;
    assert_eq!(from_scalar(Scalar::from_bytes_mod_order(half)), None);
}

// Sums and products agree with plain integers: `None` exactly when the
// result leaves the range, and otherwise the integer whose scalar is the
// sum or the product of the scalars.
#[test]
fn review_signed_integer_arithmetic_matches_integers() {
    let max = i128::from(u64::MAX);
    let check = |a: i128, b: i128| {
        let sum = a + b;
        let expected = (-max..=max).contains(&sum).then(|| signed(sum));
        assert_eq!(signed(a) + signed(b), expected, "{} + {}", a, b);
        if let Some(sum) = expected {
            assert_eq!(
                sum.to_scalar(),
                signed(a).to_scalar() + signed(b).to_scalar(),
                "{} + {}",
                a,
                b
            );
        }

        // The product of two magnitudes near 2^64 does not fit in an
        // i128, and is then out of range all the more.
        let expected = a
            .checked_mul(b)
            .filter(|product| (-max..=max).contains(product))
            .map(signed);
        assert_eq!(signed(a) * signed(b), expected, "{} * {}", a, b);
        if let Some(product) = expected {
            assert_eq!(
                product.to_scalar(),
                signed(a).to_scalar() * signed(b).to_scalar(),
                "{} * {}",
                a,
                b
            );
        }
    };

    for a in EDGES {
        for b in EDGES {
            check(a, b);
        }
    }

    let mut rng = ChaCha20Rng::from_seed([34u8; 32]);
    for _ in 0..2000 {
        // Magnitudes of every size, so that small factors and sums near
        // the ends of the range both come up.
        let mut draw = || -> i128 {
            let magnitude = i128::from(rng.random::<u64>() >> rng.random_range(0..64));
            if rng.random() {
                -magnitude
            } else {
                magnitude
            }
        };
        let (a, b) = (draw(), draw());
        check(a, b);
        check(a, max - a.abs());
        check(a, a.abs() - max);
    }
}
