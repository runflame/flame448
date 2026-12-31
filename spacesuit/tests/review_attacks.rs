//! Review tests of the cloak gadget: fidelity and soundness.
//!
//! This file states the Cloak relation a second time, from `spec.md` and
//! from a reading of the Ristretto original, against the public API of
//! `bulletproofs` alone.  The second statement differs from
//! `spacesuit::cloak` in one respect: it takes the value of every wire
//! from its caller.  That gives the tests two things.
//!
//! * A proof binds the whole constraint system: the variables, the
//!   constraints with their signs and their order, and the labels of the
//!   challenges.  Proofs made over one statement verify over the other
//!   only if the two are the same relation, so the tests that exchange
//!   proofs between the two statements compare the crate with the
//!   specification gate by gate.
//!
//! * A prover that cheats.  The prover of the crate computes its wires
//!   honestly and gives up when it cannot.  The prover here assigns what
//!   an attacker would: sums that do not add up, flavors that change on
//!   the way, bits that are not bits, padding that is not zero.  The
//!   verifier is always the one of the crate.

use std::sync::OnceLock;

use bulletproofs::r1cs::{
    ConstraintSystem, LinearCombination, Prover, R1CSError, R1CSProof,
    RandomizableConstraintSystem, RandomizedConstraintSystem, Variable, Verifier,
};
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::scalar::Scalar;
use merlin::Transcript;
use rand::seq::SliceRandom;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;

use spacesuit::{
    cloak, CommittedValue, ProverCommittable, SignedInteger, Value, VerifierCommittable,
};

const LABEL: &[u8] = b"ReviewCloakTest";
const INVALID: Result<(), R1CSError> = Err(R1CSError::VerificationError);

/// Generators for transactions of up to 1024 multipliers.
fn gens() -> &'static (PedersenGens, BulletproofGens) {
    static GENS: OnceLock<(PedersenGens, BulletproofGens)> = OnceLock::new();
    GENS.get_or_init(|| (PedersenGens::default(), BulletproofGens::new(1024, 1)))
}

// ---------------------------------------------------------------------
// The relation, stated a second time.
// ---------------------------------------------------------------------

/// The two scalars of a value: its quantity and its flavor.
type Pair = (Scalar, Scalar);

const ZERO: Pair = (Scalar::ZERO, Scalar::ZERO);

/// The two variables of a value.
#[derive(Copy, Clone)]
struct Wire {
    q: Variable,
    f: Variable,
}

/// The values of a K-mix, K > 1: `K` inputs, `K - 2` values between the
/// mixes and `K` outputs.  All three lists are empty for K = 1.
#[derive(Clone, Debug, Default)]
struct Chain {
    ins: Vec<Pair>,
    mid: Vec<Pair>,
    outs: Vec<Pair>,
}

/// Every wire that a transaction allocates before the challenges.
#[derive(Clone, Debug)]
struct Witness {
    /// The K-mix of the merge.
    merge: Chain,
    /// The K-mix of the split.
    split: Chain,
    /// The `|M - N|` values that fill the shorter side of the middle
    /// shuffle.
    padding: Vec<Pair>,
    /// For each output, the inputs `(a_i, b_i)` of its 64 multipliers.
    bits: Vec<Vec<Pair>>,
}

fn allocate_values<CS: ConstraintSystem>(
    cs: &mut CS,
    n: usize,
    assignments: Option<&[Pair]>,
) -> Result<Vec<Wire>, R1CSError> {
    (0..n)
        .map(|i| {
            let (q, f, _) = cs.allocate_multiplier(assignments.map(|a| a[i]))?;
            Ok(Wire { q, f })
        })
        .collect()
}

/// Mix, as in the specification: one challenge, one multiplier, and its
/// output constrained to zero.
fn reference_mix<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    a: Wire,
    b: Wire,
    c: Wire,
    d: Wire,
) -> Result<(), R1CSError> {
    cs.specify_randomized_constraints(move |cs| {
        let w = cs.challenge_scalar(b"mix challenge");
        let w2 = w * w;
        let w3 = w2 * w;

        let unchanged = (a.q - c.q) + (a.f - c.f) * w + (b.q - d.q) * w2 + (b.f - d.f) * w3;
        let redistributed = c.q + (a.f - b.f) * w + (d.q - a.q - b.q) * w2 + (d.f - a.f) * w3;

        let (_, _, product) = cs.multiply(unchanged, redistributed);
        cs.constrain(product.into());
        Ok(())
    })
}

/// K-mix: new variables for inputs, values in between and outputs, in
/// that order, and `K - 1` mixes.  Returns the inputs and the outputs.
fn reference_k_mix<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    values: &[Wire],
    chain: Option<&Chain>,
) -> Result<(Vec<Wire>, Vec<Wire>), R1CSError> {
    let k = values.len();
    if k == 1 {
        return Ok((values.to_vec(), values.to_vec()));
    }

    let ins = allocate_values(cs, k, chain.map(|c| &c.ins[..]))?;
    let mid = allocate_values(cs, k - 2, chain.map(|c| &c.mid[..]))?;
    let outs = allocate_values(cs, k, chain.map(|c| &c.outs[..]))?;

    for i in 0..k - 1 {
        let a = if i == 0 { ins[0] } else { mid[i - 1] };
        let b = ins[i + 1];
        let c = outs[i];
        let d = if i == k - 2 { outs[k - 1] } else { mid[i] };
        reference_mix(cs, a, b, c, d)?;
    }

    Ok((ins, outs))
}

/// The product `(v[0] - z) ... (v[k-1] - z)`, multiplied out from the
/// last factor to the first.
fn reference_product<CS: ConstraintSystem>(cs: &mut CS, v: &[Variable], z: Scalar) -> Variable {
    let k = v.len();
    let (_, _, mut product) = cs.multiply(v[k - 1] - z, v[k - 2] - z);
    for i in (0..k - 2).rev() {
        let (_, _, next) = cs.multiply(product.into(), v[i] - z);
        product = next;
    }
    product
}

/// K-value shuffle with the K-scalar shuffle inside it.
fn reference_shuffle<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    x: Vec<Wire>,
    y: Vec<Wire>,
) -> Result<(), R1CSError> {
    assert_eq!(x.len(), y.len());
    let k = x.len();
    if k == 1 {
        cs.constrain(y[0].q - x[0].q);
        cs.constrain(y[0].f - x[0].f);
        return Ok(());
    }

    cs.specify_randomized_constraints(move |cs| {
        let w = cs.challenge_scalar(b"k-value shuffle challenge");
        let mut xs = Vec::new();
        let mut ys = Vec::new();
        for i in 0..k {
            let (folded_x, folded_y, _) = cs.multiply(x[i].q + x[i].f * w, y[i].q + y[i].f * w);
            xs.push(folded_x);
            ys.push(folded_y);
        }

        let z = cs.challenge_scalar(b"shuffle challenge");
        let x_product = reference_product(cs, &xs, z);
        let y_product = reference_product(cs, &ys, z);
        cs.constrain(x_product - y_product);
        Ok(())
    })
}

/// The transaction of the specification.  With a witness it is the
/// prover's statement, without one the verifier's.
fn reference_cloak<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    inputs: &[Wire],
    outputs: &[Wire],
    witness: Option<&Witness>,
) -> Result<(), R1CSError> {
    let (m, n) = (inputs.len(), outputs.len());

    // Merge and split.  The split is a K-mix read backwards: what the
    // K-mix takes in is what the split gives out.
    let (merge_in, merge_out) = reference_k_mix(cs, inputs, witness.map(|w| &w.merge))?;
    let (split_out, split_in) = reference_k_mix(cs, outputs, witness.map(|w| &w.split))?;

    // First shuffle.
    reference_shuffle(cs, inputs.to_vec(), merge_in)?;

    // Middle shuffle, with zero values on its shorter side.
    let padding = allocate_values(cs, m.abs_diff(n), witness.map(|w| &w.padding[..]))?;
    for value in &padding {
        cs.constrain(value.q.into());
        cs.constrain(value.f.into());
    }
    let (mut left, mut right) = (merge_out, split_in);
    if m > n {
        right.extend(padding);
    } else {
        left.extend(padding);
    }
    reference_shuffle(cs, left, right)?;

    // Last shuffle.
    reference_shuffle(cs, split_out, outputs.to_vec())?;

    // Range proofs.
    for (j, output) in outputs.iter().enumerate() {
        let mut rest: LinearCombination = output.q.into();
        let mut power = Scalar::ONE;
        for i in 0..64 {
            let (a, b, product) = cs.allocate_multiplier(witness.map(|w| w.bits[j][i]))?;
            cs.constrain(product.into());
            cs.constrain(a + (b - 1u64));
            rest = rest - b * power;
            power = power + power;
        }
        cs.constrain(rest);
    }

    Ok(())
}

// ---------------------------------------------------------------------
// Provers and verifiers.
// ---------------------------------------------------------------------

type Proved = (R1CSProof, Vec<CommittedValue>, Vec<CommittedValue>);

/// Commits to the values, quantity before flavor and inputs before
/// outputs, and proves the second statement with the given wires.  The
/// prover of `bulletproofs` proves whatever it is given: a witness that
/// breaks a constraint gives a proof that does not verify.
fn prove_reference(
    inputs: &[Pair],
    outputs: &[Pair],
    witness: &Witness,
    rng: &mut ChaCha20Rng,
) -> Proved {
    let (pc_gens, bp_gens) = gens();
    let mut prover = Prover::new(pc_gens, Transcript::new(LABEL));

    let mut commit = |values: &[Pair]| -> (Vec<CommittedValue>, Vec<Wire>) {
        values
            .iter()
            .map(|(q, f)| {
                let (q_com, q_var) = prover.commit(*q, Scalar::random(rng));
                let (f_com, f_var) = prover.commit(*f, Scalar::random(rng));
                (
                    CommittedValue { q: q_com, f: f_com },
                    Wire { q: q_var, f: f_var },
                )
            })
            .unzip()
    };
    let (in_com, in_wires) = commit(inputs);
    let (out_com, out_wires) = commit(outputs);

    reference_cloak(&mut prover, &in_wires, &out_wires, Some(witness))
        .expect("the prover has every assignment");
    let proof = prover.prove(bp_gens).expect("enough generators");

    (proof, in_com, out_com)
}

fn verify_reference(
    proof: &R1CSProof,
    in_com: &[CommittedValue],
    out_com: &[CommittedValue],
) -> Result<(), R1CSError> {
    let (pc_gens, bp_gens) = gens();
    let mut verifier = Verifier::new(Transcript::new(LABEL));

    let mut commit = |commitments: &[CommittedValue]| -> Vec<Wire> {
        commitments
            .iter()
            .map(|c| Wire {
                q: verifier.commit(c.q),
                f: verifier.commit(c.f),
            })
            .collect()
    };
    let in_wires = commit(in_com);
    let out_wires = commit(out_com);

    reference_cloak(&mut verifier, &in_wires, &out_wires, None)?;
    verifier.verify(proof, pc_gens, bp_gens)
}

/// The prover of the crate.
fn prove_crate(
    inputs: &[Pair],
    outputs: &[Pair],
    rng: &mut ChaCha20Rng,
) -> Result<Proved, R1CSError> {
    let (pc_gens, bp_gens) = gens();
    let inputs: Vec<Value> = inputs.iter().map(to_value).collect();
    let outputs: Vec<Value> = outputs.iter().map(to_value).collect();

    let mut prover = Prover::new(pc_gens, Transcript::new(LABEL));
    let (in_com, in_vars) = inputs.commit(&mut prover, rng);
    let (out_com, out_vars) = outputs.commit(&mut prover, rng);
    cloak(&mut prover, in_vars, out_vars)?;
    let proof = prover.prove(bp_gens)?;

    Ok((proof, in_com, out_com))
}

/// The verifier of the crate.
fn verify_crate(
    proof: &R1CSProof,
    in_com: &[CommittedValue],
    out_com: &[CommittedValue],
) -> Result<(), R1CSError> {
    let (pc_gens, bp_gens) = gens();
    let mut verifier = Verifier::new(Transcript::new(LABEL));
    let in_vars = copy(in_com).commit(&mut verifier);
    let out_vars = copy(out_com).commit(&mut verifier);
    cloak(&mut verifier, in_vars, out_vars)?;
    verifier.verify(proof, pc_gens, bp_gens)
}

/// A transaction with a name: its inputs and its outputs.
type Transaction = (&'static str, Vec<Pair>, Vec<Pair>);

/// Copies commitments; `CommittedValue` is not `Clone`.
fn copy(commitments: &[CommittedValue]) -> Vec<CommittedValue> {
    commitments
        .iter()
        .map(|c| CommittedValue { q: c.q, f: c.f })
        .collect()
}

// ---------------------------------------------------------------------
// Values and witnesses.
// ---------------------------------------------------------------------

const YUAN: u64 = 888;
const PESO: u64 = 666;
const EURO: u64 = 444;

fn val(q: u64, f: u64) -> Pair {
    (Scalar::from(q), Scalar::from(f))
}

/// A value with the quantity `-q`.
fn owed(q: u64, f: u64) -> Pair {
    (-Scalar::from(q), Scalar::from(f))
}

fn low_u64(s: &Scalar) -> u64 {
    u64::from_le_bytes(s.as_bytes()[..8].try_into().expect("eight bytes"))
}

/// The scalar as a 64-bit integer, if it is one.
fn as_u64(s: &Scalar) -> Option<u64> {
    s.as_bytes()[8..]
        .iter()
        .all(|byte| *byte == 0)
        .then(|| low_u64(s))
}

/// The value as the crate has it.  The quantity must be a signed integer.
fn to_value(pair: &Pair) -> Value {
    let q = match (as_u64(&pair.0), as_u64(&-pair.0)) {
        (Some(q), _) => SignedInteger::from(q),
        (None, Some(q)) => -SignedInteger::from(q),
        (None, None) => panic!("not a signed integer"),
    };
    Value { q, f: pair.1 }
}

/// The values of each flavor next to each other, the flavors in the
/// order in which they first appear.  (Not the order that the crate
/// produces: the protocol leaves the order to the prover.)
fn group(values: &[Pair]) -> Vec<Pair> {
    let mut flavors: Vec<Scalar> = Vec::new();
    for value in values {
        if !flavors.contains(&value.1) {
            flavors.push(value.1);
        }
    }
    flavors
        .iter()
        .flat_map(|flavor| values.iter().filter(move |v| v.1 == *flavor).copied())
        .collect()
}

/// The K-mix that merges whatever it can, by the rules of "K-mix
/// assignments" in the specification.  Sums are taken in the scalar
/// field.
fn merging_chain(values: &[Pair]) -> Chain {
    if values.len() < 2 {
        return Chain::default();
    }
    let ins = group(values);
    let mut mid = Vec::new();
    let mut outs = Vec::new();

    let mut a = ins[0];
    for b in &ins[1..] {
        let (c, d) = if a.1 == b.1 {
            (ZERO, (a.0 + b.0, a.1))
        } else {
            (a, *b)
        };
        outs.push(c);
        mid.push(d);
        a = d;
    }
    outs.push(mid.pop().expect("at least two values"));

    Chain { ins, mid, outs }
}

/// The K-mix that leaves every value as it is.
fn moving_chain(values: &[Pair]) -> Chain {
    if values.len() < 2 {
        return Chain::default();
    }
    Chain {
        ins: values.to_vec(),
        mid: values[1..values.len() - 1].to_vec(),
        outs: values.to_vec(),
    }
}

/// The inputs of the 64 multipliers of a range proof for `q`.
fn bits(q: u64) -> Vec<Pair> {
    (0..64)
        .map(|i| {
            let bit = (q >> i) & 1;
            (Scalar::from(1 - bit), Scalar::from(bit))
        })
        .collect()
}

/// The witness of a prover that follows the specification on each side
/// of the transaction.  For a balanced transaction it satisfies every
/// constraint.  For any other it leaves the middle shuffle unsatisfied.
fn witness(inputs: &[Pair], outputs: &[Pair]) -> Witness {
    let reversed: Vec<Pair> = outputs.iter().rev().copied().collect();
    Witness {
        merge: merging_chain(inputs),
        split: merging_chain(&reversed),
        padding: vec![ZERO; inputs.len().abs_diff(outputs.len())],
        bits: outputs.iter().map(|o| bits(low_u64(&o.0))).collect(),
    }
}

/// What the left side of the middle shuffle holds, without the padding.
fn left_of(inputs: &[Pair], witness: &Witness) -> Vec<Pair> {
    if inputs.len() == 1 {
        inputs.to_vec()
    } else {
        witness.merge.outs.clone()
    }
}

/// What the right side of the middle shuffle holds, without the padding.
fn right_of(outputs: &[Pair], witness: &Witness) -> Vec<Pair> {
    if outputs.len() == 1 {
        outputs.to_vec()
    } else {
        witness.split.outs.clone()
    }
}

/// A cheat: the left side of the middle shuffle is overwritten with what
/// the right side needs.  The merge then ends in values that it did not
/// produce, and where the left side is the shorter one the rest goes
/// into the padding, which is then not zero.
fn witness_forged_on_the_left(inputs: &[Pair], outputs: &[Pair]) -> Witness {
    let (m, n) = (inputs.len(), outputs.len());
    let mut w = witness(inputs, outputs);

    let mut needed = right_of(outputs, &w);
    needed.extend(vec![ZERO; m.saturating_sub(n)]);
    // Zero values last, so that the padding gets them if there are any.
    needed.sort_by_key(|value| value.0 == Scalar::ZERO);

    if m > 1 {
        w.merge.outs = needed[..m].to_vec();
    }
    if m < n {
        w.padding = needed[m..].to_vec();
    }
    w
}

/// The same cheat on the other side: the split starts from what the
/// merge ended in.
fn witness_forged_on_the_right(inputs: &[Pair], outputs: &[Pair]) -> Witness {
    let (m, n) = (inputs.len(), outputs.len());
    let mut w = witness(inputs, outputs);

    let mut needed = left_of(inputs, &w);
    needed.extend(vec![ZERO; n.saturating_sub(m)]);
    needed.sort_by_key(|value| value.0 == Scalar::ZERO);

    if n > 1 {
        w.split.outs = needed[..n].to_vec();
    }
    if n < m {
        w.padding = needed[n..].to_vec();
    }
    w
}

/// Runs a cheating prover against the verifier of the crate.
fn attack(
    name: &str,
    inputs: &[Pair],
    outputs: &[Pair],
    witness: &Witness,
    rng: &mut ChaCha20Rng,
) -> Result<(), R1CSError> {
    let (proof, in_com, out_com) = prove_reference(inputs, outputs, witness, rng);
    let result = verify_crate(&proof, &in_com, &out_com);
    // The second statement agrees with the crate on every proof.
    assert_eq!(
        verify_reference(&proof, &in_com, &out_com),
        result,
        "{}",
        name
    );
    result
}

/// Three provers for one transaction that must not verify: one that
/// leaves the middle shuffle open, and two that close it by lying on
/// one side or on the other.
fn assert_rejected(name: &str, inputs: &[Pair], outputs: &[Pair], rng: &mut ChaCha20Rng) {
    let witnesses = [
        ("honest sides", witness(inputs, outputs)),
        ("forged left", witness_forged_on_the_left(inputs, outputs)),
        ("forged right", witness_forged_on_the_right(inputs, outputs)),
    ];
    for (strategy, witness) in &witnesses {
        assert_eq!(
            attack(name, inputs, outputs, witness, rng),
            INVALID,
            "{}, {}",
            name,
            strategy
        );
    }
}

fn assert_accepted(name: &str, inputs: &[Pair], outputs: &[Pair], rng: &mut ChaCha20Rng) {
    // The second statement proves it for the crate ...
    let honest = witness(inputs, outputs);
    assert_eq!(
        attack(name, inputs, outputs, &honest, rng),
        Ok(()),
        "{}",
        name
    );

    // ... and the crate proves it for the second statement.
    let (proof, in_com, out_com) = prove_crate(inputs, outputs, rng).expect(name);
    assert_eq!(
        verify_reference(&proof, &in_com, &out_com),
        Ok(()),
        "{}",
        name
    );
    assert_eq!(verify_crate(&proof, &in_com, &out_com), Ok(()), "{}", name);
}

/// A random balanced transaction with `m` inputs and `n` outputs.
fn random_balanced(rng: &mut ChaCha20Rng, m: usize, n: usize) -> (Vec<Pair>, Vec<Pair>) {
    let flavor_count = rng.random_range(1..=m.min(n));
    let flavors: Vec<u64> = (0..flavor_count as u64).map(|i| 1000 + 7 * i).collect();

    // Each flavor at least once on each side.
    let mut side = |k: usize| -> Vec<usize> {
        let mut flavors: Vec<usize> = (0..flavor_count).collect();
        while flavors.len() < k {
            flavors.push(rng.random_range(0..flavor_count));
        }
        flavors.shuffle(rng);
        flavors
    };
    let in_flavors = side(m);
    let out_flavors = side(n);

    let in_quantities: Vec<u64> = (0..m).map(|_| rng.random_range(0..1u64 << 40)).collect();
    let mut totals = vec![0u64; flavor_count];
    for (q, f) in in_quantities.iter().zip(&in_flavors) {
        totals[*f] += q;
    }

    // The total of each flavor, divided among its outputs.
    let mut out_quantities = vec![0u64; n];
    for (f, total) in totals.iter().enumerate() {
        let places: Vec<usize> = (0..n).filter(|j| out_flavors[*j] == f).collect();
        let mut rest = *total;
        for (i, j) in places.iter().enumerate() {
            let share = if i + 1 == places.len() {
                rest
            } else {
                rng.random_range(0..=rest)
            };
            out_quantities[*j] = share;
            rest -= share;
        }
    }

    let values = |quantities: &[u64], side: &[usize]| -> Vec<Pair> {
        quantities
            .iter()
            .zip(side)
            .map(|(q, f)| val(*q, flavors[*f]))
            .collect()
    };
    (
        values(&in_quantities, &in_flavors),
        values(&out_quantities, &out_flavors),
    )
}

// ---------------------------------------------------------------------
// Valid transactions.
// ---------------------------------------------------------------------

// Proofs go both ways between the crate and the second statement, for
// every shape up to four inputs and outputs and a few larger ones.
#[test]
fn review_valid_transactions_interoperate() {
    let mut rng = ChaCha20Rng::from_seed([11u8; 32]);

    let mut shapes: Vec<(usize, usize)> =
        (1..=4).flat_map(|m| (1..=4).map(move |n| (m, n))).collect();
    shapes.extend([(1, 6), (6, 1), (5, 5), (7, 3), (2, 8)]);

    for (m, n) in shapes {
        let (inputs, outputs) = random_balanced(&mut rng, m, n);
        assert_accepted(&format!("{}x{}", m, n), &inputs, &outputs, &mut rng);
    }
}

// Merges, splits, zero values, negative inputs and the ends of the
// 64-bit range.
#[test]
fn review_valid_transactions_with_special_values() {
    let mut rng = ChaCha20Rng::from_seed([12u8; 32]);
    let max = u64::MAX;

    let transactions: Vec<Transaction> = vec![
        (
            "merge of three",
            vec![val(1, YUAN), val(2, YUAN), val(3, YUAN)],
            vec![val(6, YUAN)],
        ),
        (
            "split in three",
            vec![val(6, YUAN)],
            vec![val(1, YUAN), val(2, YUAN), val(3, YUAN)],
        ),
        (
            "merge and split of two flavors",
            vec![val(4, YUAN), val(4, PESO), val(3, YUAN), val(1, PESO)],
            vec![val(5, PESO), val(2, YUAN), val(5, YUAN)],
        ),
        (
            "three flavors, reordered",
            vec![val(1, YUAN), val(4, PESO), val(8, EURO)],
            vec![val(8, EURO), val(1, YUAN), val(4, PESO)],
        ),
        ("zero for zero", vec![ZERO], vec![ZERO]),
        ("zero for zeros", vec![ZERO], vec![ZERO, ZERO, ZERO]),
        ("zeros for zero", vec![ZERO, ZERO], vec![ZERO]),
        (
            "a zero input",
            vec![val(5, YUAN), ZERO],
            vec![val(2, YUAN), val(3, YUAN)],
        ),
        (
            "zero outputs",
            vec![val(5, YUAN)],
            vec![ZERO, val(5, YUAN), ZERO],
        ),
        (
            "a zero quantity of a flavor on both sides",
            vec![val(0, YUAN), val(5, PESO)],
            vec![val(5, PESO), val(0, YUAN)],
        ),
        (
            "all of a flavor in one output, the other empty",
            vec![val(1, PESO), val(8, PESO)],
            vec![val(0, PESO), val(9, PESO)],
        ),
        (
            "a negative input",
            vec![val(5, YUAN), owed(2, YUAN)],
            vec![val(3, YUAN)],
        ),
        (
            "a negative input among two flavors",
            vec![owed(2, YUAN), val(7, PESO), val(5, YUAN)],
            vec![val(1, YUAN), val(7, PESO), val(2, YUAN)],
        ),
        (
            "inputs that cancel",
            vec![val(max, YUAN), owed(max, YUAN)],
            vec![val(0, YUAN)],
        ),
        (
            "the largest quantity",
            vec![val(max, YUAN)],
            vec![val(max, YUAN)],
        ),
        (
            "the largest quantity, split",
            vec![val(max, YUAN)],
            vec![val(max - 1, YUAN), val(1, YUAN)],
        ),
        (
            "the largest quantity, merged",
            vec![val(1 << 63, YUAN), val((1 << 63) - 1, YUAN)],
            vec![val(max, YUAN)],
        ),
    ];

    for (name, inputs, outputs) in transactions {
        assert_accepted(name, &inputs, &outputs, &mut rng);
    }
}

// The verifier does not ask for the prover of the crate.  A prover that
// never merges proves a transaction that only reorders its values, and a
// prover whose sums pass 2^64 on the way proves a transaction that the
// prover of the crate refuses with "Overflow adding quantities".
#[test]
fn review_other_honest_provers_are_accepted() {
    let mut rng = ChaCha20Rng::from_seed([13u8; 32]);

    // One flavor throughout, and nothing merged.
    let inputs = vec![val(3, YUAN), val(4, YUAN), val(5, YUAN)];
    let outputs = vec![val(5, YUAN), val(3, YUAN), val(4, YUAN)];
    let mut lazy = witness(&inputs, &outputs);
    lazy.merge = moving_chain(&inputs);
    lazy.split = moving_chain(&outputs);
    assert_eq!(
        attack("no merge", &inputs, &outputs, &lazy, &mut rng),
        Ok(())
    );

    // Two flavors whose quantities add up to more than 2^64 - 1 when
    // they are neighbours in a chain.
    let max = u64::MAX;
    let inputs = vec![val(max, YUAN), val(1, PESO)];
    let outputs = vec![val(max, YUAN), val(1, PESO)];
    assert_eq!(
        prove_crate(&inputs, &outputs, &mut rng).err(),
        Some(R1CSError::GadgetError {
            description: "Overflow adding quantities".to_string()
        })
    );
    assert_eq!(
        attack(
            "neighbours beyond 2^64",
            &inputs,
            &outputs,
            &witness(&inputs, &outputs),
            &mut rng
        ),
        Ok(())
    );

    // A verifier that knows the inputs and passes them on, as a caller
    // with public values may, runs the computation of the prover and
    // returns its error for the same proof.  Behavior shared with the
    // Ristretto implementation; it is the same for every such verifier.
    let (proof, in_com, out_com) =
        prove_reference(&inputs, &outputs, &witness(&inputs, &outputs), &mut rng);
    assert_eq!(verify_crate(&proof, &in_com, &out_com), Ok(()));
    let mut verifier = Verifier::new(Transcript::new(LABEL));
    let mut in_vars = copy(&in_com).commit(&mut verifier);
    for (variable, pair) in in_vars.iter_mut().zip(&inputs) {
        variable.assignment = Some(Box::new(to_value(pair)));
    }
    let out_vars = copy(&out_com).commit(&mut verifier);
    assert_eq!(
        cloak(&mut verifier, in_vars, out_vars).err(),
        Some(R1CSError::GadgetError {
            description: "Overflow adding quantities".to_string()
        })
    );

    // The split does with the outputs what the merge does with the
    // inputs: the assignments of the outputs alone give the error too.
    let mut verifier = Verifier::new(Transcript::new(LABEL));
    let in_vars = copy(&in_com).commit(&mut verifier);
    let mut out_vars = copy(&out_com).commit(&mut verifier);
    for (variable, pair) in out_vars.iter_mut().zip(&outputs) {
        variable.assignment = Some(Box::new(to_value(pair)));
    }
    assert_eq!(
        cloak(&mut verifier, in_vars, out_vars).err(),
        Some(R1CSError::GadgetError {
            description: "Overflow adding quantities".to_string()
        })
    );

    // With the assignments of some of the values on each side and not
    // of all, nothing is computed, and the verifier accepts the proof
    // like a verifier that knows nothing.
    let (pc_gens, bp_gens) = gens();
    let mut verifier = Verifier::new(Transcript::new(LABEL));
    let mut in_vars = copy(&in_com).commit(&mut verifier);
    in_vars[0].assignment = Some(Box::new(to_value(&inputs[0])));
    let mut out_vars = copy(&out_com).commit(&mut verifier);
    out_vars[1].assignment = Some(Box::new(to_value(&outputs[1])));
    assert_eq!(cloak(&mut verifier, in_vars, out_vars), Ok(()));
    assert_eq!(verifier.verify(&proof, pc_gens, bp_gens), Ok(()));

    // Inputs of one flavor whose sum is beyond 2^64 - 1: the inputs
    // are assumed to be in range one by one, not together.  The sum is
    // taken in the scalar field, where it does not wrap, and the
    // outputs carry it away in three parts.
    let inputs = vec![val(max, YUAN), val(max, YUAN)];
    let outputs = vec![val(max, YUAN), val(max - 1, YUAN), val(1, YUAN)];
    assert_eq!(
        prove_crate(&inputs, &outputs, &mut rng).err(),
        Some(R1CSError::GadgetError {
            description: "Overflow adding quantities".to_string()
        })
    );
    assert_eq!(
        attack(
            "a sum beyond 2^64",
            &inputs,
            &outputs,
            &witness(&inputs, &outputs),
            &mut rng
        ),
        Ok(())
    );
}

// ---------------------------------------------------------------------
// Transactions that must not verify.
// ---------------------------------------------------------------------

#[test]
fn review_inflation_is_rejected() {
    let mut rng = ChaCha20Rng::from_seed([21u8; 32]);

    let transactions: Vec<Transaction> = vec![
        ("one more unit", vec![val(1, YUAN)], vec![val(2, YUAN)]),
        ("one unit less", vec![val(2, YUAN)], vec![val(1, YUAN)]),
        (
            "an output from nothing",
            vec![val(1, YUAN)],
            vec![val(1, YUAN), val(1, YUAN)],
        ),
        (
            "an output of another flavor from nothing",
            vec![val(1, YUAN)],
            vec![val(1, YUAN), val(100, PESO)],
        ),
        (
            "an input dropped",
            vec![val(1, YUAN), val(1, YUAN)],
            vec![val(1, YUAN)],
        ),
        (
            "more of one flavor among two",
            vec![val(1, YUAN), val(4, PESO)],
            vec![val(100, YUAN), val(4, PESO)],
        ),
        (
            "a merge that gains",
            vec![val(3, YUAN), val(4, YUAN)],
            vec![val(8, YUAN)],
        ),
        (
            "a split that gains",
            vec![val(7, YUAN)],
            vec![val(3, YUAN), val(5, YUAN)],
        ),
        (
            "a split that gains, three ways",
            vec![val(6, YUAN), val(1, PESO)],
            vec![val(1, PESO), val(2, YUAN), val(3, YUAN), val(2, YUAN)],
        ),
        (
            "four of each, one unit more",
            vec![val(4, YUAN), val(3, YUAN), val(4, PESO), val(4, PESO)],
            vec![val(1, PESO), val(7, PESO), val(2, YUAN), val(6, YUAN)],
        ),
        (
            "something for a zero",
            vec![val(0, YUAN)],
            vec![val(1, YUAN)],
        ),
        (
            "something for the zero value",
            vec![ZERO],
            vec![val(1, YUAN)],
        ),
        (
            "something for zeros",
            vec![ZERO, ZERO],
            vec![val(1, YUAN), ZERO],
        ),
    ];

    for (name, inputs, outputs) in transactions {
        assert_rejected(name, &inputs, &outputs, &mut rng);
    }
}

#[test]
fn review_flavor_mixing_is_rejected() {
    let mut rng = ChaCha20Rng::from_seed([22u8; 32]);

    let transactions: Vec<Transaction> = vec![
        ("another flavor", vec![val(5, PESO)], vec![val(5, YUAN)]),
        (
            "a merge of two flavors",
            vec![val(3, PESO), val(4, YUAN)],
            vec![val(7, PESO)],
        ),
        (
            "a split into two flavors",
            vec![val(7, PESO)],
            vec![val(3, PESO), val(4, YUAN)],
        ),
        (
            "quantities trade flavors",
            vec![val(1, YUAN), val(4, PESO)],
            vec![val(4, YUAN), val(1, PESO)],
        ),
        (
            "all into one flavor",
            vec![val(5, PESO), val(5, YUAN)],
            vec![val(10, PESO), val(0, YUAN)],
        ),
        (
            "the totals agree, the flavors do not",
            vec![val(1, YUAN), val(2, PESO), val(3, EURO)],
            vec![val(2, YUAN), val(3, PESO), val(1, EURO)],
        ),
        (
            "a flavor loses its quantity to the zero flavor",
            vec![val(5, YUAN), val(1, PESO)],
            vec![val(5, 0), val(1, PESO)],
        ),
        (
            "a non-zero quantity of a flavor vanishes",
            vec![val(1, YUAN), val(2, PESO), val(3, PESO)],
            vec![val(5, PESO), ZERO, ZERO],
        ),
        (
            "a non-zero quantity of a flavor appears",
            vec![val(5, PESO), ZERO, ZERO],
            vec![val(1, YUAN), val(2, PESO), val(3, PESO)],
        ),
    ];

    for (name, inputs, outputs) in transactions {
        assert_rejected(name, &inputs, &outputs, &mut rng);
    }

    // The mix itself: two values of different flavors merged into one.
    // Everything else in this witness is consistent, so only the mix
    // of the merge can object.
    let inputs = vec![val(3, PESO), val(4, YUAN)];
    let outputs = vec![val(7, PESO), ZERO];
    let mut w = witness(&inputs, &outputs);
    w.merge.outs = vec![ZERO, val(7, PESO)];
    w.split = moving_chain(&[ZERO, val(7, PESO)]);
    assert_eq!(
        attack(
            "a mix that merges two flavors",
            &inputs,
            &outputs,
            &w,
            &mut rng
        ),
        INVALID
    );

    // The same with one flavor is a valid transaction: the witness is
    // rejected for the flavors and for nothing else.
    let inputs = vec![val(3, PESO), val(4, PESO)];
    let mut w = witness(&inputs, &outputs);
    w.merge.outs = vec![ZERO, val(7, PESO)];
    w.split = moving_chain(&[ZERO, val(7, PESO)]);
    assert_eq!(
        attack(
            "a mix that merges one flavor",
            &inputs,
            &outputs,
            &w,
            &mut rng
        ),
        Ok(())
    );
}

// A negative output balances the books in the scalar field.  Only its
// range proof stands in the way, and the prover has all 128 wires of it
// to itself.
#[test]
fn review_negative_outputs_are_rejected() {
    let mut rng = ChaCha20Rng::from_seed([23u8; 32]);
    let two_to_64 = Scalar::from(1u128 << 64);

    // (transaction, index of the negative output, its magnitude)
    let transactions: Vec<(Transaction, usize, u64)> = vec![
        (
            (
                "ten for five",
                vec![val(5, YUAN)],
                vec![val(10, YUAN), owed(5, YUAN)],
            ),
            1,
            5,
        ),
        (
            (
                "one from nothing",
                vec![val(0, YUAN)],
                vec![owed(1, YUAN), val(1, YUAN)],
            ),
            0,
            1,
        ),
        (
            ("a debt passed on", vec![owed(1, YUAN)], vec![owed(1, YUAN)]),
            0,
            1,
        ),
        (
            (
                "the largest debt",
                vec![val(1, YUAN)],
                vec![owed(u64::MAX, YUAN), val(u64::MAX, YUAN), val(1, YUAN)],
            ),
            0,
            u64::MAX,
        ),
    ];

    for ((name, inputs, outputs), j, magnitude) in transactions {
        let honest = witness(&inputs, &outputs);
        let negative = outputs[j].0;
        assert_eq!(negative, -Scalar::from(magnitude));

        // The crate's prover has no bits for it.
        assert_eq!(
            prove_crate(&inputs, &outputs, &mut rng).err(),
            Some(R1CSError::MissingAssignment),
            "{}",
            name
        );

        let mut candidates: Vec<(&str, Vec<Pair>)> = vec![
            // The bits of the low 64 bits of the scalar l - x.
            ("low bits of the scalar", honest.bits[j].clone()),
            ("bits of the magnitude", bits(magnitude)),
            ("two's complement", bits(magnitude.wrapping_neg())),
            ("no bits", bits(0)),
            ("all bits", bits(u64::MAX)),
        ];

        // A "bit" that is the whole quantity: the sum is right and
        // a = 1 - b holds, so only a * b = 0 objects.
        let mut whole = bits(0);
        whole[0] = (Scalar::ONE - negative, negative);
        candidates.push(("one wire for everything", whole));

        // The two's complement with 2^64 taken off again in the top
        // wire, which then holds -1 or -2 instead of a bit:
        // -x = (2^64 - x) - 2 * 2^63.
        let mut carried = bits(magnitude.wrapping_neg());
        carried[63].1 -= Scalar::from(2u64);
        carried[63].0 = Scalar::ONE - carried[63].1;
        candidates.push(("a borrowed carry", carried));

        for (strategy, bits) in candidates {
            // The sum of the "bits", weighted, for the record.
            let sum: Scalar = bits
                .iter()
                .enumerate()
                .map(|(i, (_, b))| b * Scalar::from(1u64 << i))
                .sum();
            let boolean = bits
                .iter()
                .all(|(a, b)| a * b == Scalar::ZERO && a + b == Scalar::ONE);
            assert!(
                sum != negative || !boolean,
                "{}, {}: a negative number with 64 bits",
                name,
                strategy
            );

            let mut w = honest.clone();
            w.bits[j] = bits;
            assert_eq!(
                attack(name, &inputs, &outputs, &w, &mut rng),
                INVALID,
                "{}, {}",
                name,
                strategy
            );
        }
    }

    // The scalar of a negative integer is nowhere near 64 bits.
    assert_eq!(-Scalar::ONE + two_to_64, Scalar::from(u64::MAX));
    assert_eq!((-Scalar::ONE).as_bytes()[55], 0x3f);
}

// Outputs that are in range one by one, and whose sum passes 2^64.
#[test]
fn review_overflow_is_rejected() {
    let mut rng = ChaCha20Rng::from_seed([24u8; 32]);
    let max = u64::MAX;
    let two_to_64 = Scalar::from(1u128 << 64);

    let transactions: Vec<Transaction> = vec![
        (
            "2^64 + 5 for 5",
            vec![val(5, YUAN)],
            vec![val(1 << 63, YUAN), val((1 << 63) + 5, YUAN)],
        ),
        (
            "2^64 for nothing",
            vec![val(0, YUAN)],
            vec![val(max, YUAN), val(1, YUAN)],
        ),
        (
            "2^64 dropped",
            vec![val(max, YUAN), val(1, YUAN)],
            vec![val(0, YUAN), val(0, YUAN)],
        ),
        (
            "2^65 for nothing, in three parts",
            vec![val(0, YUAN), val(7, PESO)],
            vec![val(max, YUAN), val(max, YUAN), val(2, YUAN), val(7, PESO)],
        ),
    ];

    for (name, inputs, outputs) in transactions {
        assert_rejected(name, &inputs, &outputs, &mut rng);

        // The cheat that the range of the type invites: the sum of the
        // outputs taken modulo 2^64, which is the sum of the inputs.
        let mut w = witness(&inputs, &outputs);
        for chain in [&mut w.merge, &mut w.split] {
            for value in chain.mid.iter_mut().chain(chain.outs.iter_mut()) {
                value.0 = Scalar::from(low_u64(&value.0));
            }
        }
        assert_eq!(
            attack(name, &inputs, &outputs, &w, &mut rng),
            INVALID,
            "{}, sums modulo 2^64",
            name
        );
    }

    // A quantity of exactly 2^64, one beyond the range.  Its low 64
    // bits are zero.
    let inputs = vec![(two_to_64, Scalar::from(YUAN))];
    let outputs = inputs.clone();
    let honest = witness(&inputs, &outputs);
    assert_eq!(honest.bits[0], bits(0));
    assert_eq!(
        attack("2^64, no bits", &inputs, &outputs, &honest, &mut rng),
        INVALID
    );
    // The top "bit" set to 2: the sum is right, the wire is not a bit.
    let mut w = honest.clone();
    w.bits[0][63] = (-Scalar::ONE, Scalar::from(2u64));
    assert_eq!(
        attack("2^64, a bit of two", &inputs, &outputs, &w, &mut rng),
        INVALID
    );
    // The same wire with the complement left at zero: a * b = 0 holds,
    // a = 1 - b does not.
    let mut w = honest.clone();
    w.bits[0][63] = (Scalar::ZERO, Scalar::from(2u64));
    assert_eq!(
        attack(
            "2^64, a bit of two without complement",
            &inputs,
            &outputs,
            &w,
            &mut rng
        ),
        INVALID
    );

    // One less is the largest quantity, and passes.
    let inputs = vec![val(max, YUAN)];
    assert_eq!(
        attack(
            "2^64 - 1",
            &inputs,
            &inputs,
            &witness(&inputs, &inputs),
            &mut rng
        ),
        Ok(())
    );
}

// Padding is public: the values that fill the shorter side of the middle
// shuffle are pinned to zero, whatever the prover assigns to them.
#[test]
fn review_padding_that_is_not_zero_is_rejected() {
    let mut rng = ChaCha20Rng::from_seed([25u8; 32]);

    // One input, three outputs: the left side is padded with two values.
    let inputs = vec![val(1, YUAN)];
    let outputs = vec![val(1, YUAN), val(100, PESO), ZERO];
    let mut w = witness(&inputs, &outputs);
    assert_eq!(w.padding, vec![ZERO, ZERO]);
    // The padding supplies what the outputs ask for.
    w.padding = vec![val(100, PESO), ZERO];
    assert_eq!(
        attack("padding as a source", &inputs, &outputs, &w, &mut rng),
        INVALID
    );

    // Three inputs, one output: the right side is padded, and the
    // padding swallows an input.
    let inputs = vec![val(1, YUAN), val(100, PESO), ZERO];
    let outputs = vec![val(1, YUAN)];
    let mut w = witness(&inputs, &outputs);
    w.padding = vec![val(100, PESO), ZERO];
    assert_eq!(
        attack("padding as a sink", &inputs, &outputs, &w, &mut rng),
        INVALID
    );

    // A quantity of zero with a flavor is not padding either.
    let inputs = vec![val(1, YUAN), val(0, PESO)];
    let outputs = vec![val(1, YUAN)];
    let mut w = witness(&inputs, &outputs);
    w.padding = vec![val(0, PESO)];
    assert_eq!(
        attack("padding with a flavor", &inputs, &outputs, &w, &mut rng),
        INVALID
    );
}

// A proof for M inputs and N outputs is not a proof for the same
// commitments divided differently.
#[test]
fn review_mismatched_counts_are_rejected() {
    let mut rng = ChaCha20Rng::from_seed([26u8; 32]);

    // Two into one: 1 + 2 = 3.  Read as one into two, it would be
    // 1 = 2 + 3.
    let (proof, in_com, out_com) =
        prove_crate(&[val(1, YUAN), val(2, YUAN)], &[val(3, YUAN)], &mut rng)
            .expect("a valid transaction");
    assert_eq!(verify_crate(&proof, &in_com, &out_com), Ok(()));

    let all: Vec<CommittedValue> = copy(&in_com).into_iter().chain(copy(&out_com)).collect();
    assert_eq!(verify_crate(&proof, &all[..2], &all[2..]), Ok(()));
    assert_eq!(verify_crate(&proof, &all[..1], &all[1..]), INVALID);

    // Two into two, read as one into three and as three into one.
    let (proof, in_com, out_com) = prove_crate(
        &[val(1, YUAN), val(2, YUAN)],
        &[val(2, YUAN), val(1, YUAN)],
        &mut rng,
    )
    .expect("a valid transaction");
    let all: Vec<CommittedValue> = copy(&in_com).into_iter().chain(copy(&out_com)).collect();
    assert_eq!(verify_crate(&proof, &all[..2], &all[2..]), Ok(()));
    assert_eq!(verify_crate(&proof, &all[..1], &all[1..]), INVALID);
    assert_eq!(verify_crate(&proof, &all[..3], &all[3..]), INVALID);

    // A zero value is not optional: the transaction without it is
    // another transaction, although it moves the same quantities.
    let (proof, in_com, out_com) = prove_crate(
        &[val(5, YUAN), ZERO],
        &[val(2, YUAN), val(3, YUAN), ZERO],
        &mut rng,
    )
    .expect("a valid transaction");
    assert_eq!(verify_crate(&proof, &in_com, &out_com), Ok(()));
    assert_eq!(verify_crate(&proof, &in_com[..1], &out_com), INVALID);
    assert_eq!(verify_crate(&proof, &in_com, &out_com[..2]), INVALID);
    assert_eq!(verify_crate(&proof, &in_com[..1], &out_com[..2]), INVALID);

    // The verifier of M inputs and N outputs against the prover of
    // N inputs and M outputs.
    let (proof, in_com, out_com) =
        prove_crate(&[val(5, YUAN)], &[val(2, YUAN), val(3, YUAN)], &mut rng)
            .expect("a valid transaction");
    assert_eq!(verify_crate(&proof, &out_com, &in_com), INVALID);
}

// The proof is bound to the commitments in their order, even where the
// order makes no difference to the relation: two commitments to the same
// value, exchanged.
#[test]
fn review_reordered_commitments_are_rejected() {
    let mut rng = ChaCha20Rng::from_seed([27u8; 32]);

    let inputs = vec![val(4, YUAN), val(4, YUAN), val(1, PESO)];
    let outputs = vec![val(1, PESO), val(4, YUAN), val(4, YUAN)];
    let (proof, in_com, out_com) =
        prove_crate(&inputs, &outputs, &mut rng).expect("a valid transaction");
    assert_eq!(verify_crate(&proof, &in_com, &out_com), Ok(()));

    // Same value, another blinding factor: another commitment.
    assert_ne!(in_com[0].q, in_com[1].q);

    let mut swapped = copy(&in_com);
    swapped.swap(0, 1);
    assert_eq!(verify_crate(&proof, &swapped, &out_com), INVALID);

    let mut swapped = copy(&out_com);
    swapped.swap(1, 2);
    assert_eq!(verify_crate(&proof, &in_com, &swapped), INVALID);

    // The quantities of the two exchanged, the flavors left in place.
    let mut swapped = copy(&in_com);
    swapped[0].q = in_com[1].q;
    swapped[1].q = in_com[0].q;
    assert_eq!(verify_crate(&proof, &swapped, &out_com), INVALID);

    // An input and an output of the same value exchanged.
    let mut ins = copy(&in_com);
    let mut outs = copy(&out_com);
    std::mem::swap(&mut ins[2], &mut outs[0]);
    assert_eq!(verify_crate(&proof, &ins, &outs), INVALID);

    // All inputs rotated.
    let mut rotated = copy(&in_com);
    rotated.rotate_left(1);
    assert_eq!(verify_crate(&proof, &rotated, &out_com), INVALID);
}

// What the protocol does not promise, and what it does.  A mix that
// redistributes leaves the flavor of its zero output to the prover, so a
// zero quantity of a flavor can vanish.  (Inherited from the original
// and stated in the specification.)  A non-zero quantity cannot go the
// same way.
#[test]
fn review_zero_quantities_and_their_flavors() {
    let mut rng = ChaCha20Rng::from_seed([28u8; 32]);

    // A zero quantity of yuan among the inputs, none among the outputs.
    let inputs = vec![val(0, YUAN), val(2, PESO), val(3, PESO)];
    let outputs = vec![val(5, PESO), ZERO, ZERO];

    // The prover of the specification cannot prove it ...
    assert_eq!(
        attack(
            "zero yuan vanishes, by the book",
            &inputs,
            &outputs,
            &witness(&inputs, &outputs),
            &mut rng
        ),
        INVALID
    );
    let (proof, in_com, out_com) =
        prove_crate(&inputs, &outputs, &mut rng).expect("a proof, if not a valid one");
    assert_eq!(verify_crate(&proof, &in_com, &out_com), INVALID);

    // ... but a prover that gives the flavor to the zero value that the
    // merge of the two zero outputs leaves behind can.
    let mut w = witness(&inputs, &outputs);
    let reversed: Vec<Pair> = outputs.iter().rev().copied().collect();
    assert_eq!(w.split.ins, reversed);
    assert_eq!(w.split.outs, vec![ZERO, ZERO, val(5, PESO)]);
    w.split.outs[0] = val(0, YUAN);
    assert_eq!(
        attack("zero yuan vanishes", &inputs, &outputs, &w, &mut rng),
        Ok(())
    );

    // The same wires with one yuan instead of none.
    let inputs = vec![val(1, YUAN), val(2, PESO), val(3, PESO)];
    let mut w = witness(&inputs, &outputs);
    w.split.outs[0] = val(1, YUAN);
    assert_eq!(
        attack("one yuan vanishes", &inputs, &outputs, &w, &mut rng),
        INVALID
    );
    assert_rejected("one yuan vanishes", &inputs, &outputs, &mut rng);

    // And the other way around: zero yuan appears, one yuan does not.
    let inputs = vec![val(5, PESO), ZERO, ZERO];
    let outputs = vec![val(0, YUAN), val(2, PESO), val(3, PESO)];
    let mut w = witness(&inputs, &outputs);
    assert_eq!(w.merge.outs, vec![val(5, PESO), ZERO, ZERO]);
    // The merge of the two zero inputs leaves a zero of any flavor.
    w.merge.outs[1] = val(0, YUAN);
    assert_eq!(
        attack("zero yuan appears", &inputs, &outputs, &w, &mut rng),
        Ok(())
    );

    let outputs = vec![val(1, YUAN), val(2, PESO), val(3, PESO)];
    let mut w = witness(&inputs, &outputs);
    w.merge.outs[1] = val(1, YUAN);
    assert_eq!(
        attack("one yuan appears", &inputs, &outputs, &w, &mut rng),
        INVALID
    );
    assert_rejected("one yuan appears", &inputs, &outputs, &mut rng);
}

// Every wire counts: a valid witness with one scalar changed, anywhere,
// is not a valid witness.
#[test]
fn review_any_changed_wire_is_rejected() {
    let mut rng = ChaCha20Rng::from_seed([29u8; 32]);

    /// The scalars of a witness, in a fixed order.
    fn wires(w: &mut Witness) -> Vec<&mut Scalar> {
        let mut all: Vec<&mut Scalar> = Vec::new();
        for chain in [&mut w.merge, &mut w.split] {
            for list in [&mut chain.ins, &mut chain.mid, &mut chain.outs] {
                for value in list.iter_mut() {
                    all.push(&mut value.0);
                    all.push(&mut value.1);
                }
            }
        }
        for value in w.padding.iter_mut() {
            all.push(&mut value.0);
            all.push(&mut value.1);
        }
        for bits in w.bits.iter_mut() {
            for bit in bits.iter_mut() {
                all.push(&mut bit.0);
                all.push(&mut bit.1);
            }
        }
        all
    }

    let shapes = [(2, 2), (3, 3), (1, 3), (3, 1), (2, 4), (4, 2), (3, 2)];
    let mut tried = 0;
    for (m, n) in shapes {
        let (inputs, outputs) = random_balanced(&mut rng, m, n);
        let honest = witness(&inputs, &outputs);
        assert_eq!(
            attack("untouched", &inputs, &outputs, &honest, &mut rng),
            Ok(())
        );

        // The wires of the range proofs far outnumber those of the
        // chains and of the padding.  Each kind gets its share of the
        // attempts.
        let total = wires(&mut honest.clone()).len();
        let chain_wires = total - 128 * n;
        assert!(chain_wires > 0);

        for attempt in 0..6 {
            let position = if attempt < 4 {
                rng.random_range(0..chain_wires)
            } else {
                rng.random_range(chain_wires..total)
            };
            let delta = if attempt % 2 == 0 {
                Scalar::ONE
            } else {
                Scalar::random(&mut rng)
            };
            assert_ne!(delta, Scalar::ZERO);

            let mut w = honest.clone();
            *wires(&mut w)[position] += delta;
            assert_eq!(
                attack("one wire changed", &inputs, &outputs, &w, &mut rng),
                INVALID,
                "{}x{}, wire {} of {}",
                m,
                n,
                position,
                total
            );
            tried += 1;
        }
    }
    assert_eq!(tried, 42);
}
