//! Soundness and completeness of the constraint system proof, checked
//! against an independent verifier.
//!
//! `plain_verify` below is the verifier of `docs/cs-proof.md` written out
//! step by step.  A constraint system is given to it as data: the number
//! of gates of each phase and the list of its linear constraints, written
//! down by hand for every circuit of this file (or produced by a small
//! builder that follows the documentation of the `ConstraintSystem`
//! trait).  It flattens the constraints with the powers of `z`, computes
//! the adjusted generators as points, checks the equation for `t_2` and
//! the commitment `P` as two separate equations between group elements,
//! and verifies the inner product argument by folding the generators
//! round by round.  It shares no code with the crate.
//!
//! Every test compares its verdict with the verdict of the crate's
//! `Verifier`, which runs the gadget code and checks everything with one
//! multiscalar multiplication.

#![cfg(feature = "yoloproofs")]
#![allow(non_snake_case)]

mod soundness_support;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::OnceLock;

use bulletproofs::r1cs::{
    Checkpoint, CheckpointableConstraintSystem, ConstraintSystem, LinearCombination, Prover,
    R1CSError, R1CSProof, RandomizableConstraintSystem, RandomizedConstraintSystem, Variable,
    Verifier,
};
use bulletproofs::{BulletproofGens, PedersenGens};
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::Identity;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use sha3::Shake256;

use soundness_support::*;

// ---------------------------------------------------------------------
// The independent verifier
// ---------------------------------------------------------------------

/// A variable, in the plain verifier's own terms.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Var {
    /// The left input of a gate.
    L(usize),
    /// The right input of a gate.
    R(usize),
    /// The output of a gate.
    O(usize),
    /// A committed value.
    V(usize),
    /// The constant one.
    One,
}

/// A linear constraint, as a list of terms whose sum has to be zero.
type Row = Vec<(Var, Scalar)>;

/// The constraints of a system, given the challenges of its randomization
/// phase.
type Rows = Box<dyn Fn(&[Scalar]) -> Vec<Row>>;

/// A constraint system as data.
struct Circuit {
    /// The number of gates allocated before the randomization phase.
    n1: usize,
    /// The number of gates allocated in the randomization phase.
    n2: usize,
    /// Whether there is a randomization phase at all.
    randomized: bool,
    /// The labels of the challenges that the randomization phase reads.
    challenge_labels: Vec<&'static [u8]>,
    /// The constraints in the order in which they are added, given the
    /// challenges of the randomization phase.
    rows: Rows,
}

/// Something that is written to the transcript before the proof.
#[derive(Clone)]
enum Pre {
    /// A commitment to a high-level variable.
    V(CompressedDecaf),
    /// A message of the application.
    Message(&'static [u8], Vec<u8>),
}

/// What a constraint system proof is verified against, apart from the
/// constraint system itself.
#[derive(Clone)]
struct Statement {
    label: &'static [u8],
    pre: Vec<Pre>,
    B: DecafPoint,
    B_blinding: DecafPoint,
}

impl Statement {
    fn new(label: &'static [u8], V: &[CompressedDecaf]) -> Self {
        let pc_gens = PedersenGens::default();
        Statement {
            label,
            pre: V.iter().map(|V| Pre::V(*V)).collect(),
            B: pc_gens.B,
            B_blinding: pc_gens.B_blinding,
        }
    }

    fn commitments(&self) -> Vec<CompressedDecaf> {
        self.pre
            .iter()
            .filter_map(|p| match p {
                Pre::V(V) => Some(*V),
                Pre::Message(..) => None,
            })
            .collect()
    }

    fn with_commitments(&self, V: &[CompressedDecaf]) -> Self {
        let mut st = self.clone();
        st.pre = V.iter().map(|V| Pre::V(*V)).collect();
        st
    }
}

/// The constraint system verifier of the protocol document, with no
/// batching.
fn plain_verify(circuit: &Circuit, st: &Statement, proof: &[u8]) -> bool {
    // One version byte, then
    // {A_I', A_O', S', [A_I'', A_O'', S'',] T_1, T_3, T_4, T_5, T_6,
    //  t(x), t~(x), e~, L_k, R_k, ..., L_1, R_1, a, b}
    let (version, body) = match proof.split_first() {
        Some((v, body)) => (*v, body),
        None => return false,
    };
    let second_phase = match version {
        0 => false,
        1 => true,
        _ => return false,
    };
    let elems = match elements(body) {
        Some(e) => e,
        None => return false,
    };
    let head = if second_phase { 6 } else { 3 };
    if elems.len() < head + 5 + 3 + 2 {
        return false;
    }
    let A_I1 = CompressedDecaf(elems[0]);
    let A_O1 = CompressedDecaf(elems[1]);
    let S1 = CompressedDecaf(elems[2]);
    let (A_I2, A_O2, S2) = if second_phase {
        (
            CompressedDecaf(elems[3]),
            CompressedDecaf(elems[4]),
            CompressedDecaf(elems[5]),
        )
    } else {
        (
            CompressedDecaf([0u8; 56]),
            CompressedDecaf([0u8; 56]),
            CompressedDecaf([0u8; 56]),
        )
    };
    let T: Vec<CompressedDecaf> = elems[head..head + 5]
        .iter()
        .map(|e| CompressedDecaf(*e))
        .collect();
    let (t_x, t_x_blinding, e_blinding) = match (
        scalar(&elems[head + 5]),
        scalar(&elems[head + 6]),
        scalar(&elems[head + 7]),
    ) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return false,
    };
    let ipp = match parse_ipp(&elems[head + 8..]) {
        Some(ipp) => ipp,
        None => return false,
    };

    // The transcript.
    let mut t = Transcript::new(st.label);
    t.append_message(b"dom-sep", b"r1cs v1");
    let mut V_compressed = Vec::new();
    for pre in &st.pre {
        match pre {
            Pre::V(V) => {
                t.append_message(b"V", V.as_bytes());
                V_compressed.push(*V);
            }
            Pre::Message(label, message) => t.append_message(label, message),
        }
    }
    let m = V_compressed.len();
    t.append_u64(b"m", m as u64);

    if is_identity_encoding(&A_I1) || is_identity_encoding(&A_O1) || is_identity_encoding(&S1) {
        return false;
    }
    t.append_message(b"A_I1", A_I1.as_bytes());
    t.append_message(b"A_O1", A_O1.as_bytes());
    t.append_message(b"S1", S1.as_bytes());

    let mut challenges = Vec::new();
    if circuit.randomized {
        t.append_message(b"dom-sep", b"r1cs-2phase");
        for label in &circuit.challenge_labels {
            challenges.push(challenge(&mut t, label));
        }
    } else {
        t.append_message(b"dom-sep", b"r1cs-1phase");
    }

    // The commitments of the second phase may be the identity.
    t.append_message(b"A_I2", A_I2.as_bytes());
    t.append_message(b"A_O2", A_O2.as_bytes());
    t.append_message(b"S2", S2.as_bytes());
    let y = challenge(&mut t, b"y");
    let z = challenge(&mut t, b"z");

    if T.iter().any(is_identity_encoding) {
        return false;
    }
    t.append_message(b"T_1", T[0].as_bytes());
    t.append_message(b"T_3", T[1].as_bytes());
    t.append_message(b"T_4", T[2].as_bytes());
    t.append_message(b"T_5", T[3].as_bytes());
    t.append_message(b"T_6", T[4].as_bytes());
    let u = challenge(&mut t, b"u");
    let x = challenge(&mut t, b"x");

    t.append_message(b"t_x", t_x.as_bytes());
    t.append_message(b"t_x_blinding", t_x_blinding.as_bytes());
    t.append_message(b"e_blinding", e_blinding.as_bytes());
    let w = challenge(&mut t, b"w");

    // The sizes.
    let n1 = circuit.n1;
    let n = circuit.n1 + circuit.n2;
    let n_plus = n.next_power_of_two();
    if (1usize << ipp.L.len()) != n_plus {
        return false;
    }

    // Every point must be the encoding of a group element.
    let decode = |p: &CompressedDecaf| p.decompress();
    let mut V = Vec::new();
    for V_i in &V_compressed {
        match decode(V_i) {
            Some(V_i) => V.push(V_i),
            None => return false,
        }
    }
    let mut T_points = Vec::new();
    for T_i in &T {
        match decode(T_i) {
            Some(T_i) => T_points.push(T_i),
            None => return false,
        }
    }
    let (A_I1, A_O1, S1, A_I2, A_O2, S2) = match (
        decode(&A_I1),
        decode(&A_O1),
        decode(&S1),
        decode(&A_I2),
        decode(&A_O2),
        decode(&S2),
    ) {
        (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)) => (a, b, c, d, e, f),
        _ => return false,
    };

    // Flatten the constraints: constraint number q is weighted with
    // z^(q+1), and the weights of the high-level variables and the
    // constants go to the other side of the equation
    //
    //   <w_L, a_L> + <w_R, a_R> + <w_O, a_O> = <w_V, v> + w_c.
    let rows = (circuit.rows)(&challenges);
    let mut w_L = vec![Scalar::ZERO; n];
    let mut w_R = vec![Scalar::ZERO; n];
    let mut w_O = vec![Scalar::ZERO; n];
    let mut w_V = vec![Scalar::ZERO; m];
    let mut w_c = Scalar::ZERO;
    let mut z_pow = z;
    for row in &rows {
        for (var, weight) in row {
            match var {
                Var::L(i) => w_L[*i] += z_pow * weight,
                Var::R(i) => w_R[*i] += z_pow * weight,
                Var::O(i) => w_O[*i] += z_pow * weight,
                Var::V(i) => w_V[*i] -= z_pow * weight,
                Var::One => w_c -= z_pow * weight,
            }
        }
        z_pow *= z;
    }

    let B = st.B;
    let B_blinding = st.B_blinding;
    let G = chain(b'G', 0, n_plus);
    let H = chain(b'H', 0, n_plus);
    let y_inv_pow = powers(&y.invert(), n_plus);
    let x_pow = powers(&x, 7);

    // Equation 1: the coefficient t_2 of t(x).
    //
    // t(x) B + t~(x) B~ = x^2 <w_V, V> + x^2 (w_c + delta) B
    //                     + sum_{i = 1,3,4,5,6} x^i T_i
    // delta = <y^(-n) o w_R, w_L>
    let mut delta = Scalar::ZERO;
    for i in 0..n {
        delta += y_inv_pow[i] * w_R[i] * w_L[i];
    }
    let lhs = B * t_x + B_blinding * t_x_blinding;
    let mut rhs = B * (x_pow[2] * (w_c + delta));
    for (V_i, w_i) in V.iter().zip(w_V.iter()) {
        rhs += V_i * (x_pow[2] * w_i);
    }
    for (T_i, power) in T_points.iter().zip([1usize, 3, 4, 5, 6]) {
        rhs += T_i * x_pow[power];
    }
    if lhs != rhs {
        return false;
    }

    // The adjusted generators: those of the second phase, and those of
    // the padding with them, are scaled by u; H is scaled by y^(-i) too.
    let mut G_hat = Vec::with_capacity(n_plus);
    let mut H_hat = Vec::with_capacity(n_plus);
    for i in 0..n_plus {
        let factor = if i < n1 { Scalar::ONE } else { u };
        G_hat.push(G[i] * factor);
        H_hat.push(H[i] * (factor * y_inv_pow[i]));
    }

    // Equation 2: the inner product argument for l+ and r+.
    //
    // P+ = -e~ B~ + x (A_I' + u A_I'') + x^2 (A_O' + u A_O'') + x^3 (S' + u S'')
    //      - <1, H'> - u <1, H''> - u <1, [H_n, ..., H_(n+ - 1)]>
    //      + x <y^(-n) o w_R, G^> + <x w_L + w_O, H^>
    let mut P =
        (A_I1 + A_I2 * u) * x_pow[1] + (A_O1 + A_O2 * u) * x_pow[2] + (S1 + S2 * u) * x_pow[3]
            - B_blinding * e_blinding;
    for (i, H_i) in H.iter().enumerate() {
        if i < n1 {
            P -= H_i;
        } else {
            P -= H_i * u;
        }
    }
    for i in 0..n {
        P += G_hat[i] * (x * y_inv_pow[i] * w_R[i]);
        P += H_hat[i] * (x * w_L[i] + w_O[i]);
    }

    let Q = B * w;
    let P_prime = P + Q * t_x;

    ipp_fold_verify(&mut t, G_hat, H_hat, &Q, P_prime, &ipp)
}

// ---------------------------------------------------------------------
// The circuits
// ---------------------------------------------------------------------

/// The circuits of this file.  Each one exists twice: as gadget code for
/// the crate (`build`) and as data for the plain verifier (`circuit`).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Shape {
    /// `a * b = c` for three committed values.  One gate.
    Mul,
    /// `a = b + 3` for two committed values.  No gates at all.
    Affine,
    /// Three gates in one phase, allocated in all three ways; the last
    /// one is left half used.  Padded to four.
    Mixed,
    /// `{x0, x1} = {y0, y1}` with a challenge.  Two gates, both in the
    /// randomization phase.
    Shuffle2,
    /// Two gates before the randomization phase and three in it.  Padded
    /// to eight.
    TwoPhase,
    /// A randomization phase that adds a constraint and no gate.
    CallbackWithoutGates,
    /// A gate left half used at the end of each phase.
    Pending,
    /// `3 * 5 = c` for a constant `c` and no committed values.
    Constants(u64),
    /// `v0^(2^k) = v1` by `k` squarings in a row.
    Chain(usize),
}

/// A witness: the committed values, and which of the freely assigned
/// wires is given a wrong value (none if zero).
#[derive(Clone)]
struct Witness {
    v: Vec<Scalar>,
    cheat: usize,
}

impl Witness {
    fn honest(v: Vec<Scalar>) -> Self {
        Witness { v, cheat: 0 }
    }

    /// One if the prover is to cheat on free assignment number `k`.
    fn bump(&self, k: usize) -> Scalar {
        if self.cheat == k {
            Scalar::ONE
        } else {
            Scalar::ZERO
        }
    }
}

fn s(x: u64) -> Scalar {
    Scalar::from(x)
}

/// Adds the circuit to a constraint system of the crate.  The prover
/// passes its witness, the verifier `None`.
fn build<CS: RandomizableConstraintSystem>(
    shape: Shape,
    cs: &mut CS,
    v: &[Variable],
    w: Option<Witness>,
) -> Result<(), R1CSError> {
    match shape {
        Shape::Mul => {
            let (_, _, o) = cs.multiply(v[0].into(), v[1].into());
            cs.constrain(o - v[2]);
        }
        Shape::Affine => {
            cs.constrain(v[0] - v[1] - s(3));
            cs.constrain((v[0] - v[1]) * s(5) - s(15));
        }
        Shape::Mixed => {
            let (_, r0, o0) = cs.multiply(v[0] + s(1), v[1] * s(2));
            let (l1, r1, o1) =
                cs.allocate_multiplier(w.as_ref().map(|w| (w.v[0] + w.bump(1), w.v[1])))?;
            cs.constrain(l1 - v[0]);
            cs.constrain(r1 - v[1]);
            cs.constrain(o1 - v[2]);
            let half = cs.allocate(w.as_ref().map(|w| w.v[2] + w.bump(2)))?;
            cs.constrain(half - o1);
            cs.constrain(o0 - o1 * s(2) - r0);
        }
        Shape::Shuffle2 => {
            let (x0, x1, y0, y1) = (v[0], v[1], v[2], v[3]);
            cs.specify_randomized_constraints(move |cs| {
                let z = cs.challenge_scalar(b"shuffle challenge");
                let (_, _, o1) = cs.multiply(x0 - z, x1 - z);
                let (_, _, o2) = cs.multiply(y0 - z, y1 - z);
                cs.constrain(o1 - o2);
                Ok(())
            })?;
        }
        Shape::TwoPhase => {
            let (a, b, c) = (v[0], v[1], v[2]);
            let (_, _, ab) = cs.multiply(a.into(), b.into());
            let (l1, _, _) =
                cs.allocate_multiplier(w.as_ref().map(|w| (w.v[2] + w.bump(1), w.v[2])))?;
            cs.constrain(l1 - c);
            cs.specify_randomized_constraints(move |cs| {
                let e = cs.challenge_scalar(b"e");
                let f = cs.challenge_scalar(b"f");
                let (_, _, o2) = cs.multiply(a + e, b + f);
                cs.constrain(o2 - ab - a * f - b * e - e * f);
                let left = cs.allocate(w.as_ref().map(|w| w.v[2] * e + w.bump(2)))?;
                cs.constrain(left - c * e);
                let right = cs.allocate(w.as_ref().map(|w| w.v[2] + f + w.bump(3)))?;
                cs.constrain(right - c - f);
                let (l4, r4, o4) = cs.allocate_multiplier(
                    w.as_ref()
                        .map(|w| (w.v[2] * e + w.bump(4), w.v[2] + f + w.bump(5))),
                )?;
                cs.constrain(l4 - left);
                cs.constrain(r4 - right);
                cs.constrain(o4 - Variable::MultiplierOutput(3));
                Ok(())
            })?;
        }
        Shape::CallbackWithoutGates => {
            let (a, b) = (v[0], v[1]);
            let (_, _, o) = cs.multiply(a.into(), a.into());
            cs.constrain(o - b);
            cs.specify_randomized_constraints(move |cs| {
                let e = cs.challenge_scalar(b"e");
                cs.constrain((o - b) * e);
                Ok(())
            })?;
        }
        Shape::Pending => {
            let a = v[0];
            let p = cs.allocate(w.as_ref().map(|w| w.v[0] + w.bump(1)))?;
            cs.constrain(p - a);
            cs.specify_randomized_constraints(move |cs| {
                let e = cs.challenge_scalar(b"e");
                let q = cs.allocate(w.as_ref().map(|w| w.v[0] * e + w.bump(2)))?;
                cs.constrain(q - a * e);
                Ok(())
            })?;
        }
        Shape::Constants(c) => {
            let (_, _, o) = cs.multiply(s(3).into(), s(5).into());
            cs.constrain(o - s(c));
        }
        Shape::Chain(k) => {
            let mut prev: LinearCombination = v[0].into();
            for _ in 0..k {
                let (_, _, o) = cs.multiply(prev.clone(), prev);
                prev = o.into();
            }
            cs.constrain(prev - v[1]);
        }
    }
    Ok(())
}

/// The same circuits as data, written down by hand: the constraints that
/// `build` adds, in the same order.  A call of `multiply(left, right)`
/// on gate `i` adds `left - a_L[i] = 0` and then `right - a_R[i] = 0`.
fn circuit(shape: Shape) -> Circuit {
    use Var::{One, L, O, R, V};
    let one = Scalar::ONE;
    let neg = -Scalar::ONE;

    match shape {
        Shape::Mul => Circuit {
            n1: 1,
            n2: 0,
            randomized: false,
            challenge_labels: vec![],
            rows: Box::new(move |_| {
                vec![
                    vec![(V(0), one), (L(0), neg)],
                    vec![(V(1), one), (R(0), neg)],
                    vec![(O(0), one), (V(2), neg)],
                ]
            }),
        },
        Shape::Affine => Circuit {
            n1: 0,
            n2: 0,
            randomized: false,
            challenge_labels: vec![],
            rows: Box::new(move |_| {
                vec![
                    vec![(V(0), one), (V(1), neg), (One, -s(3))],
                    vec![(V(0), s(5)), (V(1), -s(5)), (One, -s(15))],
                ]
            }),
        },
        Shape::Mixed => Circuit {
            n1: 3,
            n2: 0,
            randomized: false,
            challenge_labels: vec![],
            rows: Box::new(move |_| {
                vec![
                    vec![(V(0), one), (One, one), (L(0), neg)],
                    vec![(V(1), s(2)), (R(0), neg)],
                    vec![(L(1), one), (V(0), neg)],
                    vec![(R(1), one), (V(1), neg)],
                    vec![(O(1), one), (V(2), neg)],
                    vec![(L(2), one), (O(1), neg)],
                    vec![(O(0), one), (O(1), -s(2)), (R(0), neg)],
                ]
            }),
        },
        Shape::Shuffle2 => Circuit {
            n1: 0,
            n2: 2,
            randomized: true,
            challenge_labels: vec![b"shuffle challenge"],
            rows: Box::new(move |ch| {
                let z = ch[0];
                vec![
                    vec![(V(0), one), (One, -z), (L(0), neg)],
                    vec![(V(1), one), (One, -z), (R(0), neg)],
                    vec![(V(2), one), (One, -z), (L(1), neg)],
                    vec![(V(3), one), (One, -z), (R(1), neg)],
                    vec![(O(0), one), (O(1), neg)],
                ]
            }),
        },
        Shape::TwoPhase => Circuit {
            n1: 2,
            n2: 3,
            randomized: true,
            challenge_labels: vec![b"e", b"f"],
            rows: Box::new(move |ch| {
                let (e, f) = (ch[0], ch[1]);
                vec![
                    // first phase
                    vec![(V(0), one), (L(0), neg)],
                    vec![(V(1), one), (R(0), neg)],
                    vec![(L(1), one), (V(2), neg)],
                    // second phase
                    vec![(V(0), one), (One, e), (L(2), neg)],
                    vec![(V(1), one), (One, f), (R(2), neg)],
                    vec![
                        (O(2), one),
                        (O(0), neg),
                        (V(0), -f),
                        (V(1), -e),
                        (One, -(e * f)),
                    ],
                    vec![(L(3), one), (V(2), -e)],
                    vec![(R(3), one), (V(2), neg), (One, -f)],
                    vec![(L(4), one), (L(3), neg)],
                    vec![(R(4), one), (R(3), neg)],
                    vec![(O(4), one), (O(3), neg)],
                ]
            }),
        },
        Shape::CallbackWithoutGates => Circuit {
            n1: 1,
            n2: 0,
            randomized: true,
            challenge_labels: vec![b"e"],
            rows: Box::new(move |ch| {
                let e = ch[0];
                vec![
                    vec![(V(0), one), (L(0), neg)],
                    vec![(V(0), one), (R(0), neg)],
                    vec![(O(0), one), (V(1), neg)],
                    vec![(O(0), e), (V(1), -e)],
                ]
            }),
        },
        Shape::Pending => Circuit {
            n1: 1,
            n2: 1,
            randomized: true,
            challenge_labels: vec![b"e"],
            rows: Box::new(move |ch| {
                let e = ch[0];
                vec![
                    vec![(L(0), one), (V(0), neg)],
                    vec![(L(1), one), (V(0), -e)],
                ]
            }),
        },
        Shape::Constants(c) => Circuit {
            n1: 1,
            n2: 0,
            randomized: false,
            challenge_labels: vec![],
            rows: Box::new(move |_| {
                vec![
                    vec![(One, s(3)), (L(0), neg)],
                    vec![(One, s(5)), (R(0), neg)],
                    vec![(O(0), one), (One, -s(c))],
                ]
            }),
        },
        Shape::Chain(k) => Circuit {
            n1: k,
            n2: 0,
            randomized: false,
            challenge_labels: vec![],
            rows: Box::new(move |_| {
                let mut rows = Vec::new();
                let mut prev = V(0);
                for i in 0..k {
                    rows.push(vec![(prev, one), (L(i), neg)]);
                    rows.push(vec![(prev, one), (R(i), neg)]);
                    prev = O(i);
                }
                rows.push(vec![(prev, one), (V(1), neg)]);
                rows
            }),
        },
    }
}

/// Committed values that satisfy the circuit.
fn satisfying(shape: Shape, rng: &mut ChaCha20Rng) -> Vec<Scalar> {
    let mut r = || Scalar::random(rng);
    match shape {
        Shape::Mul | Shape::Mixed => {
            let (a, b) = (r(), r());
            vec![a, b, a * b]
        }
        Shape::Affine => {
            let b = r();
            vec![b + s(3), b]
        }
        Shape::Shuffle2 => {
            let (a, b) = (r(), r());
            vec![a, b, b, a]
        }
        Shape::TwoPhase => vec![r(), r(), r()],
        Shape::CallbackWithoutGates => {
            let a = r();
            vec![a, a * a]
        }
        Shape::Pending => vec![r()],
        Shape::Constants(_) => vec![],
        Shape::Chain(k) => {
            let a = r();
            let mut b = a;
            for _ in 0..k {
                b *= b;
            }
            vec![a, b]
        }
    }
}

/// Witnesses that do not satisfy the circuit: every committed value that
/// the circuit constrains moved by one, and every free assignment moved
/// by one.
fn unsatisfying(shape: Shape, rng: &mut ChaCha20Rng) -> Vec<Witness> {
    let good = satisfying(shape, rng);
    let (moved, cheats): (Vec<usize>, usize) = match shape {
        Shape::Mul => (vec![0, 1, 2], 0),
        Shape::Affine => (vec![0, 1], 0),
        Shape::Mixed => (vec![0, 1, 2], 2),
        Shape::Shuffle2 => (vec![0, 1, 2, 3], 0),
        // Any three values satisfy this one; only the wires can be wrong.
        Shape::TwoPhase => (vec![], 5),
        Shape::CallbackWithoutGates => (vec![0, 1], 0),
        Shape::Pending => (vec![], 2),
        Shape::Constants(_) => (vec![], 0),
        Shape::Chain(_) => (vec![0, 1], 0),
    };
    let mut out = Vec::new();
    for i in moved {
        let mut v = good.clone();
        v[i] += Scalar::ONE;
        out.push(Witness::honest(v));
    }
    for cheat in 1..=cheats {
        out.push(Witness {
            v: good.clone(),
            cheat,
        });
    }
    out
}

const SHAPES: [Shape; 13] = [
    Shape::Mul,
    Shape::Affine,
    Shape::Mixed,
    Shape::Shuffle2,
    Shape::TwoPhase,
    Shape::CallbackWithoutGates,
    Shape::Pending,
    Shape::Constants(15),
    Shape::Chain(1),
    Shape::Chain(2),
    Shape::Chain(3),
    Shape::Chain(5),
    Shape::Chain(8),
];

// ---------------------------------------------------------------------
// Proving and verifying with the crate
// ---------------------------------------------------------------------

fn bp_gens() -> &'static BulletproofGens {
    static GENS: OnceLock<BulletproofGens> = OnceLock::new();
    GENS.get_or_init(|| BulletproofGens::new(1024, 1))
}

/// Proves the circuit with the crate's prover.  The result is the
/// statement (label and commitments) and the bytes of the proof.
fn prove(
    shape: Shape,
    label: &'static [u8],
    w: &Witness,
    rng: &mut ChaCha20Rng,
) -> (Statement, Vec<u8>) {
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(label);
    let mut prover = Prover::new(&pc_gens, &mut t);
    let (V, vars): (Vec<_>, Vec<_>) =
        w.v.iter()
            .map(|v| prover.commit(*v, Scalar::random(rng)))
            .unzip();
    build(shape, &mut prover, &vars, Some(w.clone())).expect("the prover has every assignment");
    let proof = prover
        .prove(bp_gens())
        .expect("there are enough generators");
    let bytes = proof.to_bytes();
    assert_eq!(bytes.len(), proof.serialized_size());
    (Statement::new(label, &V), bytes)
}

/// The verdict of the crate: parse, run the gadget, verify.
fn crate_verify(shape: Shape, st: &Statement, proof: &[u8]) -> Result<(), R1CSError> {
    let pc_gens = PedersenGens {
        B: st.B,
        B_blinding: st.B_blinding,
    };
    let proof = R1CSProof::from_bytes(proof)?;
    let mut t = Transcript::new(st.label);
    let mut verifier = Verifier::new(&mut t);
    let mut vars = Vec::new();
    for pre in &st.pre {
        match pre {
            Pre::V(V) => vars.push(verifier.commit(*V)),
            Pre::Message(label, message) => verifier.transcript().append_message(label, message),
        }
    }
    build(shape, &mut verifier, &vars, None)?;
    verifier.verify(&proof, &pc_gens, bp_gens())
}

/// The number of committed values a circuit takes.
fn arity(shape: Shape) -> usize {
    match shape {
        Shape::Mul | Shape::Mixed | Shape::TwoPhase => 3,
        Shape::Affine | Shape::CallbackWithoutGates | Shape::Chain(_) => 2,
        Shape::Shuffle2 => 4,
        Shape::Pending => 1,
        Shape::Constants(_) => 0,
    }
}

/// Runs both verifiers, insists that they agree and returns the verdict.
fn verdict(shape: Shape, st: &Statement, proof: &[u8], what: &str) -> bool {
    // The circuits index their committed values: give them as many as
    // they take, or neither verifier can be asked.
    assert_eq!(st.commitments().len(), arity(shape));
    let by_crate = crate_verify(shape, st, proof).is_ok();
    let by_hand = plain_verify(&circuit(shape), st, proof);
    assert_eq!(
        by_crate,
        by_hand,
        "the verifiers disagree ({what}): {shape:?}, proof = {}",
        hex::encode(proof)
    );
    by_crate
}

fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

// ---------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------

#[test]
fn valid_proofs_are_accepted_by_both_verifiers() {
    let mut rng = rng(1);
    for shape in SHAPES {
        for _ in 0..2 {
            let w = Witness::honest(satisfying(shape, &mut rng));
            let (st, proof) = prove(shape, b"r1cs soundness", &w, &mut rng);
            assert!(verdict(shape, &st, &proof, "valid proof"), "{shape:?}");

            // The size is the documented one.
            let c = circuit(shape);
            let k = (c.n1 + c.n2).next_power_of_two().trailing_zeros() as usize;
            let elements = if c.n2 > 0 { 16 } else { 13 } + 2 * k;
            assert_eq!(proof.len(), 1 + 56 * elements, "{shape:?}");
            assert_eq!(proof[0], if c.n2 > 0 { 1 } else { 0 }, "{shape:?}");
        }
    }
}

#[test]
fn degenerate_witnesses_are_accepted() {
    let mut rng = rng(2);
    let zero = Scalar::ZERO;
    let one = Scalar::ONE;
    let minus_one = -Scalar::ONE;
    let cases: Vec<(Shape, Vec<Scalar>)> = vec![
        (Shape::Mul, vec![zero, zero, zero]),
        (Shape::Mul, vec![zero, minus_one, zero]),
        (Shape::Mul, vec![one, one, one]),
        (Shape::Mul, vec![minus_one, minus_one, one]),
        (Shape::Affine, vec![s(3), zero]),
        (Shape::Affine, vec![zero, -s(3)]),
        (Shape::Mixed, vec![zero, zero, zero]),
        (Shape::Mixed, vec![minus_one, minus_one, one]),
        (Shape::Shuffle2, vec![zero, zero, zero, zero]),
        (Shape::Shuffle2, vec![one, one, one, one]),
        (Shape::Shuffle2, vec![zero, minus_one, zero, minus_one]),
        (Shape::TwoPhase, vec![zero, zero, zero]),
        (Shape::TwoPhase, vec![minus_one, minus_one, minus_one]),
        (Shape::CallbackWithoutGates, vec![zero, zero]),
        (Shape::CallbackWithoutGates, vec![minus_one, one]),
        (Shape::Pending, vec![zero]),
        (Shape::Pending, vec![minus_one]),
        (Shape::Chain(3), vec![zero, zero]),
        (Shape::Chain(3), vec![minus_one, one]),
        (Shape::Chain(4), vec![s(2), s(65536)]),
    ];
    for (shape, v) in cases {
        let (st, proof) = prove(shape, b"degenerate", &Witness::honest(v), &mut rng);
        assert!(
            verdict(shape, &st, &proof, "degenerate witness"),
            "{shape:?}"
        );
    }
}

#[test]
fn a_false_witness_never_verifies() {
    let mut rng = rng(3);
    for shape in SHAPES {
        for (i, w) in unsatisfying(shape, &mut rng).into_iter().enumerate() {
            // The prover does not look at the constraints; what it
            // returns must not verify.
            let (st, proof) = prove(shape, b"false witness", &w, &mut rng);
            assert!(
                !verdict(shape, &st, &proof, "false witness"),
                "{shape:?}, false witness {i}"
            );
        }
    }

    // The constant of a constraint is the verifier's business: the
    // prover does not use it, so a proof made for 3 * 5 = 16 is the same
    // as one for 3 * 5 = 15, and the verifier of 16 rejects both.
    for claimed in [15u64, 16] {
        let (st, proof) = prove(
            Shape::Constants(claimed),
            b"constants",
            &Witness::honest(vec![]),
            &mut rng,
        );
        assert!(verdict(Shape::Constants(15), &st, &proof, "true constant"));
        assert!(!verdict(
            Shape::Constants(16),
            &st,
            &proof,
            "false constant"
        ));
        assert!(!verdict(Shape::Constants(0), &st, &proof, "false constant"));
    }
}

#[test]
fn tampered_proofs_are_rejected_by_both_verifiers() {
    let mut rng = rng(4);
    for shape in [
        Shape::Mul,
        Shape::Affine,
        Shape::Mixed,
        Shape::Shuffle2,
        Shape::CallbackWithoutGates,
        Shape::Pending,
    ] {
        let w = Witness::honest(satisfying(shape, &mut rng));
        let (st, proof) = prove(shape, b"tamper", &w, &mut rng);
        assert!(verdict(shape, &st, &proof, "valid proof"));

        let version = proof[0];
        let body = &proof[1..];
        let count = body.len() / ELEMENT;
        let head = if version == 1 { 6 } else { 3 };
        let scalars = [head + 5, head + 6, head + 7, count - 2, count - 1];
        let points: Vec<usize> = (0..head + 5).chain(head + 8..count - 2).collect();

        for (what, bad_body) in mutations(body, &scalars, &points) {
            let mut bad = vec![version];
            bad.extend_from_slice(&bad_body);
            assert!(
                !verdict(shape, &st, &bad, &what),
                "accepted: {what} ({shape:?})"
            );
        }

        // The version byte.
        for v in [0u8, 1, 2, 3, 0x80, 0xff] {
            if v == version {
                continue;
            }
            let mut bad = proof.clone();
            bad[0] = v;
            assert!(
                !verdict(shape, &st, &bad, "another version byte"),
                "{shape:?}, {v}"
            );
        }
        assert!(!verdict(shape, &st, body, "no version byte"), "{shape:?}");
        assert!(!verdict(shape, &st, &[], "empty"), "{shape:?}");
        assert!(
            !verdict(shape, &st, &[version], "version byte alone"),
            "{shape:?}"
        );
    }
}

#[test]
fn the_second_encoding_of_a_proof_without_second_phase_commitments() {
    // A proof whose three second-phase commitments are the identity is
    // written without them, under version 0.  Written out under version
    // 1 it is the same proof to both verifiers.
    let mut rng = rng(5);
    for shape in [Shape::Mul, Shape::Affine, Shape::CallbackWithoutGates] {
        let w = Witness::honest(satisfying(shape, &mut rng));
        let (st, proof) = prove(shape, b"encoding", &w, &mut rng);
        assert_eq!(proof[0], 0);

        let mut long = vec![1u8];
        long.extend_from_slice(&proof[1..1 + 3 * 56]);
        long.extend_from_slice(&[0u8; 3 * 56]);
        long.extend_from_slice(&proof[1 + 3 * 56..]);
        assert!(
            verdict(shape, &st, &long, "identities written out"),
            "{shape:?}"
        );

        // Anything but the identity in their place is refused.
        let other = DecafPoint::hash_from_bytes::<Shake256>(b"not the identity").compress();
        for slot in 0..3 {
            let mut bad = long.clone();
            let at = 1 + (3 + slot) * 56;
            bad[at..at + 56].copy_from_slice(other.as_bytes());
            assert!(
                !verdict(shape, &st, &bad, "a second-phase commitment out of nothing"),
                "{shape:?}, slot {slot}"
            );
        }
    }
}

#[test]
fn proofs_are_bound_to_their_statement() {
    let mut rng = rng(6);
    let other_point = DecafPoint::hash_from_bytes::<Shake256>(b"another base");

    for shape in [
        Shape::Mul,
        Shape::Affine,
        Shape::Mixed,
        Shape::Shuffle2,
        Shape::TwoPhase,
        Shape::CallbackWithoutGates,
        Shape::Pending,
        Shape::Chain(3),
    ] {
        let w = Witness::honest(satisfying(shape, &mut rng));
        let (st, proof) = prove(shape, b"bound", &w, &mut rng);
        assert!(verdict(shape, &st, &proof, "valid proof"));
        let V = st.commitments();

        // Another transcript.
        let mut other = st.clone();
        other.label = b"bound?";
        assert!(!verdict(shape, &other, &proof, "another transcript label"));

        // A message of the application that the prover did not write.
        let mut other = st.clone();
        other.pre.push(Pre::Message(b"extra", b"data".to_vec()));
        assert!(!verdict(shape, &other, &proof, "an extra message"));

        // Other commitments.
        for j in 0..V.len() {
            let V_j = V[j].decompress().expect("a commitment");
            for (what, V2) in [
                ("value plus one", (V_j + st.B).compress()),
                ("another blinding factor", (V_j + st.B_blinding).compress()),
                ("the identity", CompressedDecaf::identity()),
                ("not a point", CompressedDecaf([0xff; 56])),
            ] {
                let mut V_other = V.clone();
                V_other[j] = V2;
                let other = st.with_commitments(&V_other);
                assert!(
                    !verdict(shape, &other, &proof, what),
                    "{shape:?}, {what}, {j}"
                );
            }
        }
        if V.len() > 1 && V[0] != V[1] {
            let mut V_other = V.clone();
            V_other.swap(0, 1);
            let other = st.with_commitments(&V_other);
            assert!(!verdict(
                shape,
                &other,
                &proof,
                "commitments in another order"
            ));
        }

        // Other Pedersen bases.
        let mut other = st.clone();
        std::mem::swap(&mut other.B, &mut other.B_blinding);
        assert!(!verdict(
            shape,
            &other,
            &proof,
            "the Pedersen bases exchanged"
        ));
        let mut other = st.clone();
        other.B_blinding = other_point;
        assert!(!verdict(shape, &other, &proof, "another blinding base"));
        let mut other = st.clone();
        other.B = other_point;
        assert!(!verdict(shape, &other, &proof, "another value base"));
    }
}

#[test]
fn a_proof_for_one_constraint_system_is_rejected_by_every_other() {
    let mut rng = rng(7);
    let mut proofs = Vec::new();
    for shape in SHAPES {
        let w = Witness::honest(satisfying(shape, &mut rng));
        proofs.push((shape, prove(shape, b"cross", &w, &mut rng)));
    }

    for (made_for, (st, proof)) in &proofs {
        let V = st.commitments();
        for other in SHAPES
            .iter()
            .chain([Shape::Chain(4), Shape::Chain(7)].iter())
        {
            if other == made_for {
                continue;
            }
            // The other circuit is given as many commitments as it
            // takes: the ones of the proof, repeated or cut short.
            let V_other: Vec<CompressedDecaf> = (0..arity(*other))
                .map(|i| {
                    if V.is_empty() {
                        CompressedDecaf::identity()
                    } else {
                        V[i % V.len()]
                    }
                })
                .collect();
            let st_other = st.with_commitments(&V_other);
            assert!(
                !verdict(*other, &st_other, proof, "another constraint system"),
                "a proof for {made_for:?} verified as {other:?}"
            );
        }
    }
}

#[test]
fn large_constraint_systems() {
    // One gate short of a power of two, exactly one, one more; and a
    // system that takes all the generators at hand.
    let mut rng = rng(8);
    for k in [15usize, 16, 17, 31, 33, 64, 1000, 1024] {
        let shape = Shape::Chain(k);
        let w = Witness::honest(satisfying(shape, &mut rng));
        let (st, proof) = prove(shape, b"large", &w, &mut rng);
        assert!(verdict(shape, &st, &proof, "valid proof"), "k = {k}");

        let mut bad = proof.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(!verdict(shape, &st, &bad, "last scalar changed"), "k = {k}");

        let mut V = st.commitments();
        V[1] = (V[1].decompress().expect("a commitment") + st.B).compress();
        let other = st.with_commitments(&V);
        assert!(!verdict(shape, &other, &proof, "another result"), "k = {k}");
    }
}

#[test]
fn too_few_generators_are_an_error_on_both_sides() {
    let mut rng = rng(9);
    let pc_gens = PedersenGens::default();
    let shape = Shape::Chain(5);
    let w = Witness::honest(satisfying(shape, &mut rng));
    let (st, proof) = prove(shape, b"generators", &w, &mut rng);
    let proof = R1CSProof::from_bytes(&proof).expect("a proof");

    // Five gates are padded to eight.
    for capacity in [0usize, 1, 4, 5, 7] {
        let small = BulletproofGens::new(capacity, 1);

        let mut t = Transcript::new(b"generators");
        let mut prover = Prover::new(&pc_gens, &mut t);
        let vars: Vec<Variable> =
            w.v.iter()
                .map(|v| prover.commit(*v, Scalar::random(&mut rng)).1)
                .collect();
        build(shape, &mut prover, &vars, Some(w.clone())).expect("assignments");
        assert_eq!(
            prover.prove(&small).err(),
            Some(R1CSError::InvalidGeneratorsLength),
            "capacity {capacity}"
        );

        let mut t = Transcript::new(b"generators");
        let mut verifier = Verifier::new(&mut t);
        let vars: Vec<Variable> = st
            .commitments()
            .iter()
            .map(|V| verifier.commit(*V))
            .collect();
        build(shape, &mut verifier, &vars, None).expect("no assignments needed");
        assert_eq!(
            verifier.verify(&proof, &pc_gens, &small),
            Err(R1CSError::InvalidGeneratorsLength),
            "capacity {capacity}"
        );
    }

    // Eight are enough.
    let enough = BulletproofGens::new(8, 1);
    let mut t = Transcript::new(b"generators");
    let mut verifier = Verifier::new(&mut t);
    let vars: Vec<Variable> = st
        .commitments()
        .iter()
        .map(|V| verifier.commit(*V))
        .collect();
    build(shape, &mut verifier, &vars, None).expect("no assignments needed");
    assert_eq!(verifier.verify(&proof, &pc_gens, &enough), Ok(()));
}

#[test]
fn arbitrary_bytes_are_rejected_without_a_panic() {
    let mut rng = rng(10);
    for shape in [Shape::Mul, Shape::Affine, Shape::Shuffle2] {
        let w = Witness::honest(satisfying(shape, &mut rng));
        let (st, _) = prove(shape, b"garbage", &w, &mut rng);

        for len in (0..=20 * 56)
            .step_by(11)
            .chain((0..=20).map(|e| 1 + e * 56))
        {
            let mut bytes = vec![0u8; len];
            rng.fill_bytes(&mut bytes);
            for version in [0u8, 1] {
                if len > 0 {
                    bytes[0] = version;
                }
                assert!(!verdict(shape, &st, &bytes, "random bytes"), "length {len}");
                let small: Vec<u8> = bytes
                    .iter()
                    .enumerate()
                    .map(|(i, b)| if i == 0 { *b } else { b & 1 })
                    .collect();
                assert!(
                    !verdict(shape, &st, &small, "zeros and ones"),
                    "length {len}"
                );
            }
        }

        // The right frame around wrong content, for every number of
        // rounds up to the limit of the parser.
        let p = DecafPoint::hash_from_bytes::<Shake256>(b"frame").compress();
        for version in [0u8, 1] {
            for k in [0usize, 1, 2, 3, 31, 32] {
                let mut bytes = vec![version];
                for _ in 0..(if version == 1 { 11 } else { 8 }) {
                    bytes.extend_from_slice(p.as_bytes());
                }
                for _ in 0..3 {
                    bytes.extend_from_slice(Scalar::random(&mut rng).as_bytes());
                }
                for _ in 0..2 * k {
                    bytes.extend_from_slice(p.as_bytes());
                }
                for _ in 0..2 {
                    bytes.extend_from_slice(Scalar::random(&mut rng).as_bytes());
                }
                assert!(
                    !verdict(shape, &st, &bytes, "a well-formed frame"),
                    "k = {k}"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------
// Checkpoints restored at every depth
// ---------------------------------------------------------------------

/// The number of nested checkpoints.
const DEPTH: usize = 4;

/// What the constraint system gains at nesting level `d`, given the
/// variable of the value committed at that level: a message in the
/// transcript, a gate, a half-used gate (or the other half of the one
/// that the level before left open), a constraint and a callback.
fn noise<CS: RandomizableConstraintSystem>(
    cs: &mut CS,
    d: usize,
    nv: Variable,
    value: Option<Scalar>,
) -> Result<(), R1CSError> {
    cs.transcript().append_message(b"noise", &[d as u8]);
    let (_, _, _) = cs.multiply(nv + s(d as u64 + 1), nv.into());
    let free = cs.allocate(value)?;
    cs.constrain(free - nv);
    cs.specify_randomized_constraints(move |cs| {
        let e = cs.challenge_scalar(b"noise e");
        cs.constrain((free - nv) * e);
        Ok(())
    })
}

fn noise_value(d: usize) -> Scalar {
    s(100 + d as u64)
}

/// The constraint system that is left when the levels `0..kept` are
/// kept, followed by the circuit `Mul` on the first three commitments:
/// as data for the plain verifier.  The numbering of the gates follows
/// the documentation of `ConstraintSystem::allocate`.
fn kept_circuit(kept: usize) -> Circuit {
    use Var::{L, O, R, V};
    let one = Scalar::ONE;
    let neg = -Scalar::ONE;

    let mut rows: Vec<Row> = Vec::new();
    let mut gates = 0usize;
    let mut pending: Option<usize> = None;
    let mut free_vars = Vec::new();
    for d in 0..kept {
        let nv = V(3 + d);
        // multiply(nv + (d + 1), nv)
        let g = gates;
        gates += 1;
        rows.push(vec![(nv, one), (Var::One, s(d as u64 + 1)), (L(g), neg)]);
        rows.push(vec![(nv, one), (R(g), neg)]);
        // allocate
        let free = match pending.take() {
            None => {
                let g = gates;
                gates += 1;
                pending = Some(g);
                L(g)
            }
            Some(g) => R(g),
        };
        rows.push(vec![(free, one), (nv, neg)]);
        free_vars.push((free, nv));
    }
    // Mul
    let g = gates;
    gates += 1;
    rows.push(vec![(V(0), one), (L(g), neg)]);
    rows.push(vec![(V(1), one), (R(g), neg)]);
    rows.push(vec![(O(g), one), (V(2), neg)]);

    Circuit {
        n1: gates,
        n2: 0,
        randomized: kept > 0,
        challenge_labels: vec![b"noise e"; kept],
        rows: Box::new(move |ch| {
            let mut rows = rows.clone();
            for ((free, nv), e) in free_vars.iter().zip(ch.iter()) {
                rows.push(vec![(*free, *e), (*nv, -*e)]);
            }
            rows
        }),
    }
}

/// How a constraint system gets to the state "levels `0..kept` kept".
#[derive(Clone, Copy, Debug, PartialEq)]
enum Route {
    /// The levels are added and nothing else happens.
    Straight,
    /// All `DEPTH` levels are added, each after a checkpoint, and the
    /// checkpoints are rolled back one by one from the innermost.
    Unwind,
    /// All `DEPTH` levels are added, each after a checkpoint, and the
    /// checkpoint of level `kept` is rolled back to directly.
    Jump,
    /// As `Unwind`, but every level is added and rolled back twice.
    Twice,
}

const ROUTES: [Route; 4] = [Route::Straight, Route::Unwind, Route::Jump, Route::Twice];

/// Brings a prover to the state "levels `0..kept` kept", by the given
/// route, and proves `Mul` on top.
fn prove_kept(kept: usize, route: Route, rng: &mut ChaCha20Rng) -> (Statement, Vec<u8>) {
    let pc_gens = PedersenGens::default();
    let label: &'static [u8] = b"checkpoints";
    let mut t = Transcript::new(label);
    let mut prover = Prover::new(&pc_gens, &mut t);

    let (a, b) = (Scalar::random(rng), Scalar::random(rng));
    let mut pre = Vec::new();
    let mut vars = Vec::new();
    for v in [a, b, a * b] {
        let (V, var) = prover.commit(v, Scalar::random(rng));
        pre.push(Pre::V(V));
        vars.push(var);
    }

    let add_level = |prover: &mut Prover<'_, &mut Transcript>,
                     pre: &mut Vec<Pre>,
                     d: usize,
                     rng: &mut ChaCha20Rng| {
        let (V, nv) = prover.commit(noise_value(d), Scalar::random(rng));
        pre.push(Pre::V(V));
        pre.push(Pre::Message(b"noise", vec![d as u8]));
        noise(prover, d, nv, Some(noise_value(d))).expect("the prover has the assignment");
    };

    match route {
        Route::Straight => {
            for d in 0..kept {
                add_level(&mut prover, &mut pre, d, rng);
            }
        }
        Route::Unwind | Route::Twice => {
            let mut checkpoints = Vec::new();
            for d in 0..DEPTH {
                if route == Route::Twice {
                    let cp = prover.checkpoint();
                    let len = pre.len();
                    add_level(&mut prover, &mut pre, d, rng);
                    prover.rollback(cp);
                    pre.truncate(len);
                }
                checkpoints.push((prover.checkpoint(), pre.len()));
                add_level(&mut prover, &mut pre, d, rng);
            }
            while checkpoints.len() > kept {
                let (cp, len) = checkpoints.pop().expect("a checkpoint");
                prover.rollback(cp);
                pre.truncate(len);
            }
            while let Some((cp, _)) = checkpoints.pop() {
                prover.commit_checkpoint(cp);
            }
        }
        Route::Jump => {
            let mut checkpoints = Vec::new();
            for d in 0..DEPTH {
                checkpoints.push((prover.checkpoint(), pre.len()));
                add_level(&mut prover, &mut pre, d, rng);
            }
            if kept < DEPTH {
                checkpoints.truncate(kept + 1);
                let (cp, len) = checkpoints.pop().expect("a checkpoint");
                prover.rollback(cp);
                pre.truncate(len);
            }
        }
    }

    build(Shape::Mul, &mut prover, &vars, None).expect("no assignments needed");
    let proof = prover
        .prove(bp_gens())
        .expect("there are enough generators");

    let st = Statement {
        label,
        pre,
        B: pc_gens.B,
        B_blinding: pc_gens.B_blinding,
    };
    (st, proof.to_bytes())
}

/// Brings a verifier to the state "levels `0..kept` kept", by the given
/// route, and verifies `Mul` on top.  The statement lists the
/// commitments and messages of the kept levels; the commitments of the
/// levels that are rolled back are made up.
fn verify_kept(kept: usize, route: Route, st: &Statement, proof: &[u8]) -> Result<(), R1CSError> {
    let pc_gens = PedersenGens {
        B: st.B,
        B_blinding: st.B_blinding,
    };
    let proof = R1CSProof::from_bytes(proof)?;
    let mut t = Transcript::new(st.label);
    let mut verifier = Verifier::new(&mut t);

    let V = st.commitments();
    if V.len() != 3 + kept {
        return Err(R1CSError::VerificationError);
    }
    let vars: Vec<Variable> = V[..3].iter().map(|V| verifier.commit(*V)).collect();
    let made_up = DecafPoint::hash_from_bytes::<Shake256>(b"rolled back").compress();
    let level_commitment = |d: usize| if d < kept { V[3 + d] } else { made_up };

    let add_level = |verifier: &mut Verifier<&mut Transcript>, d: usize| {
        let nv = verifier.commit(level_commitment(d));
        noise(verifier, d, nv, None)
    };

    match route {
        Route::Straight => {
            for d in 0..kept {
                add_level(&mut verifier, d)?;
            }
        }
        Route::Unwind | Route::Twice => {
            let mut checkpoints = Vec::new();
            for d in 0..DEPTH {
                if route == Route::Twice {
                    let cp = verifier.checkpoint();
                    let nv = verifier.commit(made_up);
                    noise(&mut verifier, d, nv, None)?;
                    verifier.rollback(cp);
                }
                checkpoints.push(verifier.checkpoint());
                add_level(&mut verifier, d)?;
            }
            while checkpoints.len() > kept {
                verifier.rollback(checkpoints.pop().expect("a checkpoint"));
            }
            while let Some(cp) = checkpoints.pop() {
                verifier.commit_checkpoint(cp);
            }
        }
        Route::Jump => {
            let mut checkpoints = Vec::new();
            for d in 0..DEPTH {
                checkpoints.push(verifier.checkpoint());
                add_level(&mut verifier, d)?;
            }
            if kept < DEPTH {
                checkpoints.truncate(kept + 1);
                verifier.rollback(checkpoints.pop().expect("a checkpoint"));
            }
        }
    }

    build(Shape::Mul, &mut verifier, &vars, None)?;
    verifier.verify(&proof, &pc_gens, bp_gens())
}

#[test]
fn checkpoints_restored_at_every_depth() {
    let mut rng = rng(11);
    for kept in 0..=DEPTH {
        let plain = kept_circuit(kept);
        for prover_route in ROUTES {
            let (st, proof) = prove_kept(kept, prover_route, &mut rng);

            // The plain verifier knows nothing of checkpoints: it is
            // given the constraint system that should be left.
            assert!(
                plain_verify(&plain, &st, &proof),
                "kept {kept}, prover {prover_route:?}: the plain verifier refuses"
            );

            // Every route of the verifier leads to the same system.
            for verifier_route in ROUTES {
                assert_eq!(
                    verify_kept(kept, verifier_route, &st, &proof),
                    Ok(()),
                    "kept {kept}, prover {prover_route:?}, verifier {verifier_route:?}"
                );
            }

            // And to no other: the proof is refused at any other depth,
            // with the commitments of the levels cut or made up.
            for other in 0..=DEPTH {
                if other == kept {
                    continue;
                }
                let made_up = DecafPoint::hash_from_bytes::<Shake256>(b"made up").compress();
                let V = st.commitments();
                let mut pre: Vec<Pre> = V[..3].iter().map(|V| Pre::V(*V)).collect();
                for d in 0..other {
                    pre.push(Pre::V(if d < kept { V[3 + d] } else { made_up }));
                    pre.push(Pre::Message(b"noise", vec![d as u8]));
                }
                let mut st_other = st.clone();
                st_other.pre = pre;
                assert!(
                    !plain_verify(&kept_circuit(other), &st_other, &proof),
                    "kept {kept}, verified by hand at depth {other}"
                );
                for verifier_route in ROUTES {
                    assert!(
                        verify_kept(other, verifier_route, &st_other, &proof).is_err(),
                        "kept {kept}, verified at depth {other} by {verifier_route:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_rolled_back_wire_is_not_part_of_the_statement() {
    // A prover that fills the open half of a gate inside a checkpoint and
    // rolls back must end with that half empty again: the verifier's
    // constraint system says the right wire of the gate is unassigned,
    // which the plain verifier takes as "no constraint", and the proof
    // has to be the one of a gate whose right wire and output are zero.
    let mut rng = rng(12);
    let pc_gens = PedersenGens::default();

    let mut t = Transcript::new(b"wire");
    let mut prover = Prover::new(&pc_gens, &mut t);
    let a = Scalar::random(&mut rng);
    let (V, var) = prover.commit(a, Scalar::random(&mut rng));
    let left = prover.allocate(Some(a)).expect("an assignment");
    prover.constrain(left - var);

    let cp = prover.checkpoint();
    let right = prover.allocate(Some(s(7))).expect("an assignment");
    prover.constrain(right - s(7));
    prover.rollback(cp);

    // The output of the gate must be zero now: a * 0.
    prover.constrain(Variable::MultiplierOutput(0).into());
    prover.constrain(Variable::MultiplierRight(0).into());
    let proof = prover
        .prove(bp_gens())
        .expect("enough generators")
        .to_bytes();

    let circuit = Circuit {
        n1: 1,
        n2: 0,
        randomized: false,
        challenge_labels: vec![],
        rows: Box::new(|_| {
            vec![
                vec![(Var::L(0), Scalar::ONE), (Var::V(0), -Scalar::ONE)],
                vec![(Var::O(0), Scalar::ONE)],
                vec![(Var::R(0), Scalar::ONE)],
            ]
        }),
    };
    let st = Statement::new(b"wire", &[V]);
    assert!(plain_verify(&circuit, &st, &proof));
}

// ---------------------------------------------------------------------
// A checkpoint does not cross the phase boundary
// ---------------------------------------------------------------------

/// `v0 * v1 = v2` with a gate of the first phase, and a callback that
/// returns to a checkpoint taken before the randomization phase.
///
/// If the rollback were carried out, the transcript would be the one of
/// the checkpoint again: the commitments `A_I1`, `A_O1`, `S1` and the
/// separator of the phase would be gone from it, and no challenge would
/// depend on them.
fn product_then_cross_phase_rollback<CS>(cs: &mut CS, v: &[Variable]) -> Result<(), R1CSError>
where
    CS: RandomizableConstraintSystem + CheckpointableConstraintSystem,
    CS::RandomizedCS: CheckpointableConstraintSystem,
{
    let (_, _, out) = cs.multiply(v[0].into(), v[1].into());
    cs.constrain(out - v[2]);
    let cp = cs.checkpoint();
    cs.specify_randomized_constraints(move |cs| {
        cs.rollback(cp);
        Ok(())
    })
}

/// The same statement without the rollback.
fn product_then_empty_callback<CS>(cs: &mut CS, v: &[Variable]) -> Result<(), R1CSError>
where
    CS: RandomizableConstraintSystem,
{
    let (_, _, out) = cs.multiply(v[0].into(), v[1].into());
    cs.constrain(out - v[2]);
    cs.specify_randomized_constraints(|_| Ok(()))
}

/// What the rollback of `product_then_cross_phase_rollback` would do to
/// the transcript, done by hand: the callback puts back a copy that was
/// made before the randomization phase.  The gates and the constraints
/// are those of the checkpoint anyway.
///
/// `ConstraintSystem::transcript` hands the transcript out for writing,
/// so the code of a circuit can do this, and nothing checks it.  The
/// tests use it to show that the forged proof below is the real thing.
fn product_then_transcript_put_back<CS>(cs: &mut CS, v: &[Variable]) -> Result<(), R1CSError>
where
    CS: RandomizableConstraintSystem,
{
    let (_, _, out) = cs.multiply(v[0].into(), v[1].into());
    cs.constrain(out - v[2]);
    let earlier = cs.transcript().clone();
    cs.specify_randomized_constraints(move |cs| {
        *cs.transcript() = earlier;
        Ok(())
    })
}

/// A proof of the false statement `3 * 5 = 16` that a verifier accepts
/// if it lets `product_then_cross_phase_rollback` have its way.
///
/// The forger replays the transcript as that verifier would leave it:
/// the commitments `V`, and then at once the second-phase commitments and
/// the challenges.  `A_I1` is in no message, so the forger chooses
/// everything else first, reads all the challenges, and then solves the
/// equation of the commitment `P` for `A_I1`.
///
/// Returns the commitments to 3, 5 and 16 and the proof.
fn forged_product_proof() -> (Vec<CompressedDecaf>, R1CSProof) {
    // The transcript after the rollback: nothing of "m", of A_I1, A_O1,
    // S1 or of the separator of the phase.
    forge_product_proof(b"cross-phase rollback", 13, |_| {})
}

/// A proof of the false statement `3 * 5 = 16` for a verifier whose
/// transcript, at the end of its randomization phase, holds the
/// commitments `V`, what `rest` appends after them, and nothing of the
/// proof that it is verifying.
///
/// Returns the commitments to 3, 5 and 16 and the proof.
fn forge_product_proof(
    label: &'static [u8],
    seed: u64,
    rest: impl FnOnce(&mut Transcript),
) -> (Vec<CompressedDecaf>, R1CSProof) {
    let mut rng = rng(seed);
    let mut random = || Scalar::random(&mut rng);
    let (B, B_blinding) = pedersen_bases();
    let commit = |value: Scalar, blinding: Scalar| (B * value + B_blinding * blinding).compress();

    let v = [s(3), s(5), s(16)];
    let v_blinding = [random(), random(), random()];
    let V: Vec<CompressedDecaf> = (0..3).map(|i| commit(v[i], v_blinding[i])).collect();

    let mut t = Transcript::new(label);
    t.append_message(b"dom-sep", b"r1cs v1");
    for V_i in &V {
        t.append_message(b"V", V_i.as_bytes());
    }
    rest(&mut t);
    // No gates in the second phase: its commitments are the identity.
    t.append_message(b"A_I2", &[0u8; ELEMENT]);
    t.append_message(b"A_O2", &[0u8; ELEMENT]);
    t.append_message(b"S2", &[0u8; ELEMENT]);
    let _y = challenge(&mut t, b"y");
    let z = challenge(&mut t, b"z");

    // The three constraints, weighted with z, z^2 and z^3:
    //   v0 - a_L = 0,  v1 - a_R = 0,  a_O - v2 = 0.
    let (w_L, w_R, w_O) = (-z, -(z * z), z * z * z);
    let w_V = [-z, -(z * z), z * z * z];
    // One gate: y^0 = 1.
    let delta = w_R * w_L;

    // Commitments to arbitrary coefficients of t(x).
    let t_coeff = [random(), random(), random(), random(), random()];
    let t_blinding = [random(), random(), random(), random(), random()];
    let T: Vec<CompressedDecaf> = (0..5).map(|i| commit(t_coeff[i], t_blinding[i])).collect();
    t.append_message(b"T_1", T[0].as_bytes());
    t.append_message(b"T_3", T[1].as_bytes());
    t.append_message(b"T_4", T[2].as_bytes());
    t.append_message(b"T_5", T[3].as_bytes());
    t.append_message(b"T_6", T[4].as_bytes());
    let _u = challenge(&mut t, b"u");
    let x = challenge(&mut t, b"x");
    let x_pow = powers(&x, 7);

    // The first equation of the verifier holds by the choice of t(x) and
    // of its blinding factor: the forger knows the openings of V.
    let mut t_x = x_pow[2] * (dot(&w_V, &v) + delta);
    let mut t_x_blinding = x_pow[2] * dot(&w_V, &v_blinding);
    for (i, degree) in [1usize, 3, 4, 5, 6].into_iter().enumerate() {
        t_x += x_pow[degree] * t_coeff[i];
        t_x_blinding += x_pow[degree] * t_blinding[i];
    }

    // The second holds by the choice of A_I1.  With one gate the inner
    // product argument has no rounds: its scalars a and b are the
    // vectors themselves, and their product has to be t(x).
    let e_blinding = random();
    let a = random();
    let b = t_x * a.invert();
    let G = chain(b'G', 0, 1)[0];
    let H = chain(b'H', 0, 1)[0];
    let A_O1 = B * random();
    let S1 = B * random();
    let A_I1 = (G * a + H * b + B_blinding * e_blinding - A_O1 * x_pow[2] - S1 * x_pow[3] + H
        - G * (x * w_R)
        - H * (x * w_L + w_O))
        * x.invert();

    // The version byte of a proof without second-phase commitments.
    let mut bytes = vec![0u8];
    for point in [A_I1.compress(), A_O1.compress(), S1.compress()]
        .iter()
        .chain(T.iter())
    {
        bytes.extend_from_slice(point.as_bytes());
    }
    for scalar in [t_x, t_x_blinding, e_blinding, a, b] {
        bytes.extend_from_slice(scalar.as_bytes());
    }

    (
        V,
        R1CSProof::from_bytes(&bytes).expect("a well-formed proof"),
    )
}

/// Runs a verifier with the given gadget on the forged proof.
fn verify_forged_product_proof<F>(gadget: F) -> Result<(), R1CSError>
where
    F: FnOnce(&mut Verifier<&mut Transcript>, &[Variable]) -> Result<(), R1CSError>,
{
    let (V, proof) = forged_product_proof();
    verify_product_proof(b"cross-phase rollback", &V, &proof, gadget)
}

/// Runs a verifier with the given gadget on a proof about three
/// commitments.
fn verify_product_proof<F>(
    label: &'static [u8],
    V: &[CompressedDecaf],
    proof: &R1CSProof,
    gadget: F,
) -> Result<(), R1CSError>
where
    F: FnOnce(&mut Verifier<&mut Transcript>, &[Variable]) -> Result<(), R1CSError>,
{
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(label);
    let mut verifier = Verifier::new(&mut t);
    let vars: Vec<_> = V.iter().map(|V| verifier.commit(*V)).collect();
    gadget(&mut verifier, &vars)?;
    verifier.verify(proof, &pc_gens, bp_gens())
}

// The verifier does not carry out the rollback, so it never reaches the
// state in which the forged proof verifies: it stops with a panic, as it
// does for other misuse by the code of a circuit.
#[test]
#[should_panic(expected = "checkpoint taken before the randomization phase")]
fn a_forgery_through_a_cross_phase_rollback_is_refused() {
    let res = verify_forged_product_proof(|cs, vars| product_then_cross_phase_rollback(cs, vars));
    // Not reached.  Before the rollback was refused, the result was
    // `Ok(())`: a proof of 3 * 5 = 16.
    unreachable!("the rollback was carried out, with the result {:?}", res);
}

// The forged proof is exactly the proof that the refused rollback would
// let through: a verifier whose transcript is put back by hand, to where
// the checkpoint was taken, accepts it.  This keeps the test above
// honest, and it shows what the refusal is worth: 3 * 5 = 16.
#[test]
fn the_forged_proof_fits_the_transcript_of_the_checkpoint() {
    assert_eq!(
        verify_forged_product_proof(|cs, vars| product_then_transcript_put_back(cs, vars)),
        Ok(())
    );
}

// Against the same statement without the rollback the forged proof is
// an ordinary invalid proof.
#[test]
fn the_forged_proof_is_rejected_without_the_rollback() {
    assert_eq!(
        verify_forged_product_proof(|cs, vars| product_then_empty_callback(cs, vars)),
        Err(R1CSError::VerificationError)
    );
}

// An honest prover cannot take that road either.
#[test]
#[should_panic(expected = "checkpoint taken before the randomization phase")]
fn the_prover_refuses_a_cross_phase_rollback() {
    let mut rng = rng(14);
    let pc_gens = PedersenGens::default();
    let mut t = Transcript::new(b"cross-phase rollback");
    let mut prover = Prover::new(&pc_gens, &mut t);
    let vars: Vec<_> = [s(3), s(5), s(15)]
        .iter()
        .map(|v| prover.commit(*v, Scalar::random(&mut rng)).1)
        .collect();
    product_then_cross_phase_rollback(&mut prover, &vars).expect("the callback is only stored");
    let _ = prover.prove(bp_gens());
}

// ---------------------------------------------------------------------
// A checkpoint does not move to another constraint system
// ---------------------------------------------------------------------

/// Where the callback of one constraint system leaves something for the
/// callback of the next one.
type Shared<X> = Rc<RefCell<Option<X>>>;

/// `v0 * v1 = v2` with a gate of the first phase, and a callback that
/// works with a checkpoint of the randomization phase.  The first
/// constraint system that runs it takes the checkpoint and leaves it in
/// `shared`; the second one finds it there and rolls back to it.
///
/// The checkpoint is of the right phase, and both constraint systems
/// have one gate.  If the rollback were carried out, the second one
/// would go on with the transcript of the first: with the `A_I1`, `A_O1`
/// and `S1` of another proof in it, and with nothing of its own.
fn product_then_borrowed_checkpoint<CS>(
    cs: &mut CS,
    v: &[Variable],
    shared: Shared<Checkpoint>,
) -> Result<(), R1CSError>
where
    CS: RandomizableConstraintSystem,
    CS::RandomizedCS: CheckpointableConstraintSystem,
{
    let (_, _, out) = cs.multiply(v[0].into(), v[1].into());
    cs.constrain(out - v[2]);
    cs.specify_randomized_constraints(move |cs| {
        let found = shared.borrow_mut().take();
        match found {
            None => *shared.borrow_mut() = Some(cs.checkpoint()),
            Some(cp) => cs.rollback(cp),
        }
        Ok(())
    })
}

/// What `product_then_borrowed_checkpoint` would do to the transcript,
/// done by hand: the first constraint system leaves a copy of its
/// transcript, the second one overwrites its own with it.  The gates and
/// the constraints of the two are the same anyway.
///
/// As with `product_then_transcript_put_back`, nothing checks this, and
/// the tests use it to show that the forged proof is the real thing.
fn product_then_borrowed_transcript<CS>(
    cs: &mut CS,
    v: &[Variable],
    shared: Shared<Transcript>,
) -> Result<(), R1CSError>
where
    CS: RandomizableConstraintSystem,
{
    let (_, _, out) = cs.multiply(v[0].into(), v[1].into());
    cs.constrain(out - v[2]);
    cs.specify_randomized_constraints(move |cs| {
        let found = shared.borrow_mut().take();
        match found {
            None => *shared.borrow_mut() = Some(cs.transcript().clone()),
            Some(earlier) => *cs.transcript() = earlier,
        }
        Ok(())
    })
}

const BORROWED: &[u8] = b"borrowed checkpoint";

/// Two proofs for the commitments to 3, 5 and 16, which are returned
/// with them.
///
/// The first is not a proof of anything.  It is there to be verified
/// and refused: the verifier runs its callback before it checks any
/// equation, and the callback of `product_then_borrowed_checkpoint`
/// leaves a checkpoint whose transcript ends with the first three points
/// of this proof, which the forger has chosen.
///
/// The second is the forgery.  A verifier that rolls back to that
/// checkpoint reads all its challenges from a transcript that the forger
/// knows in advance, so the proof is made as `forged_product_proof`
/// makes its own.
fn borrowed_checkpoint_proofs() -> (Vec<CompressedDecaf>, R1CSProof, R1CSProof) {
    let mut rng = rng(15);
    let B = pedersen_bases().0;

    // Eight points and five scalars: the shape of a proof for one gate.
    let mut first = vec![0u8];
    let mut chosen = Vec::new();
    for _ in 0..8 {
        chosen.push((B * Scalar::random(&mut rng)).compress());
    }
    for point in &chosen {
        first.extend_from_slice(point.as_bytes());
    }
    for _ in 0..5 {
        first.extend_from_slice(Scalar::random(&mut rng).as_bytes());
    }
    let first = R1CSProof::from_bytes(&first).expect("a well-formed proof");

    // The transcript of the checkpoint: the first verification up to the
    // start of its callback.
    let (V, second) = forge_product_proof(BORROWED, 16, |t| {
        t.append_u64(b"m", 3);
        t.append_message(b"A_I1", chosen[0].as_bytes());
        t.append_message(b"A_O1", chosen[1].as_bytes());
        t.append_message(b"S1", chosen[2].as_bytes());
        t.append_message(b"dom-sep", b"r1cs-2phase");
    });

    (V, first, second)
}

// The second verifier does not take the checkpoint of the first one, so
// it never reaches the state in which the forged proof verifies.
#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn a_forgery_through_a_checkpoint_of_another_verification_is_refused() {
    let (V, first, second) = borrowed_checkpoint_proofs();
    let shared = Shared::default();

    // The first verification fails, as it must, and leaves a checkpoint.
    let res = verify_product_proof(BORROWED, &V, &first, |cs, vars| {
        product_then_borrowed_checkpoint(cs, vars, shared.clone())
    });
    assert_eq!(res, Err(R1CSError::VerificationError));
    assert!(shared.borrow().is_some());

    let res = verify_product_proof(BORROWED, &V, &second, |cs, vars| {
        product_then_borrowed_checkpoint(cs, vars, shared.clone())
    });
    // Not reached.  Before a checkpoint knew which constraint system it
    // came from, the result was `Ok(())`: a proof of 3 * 5 = 16.
    unreachable!("the rollback was carried out, with the result {:?}", res);
}

// The forged proof is exactly the proof that the refused rollback would
// let through: a verifier that is given the transcript of the first
// verification by hand accepts it.
#[test]
fn the_forged_proof_fits_the_transcript_of_the_other_verification() {
    let (V, first, second) = borrowed_checkpoint_proofs();
    let shared = Shared::default();

    let res = verify_product_proof(BORROWED, &V, &first, |cs, vars| {
        product_then_borrowed_transcript(cs, vars, shared.clone())
    });
    assert_eq!(res, Err(R1CSError::VerificationError));
    assert!(shared.borrow().is_some());

    let res = verify_product_proof(BORROWED, &V, &second, |cs, vars| {
        product_then_borrowed_transcript(cs, vars, shared.clone())
    });
    assert_eq!(res, Ok(()));
}

// A verifier that keeps to its own transcript refuses both proofs.
#[test]
fn the_forged_proof_is_rejected_by_a_verifier_on_its_own() {
    let (V, first, second) = borrowed_checkpoint_proofs();
    for proof in [&first, &second] {
        let res = verify_product_proof(BORROWED, &V, proof, |cs, vars| {
            product_then_empty_callback(cs, vars)
        });
        assert_eq!(res, Err(R1CSError::VerificationError));
    }
}

// A prover does not take the checkpoint of another prover either.
#[test]
#[should_panic(expected = "checkpoint of another constraint system")]
fn the_prover_refuses_a_checkpoint_of_another_proof() {
    let mut rng = rng(17);
    let pc_gens = PedersenGens::default();
    let shared = Shared::default();

    let mut prove = || {
        let mut t = Transcript::new(BORROWED);
        let mut prover = Prover::new(&pc_gens, &mut t);
        let vars: Vec<_> = [s(3), s(5), s(15)]
            .iter()
            .map(|v| prover.commit(*v, Scalar::random(&mut rng)).1)
            .collect();
        product_then_borrowed_checkpoint(&mut prover, &vars, shared.clone())
            .expect("the callback is only stored");
        prover.prove(bp_gens()).map(|_| ())
    };

    // The first proof is made, and its callback leaves a checkpoint.
    assert_eq!(prove(), Ok(()));
    assert!(shared.borrow().is_some());

    let res = prove();
    unreachable!("the rollback was carried out, with the result {:?}", res);
}
