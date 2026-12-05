//! A prover of the range proof that cheats, and what a prover can work
//! out about the verifier when it knows the verifier's source of
//! randomness.
//!
//! Everything is written with plain group arithmetic and literal
//! transcript messages, on top of the helpers of `soundness_support`.
//! The prover handles one value of `n` "bits".  It follows
//! `docs/range-proof-protocol.md`, except that the bits need not be bits
//! and that it can depart from the protocol in the ways of [`Cheat`].

#![allow(dead_code)]
#![allow(non_snake_case)]

use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;
use decaf448::traits::IsIdentity;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};

pub use super::soundness_support::*;

/// A source of "randomness" that holds no secret: every request is
/// answered with the same 32 bytes, repeated as often as needed.
#[derive(Clone)]
pub struct Fixed(pub [u8; 32]);

impl RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for (i, byte) in dest.iter_mut().enumerate() {
            *byte = self.0[i % 32];
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// Only so that the verifier takes it.
impl CryptoRng for Fixed {}

/// The scalar that `Scalar::random` makes of the bytes of a source: the
/// factor of a verifier that takes its factor from the source as it
/// comes.
pub fn scalar_of(source: &Fixed) -> Scalar {
    Scalar::random(&mut source.clone())
}

/// A source that counts the requests it gets and the bytes it gives.
pub struct Counting {
    pub inner: ChaCha20Rng,
    pub calls: usize,
    pub bytes: usize,
}

impl Counting {
    pub fn new(seed: u64) -> Counting {
        Counting {
            inner: ChaCha20Rng::seed_from_u64(seed),
            calls: 0,
            bytes: 0,
        }
    }
}

impl RngCore for Counting {
    fn next_u32(&mut self) -> u32 {
        self.calls += 1;
        self.bytes += 4;
        self.inner.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.calls += 1;
        self.bytes += 8;
        self.inner.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.calls += 1;
        self.bytes += dest.len();
        self.inner.fill_bytes(dest)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Counting {}

/// The ways in which the prover below departs from the protocol.
#[derive(Clone, Copy)]
pub struct Cheat {
    /// A multiple of `B` that is added to `A`.
    pub hidden_in_A: Scalar,
    /// Taken away from `t_x_blinding`.
    pub k: Scalar,
    /// Added to `e_blinding`.
    pub e_shift: Scalar,
}

impl Cheat {
    pub fn none() -> Cheat {
        Cheat {
            hidden_in_A: Scalar::ZERO,
            k: Scalar::ZERO,
            e_shift: Scalar::ZERO,
        }
    }
}

/// A proof for one value with the commitment it is for.
#[derive(Clone)]
pub struct Made {
    pub V: CompressedDecaf,
    /// {A, S, T_1, T_2, t(x), t~(x), e~, L_k, R_k, ..., L_1, R_1, a, b}
    pub proof: Vec<u8>,
}

/// `v` as bits, the least significant first.
pub fn bits(v: u64, n: usize) -> Vec<Scalar> {
    (0..n).map(|i| Scalar::from((v >> i) & 1)).collect()
}

/// The prover for one value given as the vector `a_L`, which stands
/// where the bits of the value stand: the value is `<a_L, 2^n>`, whatever
/// that is, and `a_R = a_L - 1`.  All blinding is drawn from a generator
/// seeded with `seed`, so that two runs differ only in the cheat.
pub fn prove(label: &'static [u8], a_L: &[Scalar], seed: u64, cheat: &Cheat) -> Made {
    let n = a_L.len();
    let (B, B_blinding) = pedersen_bases();
    let G = chain(b'G', 0, n);
    let H = chain(b'H', 0, n);

    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let v_blinding = Scalar::random(&mut rng);
    let a_blinding = Scalar::random(&mut rng);
    let s_blinding = Scalar::random(&mut rng);
    let s_L: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
    let s_R: Vec<Scalar> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
    let t_1_blinding = Scalar::random(&mut rng);
    let t_2_blinding = Scalar::random(&mut rng);

    let two_pow = powers(&Scalar::from(2u64), n);
    let a_R: Vec<Scalar> = a_L.iter().map(|a| a - Scalar::ONE).collect();
    let v = dot(a_L, &two_pow);

    let V = (B * v + B_blinding * v_blinding).compress();
    let A =
        (msm(a_L, &G) + msm(&a_R, &H) + B_blinding * a_blinding + B * cheat.hidden_in_A).compress();
    let S = (msm(&s_L, &G) + msm(&s_R, &H) + B_blinding * s_blinding).compress();

    let mut t = Transcript::new(label);
    t.append_message(b"dom-sep", b"rangeproof v1");
    t.append_u64(b"n", n as u64);
    t.append_u64(b"m", 1);
    t.append_message(b"V", V.as_bytes());
    t.append_message(b"A", A.as_bytes());
    t.append_message(b"S", S.as_bytes());
    let y = challenge(&mut t, b"y");
    let z = challenge(&mut t, b"z");
    let zz = z * z;
    let y_pow = powers(&y, n);

    // l(x) = l_0 + l_1 x and r(x) = r_0 + r_1 x
    let l_0: Vec<Scalar> = a_L.iter().map(|a| a - z).collect();
    let l_1 = s_L;
    let r_0: Vec<Scalar> = (0..n)
        .map(|i| y_pow[i] * (a_R[i] + z) + zz * two_pow[i])
        .collect();
    let r_1: Vec<Scalar> = (0..n).map(|i| y_pow[i] * s_R[i]).collect();

    // t(x) = <l(x), r(x)> = t_0 + t_1 x + t_2 x^2
    let t_0 = dot(&l_0, &r_0);
    let t_1 = dot(&l_0, &r_1) + dot(&l_1, &r_0);
    let t_2 = dot(&l_1, &r_1);

    let T_1 = (B * t_1 + B_blinding * t_1_blinding).compress();
    let T_2 = (B * t_2 + B_blinding * t_2_blinding).compress();
    t.append_message(b"T_1", T_1.as_bytes());
    t.append_message(b"T_2", T_2.as_bytes());
    let x = challenge(&mut t, b"x");

    let t_x = t_0 + t_1 * x + t_2 * x * x;
    let t_x_blinding = zz * v_blinding + t_1_blinding * x + t_2_blinding * x * x - cheat.k;
    let e_blinding = a_blinding + s_blinding * x + cheat.e_shift;
    t.append_message(b"t_x", t_x.as_bytes());
    t.append_message(b"t_x_blinding", t_x_blinding.as_bytes());
    t.append_message(b"e_blinding", e_blinding.as_bytes());
    let w = challenge(&mut t, b"w");

    let l: Vec<Scalar> = (0..n).map(|i| l_0[i] + l_1[i] * x).collect();
    let r: Vec<Scalar> = (0..n).map(|i| r_0[i] + r_1[i] * x).collect();

    // The inner product argument for <l, r> over G and H' = y^(-n) o H.
    let y_inv_pow = powers(&y.invert(), n);
    let H_prime: Vec<DecafPoint> = H.iter().zip(&y_inv_pow).map(|(h, e)| h * e).collect();
    let ipp = ipp_prove(&mut t, G, H_prime, &(B * w), l, r);

    let mut proof = Vec::new();
    for point in [A, S, T_1, T_2] {
        proof.extend_from_slice(point.as_bytes());
    }
    for number in [t_x, t_x_blinding, e_blinding] {
        proof.extend_from_slice(number.as_bytes());
    }
    proof.extend_from_slice(&ipp);
    Made { V, proof }
}

/// The prover of the inner product argument: `k` pairs `(L, R)` and the
/// two last scalars, as bytes.
fn ipp_prove(
    t: &mut Transcript,
    mut G: Vec<DecafPoint>,
    mut H: Vec<DecafPoint>,
    Q: &DecafPoint,
    mut a: Vec<Scalar>,
    mut b: Vec<Scalar>,
) -> Vec<u8> {
    let mut out = Vec::new();
    t.append_message(b"dom-sep", b"ipp v1");
    t.append_u64(b"n", G.len() as u64);

    while G.len() > 1 {
        let half = G.len() / 2;
        let L = msm(&a[..half], &G[half..])
            + msm(&b[half..], &H[..half])
            + Q * dot(&a[..half], &b[half..]);
        let R = msm(&a[half..], &G[..half])
            + msm(&b[..half], &H[half..])
            + Q * dot(&a[half..], &b[..half]);
        let (L, R) = (L.compress(), R.compress());
        t.append_message(b"L", L.as_bytes());
        t.append_message(b"R", R.as_bytes());
        out.extend_from_slice(L.as_bytes());
        out.extend_from_slice(R.as_bytes());
        let u = challenge(t, b"u");
        let u_inv = u.invert();

        a = (0..half).map(|i| a[i] * u + a[half + i] * u_inv).collect();
        b = (0..half).map(|i| b[i] * u_inv + b[half + i] * u).collect();
        G = (0..half).map(|i| G[i] * u_inv + G[half + i] * u).collect();
        H = (0..half).map(|i| H[i] * u + H[half + i] * u_inv).collect();
    }
    out.extend_from_slice(a[0].as_bytes());
    out.extend_from_slice(b[0].as_bytes());
    out
}

/// What a verifier of a proof for `m` values of `n` bits has read and
/// written when it comes to its factor: the challenges, and the
/// transcript after the last round of the inner product argument.
pub struct Replay {
    pub y: Scalar,
    pub z: Scalar,
    pub x: Scalar,
    pub w: Scalar,
    /// The challenges of the rounds, in the order of the rounds.
    pub u: Vec<Scalar>,
    pub t_x: Scalar,
    pub t_x_blinding: Scalar,
    pub e_blinding: Scalar,
    pub a: Scalar,
    pub b: Scalar,
    /// Before the inner product argument.
    pub before_ipp: Transcript,
    /// After it: nothing of the proof is left to absorb, and the scalars
    /// `a` and `b` never are.
    pub transcript: Transcript,
}

pub fn replay(
    label: &'static [u8],
    n: usize,
    commitments: &[CompressedDecaf],
    proof: &[u8],
) -> Replay {
    replay_from(Transcript::new(label), n, commitments, proof)
}

pub fn replay_from(
    mut t: Transcript,
    n: usize,
    commitments: &[CompressedDecaf],
    proof: &[u8],
) -> Replay {
    let m = commitments.len();
    let elems = elements(proof).expect("whole elements");
    let number = |i: usize| scalar(&elems[i]).expect("a canonical scalar");
    let rounds = (elems.len() - 9) / 2;
    assert_eq!(1usize << rounds, n * m);

    t.append_message(b"dom-sep", b"rangeproof v1");
    t.append_u64(b"n", n as u64);
    t.append_u64(b"m", m as u64);
    for V in commitments {
        t.append_message(b"V", V.as_bytes());
    }
    t.append_message(b"A", &elems[0]);
    t.append_message(b"S", &elems[1]);
    let y = challenge(&mut t, b"y");
    let z = challenge(&mut t, b"z");
    t.append_message(b"T_1", &elems[2]);
    t.append_message(b"T_2", &elems[3]);
    let x = challenge(&mut t, b"x");
    t.append_message(b"t_x", &elems[4]);
    t.append_message(b"t_x_blinding", &elems[5]);
    t.append_message(b"e_blinding", &elems[6]);
    let w = challenge(&mut t, b"w");
    let before_ipp = t.clone();

    t.append_message(b"dom-sep", b"ipp v1");
    t.append_u64(b"n", (n * m) as u64);
    let mut u = Vec::new();
    for round in 0..rounds {
        t.append_message(b"L", &elems[7 + 2 * round]);
        t.append_message(b"R", &elems[8 + 2 * round]);
        u.push(challenge(&mut t, b"u"));
    }

    Replay {
        y,
        z,
        x,
        w,
        u,
        t_x: number(4),
        t_x_blinding: number(5),
        e_blinding: number(6),
        a: number(7 + 2 * rounds),
        b: number(8 + 2 * rounds),
        before_ipp,
        transcript: t,
    }
}

impl Replay {
    /// The factor of a verifier whose source of randomness answers with
    /// `source`: what a prover that knows the source can compute once
    /// everything of its proof but `a` and `b` is fixed.
    ///
    /// This is Merlin's construction by its public operations: a copy of
    /// the transcript, rekeyed with 32 bytes of the source, read for the
    /// 112 bytes of a scalar.
    ///
    /// The tests let the crate confirm this value, so it has to follow
    /// the verifier: if the verifier is ever made to key its generator
    /// with `a` and `b` as well, this is the function to change.
    pub fn factor(&self, source: &Fixed) -> Scalar {
        Scalar::random(&mut self.transcript.build_rng().finalize(&mut source.clone()))
    }

    /// `delta(y, z)` of a proof for `m` values of `n` bits.
    pub fn delta(&self, n: usize, m: usize) -> Scalar {
        let sum_y: Scalar = powers(&self.y, n * m).iter().sum();
        let sum_2: Scalar = powers(&Scalar::from(2u64), n).iter().sum();
        let sum_z: Scalar = powers(&self.z, m).iter().sum();
        (self.z - self.z * self.z) * sum_y - self.z * self.z * self.z * sum_2 * sum_z
    }
}

/// The two equations of the verifier for a proof for one value, worked
/// out apart from each other.
pub struct Equations {
    /// The right side of the equation of `t(x)` minus its left side: the
    /// identity if the equation holds.
    pub first: DecafPoint,
    transcript: Transcript,
    G: Vec<DecafPoint>,
    H_prime: Vec<DecafPoint>,
    Q: DecafPoint,
    P_prime: DecafPoint,
    ipp: Ipp,
}

impl Equations {
    pub fn of(label: &'static [u8], n: usize, made: &Made) -> Equations {
        let elems = elements(&made.proof).expect("whole elements");
        let decode = |bytes: &[u8; ELEMENT]| {
            CompressedDecaf(*bytes)
                .decompress()
                .expect("a group element")
        };
        let r = replay(label, n, &[made.V], &made.proof);
        let (y, z, x, w) = (r.y, r.z, r.x, r.w);
        let V = decode(made.V.as_bytes());
        let (A, S, T_1, T_2) = (
            decode(&elems[0]),
            decode(&elems[1]),
            decode(&elems[2]),
            decode(&elems[3]),
        );
        let (B, B_blinding) = pedersen_bases();
        let G = chain(b'G', 0, n);
        let H = chain(b'H', 0, n);

        let zz = z * z;
        let y_pow = powers(&y, n);
        let two_pow = powers(&Scalar::from(2u64), n);

        // t(x) B + t~(x) B~ = z^2 V + delta(y,z) B + x T_1 + x^2 T_2
        let right = V * zz + B * r.delta(n, 1) + T_1 * x + T_2 * (x * x);
        let left = B * r.t_x + B_blinding * r.t_x_blinding;

        // P = -e~ B~ + A + x S - z <1, G> + <z y^n + z^2 2^n, H'>
        let y_inv_pow = powers(&y.invert(), n);
        let H_prime: Vec<DecafPoint> = H.iter().zip(&y_inv_pow).map(|(h, e)| h * e).collect();
        let mut P = A + S * x - B_blinding * r.e_blinding;
        for i in 0..n {
            P -= G[i] * z;
            P += H_prime[i] * (z * y_pow[i] + zz * two_pow[i]);
        }
        let Q = B * w;

        Equations {
            first: right - left,
            transcript: r.before_ipp,
            G,
            H_prime,
            Q,
            P_prime: P + Q * r.t_x,
            ipp: parse_ipp(&elems[7..]).expect("an inner product argument"),
        }
    }

    /// Whether the second equation plus `c` times the first holds: the
    /// verdict of a verifier whose factor is `c`.
    pub fn sum_holds(&self, c: Scalar) -> bool {
        ipp_fold_verify(
            &mut self.transcript.clone(),
            self.G.clone(),
            self.H_prime.clone(),
            &self.Q,
            self.P_prime + self.first * c,
            &self.ipp,
        )
    }

    pub fn first_holds(&self) -> bool {
        self.first.is_identity()
    }

    pub fn second_holds(&self) -> bool {
        self.sum_holds(Scalar::ZERO)
    }

    /// The sum with the factor `c`, folded round by round down to the
    /// last equation of the inner product argument.  Nothing in it
    /// depends on the last two scalars of the proof.
    pub fn folded(&self, c: Scalar) -> Folded {
        let mut t = self.transcript.clone();
        let mut G = self.G.clone();
        let mut H = self.H_prime.clone();
        let mut P = self.P_prime + self.first * c;

        t.append_message(b"dom-sep", b"ipp v1");
        t.append_u64(b"n", G.len() as u64);
        for (L, R) in self.ipp.L.iter().zip(self.ipp.R.iter()) {
            t.append_message(b"L", L.as_bytes());
            t.append_message(b"R", R.as_bytes());
            let u = challenge(&mut t, b"u");
            let u_inv = u.invert();
            let L = L.decompress().expect("a group element");
            let R = R.decompress().expect("a group element");

            let half = G.len() / 2;
            G = (0..half).map(|i| G[i] * u_inv + G[half + i] * u).collect();
            H = (0..half).map(|i| H[i] * u + H[half + i] * u_inv).collect();
            P = L * (u * u) + P + R * (u_inv * u_inv);
        }
        assert_eq!(G.len(), 1);

        Folded {
            P,
            G: G[0],
            H: H[0],
            Q: self.Q,
        }
    }
}

/// The last equation of the verifier, `P = a G + b H + a b Q`, with
/// everything in it but the scalars `a` and `b` of the proof.
pub struct Folded {
    pub P: DecafPoint,
    pub G: DecafPoint,
    pub H: DecafPoint,
    pub Q: DecafPoint,
}

impl Folded {
    /// What the verifier's sum comes to when the proof ends with `a` and
    /// `b`: the identity if the proof is accepted.
    pub fn left_over(&self, a: Scalar, b: Scalar) -> DecafPoint {
        self.P - self.G * a - self.H * b - self.Q * (a * b)
    }
}

/// The proof with its last two scalars replaced.
pub fn with_last_scalars(made: &Made, a: Scalar, b: Scalar) -> Made {
    let mut made = made.clone();
    let len = made.proof.len();
    made.proof[len - 2 * ELEMENT..len - ELEMENT].copy_from_slice(a.as_bytes());
    made.proof[len - ELEMENT..].copy_from_slice(b.as_bytes());
    made
}
