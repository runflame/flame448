//! The `messages` module contains the messages that the parties and the
//! dealer send to each other during the aggregated multiparty computation
//! protocol.
//!
//! How the `dealer`, `party` and `messages` modules work together is
//! described in
//! [the API for the aggregated multiparty computation protocol](crate::range_proof_mpc#api-for-the-aggregated-multiparty-computation-protocol).
//!
//! Every message implements `Serialize` and `Deserialize`, so that the
//! protocol can run over a network.  A group element takes 56 bytes and so
//! does a scalar.

extern crate alloc;

use alloc::vec::Vec;
use core::iter;
use decaf448::decaf::{CompressedDecaf, DecafPoint};
use decaf448::scalar::Scalar;

use crate::generators::{BulletproofGens, PedersenGens};

/// The first message of a party: the commitment \\(V\_{(j)}\\) to its
/// value, the commitment \\(A\_{(j)}\\) to the bits of the value and the
/// commitment \\(S\_{(j)}\\) to the factors that will blind the bits.
#[derive(Serialize, Deserialize, Copy, Clone, Debug)]
pub struct BitCommitment {
    pub(super) V_j: CompressedDecaf,
    pub(super) A_j: DecafPoint,
    pub(super) S_j: DecafPoint,
}

/// The dealer's answer to the [`BitCommitment`]s of all the parties: the
/// challenges \\(y\\) and \\(z\\).
#[derive(Serialize, Deserialize, Copy, Clone, Debug)]
pub struct BitChallenge {
    pub(super) y: Scalar,
    pub(super) z: Scalar,
}

/// The second message of a party: the commitments \\(T\_{1,(j)}\\) and
/// \\(T\_{2,(j)}\\) to two coefficients of its polynomial
/// \\(t\_{(j)}(x)\\).
#[derive(Serialize, Deserialize, Copy, Clone, Debug)]
pub struct PolyCommitment {
    pub(super) T_1_j: DecafPoint,
    pub(super) T_2_j: DecafPoint,
}

/// The dealer's answer to the [`PolyCommitment`]s of all the parties:
/// the challenge \\(x\\).
#[derive(Serialize, Deserialize, Copy, Clone, Debug)]
pub struct PolyChallenge {
    pub(super) x: Scalar,
}

/// The last message of a party: its polynomials evaluated at \\(x\\)
/// and its blinding factors, which the dealer combines with the shares
/// of the other parties into the [`RangeProof`](crate::RangeProof).
///
/// The share has two vectors of \\(n\\) scalars each.  It is the one
/// message whose size grows with the bitsize.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProofShare {
    pub(super) t_x: Scalar,
    pub(super) t_x_blinding: Scalar,
    pub(super) e_blinding: Scalar,
    pub(super) l_vec: Vec<Scalar>,
    pub(super) r_vec: Vec<Scalar>,
}

impl ProofShare {
    /// Checks that the vectors of the share have `expected_n` entries
    /// each and that `bp_gens` holds enough generators for party `j` to
    /// have made a share of that size.
    pub(super) fn check_size(
        &self,
        expected_n: usize,
        bp_gens: &BulletproofGens,
        j: usize,
    ) -> Result<(), ()> {
        if self.l_vec.len() != expected_n {
            return Err(());
        }

        if self.r_vec.len() != expected_n {
            return Err(());
        }

        if expected_n > bp_gens.gens_capacity {
            return Err(());
        }

        if j >= bp_gens.party_capacity {
            return Err(());
        }

        Ok(())
    }

    /// Checks the share of party `j` on its own, against the messages
    /// that this party and the dealer exchanged before, to find out
    /// whether it is malformed.
    ///
    /// The three checks are those of the section "Individual share
    /// validation" of the [protocol description](crate::range_proof).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn audit_share(
        &self,
        bp_gens: &BulletproofGens,
        pc_gens: &PedersenGens,
        j: usize,
        bit_commitment: &BitCommitment,
        bit_challenge: &BitChallenge,
        poly_commitment: &PolyCommitment,
        poly_challenge: &PolyChallenge,
    ) -> Result<(), ()> {
        use decaf448::traits::{IsIdentity, VartimeMultiscalarMul};

        use crate::inner_product_proof::inner_product;
        use crate::util;

        let n = self.l_vec.len();

        self.check_size(n, bp_gens, j)?;

        let (y, z) = (&bit_challenge.y, &bit_challenge.z);
        let x = &poly_challenge.x;

        // The offsets of party j and the inverses the checks need.
        let zz = z * z;
        let minus_z = -z;
        let z_j = util::scalar_exp_vartime(z, j as u64); // z^j
        let y_jn = util::scalar_exp_vartime(y, (j * n) as u64); // y^(j*n)
        let y_jn_inv = y_jn.invert(); // y^(-j*n)
        let y_inv = y.invert(); // y^(-1)

        // 1. t_j(x) is the inner product of l_j(x) and r_j(x).
        if self.t_x != inner_product(&self.l_vec, &self.r_vec) {
            return Err(());
        }

        // 2. l_j(x) and r_j(x) are the vectors that A_j and S_j commit to:
        //
        //    0 = A_j + x S_j - e_blinding B_blinding
        //        + <-z 1 - l_j(x), G_j>
        //        + <z 1 + y^(-jn) y^(-n) o (z^(j+2) 2^n - r_j(x)), H_j>
        let g = self.l_vec.iter().map(|l_i| minus_z - l_i);
        let h = self
            .r_vec
            .iter()
            .zip(util::exp_iter(Scalar::from(2u64)))
            .zip(util::exp_iter(y_inv))
            .map(|((r_i, exp_2), exp_y_inv)| {
                z + exp_y_inv * y_jn_inv * (-r_i) + exp_y_inv * y_jn_inv * (zz * z_j * exp_2)
            });

        let P_check = DecafPoint::vartime_multiscalar_mul(
            iter::once(Scalar::ONE)
                .chain(iter::once(*x))
                .chain(iter::once(-self.e_blinding))
                .chain(g)
                .chain(h),
            iter::once(&bit_commitment.A_j)
                .chain(iter::once(&bit_commitment.S_j))
                .chain(iter::once(&pc_gens.B_blinding))
                .chain(bp_gens.share(j).G(n))
                .chain(bp_gens.share(j).H(n)),
        );
        if !P_check.is_identity() {
            return Err(());
        }

        // 3. The constant term of t_j(x) is z^(j+2) v_j + delta_j(y,z):
        //
        //    0 = z^(j+2) V_j + x T_1j + x^2 T_2j
        //        + (delta_j(y,z) - t_j(x)) B - t_blinding_j(x) B_blinding
        let V_j = bit_commitment.V_j.decompress().ok_or(())?;

        let sum_of_powers_y = util::sum_of_powers(y, n);
        let sum_of_powers_2 = util::sum_of_powers(&Scalar::from(2u64), n);
        let delta = (z - zz) * sum_of_powers_y * y_jn - z * zz * sum_of_powers_2 * z_j;
        let t_check = DecafPoint::vartime_multiscalar_mul(
            iter::once(zz * z_j)
                .chain(iter::once(*x))
                .chain(iter::once(x * x))
                .chain(iter::once(delta - self.t_x))
                .chain(iter::once(-self.t_x_blinding)),
            iter::once(&V_j)
                .chain(iter::once(&poly_commitment.T_1_j))
                .chain(iter::once(&poly_commitment.T_2_j))
                .chain(iter::once(&pc_gens.B))
                .chain(iter::once(&pc_gens.B_blinding)),
        );

        if t_check.is_identity() {
            Ok(())
        } else {
            Err(())
        }
    }
}
