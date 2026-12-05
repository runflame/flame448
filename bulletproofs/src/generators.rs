//! The generators that the proofs are made with: a pair of bases for
//! Pedersen commitments, and chains of independent bases for committing
//! to vectors.

#![allow(non_snake_case)]
#![deny(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;
use decaf448::constants::DECAF_BASEPOINT_COMPRESSED;
use decaf448::constants::DECAF_BASEPOINT_POINT;
use decaf448::decaf::DecafPoint;
use decaf448::scalar::Scalar;
use decaf448::traits::MultiscalarMul;
use digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake256, Shake256Reader};

/// The two bases of a Pedersen commitment.
///
/// The proofs take the bases of the commitments as a parameter instead
/// of fixing them, so that a protocol can bring its own.
///
/// The default generators are:
///
/// * `B`: the `decaf448` basepoint;
/// * `B_blinding`: the `decaf448` element derived from 112 bytes of
///   SHAKE256 output on the 56-byte encoding of `B`.
#[derive(Copy, Clone)]
pub struct PedersenGens {
    /// The base that the committed value multiplies.
    pub B: DecafPoint,
    /// The base that the blinding factor multiplies.
    pub B_blinding: DecafPoint,
}

impl PedersenGens {
    /// Commits to `value` with the blinding factor `blinding`: returns
    /// `value * B + blinding * B_blinding`, computed in constant time.
    pub fn commit(&self, value: Scalar, blinding: Scalar) -> DecafPoint {
        DecafPoint::multiscalar_mul(&[value, blinding], &[self.B, self.B_blinding])
    }
}

impl Default for PedersenGens {
    fn default() -> Self {
        PedersenGens {
            B: DECAF_BASEPOINT_POINT,
            B_blinding: DecafPoint::hash_from_bytes::<Shake256>(
                DECAF_BASEPOINT_COMPRESSED.as_bytes(),
            ),
        }
    }
}

/// The number of bytes of SHAKE256 output that one generator consumes: the
/// input size of the `decaf448` element derivation function.
const UNIFORM_BYTES: usize = 112;

/// An endless sequence of generators, as an iterator.  The sequence is
/// determined by a label alone, and nobody knows a linear relation between
/// its members or between them and the members of another chain.
struct GeneratorsChain {
    reader: Shake256Reader,
}

impl GeneratorsChain {
    /// Starts the chain that belongs to `label`.  The generators are made
    /// from the output of SHAKE256 on `"GeneratorsChain"` followed by the
    /// label.
    fn new(label: &[u8]) -> Self {
        let mut shake = Shake256::default();
        shake.update(b"GeneratorsChain");
        shake.update(label);

        GeneratorsChain {
            reader: shake.finalize_xof(),
        }
    }

    /// Skips the next `n` generators: reads and discards the output they
    /// would have been made from.
    fn fast_forward(mut self, n: usize) -> Self {
        for _ in 0..n {
            let mut buf = [0u8; UNIFORM_BYTES];
            self.reader.read(&mut buf);
        }
        self
    }
}

impl Default for GeneratorsChain {
    fn default() -> Self {
        Self::new(&[])
    }
}

impl Iterator for GeneratorsChain {
    type Item = DecafPoint;

    fn next(&mut self) -> Option<Self::Item> {
        let mut uniform_bytes = [0u8; UNIFORM_BYTES];
        self.reader.read(&mut uniform_bytes);

        Some(DecafPoint::from_uniform_bytes(&uniform_bytes))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (usize::MAX, None)
    }
}

/// The generators for the vector commitments of the proofs: enough of
/// them to aggregate up to `m` range proofs of up to `n` bits each.
///
/// # Extensible Generator Generation
///
/// The Bulletproofs paper describes one vector of `m*n` generators.
/// Here every party has generators of its own instead.
///
/// A chain of generators of any length comes from SHAKE256 applied to a
/// domain separation label: each successive 112 bytes of its output go
/// to the `decaf448` element derivation function and give the next
/// generator.  Each of the `m` parties has its own label, and proving
/// and verification use the first `n` elements of each party's chain.
///
/// As a result the aggregation size (the number of parties) and the size
/// of a range proof (the number of bits) are independent, and one
/// `BulletproofGens` object serves different proving parameters.
///
/// Constraint system proofs use the same chains, only a longer piece of
/// them, and the party index in the labels leaves room for aggregating
/// such proofs between several parties.
#[derive(Clone)]
pub struct BulletproofGens {
    /// How many generators of each kind every party has.
    pub gens_capacity: usize,
    /// How many parties, or values, there are generators for.
    pub party_capacity: usize,
    /// The \\(\mathbf G\\) generators, one vector per party.
    G_vec: Vec<Vec<DecafPoint>>,
    /// The \\(\mathbf H\\) generators, one vector per party.
    H_vec: Vec<Vec<DecafPoint>>,
}

impl BulletproofGens {
    /// Computes the generators for `party_capacity` parties,
    /// `gens_capacity` of each kind for every party.
    ///
    /// # Inputs
    ///
    /// * `gens_capacity`: for range proofs `64` is always enough, since
    ///   that is the largest bitsize there is.  For constraint system
    ///   proofs the capacity has to be at least the number of
    ///   multipliers, rounded up to a power of two.
    ///
    /// * `party_capacity`: the largest number of parties that will
    ///   produce an aggregated proof together.  A single proof needs `1`.
    pub fn new(gens_capacity: usize, party_capacity: usize) -> Self {
        let mut gens = BulletproofGens {
            gens_capacity: 0,
            party_capacity,
            G_vec: (0..party_capacity).map(|_| Vec::new()).collect(),
            H_vec: (0..party_capacity).map(|_| Vec::new()).collect(),
        };
        gens.increase_capacity(gens_capacity);
        gens
    }

    /// Returns the generators of party `j`, those that the `j`-th range
    /// proof of an aggregated proof is made with.
    ///
    /// The methods of the result panic if `j` is not below
    /// `party_capacity`.
    pub fn share(&self, j: usize) -> BulletproofGensShare<'_> {
        BulletproofGensShare {
            gens: self,
            share: j,
        }
    }

    /// Extends the chains of every party to `new_capacity` generators.
    /// The generators that exist stay as they are.  Does nothing if the
    /// capacity is `new_capacity` or more already.
    pub fn increase_capacity(&mut self, new_capacity: usize) {
        use byteorder::{ByteOrder, LittleEndian};

        if self.gens_capacity >= new_capacity {
            return;
        }

        for i in 0..self.party_capacity {
            // The label of a chain: 'G' or 'H', then the party index.
            let party_index = i as u32;
            let mut label = [b'G', 0, 0, 0, 0];
            LittleEndian::write_u32(&mut label[1..5], party_index);
            self.G_vec[i].extend(
                &mut GeneratorsChain::new(&label)
                    .fast_forward(self.gens_capacity)
                    .take(new_capacity - self.gens_capacity),
            );

            label[0] = b'H';
            self.H_vec[i].extend(
                &mut GeneratorsChain::new(&label)
                    .fast_forward(self.gens_capacity)
                    .take(new_capacity - self.gens_capacity),
            );
        }
        self.gens_capacity = new_capacity;
    }

    /// Returns an iterator over the first `n` G generators of each of the
    /// first `m` parties, party after party: `n * m` generators.
    ///
    /// The iterator panics if `n` or `m` exceeds the capacity.
    pub(crate) fn G(&self, n: usize, m: usize) -> impl Iterator<Item = &DecafPoint> {
        AggregatedGensIter {
            n,
            m,
            array: &self.G_vec,
            party_idx: 0,
            gen_idx: 0,
        }
    }

    /// Returns an iterator over the first `n` H generators of each of the
    /// first `m` parties, party after party: `n * m` generators.
    ///
    /// The iterator panics if `n` or `m` exceeds the capacity.
    pub(crate) fn H(&self, n: usize, m: usize) -> impl Iterator<Item = &DecafPoint> {
        AggregatedGensIter {
            n,
            m,
            array: &self.H_vec,
            party_idx: 0,
            gen_idx: 0,
        }
    }
}

/// Walks over the first `n` generators of each of the first `m` parties,
/// party by party.
struct AggregatedGensIter<'a> {
    array: &'a Vec<Vec<DecafPoint>>,
    n: usize,
    m: usize,
    party_idx: usize,
    gen_idx: usize,
}

impl<'a> Iterator for AggregatedGensIter<'a> {
    type Item = &'a DecafPoint;

    fn next(&mut self) -> Option<Self::Item> {
        if self.gen_idx >= self.n {
            self.gen_idx = 0;
            self.party_idx += 1;
        }

        // With n = 0 no party has anything to give.
        if self.party_idx >= self.m || self.n == 0 {
            None
        } else {
            let cur_gen = self.gen_idx;
            self.gen_idx += 1;
            Some(&self.array[self.party_idx][cur_gen])
        }
    }

    // Exact, as the multiscalar functions require.
    fn size_hint(&self) -> (usize, Option<usize>) {
        let size = self.n * self.m.saturating_sub(self.party_idx) - self.gen_idx;
        (size, Some(size))
    }
}

/// The generators of one party of an aggregated proof.
///
/// A `BulletproofGens` object holds the generators for an aggregated
/// range proof of `m` values of `n` bits each; the `BulletproofGensShare`
/// is the part of it that belongs to one of the `m` parties.
///
/// The `BulletproofGensShare` is produced by [`BulletproofGens::share()`].
#[derive(Copy, Clone)]
pub struct BulletproofGensShare<'a> {
    /// The object that holds the generators.
    gens: &'a BulletproofGens,
    /// The index of the party.
    share: usize,
}

impl<'a> BulletproofGensShare<'a> {
    /// Returns an iterator over the first `n` G generators of this party,
    /// or over all of them if there are fewer than `n`.
    pub fn G(&self, n: usize) -> impl Iterator<Item = &'a DecafPoint> {
        self.gens.G_vec[self.share].iter().take(n)
    }

    /// Returns an iterator over the first `n` H generators of this party,
    /// or over all of them if there are fewer than `n`.
    pub(crate) fn H(&self, n: usize) -> impl Iterator<Item = &'a DecafPoint> {
        self.gens.H_vec[self.share].iter().take(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use decaf448::decaf::CompressedDecaf;

    #[test]
    fn aggregated_gens_iter_matches_flat_map() {
        let gens = BulletproofGens::new(64, 8);

        let helper = |n: usize, m: usize| {
            let agg_G: Vec<DecafPoint> = gens.G(n, m).cloned().collect();
            let flat_G: Vec<DecafPoint> = gens
                .G_vec
                .iter()
                .take(m)
                .flat_map(move |G_j| G_j.iter().take(n))
                .cloned()
                .collect();

            let agg_H: Vec<DecafPoint> = gens.H(n, m).cloned().collect();
            let flat_H: Vec<DecafPoint> = gens
                .H_vec
                .iter()
                .take(m)
                .flat_map(move |H_j| H_j.iter().take(n))
                .cloned()
                .collect();

            assert_eq!(agg_G, flat_G);
            assert_eq!(agg_H, flat_H);
            assert_eq!(agg_G.len(), n * m);
        };

        helper(64, 8);
        helper(64, 4);
        helper(64, 2);
        helper(64, 1);
        helper(32, 8);
        helper(32, 4);
        helper(32, 2);
        helper(32, 1);
        helper(16, 8);
        helper(16, 4);
        helper(16, 2);
        helper(16, 1);
        // Degenerate sizes give nothing.
        helper(0, 8);
        helper(0, 1);
        helper(16, 0);
        helper(0, 0);
    }

    #[test]
    fn aggregated_gens_iter_reports_exact_lengths() {
        let gens = BulletproofGens::new(4, 3);

        for (n, m) in [(4, 3), (3, 2), (1, 3), (4, 1), (0, 3), (4, 0)] {
            let mut iter = gens.G(n, m);
            let mut remaining = n * m;
            loop {
                assert_eq!(iter.size_hint(), (remaining, Some(remaining)));
                if iter.next().is_none() {
                    break;
                }
                remaining -= 1;
            }
            assert_eq!(remaining, 0);
            // Exhausted for good.
            assert!(iter.next().is_none());
            assert_eq!(iter.size_hint(), (0, Some(0)));
        }
    }

    #[test]
    fn resizing_small_gens_matches_creating_bigger_gens() {
        let gens = BulletproofGens::new(64, 8);

        let mut gen_resized = BulletproofGens::new(32, 8);
        gen_resized.increase_capacity(64);

        let helper = |n: usize, m: usize| {
            let gens_G: Vec<DecafPoint> = gens.G(n, m).cloned().collect();
            let gens_H: Vec<DecafPoint> = gens.H(n, m).cloned().collect();

            let resized_G: Vec<DecafPoint> = gen_resized.G(n, m).cloned().collect();
            let resized_H: Vec<DecafPoint> = gen_resized.H(n, m).cloned().collect();

            assert_eq!(gens_G, resized_G);
            assert_eq!(gens_H, resized_H);
        };

        helper(64, 8);
        helper(32, 8);
        helper(16, 8);
    }

    #[test]
    fn increase_capacity_never_shrinks() {
        let mut gens = BulletproofGens::new(8, 2);
        let before: Vec<DecafPoint> = gens.G(8, 2).cloned().collect();

        gens.increase_capacity(4);
        assert_eq!(gens.gens_capacity, 8);
        gens.increase_capacity(8);
        assert_eq!(gens.gens_capacity, 8);
        gens.increase_capacity(9);
        assert_eq!(gens.gens_capacity, 9);
        assert_eq!(gens.party_capacity, 2);

        let after: Vec<DecafPoint> = gens.G(8, 2).cloned().collect();
        assert_eq!(before, after);
        assert_eq!(gens.share(1).G(100).count(), 9);
        assert_eq!(gens.share(1).H(100).count(), 9);
    }

    #[test]
    fn share_is_a_view_of_one_party() {
        let gens = BulletproofGens::new(16, 4);

        for j in 0..4 {
            let share_G: Vec<DecafPoint> = gens.share(j).G(16).cloned().collect();
            let share_H: Vec<DecafPoint> = gens.share(j).H(16).cloned().collect();
            assert_eq!(share_G, gens.G_vec[j]);
            assert_eq!(share_H, gens.H_vec[j]);
            assert_eq!(gens.share(j).G(5).count(), 5);
        }

        // The aggregate is the shares one after another.
        let agg: Vec<DecafPoint> = gens.G(16, 4).cloned().collect();
        let by_share: Vec<DecafPoint> = (0..4).flat_map(|j| gens.share(j).G(16)).cloned().collect();
        assert_eq!(agg, by_share);
    }

    #[test]
    fn generators_are_all_different() {
        let pc_gens = PedersenGens::default();
        let gens = BulletproofGens::new(32, 4);

        let mut encodings: Vec<[u8; 56]> = gens
            .G(32, 4)
            .chain(gens.H(32, 4))
            .chain([pc_gens.B, pc_gens.B_blinding].iter())
            .map(|point| point.compress().to_bytes())
            .collect();
        let total = encodings.len();
        assert_eq!(total, 2 * 32 * 4 + 2);

        encodings.sort_unstable();
        encodings.dedup();
        assert_eq!(encodings.len(), total);
        assert!(!encodings.contains(&[0u8; 56]));
    }

    /// The derivation of the chains, spelled out with nothing but SHAKE256
    /// and the element derivation function: generator `i` of a chain is
    /// made from bytes `112*i .. 112*(i+1)` of
    /// `SHAKE256("GeneratorsChain" || label)`, and the label of a party's
    /// chain is `'G'` or `'H'` followed by the party index as four
    /// little-endian bytes.
    #[test]
    fn chains_follow_the_documented_derivation() {
        let derive = |label: &[u8], i: usize| -> DecafPoint {
            let mut shake = Shake256::default();
            shake.update(b"GeneratorsChain");
            shake.update(label);
            let mut output = alloc::vec![0u8; 112 * (i + 1)];
            shake.finalize_xof().read(&mut output);

            let mut uniform_bytes = [0u8; 112];
            uniform_bytes.copy_from_slice(&output[112 * i..]);
            DecafPoint::from_uniform_bytes(&uniform_bytes)
        };

        let gens = BulletproofGens::new(5, 300);
        for i in 0..5 {
            assert_eq!(gens.G_vec[0][i], derive(b"G\x00\x00\x00\x00", i));
            assert_eq!(gens.H_vec[0][i], derive(b"H\x00\x00\x00\x00", i));
            assert_eq!(gens.G_vec[2][i], derive(b"G\x02\x00\x00\x00", i));
            assert_eq!(gens.H_vec[2][i], derive(b"H\x02\x00\x00\x00", i));
            // 258 = 0x0102
            assert_eq!(gens.G_vec[258][i], derive(b"G\x02\x01\x00\x00", i));
            assert_eq!(gens.H_vec[258][i], derive(b"H\x02\x01\x00\x00", i));
        }

        // The chain without a label, and skipping ahead in a chain.
        let unlabeled: Vec<DecafPoint> = GeneratorsChain::default().take(3).collect();
        assert_eq!(unlabeled[2], derive(b"", 2));
        let skipped: Vec<DecafPoint> = GeneratorsChain::new(b"label")
            .fast_forward(3)
            .take(2)
            .collect();
        assert_eq!(skipped, [derive(b"label", 3), derive(b"label", 4)]);
    }

    #[test]
    fn pedersen_gens_follow_the_documented_derivation() {
        let pc_gens = PedersenGens::default();
        assert_eq!(pc_gens.B.compress(), DECAF_BASEPOINT_COMPRESSED);

        let mut shake = Shake256::default();
        shake.update(&DECAF_BASEPOINT_COMPRESSED.to_bytes());
        let mut uniform_bytes = [0u8; 112];
        shake.finalize_xof().read(&mut uniform_bytes);
        assert_eq!(
            pc_gens.B_blinding,
            DecafPoint::from_uniform_bytes(&uniform_bytes)
        );
    }

    #[test]
    fn pedersen_commit_is_value_times_b_plus_blinding_times_b_blinding() {
        let pc_gens = PedersenGens::default();
        let value = Scalar::from(1037578891u64);
        let blinding = Scalar::hash_from_bytes::<Shake256>(b"blinding factor");

        assert_eq!(
            pc_gens.commit(value, blinding),
            pc_gens.B * value + pc_gens.B_blinding * blinding
        );
        assert_eq!(pc_gens.commit(Scalar::ONE, Scalar::ZERO), pc_gens.B);
        assert_eq!(
            pc_gens.commit(Scalar::ZERO, Scalar::ONE),
            pc_gens.B_blinding
        );
    }

    /// The encodings of the generators that every proof depends on.
    fn golden_generators() -> Vec<(&'static str, CompressedDecaf)> {
        let pc_gens = PedersenGens::default();
        let gens = BulletproofGens::new(64, 2);
        alloc::vec![
            ("B", pc_gens.B.compress()),
            ("B_blinding", pc_gens.B_blinding.compress()),
            ("G[0][0]", gens.G_vec[0][0].compress()),
            ("H[0][0]", gens.H_vec[0][0].compress()),
            ("G[0][63]", gens.G_vec[0][63].compress()),
            ("H[0][63]", gens.H_vec[0][63].compress()),
            ("G[1][0]", gens.G_vec[1][0].compress()),
            ("H[1][0]", gens.H_vec[1][0].compress()),
        ]
    }

    /// Prints the table that `generators_have_not_changed` holds.  Run
    ///
    /// ```text
    /// cargo test -p bulletproofs print_golden_generators -- --ignored --nocapture
    /// ```
    ///
    /// and paste the output over `GOLDEN_GENERATORS`.
    #[test]
    #[ignore]
    fn print_golden_generators() {
        for (name, point) in golden_generators() {
            println!("    (\"{}\", \"{}\"),", name, hex::encode(point.as_bytes()));
        }
    }

    // Generated by `print_golden_generators`; never edited by hand.
    const GOLDEN_GENERATORS: &[(&str, &str)] = &[
    ("B", "6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333"),
    ("B_blinding", "8262be49a4016eea385266f601b927cbc2045c9359f77a35353e6c8cb4ce9c35e1a42c3fce273e55bf53a8da7b4f840d471db92f3539b4c6"),
    ("G[0][0]", "984ec3fc03f868e4415e00d88fc4b993aa1f0eadf5e38b75756e7aa8de09af7a903715350e58ca5faf21532576c27b72935c2f5d56716077"),
    ("H[0][0]", "3cae16ad4006a60951df2a005394bd003058c95dfd60643eaf4a7df449337175163a65312025c2c94a300cff2f1e562dfc3cf55656833016"),
    ("G[0][63]", "f04e7ea1e033f7f5b6b44c381cab6dcf257482a26f515c86aeeedd61a7f123a8398b17a73d40307307c6273714a553afbecedce576c51c4d"),
    ("H[0][63]", "eaac0e34984681ca85d38a6adbb6905abb082f855c424c10dcbf2398f0cdb1259796a82cb5a5c1e845c1b20c0ab3f924d0062a1ea5f082f9"),
    ("G[1][0]", "1833da7ac9715b7fb1caae73587f2d0d0437b57f01c5d40d723e9ff8090a0d80647faf7e69b260573f44415e6831f80b2cc0b7d041558ad5"),
    ("H[1][0]", "42679c5fc8e7d87d95f476a4a88a1ec4a759f7a60a7f1684e5238b6c3ddaf68d415f8befd31381bb7bc283a69424157b4de7dbcec8c7772d"),
    ];

    /// A change to any of these changes every proof, so it must not
    /// happen by accident.
    #[test]
    fn generators_have_not_changed() {
        let actual: Vec<(String, String)> = golden_generators()
            .into_iter()
            .map(|(name, point)| (String::from(name), hex::encode(point.as_bytes())))
            .collect();
        let expected: Vec<(String, String)> = GOLDEN_GENERATORS
            .iter()
            .map(|(name, encoding)| (String::from(*name), String::from(*encoding)))
            .collect();
        assert_eq!(actual, expected);
    }
}
