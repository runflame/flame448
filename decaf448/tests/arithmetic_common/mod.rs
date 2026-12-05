//! A big-integer reference for the `arithmetic_*` tests.
//!
//! The tests in `arithmetic_*.rs` compare the limb arithmetic of the crate
//! with plain integer arithmetic.  This module is that arithmetic: unsigned
//! integers of a fixed, generous size, with the schoolbook operations and a
//! reduction modulo an arbitrary modulus.  It shares nothing with the crate:
//! it works on 64-bit words where the crate works on 56-bit limbs, it knows
//! the moduli only as numbers, and it has no special case for either.
//!
//! Everything here favours being obviously right over being fast.

// Each integration test is its own crate and uses its own part of this module.
#![allow(dead_code)]

use core::cmp::Ordering;

/// The number of 64-bit words of a [`Nat`]: room for 1088 bits, which holds
/// the product of two 512-bit integers with words to spare.
pub const WORDS: usize = 17;

/// An unsigned integer below 2^1088, as little-endian 64-bit words.
///
/// Operations whose result does not fit panic instead of wrapping.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Nat(pub [u64; WORDS]);

impl Nat {
    /// The integer 0.
    pub const ZERO: Nat = Nat([0; WORDS]);

    /// The integer `x`.
    pub fn from_u64(x: u64) -> Nat {
        let mut words = [0u64; WORDS];
        words[0] = x;
        Nat(words)
    }

    /// The integer 2^k.
    pub fn pow2(k: usize) -> Nat {
        let mut words = [0u64; WORDS];
        words[k / 64] = 1 << (k % 64);
        Nat(words)
    }

    /// The integer with these little-endian bytes.
    pub fn from_le_bytes(bytes: &[u8]) -> Nat {
        assert!(bytes.len() <= 8 * WORDS);
        let mut words = [0u64; WORDS];
        for (i, byte) in bytes.iter().enumerate() {
            words[i / 8] |= u64::from(*byte) << (8 * (i % 8));
        }
        Nat(words)
    }

    /// The `N` little-endian bytes of the integer, which must be below 2^(8N).
    pub fn to_le_bytes<const N: usize>(self) -> [u8; N] {
        assert!(self.bit_len() <= 8 * N, "the integer does not fit");
        let mut bytes = [0u8; N];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (self.0[i / 8] >> (8 * (i % 8))) as u8;
        }
        bytes
    }

    /// The integer with this decimal numeral.
    pub fn from_decimal(numeral: &str) -> Nat {
        let mut value = Nat::ZERO;
        for digit in numeral.bytes() {
            assert!(digit.is_ascii_digit());
            value = value
                .mul_u64(10)
                .add(&Nat::from_u64(u64::from(digit - b'0')));
        }
        value
    }

    /// The integer limbs[0] + limbs[1]·2^56 + … + limbs[7]·2^392, for limbs
    /// of any size: the value of a field element or of an unpacked scalar
    /// with these limbs.
    pub fn from_limbs56(limbs: &[u64; 8]) -> Nat {
        let mut value = Nat::ZERO;
        for (i, limb) in limbs.iter().enumerate() {
            value = value.add(&Nat::from_u64(*limb).shl(56 * i));
        }
        value
    }

    /// Whether the integer is zero.
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|word| *word == 0)
    }

    /// Whether the integer is odd.
    pub fn is_odd(&self) -> bool {
        self.0[0] & 1 == 1
    }

    /// Bit `i` of the integer.
    pub fn bit(&self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    /// The number of bits of the integer: 0 for zero, and otherwise one more
    /// than the position of its highest set bit.
    pub fn bit_len(&self) -> usize {
        for i in (0..WORDS).rev() {
            if self.0[i] != 0 {
                return 64 * i + 64 - self.0[i].leading_zeros() as usize;
            }
        }
        0
    }

    /// The sum of two integers.
    pub fn add(&self, other: &Nat) -> Nat {
        let mut words = [0u64; WORDS];
        let mut carry = false;
        for (i, word) in words.iter_mut().enumerate() {
            let (sum, c1) = self.0[i].overflowing_add(other.0[i]);
            let (sum, c2) = sum.overflowing_add(u64::from(carry));
            *word = sum;
            carry = c1 || c2;
        }
        assert!(!carry, "the sum does not fit");
        Nat(words)
    }

    /// The difference of two integers, the first of which is not the smaller.
    pub fn sub(&self, other: &Nat) -> Nat {
        let mut words = [0u64; WORDS];
        let mut borrow = false;
        for (i, word) in words.iter_mut().enumerate() {
            let (difference, b1) = self.0[i].overflowing_sub(other.0[i]);
            let (difference, b2) = difference.overflowing_sub(u64::from(borrow));
            *word = difference;
            borrow = b1 || b2;
        }
        assert!(!borrow, "the difference is negative");
        Nat(words)
    }

    /// The product of two integers.
    pub fn mul(&self, other: &Nat) -> Nat {
        let mut words = [0u64; WORDS];
        for i in 0..WORDS {
            if self.0[i] == 0 {
                continue;
            }
            let mut carry = 0u128;
            for j in 0..WORDS {
                let product = u128::from(self.0[i]) * u128::from(other.0[j]);
                if i + j >= WORDS {
                    assert!(product == 0 && carry == 0, "the product does not fit");
                    continue;
                }
                // At most (2^64 - 1)² + 2·(2^64 - 1) = 2^128 - 1.
                let t = product + u128::from(words[i + j]) + carry;
                words[i + j] = t as u64;
                carry = t >> 64;
            }
            assert!(carry == 0, "the product does not fit");
        }
        Nat(words)
    }

    /// The product of the integer and a word.
    pub fn mul_u64(&self, factor: u64) -> Nat {
        let mut words = [0u64; WORDS];
        let mut carry = 0u128;
        for (word, digit) in words.iter_mut().zip(self.0.iter()) {
            // At most (2^64 - 1)² + 2^64 - 1 < 2^128.
            let t = u128::from(*digit) * u128::from(factor) + carry;
            *word = t as u64;
            carry = t >> 64;
        }
        assert!(carry == 0, "the product does not fit");
        Nat(words)
    }

    /// The integer times 2^k.
    pub fn shl(&self, k: usize) -> Nat {
        assert!(self.bit_len() + k <= 64 * WORDS, "the shift does not fit");
        let (whole, part) = (k / 64, k % 64);
        let mut words = [0u64; WORDS];
        for i in (whole..WORDS).rev() {
            words[i] = self.0[i - whole] << part;
            if part > 0 && i > whole {
                words[i] |= self.0[i - whole - 1] >> (64 - part);
            }
        }
        Nat(words)
    }

    /// The integer divided by 2^k, rounded down.
    pub fn shr(&self, k: usize) -> Nat {
        let (whole, part) = (k / 64, k % 64);
        let mut words = [0u64; WORDS];
        for (i, word) in words
            .iter_mut()
            .enumerate()
            .take(WORDS.saturating_sub(whole))
        {
            *word = self.0[i + whole] >> part;
            if part > 0 && i + whole + 1 < WORDS {
                *word |= self.0[i + whole + 1] << (64 - part);
            }
        }
        Nat(words)
    }
}

impl Ord for Nat {
    fn cmp(&self, other: &Nat) -> Ordering {
        // Lexicographic from the most significant word.
        self.0.iter().rev().cmp(other.0.iter().rev())
    }
}

impl PartialOrd for Nat {
    fn partial_cmp(&self, other: &Nat) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Arithmetic modulo a fixed integer m > 1.
pub struct Modulus {
    /// The modulus itself.
    pub m: Nat,
    /// The number of words that hold a residue, which the reduction leaves
    /// alone.
    low_words: usize,
    /// 2^(64·j) mod m, for every word position j.
    powers: [Nat; WORDS],
}

impl Modulus {
    /// Prepares arithmetic modulo `m`, which must be above 1 and below 2^512.
    pub fn new(m: Nat) -> Modulus {
        assert!(m > Nat::from_u64(1) && m.bit_len() <= 512);

        // 2^k mod m for k = 0, 1, 2, …, by doubling and subtracting.
        let mut powers = [Nat::ZERO; WORDS];
        let mut power = Nat::from_u64(1);
        for k in 0..64 * WORDS {
            if k % 64 == 0 {
                powers[k / 64] = power;
            }
            power = power.add(&power);
            if power >= m {
                power = power.sub(&m);
            }
        }

        Modulus {
            m,
            low_words: m.bit_len().div_ceil(64),
            powers,
        }
    }

    /// The residue of `x` in [0, m).
    ///
    /// The words of `x` above the size of the modulus are replaced by their
    /// residues, x_j·2^(64·j) ≡ x_j·(2^(64·j) mod m), a few times over;
    /// what is left is finished by [`Modulus::reduce_slowly`].  The first
    /// step only shortens the work of the second: the result is right
    /// whatever the modulus is.
    pub fn reduce(&self, x: &Nat) -> Nat {
        let mut x = *x;
        for _ in 0..4 {
            if x.0[self.low_words..].iter().all(|word| *word == 0) {
                break;
            }
            let mut folded = Nat::ZERO;
            folded.0[..self.low_words].copy_from_slice(&x.0[..self.low_words]);
            for j in self.low_words..WORDS {
                if x.0[j] != 0 {
                    folded = folded.add(&self.powers[j].mul_u64(x.0[j]));
                }
            }
            x = folded;
        }
        self.reduce_slowly(&x)
    }

    /// The residue of `x` in [0, m), by binary long division: m·2^s is
    /// subtracted wherever it fits, from the largest shift down.
    pub fn reduce_slowly(&self, x: &Nat) -> Nat {
        let mut x = *x;
        let (x_bits, m_bits) = (x.bit_len(), self.m.bit_len());
        if x_bits >= m_bits {
            for s in (0..=x_bits - m_bits).rev() {
                let shifted = self.m.shl(s);
                if x >= shifted {
                    x = x.sub(&shifted);
                }
            }
        }
        assert!(x < self.m);
        x
    }

    /// (a + b) mod m, for any a and b.
    pub fn add(&self, a: &Nat, b: &Nat) -> Nat {
        self.reduce(&self.reduce(a).add(&self.reduce(b)))
    }

    /// (a − b) mod m, for any a and b.
    pub fn sub(&self, a: &Nat, b: &Nat) -> Nat {
        self.reduce(&self.reduce(a).add(&self.m).sub(&self.reduce(b)))
    }

    /// −a mod m, for any a.
    pub fn neg(&self, a: &Nat) -> Nat {
        self.sub(&Nat::ZERO, a)
    }

    /// (a · b) mod m, for any a and b below 2^512.
    pub fn mul(&self, a: &Nat, b: &Nat) -> Nat {
        self.reduce(&a.mul(b))
    }

    /// a^e mod m, by squaring and multiplying over the bits of e.
    pub fn pow(&self, a: &Nat, e: &Nat) -> Nat {
        let a = self.reduce(a);
        let mut power = self.reduce(&Nat::from_u64(1));
        for i in (0..e.bit_len()).rev() {
            power = self.mul(&power, &power);
            if e.bit(i) {
                power = self.mul(&power, &a);
            }
        }
        power
    }
}

/// The field prime p = 2^448 − 2^224 − 1, from its definition.
pub fn field_prime() -> Nat {
    Nat::pow2(448).sub(&Nat::pow2(224)).sub(&Nat::from_u64(1))
}

/// The amount by which the group order falls short of 2^446, as the
/// definition of `l` in RFC 9496, section 5, prints it.
const TWO_446_MINUS_ORDER: &str =
    "13818066809895115352007386748515426880336692474882178609894547503885";

/// The group order ℓ, from its definition in RFC 9496, section 5.
pub fn group_order() -> Nat {
    Nat::pow2(446).sub(&Nat::from_decimal(TWO_446_MINUS_ORDER))
}

/// A small deterministic generator (SplitMix64), so that the tests need no
/// feature of the crate and no other crate to make their inputs.
pub struct Rng(pub u64);

impl Rng {
    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `bound`, which must not be zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }

    /// `N` bytes.
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0u8; N];
        for byte in bytes.iter_mut() {
            *byte = self.next_u64() as u8;
        }
        bytes
    }
}
