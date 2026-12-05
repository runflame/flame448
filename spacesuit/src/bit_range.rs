/// A number of bits in the range `[0, 64]`: the width of a range proof.
///
/// A quantity is a 64-bit integer, so a range wider than 64 bits has no
/// meaning for the range proof gadget.  The type keeps such a width from
/// reaching it.
#[derive(Copy, Clone, Debug)]
pub struct BitRange(usize);

impl BitRange {
    /// Returns `Some(BitRange)` if `n` is at most 64, and `None` otherwise.
    pub fn new(n: usize) -> Option<Self> {
        if n > 64 {
            None
        } else {
            Some(BitRange(n))
        }
    }

    /// Returns the widest range, 64 bits.
    pub fn max() -> Self {
        BitRange(64)
    }
}

impl From<BitRange> for usize {
    fn from(bit_range: BitRange) -> usize {
        bit_range.0
    }
}

impl From<BitRange> for u8 {
    fn from(bit_range: BitRange) -> u8 {
        // At most 64, so the cast loses nothing.
        bit_range.0 as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths_up_to_64_are_accepted() {
        for n in 0..=64usize {
            let range = BitRange::new(n).expect("a width of at most 64 bits");
            assert_eq!(usize::from(range), n);
            assert_eq!(u8::from(range) as usize, n);
        }
    }

    #[test]
    fn widths_above_64_are_rejected() {
        for n in [65, 66, 128, 255, 256, 320, usize::MAX] {
            assert!(BitRange::new(n).is_none());
        }
    }

    #[test]
    fn max_is_64_bits() {
        assert_eq!(usize::from(BitRange::max()), 64);
        assert_eq!(u8::from(BitRange::max()), 64);
    }
}
