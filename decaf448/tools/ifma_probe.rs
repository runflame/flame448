//! Four-lane field-multiplication experiment for ifma_model.py.
//! The four-lane IFMA layout is based on work by isis agora lovecruft and
//! Henry de Valence in curve25519-dalek. The reduction uses Mike Hamburg's
//! Goldilocks identity for the Decaf448 field.
//! Build on x86_64 with `rustc -O tools/ifma_probe.rs -o /tmp/ifma_probe`.

#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::arch::x86_64::*;
    use std::io::{self, BufRead, Write};

    type Word = __m256i;

    #[inline]
    #[target_feature(enable = "avx2,avx512ifma,avx512vl")]
    fn half_product(a: &[Word], b: &[Word]) -> [Word; 10] {
        let mut lo = [_mm256_setzero_si256(); 10];
        let mut hi = lo;
        for i in 0..5 {
            for j in 0..5 {
                lo[i + j] = _mm256_madd52lo_epu64(lo[i + j], a[i], b[j]);
                hi[i + j] = _mm256_madd52hi_epu64(hi[i + j], a[i], b[j]);
            }
        }
        let mask = _mm256_set1_epi64x((1 << 45) - 1);
        let mut columns = [_mm256_setzero_si256(); 10];
        for i in 0..10 {
            columns[i] = _mm256_and_si256(lo[i], mask);
            if i > 0 {
                columns[i] = _mm256_add_epi64(
                    columns[i],
                    _mm256_add_epi64(
                        _mm256_srli_epi64::<45>(lo[i - 1]),
                        _mm256_slli_epi64::<7>(hi[i - 1]),
                    ),
                );
            }
        }
        columns
    }

    #[inline(never)]
    #[target_feature(enable = "avx2,avx512ifma,avx512vl")]
    fn multiply(a: [Word; 10], b: [Word; 10]) -> [Word; 10] {
        let mut sa = [_mm256_setzero_si256(); 5];
        let mut sb = sa;
        for i in 0..5 {
            sa[i] = _mm256_add_epi64(a[i], a[i + 5]);
            sb[i] = _mm256_add_epi64(b[i], b[i + 5]);
        }
        let low = half_product(&a[..5], &b[..5]);
        let high = half_product(&a[5..], &b[5..]);
        let mid = half_product(&sa, &sb);

        let mut z = [_mm256_setzero_si256(); 10];
        for (i, limb) in z.iter_mut().enumerate() {
            let width = if i % 5 == 4 { 44 } else { 45 };
            let p_limb = (1i64 << width) - 1 - i64::from(i == 5);
            *limb = _mm256_set1_epi64x(p_limb << 12);
        }
        for i in 0..5 {
            let j = i + 5;
            z[i] = _mm256_add_epi64(z[i], _mm256_add_epi64(low[i], high[i]));
            z[i] = _mm256_add_epi64(z[i], _mm256_slli_epi64::<1>(mid[j]));
            z[i] = _mm256_sub_epi64(z[i], _mm256_slli_epi64::<1>(low[j]));
            z[j] = _mm256_add_epi64(z[j], mid[i]);
            z[j] = _mm256_add_epi64(
                z[j],
                _mm256_slli_epi64::<1>(_mm256_add_epi64(high[j], mid[j])),
            );
            z[j] = _mm256_sub_epi64(z[j], low[i]);
        }
        let mut carry = _mm256_setzero_si256();
        for (i, limb) in z.iter_mut().enumerate() {
            let column = _mm256_add_epi64(*limb, carry);
            if i % 5 == 4 {
                carry = _mm256_srli_epi64::<44>(column);
                *limb = _mm256_and_si256(column, _mm256_set1_epi64x((1 << 44) - 1));
            } else {
                carry = _mm256_srli_epi64::<45>(column);
                *limb = _mm256_and_si256(column, _mm256_set1_epi64x((1 << 45) - 1));
            }
        }
        z[0] = _mm256_add_epi64(z[0], carry);
        z[5] = _mm256_add_epi64(z[5], carry);
        z
    }

    #[target_feature(enable = "avx2,avx512ifma,avx512vl")]
    fn run() {
        let mut stdout = io::BufWriter::new(io::stdout().lock());
        let mut rows = io::stdin().lock().lines();
        loop {
            let mut batch = [[0i64; 20]; 4];
            let mut count = 0;
            for (row, line) in batch.iter_mut().zip((&mut rows).take(4)) {
                let line = line.expect("read input row");
                let mut words = line.split_whitespace();
                for limb in row {
                    *limb = words
                        .next()
                        .expect("missing limb")
                        .parse()
                        .expect("integer limb");
                    assert!((0..1 << 46).contains(limb), "input exceeds the limb bound");
                }
                assert!(words.next().is_none(), "extra limb");
                count += 1;
            }
            if count == 0 {
                break;
            }
            let mut a = [_mm256_setzero_si256(); 10];
            let mut b = a;
            for (i, word) in a.iter_mut().chain(b.iter_mut()).enumerate() {
                *word = _mm256_set_epi64x(batch[3][i], batch[2][i], batch[1][i], batch[0][i]);
            }
            let mut result = [[0u64; 4]; 10];
            for (lanes, word) in result.iter_mut().zip(multiply(a, b).iter()) {
                // Four u64s provide the 32 writable bytes for an unaligned YMM store.
                unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast(), *word) };
            }
            for lane in 0..count {
                for col in &result {
                    write!(stdout, "{} ", col[lane]).unwrap();
                }
                writeln!(stdout).unwrap();
            }
        }
    }

    pub fn checked_run() {
        if !(is_x86_feature_detected!("avx2")
            && is_x86_feature_detected!("avx512ifma")
            && is_x86_feature_detected!("avx512vl"))
        {
            eprintln!("native probe requires AVX2, AVX-512IFMA and AVX-512VL with OS support");
            std::process::exit(2);
        }
        // All target features used by the kernel have been checked above.
        unsafe { run() };
    }
}

fn main() {
    #[cfg(target_arch = "x86_64")]
    x86::checked_run();
    #[cfg(not(target_arch = "x86_64"))]
    {
        eprintln!("native probe requires x86_64");
        std::process::exit(2);
    }
}
