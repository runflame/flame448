// This port is based on work by isis agora lovecruft and Henry de Valence
// in curve25519-dalek (src/backend/vector/mod.rs).
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE-curve25519-dalek for the upstream license.

#![doc = include_str!("../../../docs/parallel-formulas.md")]

pub mod packed_simd;

pub mod avx2;

pub mod scalar_mul;

#[cfg(test)]
mod test {
    #[test]
    fn the_run_time_query_agrees_with_the_standard_library() {
        // Two independent ways to ask the processor.  In a build that
        // enables AVX2 for the whole crate both answer yes without asking.
        assert_eq!(
            crate::backend::avx2_is_available(),
            std::is_x86_feature_detected!("avx2")
        );
    }
}
