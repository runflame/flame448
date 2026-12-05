//! The provers multiply their secrets in constant time.
//!
//! Timing is not something a test of behaviour can see: a commitment
//! computed in variable time is the same commitment.  What can be checked
//! is the source.  The commitments to secret scalars are made in three
//! places: by `PedersenGens::commit`, by a party of the range proof
//! protocol, and by the prover of a constraint system.  This file reads
//! the code of the three and looks for the variable-time functions, which
//! all carry `vartime` in their names.  `LinearProof::create` has a test
//! of the same kind next to it.
//!
//! The inner product argument is left out on purpose.  Its prover works
//! on the vectors `l(x)` and `r(x)`, which the protocol without the
//! argument would send to the verifier as they are, and it multiplies
//! them in variable time, as the Ristretto original does.

/// The lines of a source file that are not comments.
fn code(source: &str) -> Vec<&str> {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect()
}

/// How many times `what` occurs in the code.
fn count(code: &[&str], what: &str) -> usize {
    code.iter().map(|line| line.matches(what).count()).sum()
}

#[test]
fn pedersen_commitments_are_made_in_constant_time() {
    let code = code(include_str!("../src/generators.rs"));
    assert_eq!(count(&code, "vartime"), 0);
    assert_eq!(
        count(
            &code,
            "DecafPoint::multiscalar_mul(&[value, blinding], &[self.B, self.B_blinding])"
        ),
        1
    );
}

#[test]
fn a_party_of_the_range_proof_commits_in_constant_time() {
    let code = code(include_str!("../src/range_proof/party.rs"));

    // The commitment S to the blinding vectors.  The commitment A to the
    // bits is a sum of generators chosen by constant-time selection.
    assert_eq!(count(&code, "DecafPoint::multiscalar_mul("), 1);
    assert_eq!(count(&code, "conditional_assign"), 1);

    // The only variable-time code raises the dealer's challenges to
    // powers that depend on the position of the party.
    let vartime: Vec<&str> = code
        .iter()
        .filter(|line| line.contains("vartime"))
        .map(|line| line.trim())
        .collect();
    assert_eq!(
        vartime,
        [
            "let offset_y = util::scalar_exp_vartime(&vc.y, (self.j * n) as u64);",
            "let offset_z = util::scalar_exp_vartime(&vc.z, self.j as u64);",
        ]
    );
}

#[cfg(feature = "yoloproofs")]
#[test]
fn the_prover_of_a_constraint_system_commits_in_constant_time() {
    let code = code(include_str!("../src/r1cs/prover.rs"));
    assert_eq!(count(&code, "vartime"), 0);
    // A_I, A_O and S, once for each of the two phases.
    assert_eq!(count(&code, "DecafPoint::multiscalar_mul("), 6);
}
