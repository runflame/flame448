//! Security review tests, third round: what of a party's secrets can leave
//! it through `Debug`, through the public API only.

#![allow(non_snake_case)]

use core::fmt::Debug;

use decaf448::scalar::Scalar;
use merlin::Transcript;
use musig::{
    Multikey, Multimessage, Signer, SignerAwaitingCommitments, SignerAwaitingPrecommitments,
    VerificationKey,
};

#[test]
fn states_that_hold_a_nonce_cannot_be_printed_or_copied() {
    // The first two states of a party hold its signing key and its secret
    // nonce. They must not be `Debug`, or a log line would give both away,
    // and they must not be `Clone`, or one nonce could answer two
    // challenges. For a type that has either trait, two of the impls below
    // apply, the call is ambiguous, and this test no longer compiles.
    trait AmbiguousIfPrintedOrCopied<A> {
        fn check() {}
    }
    impl<T> AmbiguousIfPrintedOrCopied<()> for T {}
    impl<T: Debug> AmbiguousIfPrintedOrCopied<u8> for T {}
    impl<T: Clone> AmbiguousIfPrintedOrCopied<u16> for T {}

    <SignerAwaitingPrecommitments<'_, Multikey> as AmbiguousIfPrintedOrCopied<_>>::check();
    <SignerAwaitingCommitments<'_, Multikey> as AmbiguousIfPrintedOrCopied<_>>::check();
    <SignerAwaitingPrecommitments<'_, Multimessage<&str>> as AmbiguousIfPrintedOrCopied<_>>::check(
    );
    <SignerAwaitingCommitments<'_, Multimessage<&str>> as AmbiguousIfPrintedOrCopied<_>>::check();
}

/// A nonce commitment is a message for the other parties, and it is the one
/// protocol message with a `Debug` form, so it is what ends up in a log.
/// Printed as the 56 bytes of the point it says nothing new. Printed as the
/// coordinates the party computed, it does: X, Y, Z and T of `r_i·B` are
/// the affine point times a factor that the multiplication by `r_i` left
/// behind, and whether that factor is a square rules out, on average, half
/// of the wrong values of the last digit of the nonce.
///
/// The Ristretto crate derives `Debug` for the commitment and prints the
/// coordinates; this crate prints the encoding.
#[test]
fn nonce_commitment_is_printed_as_an_encoded_point() {
    let x = Scalar::from(7u64);
    let multikey = Multikey::new(vec![VerificationKey::from_secret(&x)]).expect("one key");
    let mut transcript = Transcript::new(b"security review: secrets");
    let (party, precommitment) = Signer::start(&mut transcript, 0, x, multikey);
    let (party, commitment) = party.receive_precommitments(vec![precommitment]);

    let printed = format!("{:?}", commitment);
    for coordinate in ["X:", "Y:", "Z:", "T:"] {
        assert!(
            !printed.contains(coordinate),
            "the commitment is printed with its projective coordinate {} in\n{}",
            coordinate,
            printed
        );
    }

    // With one party, the commitment is the R of the signature, whose
    // encoding is public: that is all the printed form holds.
    let (party, share) = party
        .receive_commitments(vec![commitment])
        .expect("the party's own commitment");
    let signature = party.receive_shares(vec![share]).expect("its own share");
    assert_eq!(printed, format!("NonceCommitment({:?})", signature.R));
}
