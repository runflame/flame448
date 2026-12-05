#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]
// The README links to `decaf448` as `../decaf448`.  In the repository that
// is the directory of the crate; below `target/doc` it is a directory too,
// and the page is the `index.html` in it.  Of two definitions of one link
// label the first counts, so on the rustdoc page this one takes the place
// of the definition in the README.
#![doc = "[decaf448]: ../decaf448/index.html\n\n"]
#![doc = include_str!("../README.md")]

extern crate alloc;

#[macro_use]
extern crate serde_derive;

mod util;

// The submodules are visible in the crate so that the documentation of
// other modules can link to them.
#[doc = include_str!("../docs/notes-intro.md")]
mod notes {
    #[doc = include_str!("../docs/notes-ipp.md")]
    pub(crate) mod inner_product_proof {}
    #[doc = include_str!("../docs/notes-rp.md")]
    pub(crate) mod range_proof {}
    #[doc = include_str!("../docs/notes-r1cs.md")]
    pub(crate) mod r1cs_proof {}
}

mod errors;
mod generators;
mod inner_product_proof;
mod linear_proof;
mod range_proof;
mod transcript;

pub use crate::errors::ProofError;
pub use crate::generators::{BulletproofGens, BulletproofGensShare, PedersenGens};
pub use crate::linear_proof::LinearProof;
pub use crate::range_proof::RangeProof;

#[doc = include_str!("../docs/aggregation-api.md")]
pub mod range_proof_mpc {
    pub use crate::errors::MPCError;
    pub use crate::range_proof::dealer;
    pub use crate::range_proof::messages;
    pub use crate::range_proof::party;
}

#[cfg(feature = "yoloproofs")]
#[cfg(feature = "std")]
pub mod r1cs;
