//! Acceptance tests of the key engine of S2 (E1-P TI, Wa, DG, SEL, #38 to #46; E1-V PL-d support).
//!
//! Every test builds several "processes" on one isolated database: each has its own
//! [`KeyRuntime`] (start id, password ring, caches, pools), so what one process can see of the
//! master key password files differs from the next without touching any real file. The ring uses
//! cheap fingerprint parameters; the key material is a pre-generated RSA pair so a test does not
//! pay for key generation.

mod actor;
mod bulk;
mod decision;
mod degraded;
mod pools;
mod rebuild;
mod recovery;
mod reencrypt;
mod rotation;
mod selection;
mod startup;
mod support;
mod write;
