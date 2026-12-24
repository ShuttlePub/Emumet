//! The key engine of the application layer: resource control (E1-V: the concurrency slots in
//! `pool`, the start-up capacity decision in `capacity`, the cgroup / procfs readers in `cgroup`),
//! the per-process runtime (`runtime`), master key versions and their observation (`observer`),
//! the write gate (`write`) and the choice and unlocking of signing keys (`signing`).

pub mod capacity;
pub mod cgroup;
pub mod decision;
pub mod observer;
pub mod pool;
pub mod recovery;
pub mod reencrypt;
pub mod rotation;
pub mod runtime;
pub mod signing;
pub mod write;

#[cfg(test)]
mod tests;
