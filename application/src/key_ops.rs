//! Resource control for key operations (E1-V): the concurrency slots (`pool`), the start-up
//! capacity decision (`capacity`) and the cgroup / procfs readers it relies on (`cgroup`).

pub mod capacity;
pub mod cgroup;
pub mod pool;
