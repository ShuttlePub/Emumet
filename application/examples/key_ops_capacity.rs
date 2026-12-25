//! E1-V "F" measurement binary: prints what the capacity decision reads and decides in the current
//! cgroup. `KEY_OPS_CGROUP_ROOT` / `KEY_OPS_PROC_ROOT` redirect the readers (a path that does not
//! exist exercises the unreadable case); `KEY_OPS_CONFIGURED` is the configured upper limit.
//!
//! The decision is printed twice: with the product constants (`F product`) and with a hypothetical
//! U of 8 (`F what-if-U8`), because with the measured U of 1 the product decision is 1 everywhere
//! and would not exercise the cpu and memory terms of the formula.

use application::key_ops::capacity::{
    decide, CapacityInputs, KEY_OP_ESTIMATE_BYTES, MAX_CONCURRENCY,
};
use application::key_ops::cgroup::{
    read_cgroup_v2_file, read_memory_limit, read_vm_rss, HostPaths,
};

fn main() {
    let mut paths = HostPaths::default();
    if let Ok(root) = std::env::var("KEY_OPS_CGROUP_ROOT") {
        paths.cgroup_root = root.into();
    }
    if let Ok(root) = std::env::var("KEY_OPS_PROC_ROOT") {
        paths.proc_root = root.into();
    }
    let configured = std::env::var("KEY_OPS_CONFIGURED")
        .ok()
        .and_then(|value| value.parse::<usize>().ok());
    let cpu = std::thread::available_parallelism().map_or(1, usize::from);
    let memory = read_memory_limit(&paths);
    let rss = read_vm_rss(&paths.proc_root).unwrap_or(0);
    println!(
        "F cgroup_memory_max={:?} cgroup_cpu_max={:?}",
        read_cgroup_v2_file(&paths, "memory.max"),
        read_cgroup_v2_file(&paths, "cpu.max"),
    );
    for (label, max_concurrency) in [("product", MAX_CONCURRENCY), ("what-if-U8", 8)] {
        let decision = decide(&CapacityInputs {
            configured,
            cpu,
            memory,
            rss,
            estimate: KEY_OP_ESTIMATE_BYTES,
            max_concurrency,
        });
        println!(
            "F {label} configured={} cpu={cpu} mem={} mem_source={} rss={rss} E={} U={max_concurrency} base={} memory_slots={} c={} resource_shortage={}",
            decision.configured,
            decision.memory_bytes,
            decision.memory_source.as_str(),
            decision.estimate,
            decision.base,
            decision.memory_slots,
            decision.concurrency,
            decision.resource_shortage,
        );
    }
}
