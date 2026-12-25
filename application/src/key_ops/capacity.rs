//! The start-up decision of the key-operation concurrency (E1-V 2.4, D148).
//!
//! `c = min(configured, cpu, floor((mem - base) / E))`, evaluated once after the migration and
//! before initialisation. `base` = the current RSS + 2E + 128 MiB. When even one operation does not
//! fit, `c` is 1 and `resource_shortage` is set (the operations are not refused; the decrypt pool
//! stays at 2). The measured constants `E` and `U` come from the M-a record.

use super::cgroup::{MemoryLimit, MemorySource};

const MIB: u64 = 1024 * 1024;

/// Headroom added to the base use (2.4).
pub const HEADROOM_BYTES: u64 = 128 * MIB;

/// E: the memory estimate of one key operation (96 MiB).
/// Source: M-a, E1-V 2.3 steps 7-8, container cpus 8 / mem_limit 6g, Ryzen 9 7900, release build,
/// commit 87cc5df plus the S1 working tree. E_raw = 64.1 MiB (max of dHWM / c over the six A and B
/// runs of c = 1) x 1.25 = 80.1 MiB, rounded up to 16 MiB. Raw data: the S1 report.
pub const KEY_OP_ESTIMATE_BYTES: u64 = 96 * MIB;

/// U: the largest concurrency that passed M-a continuously from 1.
/// Source: M-a, E1-V 2.3 step 5, same run as `KEY_OP_ESTIMATE_BYTES`. c = 1 passed in all six runs;
/// c = 2 failed on the latency criteria in three of six runs (control p95 of the same c was itself
/// unstable), so U = 1 by the continuity rule. c = 4 passed, c = 8 failed.
pub const MAX_CONCURRENCY: usize = 1;

#[derive(Debug, Clone, Copy)]
pub struct CapacityInputs {
    /// The configured upper limit; `None` takes the default `min(U, 4)`.
    pub configured: Option<usize>,
    /// `std::thread::available_parallelism()`.
    pub cpu: usize,
    pub memory: MemoryLimit,
    /// The current VmRSS (0 when unreadable).
    pub rss: u64,
    /// E.
    pub estimate: u64,
    /// U.
    pub max_concurrency: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    /// The decided concurrency (at least 1).
    pub concurrency: usize,
    /// The configured limit after defaulting and clamping to `1..=U`.
    pub configured: usize,
    /// The configured value was outside `1..=U` and was rounded to U (a warning at start-up).
    pub configured_was_clamped: bool,
    pub cpu: usize,
    pub memory_bytes: u64,
    pub memory_source: MemorySource,
    pub base: u64,
    pub estimate: u64,
    /// `floor((mem - base) / E)` before the minimum is taken (0 when it does not fit).
    pub memory_slots: u64,
    pub resource_shortage: bool,
}

pub fn decide(inputs: &CapacityInputs) -> Capacity {
    let u = inputs.max_concurrency.max(1);
    let (configured, clamped) = match inputs.configured {
        None => (u.min(4), false),
        Some(value) if (1..=u).contains(&value) => (value, false),
        Some(_) => (u, true),
    };
    let base = inputs
        .rss
        .saturating_add(inputs.estimate.saturating_mul(2))
        .saturating_add(HEADROOM_BYTES);
    let memory_slots = inputs
        .memory
        .bytes
        .saturating_sub(base)
        .checked_div(inputs.estimate)
        .unwrap_or(0);
    let resource_shortage = memory_slots < 1;
    let concurrency = if resource_shortage {
        1
    } else {
        let by_memory = usize::try_from(memory_slots).unwrap_or(usize::MAX);
        configured.min(inputs.cpu.max(1)).min(by_memory)
    };
    Capacity {
        concurrency,
        configured,
        configured_was_clamped: clamped,
        cpu: inputs.cpu,
        memory_bytes: inputs.memory.bytes,
        memory_source: inputs.memory.source,
        base,
        estimate: inputs.estimate,
        memory_slots,
        resource_shortage,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const E: u64 = 160 * MIB;

    fn inputs(configured: Option<usize>, cpu: usize, mem: u64, rss: u64) -> CapacityInputs {
        CapacityInputs {
            configured,
            cpu,
            memory: MemoryLimit {
                bytes: mem,
                source: MemorySource::Cgroup,
            },
            rss,
            estimate: E,
            max_concurrency: 4,
        }
    }

    #[test]
    fn it_takes_the_smallest_of_configuration_cpu_and_memory() {
        // base = 100 + 320 + 128 = 548 MiB; (2048 - 548) / 160 = 9 slots.
        let by_config = decide(&inputs(Some(2), 8, 2048 * MIB, 100 * MIB));
        assert_eq!((by_config.concurrency, by_config.memory_slots), (2, 9));
        let by_cpu = decide(&inputs(Some(4), 3, 2048 * MIB, 100 * MIB));
        assert_eq!(by_cpu.concurrency, 3);
        // (1000 - 548) / 160 = 2 slots.
        let by_memory = decide(&inputs(Some(4), 8, 1000 * MIB, 100 * MIB));
        assert_eq!((by_memory.concurrency, by_memory.memory_slots), (2, 2));
        assert!(!by_memory.resource_shortage);
    }

    #[test]
    fn the_default_is_min_u_4_and_out_of_range_rounds_to_u() {
        let mut base = inputs(None, 8, 8192 * MIB, 100 * MIB);
        base.max_concurrency = 8;
        assert_eq!(decide(&base).configured, 4);
        base.max_concurrency = 2;
        assert_eq!(decide(&base).configured, 2);
        for bad in [0usize, 9, 100] {
            base.configured = Some(bad);
            let decision = decide(&base);
            assert_eq!(decision.configured, 2);
            assert!(decision.configured_was_clamped, "{bad}");
        }
    }

    #[test]
    fn a_shortage_runs_with_one_and_says_so() {
        // (600 - 548) / 160 = 0 slots.
        let shortage = decide(&inputs(Some(4), 8, 600 * MIB, 100 * MIB));
        assert_eq!(shortage.concurrency, 1);
        assert!(shortage.resource_shortage);
        // Memory below the base use does not underflow.
        let tiny = decide(&inputs(Some(4), 8, 10 * MIB, 100 * MIB));
        assert_eq!((tiny.concurrency, tiny.memory_slots), (1, 0));
        assert!(tiny.resource_shortage);
    }

    #[test]
    fn the_measured_constants_follow_the_m_a_rules() {
        const {
            assert!(KEY_OP_ESTIMATE_BYTES >= 64 * MIB, "E is never below 64 MiB");
            assert!(
                KEY_OP_ESTIMATE_BYTES.is_multiple_of(16 * MIB),
                "E is in 16 MiB units"
            );
            assert!(MAX_CONCURRENCY >= 1 && MAX_CONCURRENCY <= 8);
        }
    }

    #[test]
    fn the_source_of_the_memory_figure_is_kept() {
        let mut unreadable = inputs(Some(4), 8, 4096 * MIB, 100 * MIB);
        unreadable.memory.source = MemorySource::Unreadable;
        assert_eq!(decide(&unreadable).memory_source, MemorySource::Unreadable);
    }
}
