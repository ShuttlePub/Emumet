//! Readers for the memory limit of the process's cgroup and for procfs values (E1-V 2.4).
//!
//! The roots are parameters so that a test (and the F measurement) can point them at fixtures or
//! at a path that does not exist.

use std::fs;
use std::path::{Path, PathBuf};

/// Where the memory figure used by the capacity decision came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemorySource {
    /// `memory.max` (cgroup v2) or `memory.limit_in_bytes` (v1) holds a real limit.
    Cgroup,
    /// The cgroup has no limit; `MemAvailable` is used.
    Unlimited,
    /// No cgroup memory file could be read; `MemAvailable` is used.
    Unreadable,
}

impl MemorySource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cgroup => "cgroup",
            Self::Unlimited => "unlimited",
            Self::Unreadable => "unreadable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryLimit {
    /// The figure to compute with. For `Unlimited` and `Unreadable` it is `MemAvailable`, or 0
    /// (the conservative choice) when that cannot be read either.
    pub bytes: u64,
    pub source: MemorySource,
}

#[derive(Debug, Clone)]
pub struct HostPaths {
    pub cgroup_root: PathBuf,
    pub proc_root: PathBuf,
}

impl Default for HostPaths {
    fn default() -> Self {
        Self {
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            proc_root: PathBuf::from("/proc"),
        }
    }
}

/// Values at or above this are "no limit" in cgroup v1 (the kernel reports a page-rounded
/// `i64::MAX`).
const V1_UNLIMITED_FLOOR: u64 = 1 << 62;

type Candidate = (PathBuf, fn(&str) -> Option<Limit>);

enum Limit {
    Bytes(u64),
    None,
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

fn parse_v2(value: &str) -> Option<Limit> {
    if value == "max" {
        return Some(Limit::None);
    }
    value.parse::<u64>().ok().map(Limit::Bytes)
}

fn parse_v1(value: &str) -> Option<Limit> {
    let bytes = value.parse::<u64>().ok()?;
    Some(if bytes >= V1_UNLIMITED_FLOOR {
        Limit::None
    } else {
        Limit::Bytes(bytes)
    })
}

/// The cgroup path of this process: the `0::` line (v2) or the `memory` controller line (v1).
fn own_cgroup(proc_root: &Path) -> (Option<String>, Option<String>) {
    let mut v2 = None;
    let mut v1 = None;
    if let Some(text) = read_trimmed(&proc_root.join("self/cgroup")) {
        for line in text.lines() {
            let mut parts = line.splitn(3, ':');
            let (Some(id), Some(controllers), Some(path)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if id == "0" && controllers.is_empty() {
                v2 = Some(path.to_owned());
            } else if controllers.split(',').any(|c| c == "memory") {
                v1 = Some(path.to_owned());
            }
        }
    }
    (v2, v1)
}

fn join(root: &Path, relative: &str) -> PathBuf {
    root.join(relative.trim_start_matches('/'))
}

/// The raw text of the cgroup v2 file `name` of this process's cgroup (falling back to the root),
/// for reporting. `None` when nothing can be read.
pub fn read_cgroup_v2_file(paths: &HostPaths, name: &str) -> Option<String> {
    let (v2, _) = own_cgroup(&paths.proc_root);
    v2.iter()
        .map(|p| join(&paths.cgroup_root, p).join(name))
        .chain(std::iter::once(paths.cgroup_root.join(name)))
        .find_map(|path| read_trimmed(&path))
}

pub fn read_memory_limit(paths: &HostPaths) -> MemoryLimit {
    let (v2_path, v1_path) = own_cgroup(&paths.proc_root);
    let mut candidates: Vec<Candidate> = Vec::new();
    if let Some(p) = &v2_path {
        candidates.push((join(&paths.cgroup_root, p).join("memory.max"), parse_v2));
    }
    candidates.push((paths.cgroup_root.join("memory.max"), parse_v2));
    let v1_dir = paths.cgroup_root.join("memory");
    if let Some(p) = &v1_path {
        candidates.push((join(&v1_dir, p).join("memory.limit_in_bytes"), parse_v1));
    }
    candidates.push((v1_dir.join("memory.limit_in_bytes"), parse_v1));

    let mem_available = read_mem_available(&paths.proc_root);
    for (path, parse) in candidates {
        let Some(limit) = read_trimmed(&path).and_then(|text| parse(&text)) else {
            continue;
        };
        return match limit {
            Limit::Bytes(bytes) => MemoryLimit {
                bytes,
                source: MemorySource::Cgroup,
            },
            Limit::None => MemoryLimit {
                bytes: mem_available.unwrap_or(0),
                source: MemorySource::Unlimited,
            },
        };
    }
    MemoryLimit {
        bytes: mem_available.unwrap_or(0),
        source: MemorySource::Unreadable,
    }
}

fn kib_field(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(key))
        .and_then(|rest| rest.trim().strip_suffix("kB"))
        .and_then(|number| number.trim().parse::<u64>().ok())
        .map(|kib| kib * 1024)
}

pub fn read_mem_available(proc_root: &Path) -> Option<u64> {
    kib_field(
        &fs::read_to_string(proc_root.join("meminfo")).ok()?,
        "MemAvailable:",
    )
}

/// Resident set size of this process.
pub fn read_vm_rss(proc_root: &Path) -> Option<u64> {
    kib_field(
        &fs::read_to_string(proc_root.join("self/status")).ok()?,
        "VmRSS:",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, HostPaths) {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in files {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        let paths = HostPaths {
            cgroup_root: dir.path().join("cg"),
            proc_root: dir.path().join("proc"),
        };
        (dir, paths)
    }

    const MEMINFO: &str = "MemTotal: 32000000 kB\nMemAvailable:   2048 kB\n";

    #[test]
    fn v2_limit_is_read_from_the_own_cgroup_then_the_root() {
        let (_d, paths) = fixture(&[
            ("proc/self/cgroup", "0::/app/x\n"),
            ("proc/meminfo", MEMINFO),
            ("cg/app/x/memory.max", "536870912\n"),
        ]);
        let limit = read_memory_limit(&paths);
        assert_eq!(limit.bytes, 512 << 20);
        assert_eq!(limit.source, MemorySource::Cgroup);

        let (_d, paths) = fixture(&[
            ("proc/self/cgroup", "0::/\n"),
            ("proc/meminfo", MEMINFO),
            ("cg/memory.max", "268435456\n"),
        ]);
        assert_eq!(read_memory_limit(&paths).bytes, 256 << 20);
    }

    #[test]
    fn no_limit_means_mem_available_and_is_not_unreadable() {
        let (_d, paths) = fixture(&[
            ("proc/self/cgroup", "0::/\n"),
            ("proc/meminfo", MEMINFO),
            ("cg/memory.max", "max\n"),
        ]);
        let limit = read_memory_limit(&paths);
        assert_eq!(limit.source, MemorySource::Unlimited);
        assert_eq!(limit.bytes, 2048 * 1024);

        let (_d, paths) = fixture(&[
            ("proc/self/cgroup", "4:memory:/\n"),
            ("proc/meminfo", MEMINFO),
            ("cg/memory/memory.limit_in_bytes", "9223372036854771712\n"),
        ]);
        assert_eq!(read_memory_limit(&paths).source, MemorySource::Unlimited);
    }

    #[test]
    fn v1_limit_is_read() {
        let (_d, paths) = fixture(&[
            ("proc/self/cgroup", "4:memory:/docker/abc\n3:cpu:/\n"),
            ("proc/meminfo", MEMINFO),
            ("cg/memory/docker/abc/memory.limit_in_bytes", "1073741824\n"),
        ]);
        let limit = read_memory_limit(&paths);
        assert_eq!((limit.bytes, limit.source), (1 << 30, MemorySource::Cgroup));
    }

    #[test]
    fn a_missing_cgroup_is_unreadable_and_falls_back_to_mem_available() {
        let (_d, paths) = fixture(&[("proc/meminfo", MEMINFO)]);
        let limit = read_memory_limit(&paths);
        assert_eq!(limit.source, MemorySource::Unreadable);
        assert_eq!(limit.bytes, 2048 * 1024);

        let paths = HostPaths {
            cgroup_root: PathBuf::from("/nonexistent/e1v-cgroup"),
            proc_root: PathBuf::from("/nonexistent/e1v-proc"),
        };
        let limit = read_memory_limit(&paths);
        assert_eq!((limit.bytes, limit.source), (0, MemorySource::Unreadable));
    }

    #[test]
    fn rss_and_mem_available_parse_kib_fields() {
        let (_d, paths) = fixture(&[
            ("proc/self/status", "Name:\tx\nVmRSS:\t   1234 kB\n"),
            ("proc/meminfo", MEMINFO),
        ]);
        assert_eq!(read_vm_rss(&paths.proc_root), Some(1234 * 1024));
        assert_eq!(read_mem_available(&paths.proc_root), Some(2048 * 1024));
        assert_eq!(read_vm_rss(Path::new("/nonexistent/e1v")), None);
    }
}
