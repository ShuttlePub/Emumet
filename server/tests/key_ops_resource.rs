//! M-a (E1-V 2.3): the resource measurement that decides `E` and `U`.
//!
//! All tests are `#[ignore]`d and meant for a release build inside the measurement container
//! (`cpus: 8`, `mem_limit: 6g`):
//!
//! ```text
//! cargo test --release -p server --test key_ops_resource -- --ignored --exact ma_matrix --nocapture
//! ```
//!
//! One measurement = one process (`ma_single`, started by `ma_matrix` from the same test binary):
//! load the prepared keys, 10 s of warm-up under the concurrent load only, reset the peak RSS,
//! a 60 s window, read VmHWM. The concurrent load is 17 warm signing tasks (1,000 signatures/s in
//! total, 1 KiB input) and cold decryptions through the decrypt pool (2 slots, Argon2id 64 MiB,
//! t=3, p=4). The key operations are `c` workers cycling over 50 encrypted keys (A: decrypt +
//! generate + encrypt, B: decrypt + encrypt) through the key pool of capacity `c`.
//!
//! Private keys are handled as DER bytes only; the password is random per preparation.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use application::key_ops::pool::KeyOpsPools;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use driver::crypto::{Argon2Encryptor, AwsRsaKeyGenerator, AwsRsaSigner};
use kernel::interfaces::crypto::{EncryptedPrivateKey, KeyEncryptor, SigningAlgorithm};
use rand::RngCore;
use serde::{Deserialize, Serialize};

const KEY_COUNT: usize = 50;
const WARM_TASKS: usize = 17;
const WARM_RATE_PER_SEC: u64 = 1_000;
const COLD_REQUESTERS: usize = 4;
const MIB: u64 = 1024 * 1024;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn env_secs(name: &str, default: u64) -> Duration {
    Duration::from_secs(env_or(name, &default.to_string()).parse().unwrap())
}

fn keys_path() -> String {
    env_or("KEY_OPS_MA_KEYS", "/work/ma-keys.json")
}

#[derive(Serialize, Deserialize)]
struct KeyFile {
    password: String,
    keys: Vec<EncryptedPrivateKey>,
}

impl KeyFile {
    fn load() -> (Vec<u8>, Vec<EncryptedPrivateKey>) {
        let text = std::fs::read_to_string(keys_path()).expect("prepared key file");
        let file: KeyFile = serde_json::from_str(&text).unwrap();
        (BASE64.decode(file.password).unwrap(), file.keys)
    }
}

/// Creates the 50 encrypted keys in a process of its own, so the measurement processes never run
/// Argon2 for preparation.
#[test]
#[ignore = "M-a preparation"]
fn ma_prepare() {
    let mut password = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut password);
    let encryptor = Arc::new(Argon2Encryptor::default());
    let keys = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..KEY_COUNT)
            .map(|_| {
                let (encryptor, password) = (encryptor.clone(), password.clone());
                scope.spawn(move || {
                    let pair = AwsRsaKeyGenerator::default().generate().unwrap();
                    encryptor
                        .encrypt(pair.pkcs8_der(), &password, SigningAlgorithm::Rsa2048)
                        .unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    let file = KeyFile {
        password: BASE64.encode(&password),
        keys,
    };
    std::fs::write(keys_path(), serde_json::to_vec(&file).unwrap()).unwrap();
    println!("MA_PREPARED keys={KEY_COUNT} path={}", keys_path());
}

fn p95_ms(samples: &mut [Duration]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort();
    let index = ((samples.len() as f64) * 0.95).ceil() as usize - 1;
    samples[index.min(samples.len() - 1)].as_secs_f64() * 1000.0
}

fn p50_ms(samples: &[Duration]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort();
    sorted[sorted.len() / 2].as_secs_f64() * 1000.0
}

fn proc_kib(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with(field))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn read_cgroup(name: &str) -> Option<String> {
    application::key_ops::cgroup::read_cgroup_v2_file(&Default::default(), name)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Outcome {
    kind: String,
    c: usize,
    hwm_kib: u64,
    hwm_method: String,
    sampled_max_rss_kib: u64,
    warm_scheduled: u64,
    warm_completed: u64,
    warm_p50_ms: f64,
    warm_p95_ms: f64,
    cold_completed: u64,
    cold_p95_ms: f64,
    keyop_completed: u64,
    mem_max: Option<String>,
    cpu_max: Option<String>,
    loadavg: String,
}

/// A single measurement process. Parameters come from the environment (see `run_child`).
#[test]
#[ignore = "M-a single measurement; started by ma_matrix"]
fn ma_single() {
    let kind = env_or("KEY_OPS_MA_KIND", "control");
    let c: usize = env_or("KEY_OPS_MA_C", "1").parse().unwrap();
    let warmup = env_secs("KEY_OPS_MA_WARMUP_SECS", 10);
    let window = env_secs("KEY_OPS_MA_WINDOW_SECS", 60);
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let loadavg = std::fs::read_to_string("/proc/loadavg")
        .unwrap_or_default()
        .trim()
        .to_owned();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cpus)
        .enable_all()
        .build()
        .unwrap();
    let outcome = runtime.block_on(measure(&kind, c, warmup, window, loadavg));
    println!("MA_RESULT {}", serde_json::to_string(&outcome).unwrap());
    std::io::stdout().flush().unwrap();
    // Work still in flight when the window closes is abandoned, not awaited.
    std::process::exit(0);
}

async fn measure(
    kind: &str,
    c: usize,
    warmup: Duration,
    window: Duration,
    loadavg: String,
) -> Outcome {
    let (password, keys) = KeyFile::load();
    let password = Arc::new(password);
    let keys = Arc::new(keys);
    let encryptor = Arc::new(Argon2Encryptor::default());

    let warm_signers: Vec<Arc<AwsRsaSigner>> = (0..WARM_TASKS)
        .map(|i| {
            let der = encryptor.decrypt(&keys[i], &password).unwrap();
            Arc::new(AwsRsaSigner::from_pkcs8_der(&der).unwrap())
        })
        .collect();
    let pools = KeyOpsPools::new(c.max(1));

    let begin = tokio::time::Instant::now();
    let window_start = begin + warmup;
    let window_end = window_start + window;
    let period = Duration::from_micros(WARM_TASKS as u64 * 1_000_000 / WARM_RATE_PER_SEC);

    let mut warm_tasks = Vec::new();
    for (i, signer) in warm_signers.into_iter().enumerate() {
        warm_tasks.push(tokio::spawn(async move {
            let input = vec![0x5au8; 1024];
            let offset = Duration::from_millis(i as u64);
            let (mut scheduled_in_window, mut latencies) = (0u64, Vec::new());
            let mut k = 0u32;
            loop {
                let scheduled = begin + offset + period * k;
                k += 1;
                if scheduled >= window_end {
                    break;
                }
                let in_window = scheduled >= window_start;
                if in_window {
                    scheduled_in_window += 1;
                }
                tokio::time::sleep_until(scheduled).await;
                if tokio::time::Instant::now() >= window_end {
                    // Behind schedule past the end: the remaining ticks stay incomplete.
                    if in_window {
                        scheduled_in_window +=
                            count_ticks(begin + offset + period * k, window_end, period);
                    }
                    break;
                }
                let _ = signer.sign(&input).unwrap();
                let done = tokio::time::Instant::now();
                if in_window && done <= window_end {
                    latencies.push(done - scheduled);
                }
            }
            (scheduled_in_window, latencies)
        }));
    }

    let mut cold_tasks = Vec::new();
    for r in 0..COLD_REQUESTERS {
        let (pools, keys, password, encryptor) = (
            pools.clone(),
            keys.clone(),
            password.clone(),
            encryptor.clone(),
        );
        cold_tasks.push(tokio::spawn(async move {
            let mut latencies = Vec::new();
            let mut n = r;
            while tokio::time::Instant::now() < window_end {
                let (keys, password, encryptor) =
                    (keys.clone(), password.clone(), encryptor.clone());
                let index = n % KEY_COUNT;
                n += COLD_REQUESTERS;
                let started = tokio::time::Instant::now();
                pools
                    .run_decrypt(move || {
                        encryptor
                            .decrypt(&keys[index], &password)
                            .map(|_| ())
                            .unwrap()
                    })
                    .await
                    .unwrap();
                let done = tokio::time::Instant::now();
                if started >= window_start && done <= window_end {
                    latencies.push(done - started);
                }
            }
            latencies
        }));
    }

    tokio::time::sleep_until(window_start).await;
    let reset_ok = reset_peak();
    let sampled_max = Arc::new(AtomicU64::new(0));
    let sampler_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = {
        let (max, stop) = (sampled_max.clone(), sampler_stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Some(rss) = proc_kib("VmRSS:") {
                    max.fetch_max(rss, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })
    };

    let keyop_done = Arc::new(AtomicU64::new(0));
    if kind != "control" {
        for worker in 0..c {
            let (pools, keys, password, encryptor, done_counter) = (
                pools.clone(),
                keys.clone(),
                password.clone(),
                encryptor.clone(),
                keyop_done.clone(),
            );
            let generate = kind == "A";
            tokio::spawn(async move {
                let mut n = worker;
                while tokio::time::Instant::now() < window_end {
                    let (keys, password, encryptor) =
                        (keys.clone(), password.clone(), encryptor.clone());
                    let index = n % KEY_COUNT;
                    n += c;
                    let result = pools
                        .run_key(move || {
                            let current = encryptor.decrypt(&keys[index], &password).unwrap();
                            if generate {
                                let fresh = AwsRsaKeyGenerator::default().generate().unwrap();
                                encryptor
                                    .encrypt(
                                        fresh.pkcs8_der(),
                                        &password,
                                        SigningAlgorithm::Rsa2048,
                                    )
                                    .unwrap();
                            } else {
                                encryptor
                                    .encrypt(&current, &password, SigningAlgorithm::Rsa2048)
                                    .unwrap();
                            }
                        })
                        .await;
                    if result.is_ok() && tokio::time::Instant::now() <= window_end {
                        done_counter.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
        }
    }

    tokio::time::sleep_until(window_end).await;
    let hwm = proc_kib("VmHWM:").unwrap_or(0);
    sampler_stop.store(true, Ordering::Relaxed);
    sampler.join().unwrap();
    let sampled = sampled_max.load(Ordering::Relaxed);
    let (hwm_kib, hwm_method) = if reset_ok {
        (hwm, "VmHWM after clear_refs=5")
    } else {
        (
            sampled,
            "max of VmRSS sampled every 10 ms (clear_refs unavailable)",
        )
    };

    let (mut warm_scheduled, mut warm_latencies) = (0u64, Vec::new());
    for task in warm_tasks {
        let (scheduled, latencies) = task.await.unwrap();
        warm_scheduled += scheduled;
        warm_latencies.extend(latencies);
    }
    let mut cold_latencies = Vec::new();
    for task in cold_tasks {
        cold_latencies.extend(task.await.unwrap());
    }
    Outcome {
        kind: kind.to_owned(),
        c,
        hwm_kib,
        hwm_method: hwm_method.to_owned(),
        sampled_max_rss_kib: sampled,
        warm_scheduled,
        warm_completed: warm_latencies.len() as u64,
        warm_p50_ms: p50_ms(&warm_latencies),
        warm_p95_ms: p95_ms(&mut warm_latencies),
        cold_completed: cold_latencies.len() as u64,
        cold_p95_ms: p95_ms(&mut cold_latencies),
        keyop_completed: keyop_done.load(Ordering::SeqCst),
        mem_max: read_cgroup("memory.max"),
        cpu_max: read_cgroup("cpu.max"),
        loadavg,
    }
}

fn count_ticks(from: tokio::time::Instant, to: tokio::time::Instant, period: Duration) -> u64 {
    if from >= to {
        return 0;
    }
    ((to - from).as_nanos().div_ceil(period.as_nanos())) as u64
}

/// Resets VmHWM to the current RSS. `true` only when the reset demonstrably took effect.
fn reset_peak() -> bool {
    if std::fs::write("/proc/self/clear_refs", "5").is_err() {
        return false;
    }
    match (proc_kib("VmHWM:"), proc_kib("VmRSS:")) {
        (Some(hwm), Some(rss)) => hwm <= rss + 8 * 1024,
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------------
// The matrix
// ---------------------------------------------------------------------------------------------

fn run_child(test: &str, envs: &[(&str, String)]) -> String {
    let exe = std::env::current_exe().unwrap();
    let mut command = Command::new(exe);
    command.args([
        "--ignored",
        "--exact",
        test,
        "--nocapture",
        "--test-threads=1",
    ]);
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{test} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn measure_once(kind: &str, c: usize) -> Outcome {
    let stdout = run_child(
        "ma_single",
        &[
            ("KEY_OPS_MA_KIND", kind.to_owned()),
            ("KEY_OPS_MA_C", c.to_string()),
        ],
    );
    let line = stdout
        .lines()
        .find_map(|l| l.find("MA_RESULT ").map(|at| &l[at + "MA_RESULT ".len()..]))
        .expect("MA_RESULT line");
    println!("MA_RAW {line}");
    serde_json::from_str(line).unwrap()
}

#[derive(Clone)]
struct Group {
    control: Outcome,
    a: Outcome,
    b: Outcome,
}

fn run_group(c: usize) -> Group {
    Group {
        control: measure_once("control", c),
        a: measure_once("A", c),
        b: measure_once("B", c),
    }
}

/// Why a group's measurements are not usable (2.3 "有効性"), or `None` when valid.
fn invalid_reason(c: usize, group: &Group) -> Option<String> {
    let expected_mem = std::env::var("KEY_OPS_MA_EXPECT_MEM_BYTES").ok();
    let expected_cpu = std::env::var("KEY_OPS_MA_EXPECT_CPU_MAX").ok();
    for o in [&group.control, &group.a, &group.b] {
        if o.cold_completed < 20 {
            return Some(format!(
                "{} c={c}: cold completed {} < 20",
                o.kind, o.cold_completed
            ));
        }
        if let Some(expected) = &expected_mem {
            if o.mem_max.as_deref() != Some(expected.as_str()) {
                return Some(format!(
                    "{} c={c}: memory.max {:?} != {expected}",
                    o.kind, o.mem_max
                ));
            }
        }
        if let Some(expected) = &expected_cpu {
            if o.cpu_max.as_deref() != Some(expected.as_str()) {
                return Some(format!(
                    "{} c={c}: cpu.max {:?} != {expected}",
                    o.kind, o.cpu_max
                ));
            }
        }
    }
    let control = &group.control;
    if (control.warm_completed as f64) < 0.99 * control.warm_scheduled as f64 {
        return Some(format!(
            "control c={c}: warm completed {} of {} (< 99%)",
            control.warm_completed, control.warm_scheduled
        ));
    }
    for o in [&group.a, &group.b] {
        if o.keyop_completed < c as u64 {
            return Some(format!(
                "{} c={c}: key operations completed {} < c",
                o.kind, o.keyop_completed
            ));
        }
    }
    None
}

fn spread(values: &[f64]) -> f64 {
    let max = values.iter().cloned().fold(f64::MIN, f64::max);
    let min = values.iter().cloned().fold(f64::MAX, f64::min);
    max / min
}

/// The rep (index) whose value is farthest from the median; ties go to the later rep.
fn farthest_from_median(values: &[f64]) -> usize {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = sorted[sorted.len() / 2];
    let mut best = 0;
    for (i, v) in values.iter().enumerate() {
        if (v - median).abs() >= (values[best] - median).abs() {
            best = i;
        }
    }
    best
}

struct Analysis {
    groups: BTreeMap<usize, Vec<Group>>,
    retakes: usize,
    measurable: bool,
}

/// Steps (1)–(3) of 2.3: validity, spread of the three controls, at most 3 retakes in total.
fn collect(cs: &[usize], reps: usize) -> Analysis {
    let mut groups: BTreeMap<usize, Vec<Group>> = BTreeMap::new();
    for rep in 0..reps {
        for &c in cs {
            groups.entry(c).or_default().push(run_group(c));
            println!("MA_GROUP c={c} rep={rep} done");
        }
    }
    let mut retakes = 0usize;
    loop {
        let mut retake: Option<(usize, usize, String)> = None;
        'search: for (&c, reps_of_c) in &groups {
            for (rep, group) in reps_of_c.iter().enumerate() {
                if let Some(reason) = invalid_reason(c, group) {
                    retake = Some((c, rep, format!("invalid: {reason}")));
                    break 'search;
                }
            }
        }
        if retake.is_none() {
            for (&c, reps_of_c) in &groups {
                let warm: Vec<f64> = reps_of_c.iter().map(|g| g.control.warm_p95_ms).collect();
                let cold: Vec<f64> = reps_of_c.iter().map(|g| g.control.cold_p95_ms).collect();
                let (sw, sc) = (spread(&warm), spread(&cold));
                if sw > 1.5 || sc > 1.5 {
                    let values = if sw >= sc { &warm } else { &cold };
                    let rep = farthest_from_median(values);
                    retake = Some((
                        c,
                        rep,
                        format!("control p95 spread warm {sw:.2} cold {sc:.2} > 1.5"),
                    ));
                    break;
                }
            }
        }
        let Some((c, rep, reason)) = retake else {
            return Analysis {
                groups,
                retakes,
                measurable: true,
            };
        };
        if retakes >= 3 {
            println!("MA_UNMEASURABLE retake budget (3) exhausted; last reason: c={c} rep={rep} {reason}");
            return Analysis {
                groups,
                retakes,
                measurable: false,
            };
        }
        retakes += 1;
        println!("MA_RETAKE #{retakes} c={c} rep={rep} {reason}");
        let fresh = run_group(c);
        groups.get_mut(&c).unwrap()[rep] = fresh;
    }
}

struct Verdict {
    passed: bool,
    detail: String,
    delta_mib: Vec<(String, f64)>,
}

fn judge(c: usize, reps_of_c: &[Group]) -> Verdict {
    let limit_mib = (64 * c + 64) as f64;
    let mut passed = true;
    let mut detail = Vec::new();
    let mut delta_mib = Vec::new();
    for (rep, group) in reps_of_c.iter().enumerate() {
        for o in [&group.a, &group.b] {
            let delta = (o.hwm_kib as f64 - group.control.hwm_kib as f64) / 1024.0;
            let warm_ratio = o.warm_p95_ms / group.control.warm_p95_ms;
            let cold_ratio = o.cold_p95_ms / group.control.cold_p95_ms;
            let completed = o.warm_completed as f64 >= 0.99 * o.warm_scheduled as f64;
            let ok = delta <= limit_mib && warm_ratio <= 2.0 && cold_ratio <= 2.0 && completed;
            passed &= ok;
            delta_mib.push((format!("{}{}", o.kind, rep), delta));
            detail.push(format!(
                "rep{rep} {} dHWM={delta:.1}MiB(limit {limit_mib}) warm_p95 x{warm_ratio:.2} cold_p95 x{cold_ratio:.2} warm_done={}/{} keyops={} {}",
                o.kind,
                o.warm_completed,
                o.warm_scheduled,
                o.keyop_completed,
                if ok { "PASS" } else { "FAIL" }
            ));
        }
    }
    Verdict {
        passed,
        detail: detail.join("\n    "),
        delta_mib,
    }
}

fn round_up(value: f64, unit: f64) -> f64 {
    (value / unit).ceil() * unit
}

#[test]
#[ignore = "M-a full matrix (about 45 minutes); run explicitly in the measurement container"]
fn ma_matrix() {
    if !std::path::Path::new(&keys_path()).exists() {
        println!("{}", run_child("ma_prepare", &[]).trim());
    }
    let cs: Vec<usize> = env_or("KEY_OPS_MA_CS", "1,2,4,8")
        .split(',')
        .map(|v| v.trim().parse().unwrap())
        .collect();
    let reps: usize = env_or("KEY_OPS_MA_REPS", "3").parse().unwrap();
    println!(
        "MA_ENV commit={} rustc={} cpus={} loadavg={}",
        env_or("E1V_COMMIT", "unknown"),
        env_or("E1V_RUSTC", "unknown"),
        std::thread::available_parallelism().map_or(1, usize::from),
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );

    let mut e_raw_attempts = 0;
    loop {
        let analysis = collect(&cs, reps);
        if !analysis.measurable {
            println!("MA_DECISION unmeasurable retakes={}", analysis.retakes);
            return;
        }
        println!("MA_TABLE retakes={}", analysis.retakes);
        let mut u = 0usize;
        let mut continuing = true;
        let mut e_set = Vec::new();
        for (&c, reps_of_c) in &analysis.groups {
            let verdict = judge(c, reps_of_c);
            println!(
                "MA_C c={c} {}\n    {}",
                if verdict.passed { "PASS" } else { "FAIL" },
                verdict.detail
            );
            if verdict.passed && continuing {
                u = c;
                e_set.extend(verdict.delta_mib.iter().map(|(_, d)| d / c as f64));
            } else {
                continuing = false;
            }
        }
        if u == 0 {
            println!("MA_DECISION c1-failed U=0 (S2 onwards must stop; report to the parent)");
            return;
        }
        let e_raw_mib = e_set.iter().cloned().fold(f64::MIN, f64::max);
        if e_raw_mib < 64.0 {
            e_raw_attempts += 1;
            println!("MA_E_RAW_BELOW_64 e_raw={e_raw_mib:.1}MiB attempt={e_raw_attempts}");
            if e_raw_attempts >= 2 {
                println!("MA_DECISION measurement-not-established e_raw={e_raw_mib:.1}MiB (below 64 MiB twice)");
                return;
            }
            continue;
        }
        let e_mib = round_up(e_raw_mib * 1.25, 16.0);
        println!(
            "MA_DECISION U={u} E_raw={e_raw_mib:.1}MiB E={e_mib:.0}MiB ({} bytes)",
            (e_mib as u64) * MIB
        );
        return;
    }
}
