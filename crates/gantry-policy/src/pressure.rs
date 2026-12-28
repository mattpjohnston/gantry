use std::fs;

use serde::Serialize;

use crate::config::PolitenessConfig;

/// Parsed Linux Pressure Stall Information (`/proc/pressure/{cpu,io,memory}`) metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct PsiMetric {
    pub some_avg10: f64,
    pub some_avg60: f64,
    pub full_avg10: f64,
    pub full_avg60: f64,
}

/// Snapshot of host pressure and memory headroom used to compute advertised runner slots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct HostPressureSample {
    pub cpu: PsiMetric,
    pub io: PsiMetric,
    pub memory: PsiMetric,
    pub available_memory_mib: u64,
}

/// Reason why advertised runner capacity was reduced to zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldReason {
    Paused,
    CpuPressure,
    IoPressure,
    MemoryPressure,
    LowMemoryHeadroom,
}

/// Result of evaluating host pressure against the configured slot budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CapacityDecision {
    pub target_slots: u32,
    pub hold_reason: Option<HoldReason>,
}

/// Parses the contents of a Linux `/proc/pressure/*` file.
///
/// Returns `None` if required `some avg10` metrics are absent or malformed so callers
/// never treat missing telemetry as zero pressure.
pub fn parse_psi_file(contents: &str) -> Option<PsiMetric> {
    let mut metric = PsiMetric::default();
    let mut saw_some_avg10 = false;
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        for field in parts {
            let Some((key, raw_val)) = field.split_once('=') else {
                continue;
            };
            let Ok(val) = raw_val.parse::<f64>() else {
                continue;
            };
            if !val.is_finite() || val < 0.0 {
                return None;
            }
            match (kind, key) {
                ("some", "avg10") => {
                    metric.some_avg10 = val;
                    saw_some_avg10 = true;
                }
                ("some", "avg60") => metric.some_avg60 = val,
                ("full", "avg10") => metric.full_avg10 = val,
                ("full", "avg60") => metric.full_avg60 = val,
                _ => {}
            }
        }
    }
    saw_some_avg10.then_some(metric)
}

/// Parses `MemAvailable` in MiB from Linux `/proc/meminfo` contents.
pub fn parse_meminfo_available_mib(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kib / 1024);
        }
    }
    None
}

/// Reads live Linux PSI and memory availability from `/proc`.
pub fn sample_linux_pressure() -> Option<HostPressureSample> {
    let cpu = fs::read_to_string("/proc/pressure/cpu")
        .ok()
        .and_then(|s| parse_psi_file(&s))?;
    let io = fs::read_to_string("/proc/pressure/io")
        .ok()
        .and_then(|s| parse_psi_file(&s))?;
    let memory = fs::read_to_string("/proc/pressure/memory")
        .ok()
        .and_then(|s| parse_psi_file(&s))?;
    let available_memory_mib = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_meminfo_available_mib(&s))?;

    Some(HostPressureSample {
        cpu,
        io,
        memory,
        available_memory_mib,
    })
}

/// Computes fallback admissible slot count (`0..=max_slots`), subtracting both
/// `min_free_memory_mib` and outstanding `committed_memory_mib` of active/standby VMs.
///
/// On Linux workstations running Cede, prefer Cede admission (`AdmissionMode::Cede`).
pub fn evaluate_capacity(
    politeness: &PolitenessConfig,
    sample: &HostPressureSample,
    paused: bool,
    max_slots: u32,
    memory_mib_per_slot: u64,
    committed_memory_mib: u64,
) -> CapacityDecision {
    if paused {
        return CapacityDecision {
            target_slots: 0,
            hold_reason: Some(HoldReason::Paused),
        };
    }
    if sample.memory.some_avg10 >= politeness.max_memory_some_avg10 {
        return CapacityDecision {
            target_slots: 0,
            hold_reason: Some(HoldReason::MemoryPressure),
        };
    }
    if sample.io.some_avg10 >= politeness.max_io_some_avg10 {
        return CapacityDecision {
            target_slots: 0,
            hold_reason: Some(HoldReason::IoPressure),
        };
    }
    if sample.cpu.some_avg10 >= politeness.max_cpu_some_avg10 {
        return CapacityDecision {
            target_slots: 0,
            hold_reason: Some(HoldReason::CpuPressure),
        };
    }

    let Some(usable_mib) = sample
        .available_memory_mib
        .checked_sub(politeness.min_free_memory_mib)
        .and_then(|after_reserve| after_reserve.checked_sub(committed_memory_mib))
    else {
        return CapacityDecision {
            target_slots: 0,
            hold_reason: Some(HoldReason::LowMemoryHeadroom),
        };
    };

    if memory_mib_per_slot == 0 || usable_mib < memory_mib_per_slot {
        return CapacityDecision {
            target_slots: 0,
            hold_reason: Some(HoldReason::LowMemoryHeadroom),
        };
    }

    let fit_slots = u32::try_from(usable_mib / memory_mib_per_slot).unwrap_or(u32::MAX);
    CapacityDecision {
        target_slots: fit_slots.min(max_slots),
        hold_reason: None,
    }
}
