use std::env;
use std::fs::{self, OpenOptions};
use std::path::Path;

use serde::Serialize;

/// Individual host capability check surfaced by `gantry doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReadinessCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// Aggregated host readiness report for running microVM CI workloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostReadiness {
    pub os: String,
    pub arch: String,
    pub ready_for_microvms: bool,
    pub checks: Vec<ReadinessCheck>,
}

/// Probes the local host for KVM / Apple Silicon virtualization, copy-on-write filesystem,
/// PSI pressure telemetry, cgroup v2, Cloud Hypervisor, and `nftables`.
pub fn probe_host_readiness(data_dir: &Path) -> HostReadiness {
    let os = env::consts::OS.to_owned();
    let arch = env::consts::ARCH.to_owned();
    let mut checks = Vec::new();

    if cfg!(target_os = "linux") {
        let kvm_check = probe_kvm();
        let ch_check = probe_binary("cloud-hypervisor");
        let nft_check = probe_binary("nft");
        let psi_check = probe_path_readable("linux-psi", Path::new("/proc/pressure/memory"));
        let cgroup_check =
            probe_path_readable("cgroup-v2", Path::new("/sys/fs/cgroup/cgroup.controllers"));
        let fs_check = probe_cow_filesystem(data_dir);

        let ready = kvm_check.ok && ch_check.ok && psi_check.ok && cgroup_check.ok;
        checks.extend([
            kvm_check,
            ch_check,
            nft_check,
            psi_check,
            cgroup_check,
            fs_check,
        ]);

        HostReadiness {
            os,
            arch,
            ready_for_microvms: ready,
            checks,
        }
    } else if cfg!(target_os = "macos") {
        let container_check = probe_binary("container");
        let vfkit_check = probe_binary("vfkit");
        let ready = container_check.ok || vfkit_check.ok;
        checks.extend([container_check, vfkit_check]);
        HostReadiness {
            os,
            arch,
            ready_for_microvms: ready,
            checks,
        }
    } else {
        checks.push(ReadinessCheck {
            name: "platform".to_owned(),
            ok: false,
            detail: format!(
                "unsupported host OS `{os}` (Linux KVM or macOS Apple Silicon required)"
            ),
        });
        HostReadiness {
            os,
            arch,
            ready_for_microvms: false,
            checks,
        }
    }
}

fn probe_kvm() -> ReadinessCheck {
    let path = Path::new("/dev/kvm");
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(_) => ReadinessCheck {
            name: "kvm".to_owned(),
            ok: true,
            detail: "/dev/kvm is readable and writable".to_owned(),
        },
        Err(err) => ReadinessCheck {
            name: "kvm".to_owned(),
            ok: false,
            detail: format!("/dev/kvm unavailable: {err}"),
        },
    }
}

fn probe_path_readable(name: &str, path: &Path) -> ReadinessCheck {
    match fs::read_to_string(path) {
        Ok(_) => ReadinessCheck {
            name: name.to_owned(),
            ok: true,
            detail: format!("{} is readable", path.display()),
        },
        Err(err) => ReadinessCheck {
            name: name.to_owned(),
            ok: false,
            detail: format!("{} unavailable: {err}", path.display()),
        },
    }
}

fn probe_binary(binary: &str) -> ReadinessCheck {
    if let Some(found) = find_in_path(binary) {
        ReadinessCheck {
            name: binary.to_owned(),
            ok: true,
            detail: format!("found at {}", found.display()),
        }
    } else {
        ReadinessCheck {
            name: binary.to_owned(),
            ok: false,
            detail: format!("`{binary}` not found on PATH"),
        }
    }
}

fn probe_cow_filesystem(data_dir: &Path) -> ReadinessCheck {
    let probe_target = existing_ancestor(data_dir);
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return ReadinessCheck {
            name: "cow-filesystem".to_owned(),
            ok: false,
            detail: "unable to read /proc/mounts".to_owned(),
        };
    };

    let target_str = probe_target.to_string_lossy();
    let mut best_match: Option<(&str, &str)> = None;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let _dev = fields.next();
        let Some(mount_point) = fields.next() else {
            continue;
        };
        let Some(fs_type) = fields.next() else {
            continue;
        };
        if target_str.starts_with(mount_point)
            && best_match.is_none_or(|(prev, _)| mount_point.len() > prev.len())
        {
            best_match = Some((mount_point, fs_type));
        }
    }

    match best_match {
        Some((mp, fs_type)) if matches!(fs_type, "btrfs" | "xfs" | "zfs") => ReadinessCheck {
            name: "cow-filesystem".to_owned(),
            ok: true,
            detail: format!("{mp} uses `{fs_type}` (instant CoW reflink clones supported)"),
        },
        Some((mp, fs_type)) => ReadinessCheck {
            name: "cow-filesystem".to_owned(),
            ok: false,
            detail: format!(
                "{mp} uses `{fs_type}` (works with full disk copies; btrfs/xfs/zfs recommended for instant CoW)"
            ),
        },
        None => ReadinessCheck {
            name: "cow-filesystem".to_owned(),
            ok: false,
            detail: format!("no mount point matched {}", probe_target.display()),
        },
    }
}

fn existing_ancestor(path: &Path) -> &Path {
    let mut current = path;
    while !current.exists() {
        if let Some(parent) = current.parent() {
            current = parent;
        } else {
            break;
        }
    }
    current
}

fn find_in_path(binary: &str) -> Option<std::path::PathBuf> {
    let paths = env::var_os("PATH")?;
    for dir in env::split_paths(&paths) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
