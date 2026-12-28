use std::collections::BTreeMap;
use std::error::Error;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::path::PathBuf;

use gantry_vm::{
    CloudHypervisorBackend, EgressPolicy, FirewallSpec, GuestWorkload, VmBackend, VmSpec,
    build_vm_config, render_nftables_ruleset,
};

type TestResult = Result<(), Box<dyn Error>>;

fn sample_spec(dir: &std::path::Path) -> Result<VmSpec, Box<dyn Error>> {
    Ok(VmSpec {
        vm_id: "job-42".to_owned(),
        vcpus: NonZeroU32::new(4).ok_or("nonzero vcpus")?,
        memory_mib: NonZeroU32::new(4096).ok_or("nonzero mem")?,
        kernel_path: dir.join("vmlinux"),
        base_rootfs_path: dir.join("base.img"),
        runtime_dir: dir.join("run-job-42"),
        tap_device: "gantry42".to_owned(),
        guest_ip: Ipv4Addr::new(169, 254, 100, 2),
        host_ip: Ipv4Addr::new(169, 254, 100, 1),
        cache_proxy_port: 3000,
        virtio_fs_socket: Some(PathBuf::from("/var/tmp/gantry/virtiofsd.sock")),
        vsock_cid: Some(42),
        workload: GuestWorkload {
            entrypoint: vec!["/usr/local/bin/gantry-guest-agent".to_owned()],
            env: BTreeMap::from([(
                "CUSTOM_ACTIONS_RESULTS_URL".to_owned(),
                "http://169.254.100.1:3000/".to_owned(),
            )]),
            secret_env: BTreeMap::from([(
                "GANTRY_GITHUB_JIT_CONFIG".to_owned(),
                "SECRET_JIT_PAYLOAD".to_owned(),
            )]),
        },
        egress: EgressPolicy::PublicInternetOnly,
    })
}

#[test]
fn cloud_hypervisor_config_enables_shared_memory_for_virtiofs_and_redacts_jit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let spec = sample_spec(tmp.path())?;
    assert!(!format!("{spec:?}").contains("SECRET_JIT_PAYLOAD"));

    let cfg = build_vm_config(&spec, &tmp.path().join("clone.img"))?;
    assert_eq!(cfg.cpus.boot_vcpus, 4);
    assert_eq!(cfg.memory.size, 4096 * 1024 * 1024);
    assert!(cfg.memory.shared);
    assert_eq!(cfg.fs.len(), 1);
    assert_eq!(cfg.fs[0].tag, "gantry-store");
    assert!(cfg.payload.cmdline.contains("gantry.cache_port=3000"));
    Ok(())
}

#[tokio::test]
async fn prepare_and_destroy_clone_and_clean_ephemeral_disk() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let spec = sample_spec(tmp.path())?;
    tokio::fs::write(&spec.base_rootfs_path, b"golden-image-bytes").await?;

    let backend = CloudHypervisorBackend::default();
    let handle = backend.prepare(&spec).await?;
    assert!(handle.rootfs_clone_path.exists());
    assert!(spec.runtime_dir.join("vm-config.json").exists());

    let cloned_bytes = tokio::fs::read(&handle.rootfs_clone_path).await?;
    assert_eq!(cloned_bytes, b"golden-image-bytes");

    backend.destroy(&handle).await?;
    assert!(!handle.rootfs_clone_path.exists());
    assert!(spec.base_rootfs_path.exists());
    Ok(())
}

#[test]
fn nftables_ruleset_blocks_lan_tailscale_metadata_and_rejects_bad_tokens() -> TestResult {
    let rules = render_nftables_ruleset(&FirewallSpec {
        vm_id: "job-01".to_owned(),
        tap_device: "gantry0".to_owned(),
        guest_ip: Ipv4Addr::new(169, 254, 100, 2),
        host_ip: Ipv4Addr::new(169, 254, 100, 1),
        cache_proxy_port: 3000,
        policy: EgressPolicy::PublicInternetOnly,
    })?;

    for required in [
        "table inet gantry_job_01",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "tcp dport 3000 accept",
        "ip daddr @blocked_v4 drop",
    ] {
        assert!(
            rules.contains(required),
            "missing `{required}` in:\n{rules}"
        );
    }

    let offline_rules = render_nftables_ruleset(&FirewallSpec {
        vm_id: "job-02".to_owned(),
        tap_device: "gantry1".to_owned(),
        guest_ip: Ipv4Addr::new(169, 254, 100, 6),
        host_ip: Ipv4Addr::new(169, 254, 100, 5),
        cache_proxy_port: 3000,
        policy: EgressPolicy::CacheProxyOnly,
    })?;
    assert!(offline_rules.contains("ip6 daddr @blocked_v6 drop\n        drop"));

    assert!(
        render_nftables_ruleset(&FirewallSpec {
            vm_id: "bad; drop".to_owned(),
            tap_device: "gantry0".to_owned(),
            guest_ip: Ipv4Addr::new(169, 254, 100, 2),
            host_ip: Ipv4Addr::new(169, 254, 100, 1),
            cache_proxy_port: 3000,
            policy: EgressPolicy::PublicInternetOnly,
        })
        .is_err()
    );
    Ok(())
}
