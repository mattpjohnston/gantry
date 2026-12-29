use std::collections::BTreeMap;
use std::error::Error;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::path::PathBuf;

use gantry_vm::{
    AdmissionWrapper, BootSpec, ClonePolicy, CloudHypervisorBackend, CreateLeaseRequest,
    DisplaySpec, EgressPolicy, FilteredTapConfig, FirewallSpec, GantryExitCode, GantryReceipt,
    GuestOs, GuestReportedEvidence, GuestWorkload, LeaseState, LeaseStore, NetworkSpec,
    QemuLeasePaths, VmBackend, VmSpec, build_qemu_argv, build_vm_config, build_vmm_launch_argv,
    qmp_screendump, render_nftables_ruleset, unix_http_put,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

type TestResult = Result<(), Box<dyn Error>>;

fn sample_linux_spec(
    dir: &std::path::Path,
    network: NetworkSpec,
) -> Result<VmSpec, Box<dyn Error>> {
    Ok(VmSpec {
        vm_id: "job-42".to_owned(),
        os: GuestOs::Linux,
        vcpus: NonZeroU32::new(4).ok_or("nonzero vcpus")?,
        memory_mib: NonZeroU32::new(4096).ok_or("nonzero mem")?,
        runtime_dir: dir.join("run-job-42"),
        boot: BootSpec::LinuxDirect {
            kernel_path: dir.join("vmlinux"),
            initramfs_path: None,
            base_rootfs_path: dir.join("base.raw"),
            extra_cmdline: String::new(),
        },
        network,
        display: DisplaySpec::None,
        clone_policy: ClonePolicy::AllowFullCopy,
        admission: AdmissionWrapper::Direct,
        virtio_fs_socket: None,
        workload: GuestWorkload {
            entrypoint: vec!["/usr/local/bin/gantry-guest-agent".to_owned()],
            env: BTreeMap::new(),
            secret_env: BTreeMap::from([(
                "GANTRY_GITHUB_JIT_CONFIG".to_owned(),
                "SECRET_JIT_PAYLOAD".to_owned(),
            )]),
        },
    })
}

#[test]
fn cloud_hypervisor_v54_config_enforces_raw_image_type_and_nicless_modes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let airgap = sample_linux_spec(tmp.path(), NetworkSpec::None)?;
    assert!(!format!("{airgap:?}").contains("SECRET_JIT_PAYLOAD"));

    let airgap_cfg = build_vm_config(&airgap, &tmp.path().join("clone.raw"))?;
    assert_eq!(airgap_cfg.disks[0].image_type, "Raw");
    assert_eq!(airgap_cfg.net.len(), 0);
    assert!(airgap_cfg.vsock.is_some());

    let mediated = sample_linux_spec(
        tmp.path(),
        NetworkSpec::Mediated {
            vsock_cid: 42,
            services: vec!["oap-proxy".to_owned()],
        },
    )?;
    let mediated_cfg = build_vm_config(&mediated, &tmp.path().join("clone.raw"))?;
    assert_eq!(mediated_cfg.net.len(), 0);
    assert_eq!(mediated_cfg.vsock.as_ref().map(|v| v.cid), Some(42));

    let filtered = sample_linux_spec(
        tmp.path(),
        NetworkSpec::Filtered(FilteredTapConfig {
            tap_device: "gantry42".to_owned(),
            guest_ip: Ipv4Addr::new(169, 254, 100, 2),
            host_ip: Ipv4Addr::new(169, 254, 100, 1),
            cache_proxy_port: Some(3000),
            allow_host_dns: true,
        }),
    )?;
    let filtered_cfg = build_vm_config(&filtered, &tmp.path().join("clone.raw"))?;
    assert_eq!(filtered_cfg.net.len(), 1);
    assert_eq!(filtered_cfg.net[0].ip, "169.254.100.1");
    assert!(
        filtered_cfg
            .payload
            .cmdline
            .contains("gantry.cache_port=3000")
    );
    Ok(())
}

#[tokio::test]
async fn prepare_and_destroy_clone_and_clean_ephemeral_disk() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let spec = sample_linux_spec(tmp.path(), NetworkSpec::None)?;
    let BootSpec::LinuxDirect {
        base_rootfs_path, ..
    } = &spec.boot
    else {
        return Err("expected Linux boot".into());
    };
    tokio::fs::write(base_rootfs_path, b"golden-image-bytes").await?;

    let backend = CloudHypervisorBackend::default();
    let handle = backend.prepare(&spec).await?;
    let config_path = spec.runtime_dir.join("vm-config.json");
    let config: serde_json::Value = serde_json::from_slice(&tokio::fs::read(&config_path).await?)?;
    assert_eq!(
        config["disks"][0]["path"],
        serde_json::to_value(&handle.primary_disk_path)?
    );
    assert!(config.get("net").is_none());
    assert_eq!(
        tokio::fs::read(&handle.primary_disk_path).await?,
        b"golden-image-bytes"
    );

    tokio::fs::write(&handle.primary_disk_path, b"job writes").await?;
    backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.try_exists()?);
    assert!(!config_path.try_exists()?);
    assert_eq!(
        tokio::fs::read(base_rootfs_path).await?,
        b"golden-image-bytes"
    );
    Ok(())
}

#[test]
fn nftables_ruleset_drops_all_ipv6_and_never_opens_dns_when_offline() -> TestResult {
    let rules = render_nftables_ruleset(&FirewallSpec {
        vm_id: "job-01".to_owned(),
        tap_device: "gantry0".to_owned(),
        guest_ip: Ipv4Addr::new(169, 254, 100, 2),
        host_ip: Ipv4Addr::new(169, 254, 100, 1),
        cache_proxy_port: Some(3000),
        allow_host_dns: true,
        policy: EgressPolicy::PublicInternetOnly,
    })?;
    for required in [
        "table inet gantry_job_01",
        "meta nfproto ipv6 drop",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "tcp dport 3000 accept",
        "udp dport 53 accept",
    ] {
        assert!(
            rules.contains(required),
            "missing `{required}` in:\n{rules}"
        );
    }

    let offline = render_nftables_ruleset(&FirewallSpec {
        vm_id: "job-02".to_owned(),
        tap_device: "gantry1".to_owned(),
        guest_ip: Ipv4Addr::new(169, 254, 100, 6),
        host_ip: Ipv4Addr::new(169, 254, 100, 5),
        cache_proxy_port: Some(3000),
        allow_host_dns: false,
        policy: EgressPolicy::CacheProxyOnly,
    })?;
    assert!(!offline.contains("dport 53"));
    assert!(offline.contains("meta nfproto ipv6 drop"));

    assert!(
        render_nftables_ruleset(&FirewallSpec {
            vm_id: "job-03".to_owned(),
            tap_device: "gantry-interface-too-long".to_owned(),
            guest_ip: Ipv4Addr::new(169, 254, 100, 2),
            host_ip: Ipv4Addr::new(169, 254, 100, 1),
            cache_proxy_port: None,
            allow_host_dns: false,
            policy: EgressPolicy::CacheProxyOnly,
        })
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn qemu_windows_argv_and_qmp_screendump_work_over_unix_socket() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let spec = VmSpec {
        vm_id: "win-smoke-1".to_owned(),
        os: GuestOs::Windows,
        vcpus: NonZeroU32::new(4).ok_or("nonzero vcpus")?,
        memory_mib: NonZeroU32::new(8192).ok_or("nonzero mem")?,
        runtime_dir: tmp.path().join("win-lease"),
        boot: BootSpec::QemuUefi {
            base_disk_path: tmp.path().join("base.qcow2"),
            ovmf_code_path: PathBuf::from("/usr/share/edk2/ovmf/OVMF_CODE_4M.secboot.qcow2"),
            base_nvram_path: tmp.path().join("base-nvram.qcow2"),
            base_tpm_dir: Some(tmp.path().join("base-tpm")),
            secure_boot: true,
            hyperv_enlightenments: true,
        },
        network: NetworkSpec::None,
        display: DisplaySpec::VirtualConsole {
            width: 1280,
            height: 720,
        },
        clone_policy: ClonePolicy::ReflinkOnly,
        admission: AdmissionWrapper::Cede {
            need_mib: 9216,
            limit_mib: 9216,
            wait_secs: 60,
        },
        virtio_fs_socket: None,
        workload: GuestWorkload::default(),
    };

    let qmp_sock = tmp.path().join("qmp.sock");
    let paths = QemuLeasePaths {
        disk_overlay: tmp.path().join("disk.qcow2"),
        nvram_clone: tmp.path().join("nvram.qcow2"),
        tpm_dir: Some(tmp.path().join("tpm")),
        swtpm_socket: Some(tmp.path().join("swtpm.sock")),
        qmp_socket: qmp_sock.clone(),
        guest_agent_socket: tmp.path().join("agent.sock"),
    };
    let argv = build_qemu_argv(&spec, &paths)?;
    let joined = argv.join(" ");
    for expected in [
        "q35,accel=kvm,smm=on",
        "driver=cfi.pflash01,property=secure,value=on",
        "hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time",
        "tpm-crb,tpmdev=tpm0",
        "virtio-vga,xres=1280,yres=720",
        "org.gantry.agent.0",
        "-nic none",
    ] {
        assert!(
            joined.contains(expected),
            "missing `{expected}` in:\n{joined}"
        );
    }

    let (cede_bin, cede_args) = build_vmm_launch_argv(
        std::path::Path::new("cede"),
        spec.admission,
        std::path::Path::new("qemu-system-x86_64"),
        &["-version".to_owned()],
    );
    assert_eq!(cede_bin, PathBuf::from("cede"));
    assert!(cede_args.contains(&"--stop-on-disconnect".to_owned()));
    assert!(cede_args.contains(&"9216".to_owned()));

    let listener = UnixListener::bind(&qmp_sock)?;
    let server = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let _ = writer
                .write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":10}}}}\r\n")
                .await;
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains("qmp_capabilities") {
                    let _ = writer.write_all(b"{\"return\":{}}\r\n").await;
                } else if line.contains("screendump") {
                    let _ = writer.write_all(b"{\"return\":{}}\r\n").await;
                    break;
                }
            }
        }
    });

    qmp_screendump(&qmp_sock, &tmp.path().join("screen.ppm")).await?;
    server.await?;
    Ok(())
}

#[test]
fn lease_store_enforces_idempotency_ttl_reconciliation_and_receipts() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    let req = CreateLeaseRequest {
        owner: "oap:run_91".to_owned(),
        idempotency_key: Some("oap:run_91:win-smoke".to_owned()),
        os: GuestOs::Windows,
        backend: "qemu-desktop".to_owned(),
        memory_mib: 8192,
        vcpus: 4,
        ttl_secs: 1800,
        idle_timeout_secs: 600,
        keep_on_fail_secs: Some(3600),
        now_epoch_s: 1_000,
    };

    let (first, created_first) = store.create_or_get(&req)?;
    let (second, created_second) = store.create_or_get(&req)?;
    assert!(created_first);
    assert!(!created_second);
    assert_eq!(first.lease_id, second.lease_id);
    assert_eq!(store.total_committed_memory_mib()?, 8192);

    let touched = store.touch(&first.lease_id, 1_500)?;
    assert_eq!(touched.last_active_epoch_s, 1_500);
    assert_eq!(store.mark_expired_for_reconciliation(1_900)?.len(), 0);

    let expired = store.mark_expired_for_reconciliation(2_200)?;
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].state, LeaseState::Destroying);
    assert!(store.touch(&first.lease_id, 2_201).is_err());

    let receipt =
        GantryReceipt::from_lease(&expired[0], GantryExitCode::GuestNonZero, "none", 2_200)
            .with_guest_reported(
                GuestReportedEvidence {
                    exit_code: Some(101),
                    ..GuestReportedEvidence::default()
                },
                &[],
            );
    assert_eq!(receipt.schema, GantryReceipt::SCHEMA_V1);
    assert_eq!(receipt.exit_code, 1);
    assert_eq!(receipt.guest_reported.exit_code, Some(101));
    assert!(!receipt.retryable);
    assert!(!receipt.host_observed.destroyed);

    store.mark_released(&first.lease_id, 2_201)?;
    let reopened = LeaseStore::open(tmp.path())?;
    let saved = reopened
        .get(&first.lease_id)?
        .ok_or("missing released lease")?;
    let after = GantryReceipt::from_lease(&saved, GantryExitCode::Undetermined, "none", 2_201)
        .with_guest_reported(
            GuestReportedEvidence {
                exit_code: Some(0),
                ..GuestReportedEvidence::default()
            },
            &[],
        );
    assert_eq!(after.lease_id, first.lease_id);
    assert_eq!(after.owner, req.owner);
    assert!(after.host_observed.destroyed);
    assert_eq!(after.guest_reported.exit_code, Some(0));
    assert_eq!(after.outcome_kind, "undetermined");
    assert_eq!(after.exit_code, 3);
    Ok(())
}

#[tokio::test]
async fn unix_http_put_handles_keep_alive_without_waiting_for_eof() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("ch-keepalive.sock");
    let listener = UnixListener::bind(&sock)?;

    let server = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.is_empty() {
                    break;
                }
            }
            let _ = writer
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                .await;
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    });

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        unix_http_put(&sock, "/api/v1/vm.boot", b""),
    )
    .await?;
    res?;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn backend_wait_reports_real_nonzero_exit_code_from_child() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let fake_vmm = tmp.path().join("fake-ch.py");
    tokio::fs::write(
        &fake_vmm,
        r#"#!/usr/bin/env python3
import socket
import sys

sock_path = sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(4)
for _ in range(3):
    conn, _ = s.accept()
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    if data:
        conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
    conn.close()
sys.exit(42)
"#,
    )
    .await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&fake_vmm, std::fs::Permissions::from_mode(0o755)).await?;
    }

    let spec = sample_linux_spec(tmp.path(), NetworkSpec::None)?;
    if let BootSpec::LinuxDirect {
        base_rootfs_path, ..
    } = &spec.boot
    {
        tokio::fs::write(base_rootfs_path, b"img").await?;
    }
    let backend = CloudHypervisorBackend::new(&fake_vmm);
    let mut handle = backend.prepare(&spec).await?;
    backend.boot(&mut handle, &spec).await?;
    let status = backend.wait(&handle).await?;
    assert_eq!(status.code, 42);
    assert!(!status.clean_shutdown);
    backend.destroy(&handle).await?;
    Ok(())
}
