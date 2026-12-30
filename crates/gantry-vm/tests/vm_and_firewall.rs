use std::collections::BTreeMap;
use std::error::Error;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::path::PathBuf;

use gantry_vm::{
    AdmissionWrapper, BootSpec, ClonePolicy, CloudHypervisorBackend, CreateLeaseRequest,
    DisplaySpec, EgressPolicy, FilteredTapConfig, FirewallSpec, GantryExitCode, GantryReceipt,
    GuestOs, GuestReportedEvidence, GuestWorkload, LeaseState, LeaseStore, NetworkSpec,
    QemuLeasePaths, VmBackend, VmError, VmRuntimeState, VmSpec, build_qemu_argv, build_vm_config,
    build_vmm_launch_argv, qmp_screendump, render_nftables_ruleset, unix_http_put,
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
        boot_timeout: None,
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

fn assert_qemu_argv(spec: &VmSpec, paths: &QemuLeasePaths) -> TestResult {
    let joined = build_qemu_argv(spec, paths)?.join(" ");
    for expected in [
        "q35,accel=kvm,smm=on,hpet=off",
        "driver=cfi.pflash01,property=secure,value=on",
        "-smp 4,sockets=1,dies=1,clusters=1,cores=4,threads=1",
        "hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_runtime,hv_synic,hv_stimer,hv_frequencies,hv_tlbflush,hv_ipi,hv_avic",
        "-rtc base=localtime,driftfix=slew",
        "ICH9-LPC.disable_s3=1",
        "ICH9-LPC.disable_s4=1",
        "pcie-root-port,id=pcie.1,chassis=1,bus=pcie.0,multifunction=on,addr=0x2",
        "pcie-root-port,id=pcie.2,chassis=2,bus=pcie.0,addr=0x2.0x1",
        "pcie-root-port,id=pcie.3,chassis=3,bus=pcie.0,addr=0x2.0x2",
        "virtio-blk-pci,bus=pcie.1,drive=bootdisk,bootindex=1",
        "virtio-serial-pci,id=virtio-serial0,bus=pcie.2",
        "virtserialport,bus=virtio-serial0.0,chardev=gantry_agent,name=org.gantry.agent.0",
        "virtio-rng-pci,bus=pcie.3",
        "tpm-crb,tpmdev=tpm0",
        "virtio-vga,xres=1280,yres=720",
        "-nic none",
    ] {
        assert!(
            joined.contains(expected),
            "missing `{expected}` in:\n{joined}"
        );
    }
    assert!(
        !joined.contains("virtio-net-pci"),
        "unexpected NIC in None mode:\n{joined}"
    );
    assert!(
        !joined.contains("pcie.4"),
        "unexpected net root port in None mode:\n{joined}"
    );

    let mut filtered_spec = spec.clone();
    filtered_spec.network = NetworkSpec::Filtered(FilteredTapConfig {
        tap_device: "gantrytap0".to_owned(),
        guest_ip: std::net::Ipv4Addr::new(10, 200, 0, 2),
        host_ip: std::net::Ipv4Addr::new(10, 200, 0, 1),
        cache_proxy_port: None,
        allow_host_dns: false,
    });
    let filtered_joined = build_qemu_argv(&filtered_spec, paths)?.join(" ");
    for expected in [
        "pcie-root-port,id=pcie.4,chassis=4,bus=pcie.0,addr=0x2.0x3",
        "virtio-net-pci,netdev=net0,bus=pcie.4",
    ] {
        assert!(
            filtered_joined.contains(expected),
            "missing `{expected}` in:\n{filtered_joined}"
        );
    }
    assert!(
        !filtered_joined.contains("-nic none"),
        "unexpected -nic none in Filtered mode:\n{filtered_joined}"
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
        boot_timeout: None,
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
    assert_qemu_argv(&spec, &paths)?;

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
        let mut commands = Vec::new();
        for _ in 0..2 {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let (reader, mut writer) = stream.into_split();
            let _ = writer
                .write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":10}}}}\r\n")
                .await;
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains("qmp_capabilities") {
                    let _ = writer.write_all(b"{\"return\":{}}\r\n").await;
                } else if line.contains("screendump") {
                    commands.push(line);
                    let _ = writer.write_all(b"{\"return\":{}}\r\n").await;
                    break;
                }
            }
        }
        commands
    });

    qmp_screendump(&qmp_sock, &tmp.path().join("screen.ppm")).await?;
    qmp_screendump(&qmp_sock, &tmp.path().join("screen.png")).await?;
    let commands = server.await?;
    assert_eq!(commands.len(), 2, "{commands:?}");
    let ppm: serde_json::Value = serde_json::from_str(&commands[0])?;
    let png: serde_json::Value = serde_json::from_str(&commands[1])?;
    assert!(ppm["arguments"].get("format").is_none(), "{ppm}");
    assert_eq!(png["arguments"]["format"], "png", "{png}");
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

#[tokio::test]
async fn cloud_hypervisor_boot_tolerates_slow_vm_boot_over_control_timeout() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let fake_vmm = tmp.path().join("fake-ch-slow-boot.py");
    tokio::fs::write(
        &fake_vmm,
        r#"#!/usr/bin/env python3
import socket
import sys
import time

sock_path = sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(4)
while True:
    conn, _ = s.accept()
    stream = conn.makefile("rb")
    request = stream.readline().decode()
    if request:
        size = 0
        while True:
            header = stream.readline().strip().lower()
            if not header:
                break
            if header.startswith(b"content-length:"):
                size = int(header.split(b":", 1)[1])
        if size:
            stream.read(size)
        if "PUT /api/v1/vm.boot " in request:
            time.sleep(11)
        conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
    stream.close()
    conn.close()
    if "PUT /api/v1/vm.shutdown " in request or "PUT /api/v1/vmm.shutdown " in request:
        sys.exit(0)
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
    let booted = backend.boot(&mut handle, &spec).await;
    let destroyed = backend.destroy(&handle).await;
    booted?;
    destroyed?;
    Ok(())
}

#[tokio::test]
async fn cloud_hypervisor_boot_timeout_stops_before_vm_boot_and_cleans_up() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let fake_vmm = tmp.path().join("fake-ch-timeout.py");
    let log_path = tmp.path().join("requests.log");
    tokio::fs::write(
        &fake_vmm,
        format!(
            r#"#!/usr/bin/env python3
import socket
import sys
import time

sock_path = sys.argv[2]
log_path = {log_path:?}
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(4)
while True:
    conn, _ = s.accept()
    stream = conn.makefile("rb")
    request = stream.readline().decode()
    if request:
        size = 0
        while True:
            header = stream.readline().strip().lower()
            if not header:
                break
            if header.startswith(b"content-length:"):
                size = int(header.split(b":", 1)[1])
        if size:
            stream.read(size)
        with open(log_path, "a", encoding="utf-8") as log:
            log.write(request)
            log.flush()
        if "PUT /api/v1/vm.create " in request:
            time.sleep(3)
        try:
            conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
        except BrokenPipeError:
            pass
    stream.close()
    conn.close()
    if "PUT /api/v1/vm.shutdown " in request or "PUT /api/v1/vmm.shutdown " in request:
        sys.exit(0)
"#,
            log_path = log_path.display().to_string(),
        ),
    )
    .await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&fake_vmm, std::fs::Permissions::from_mode(0o755)).await?;
    }

    let mut spec = sample_linux_spec(tmp.path(), NetworkSpec::None)?;
    spec.boot_timeout = Some(std::time::Duration::from_secs(2));
    if let BootSpec::LinuxDirect {
        base_rootfs_path, ..
    } = &spec.boot
    {
        tokio::fs::write(base_rootfs_path, b"img").await?;
    }
    let backend = CloudHypervisorBackend::new(&fake_vmm);
    let mut handle = backend.prepare(&spec).await?;
    let begun = std::time::Instant::now();
    let booted = backend.boot(&mut handle, &spec).await;
    assert!(
        begun.elapsed() < std::time::Duration::from_secs(5),
        "boot took {:?}",
        begun.elapsed()
    );
    assert!(
        matches!(booted, Err(VmError::BootTimedOut(_))),
        "{booted:?}"
    );
    let requests = tokio::fs::read_to_string(&log_path).await?;
    assert!(requests.contains("PUT /api/v1/vm.create "), "{requests}");
    assert!(!requests.contains("PUT /api/v1/vm.boot "), "{requests}");
    backend.destroy(&handle).await?;
    assert_eq!(handle.pid, None);
    assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Prepared);
    assert!(!handle.primary_disk_path.exists());
    Ok(())
}

#[tokio::test]
async fn cloud_hypervisor_boot_timeout_caps_cede_receipt_and_handles_duration_max() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let fake_vmm = tmp.path().join("fake-ch-fast.py");
    tokio::fs::write(
        &fake_vmm,
        r#"#!/usr/bin/env python3
import socket
import sys

sock_path = sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(4)
while True:
    conn, _ = s.accept()
    stream = conn.makefile("rb")
    request = stream.readline().decode()
    if request:
        size = 0
        while True:
            header = stream.readline().strip().lower()
            if not header:
                break
            if header.startswith(b"content-length:"):
                size = int(header.split(b":", 1)[1])
        if size:
            stream.read(size)
        conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
    stream.close()
    conn.close()
    if "PUT /api/v1/vm.shutdown " in request or "PUT /api/v1/vmm.shutdown " in request:
        sys.exit(0)
"#,
    )
    .await?;
    let slow_cede = tmp.path().join("slow-cede.sh");
    tokio::fs::write(
        &slow_cede,
        "#!/bin/sh\nif [ \"$1\" = \"run\" ] && [ \"$2\" = \"--help\" ]; then exit 0; fi\nexec sleep 15\n",
    )
    .await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&fake_vmm, std::fs::Permissions::from_mode(0o755)).await?;
        tokio::fs::set_permissions(&slow_cede, std::fs::Permissions::from_mode(0o755)).await?;
    }

    // Subtest A: `Duration::MAX` must never overflow `Instant::checked_add`.
    let mut spec_max = sample_linux_spec(tmp.path(), NetworkSpec::None)?;
    spec_max.boot_timeout = Some(std::time::Duration::MAX);
    if let BootSpec::LinuxDirect {
        base_rootfs_path, ..
    } = &spec_max.boot
    {
        tokio::fs::write(base_rootfs_path, b"img").await?;
    }
    let backend = CloudHypervisorBackend::new(&fake_vmm);
    let mut handle = backend.prepare(&spec_max).await?;
    let booted = backend.boot(&mut handle, &spec_max).await;
    let destroyed = backend.destroy(&handle).await;
    booted?;
    destroyed?;

    // Subtest B: `boot_timeout` caps the Cede receipt wait instead of waiting 10s.
    let mut spec_cede = sample_linux_spec(tmp.path(), NetworkSpec::None)?;
    spec_cede.vm_id = "job-cede-cap".to_owned();
    spec_cede.runtime_dir = tmp.path().join("run-cede-cap");
    spec_cede.admission = AdmissionWrapper::Cede {
        need_mib: 512,
        limit_mib: 512,
        wait_secs: 30,
    };
    spec_cede.boot_timeout = Some(std::time::Duration::from_secs(2));
    let cede_backend = CloudHypervisorBackend::new(&fake_vmm).with_cede_binary(&slow_cede);
    let mut handle = cede_backend.prepare(&spec_cede).await?;
    let begun = std::time::Instant::now();
    let booted = cede_backend.boot(&mut handle, &spec_cede).await;
    assert!(
        matches!(booted, Err(VmError::BootTimedOut(_))),
        "expected slow cede boot to time out, got {booted:?}"
    );
    // Uncapped wait would be >= 10s for CEDE_RECEIPT_TIMEOUT before abort_boot even begins.
    assert!(
        begun.elapsed() < std::time::Duration::from_secs(8),
        "cede receipt wait took {:?}",
        begun.elapsed()
    );
    Ok(())
}

#[tokio::test]
async fn boot_timeout_zero_refuses_to_launch_vmm() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let marker = tmp.path().join("launched");
    let fake_vmm = tmp.path().join("fake-ch-never.sh");
    tokio::fs::write(
        &fake_vmm,
        format!("#!/bin/sh\ntouch '{}'\nexec sleep 10\n", marker.display()),
    )
    .await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&fake_vmm, std::fs::Permissions::from_mode(0o755)).await?;
    }
    let mut spec = sample_linux_spec(tmp.path(), NetworkSpec::None)?;
    spec.boot_timeout = Some(std::time::Duration::ZERO);
    if let BootSpec::LinuxDirect {
        base_rootfs_path, ..
    } = &spec.boot
    {
        tokio::fs::write(base_rootfs_path, b"img").await?;
    }
    let backend = CloudHypervisorBackend::new(&fake_vmm);
    let mut handle = backend.prepare(&spec).await?;
    let booted = backend.boot(&mut handle, &spec).await;
    assert!(
        matches!(booted, Err(VmError::BootTimedOut(_))),
        "{booted:?}"
    );
    assert!(!marker.exists(), "VMM should not have launched");
    backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists());
    Ok(())
}
