use std::error::Error;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

type TestResult = Result<(), Box<dyn Error>>;

fn gantry_bin() -> &'static str {
    env!("CARGO_BIN_EXE_gantry")
}

#[test]
fn doctor_json_reports_host_platform_and_checks() -> TestResult {
    let out = Command::new(gantry_bin())
        .args(["doctor", "--json"])
        .output()?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert!(parsed.get("readiness").is_some());
    assert!(parsed["readiness"]["checks"].is_array());
    Ok(())
}

#[test]
fn init_and_config_check_roundtrip_end_to_end() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("gantry.toml");

    let init = Command::new(gantry_bin())
        .args([
            "init",
            "mattpjohnston/rathlin",
            "--trust-tier",
            "peer",
            "--output",
        ])
        .arg(&cfg_path)
        .output()?;
    assert!(
        init.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(cfg_path.exists());

    let check = Command::new(gantry_bin())
        .args(["config", "check", "--json"])
        .arg(&cfg_path)
        .output()?;
    assert!(
        check.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&check.stdout)?;
    assert_eq!(parsed["host"]["trust_tier"], "unprivileged-peer");
    assert_eq!(parsed["repositories"][0]["repo"], "mattpjohnston/rathlin");
    Ok(())
}

#[test]
fn firewall_preview_renders_strict_offline_nftables() -> TestResult {
    let out = Command::new(gantry_bin())
        .args([
            "firewall",
            "preview",
            "--vm-id",
            "smoke01",
            "--tap",
            "gantry9",
            "--offline",
        ])
        .output()?;
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout)?;
    assert!(text.contains("table inet gantry_smoke01"));
    assert!(text.contains("100.64.0.0/10"));
    assert!(text.contains("meta nfproto ipv6 drop"));
    assert!(!text.contains("dport 53"));
    assert!(text.contains("ip daddr @blocked_v4 drop\n        drop"));
    Ok(())
}

#[test]
fn lease_create_idempotent_and_list_json_roundtrip() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let run_create = || -> Result<serde_json::Value, Box<dyn Error>> {
        let out = Command::new(gantry_bin())
            .arg("lease")
            .arg("--state-dir")
            .arg(tmp.path())
            .args([
                "create",
                "--owner",
                "oap:run_42",
                "--key",
                "oap:run_42:win",
                "--os",
                "windows",
                "--memory-mib",
                "8192",
                "--json",
            ])
            .output()?;
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice(&out.stdout)?)
    };

    let first = run_create()?;
    let second = run_create()?;
    assert_eq!(first["created"], true);
    assert_eq!(second["created"], false);
    assert_eq!(first["lease"]["lease_id"], second["lease"]["lease_id"]);
    assert_eq!(first["lease"]["backend"], "qemu-desktop");

    let list_out = Command::new(gantry_bin())
        .arg("lease")
        .arg("--state-dir")
        .arg(tmp.path())
        .args(["list", "--owner", "oap:run_42", "--json"])
        .output()?;
    assert!(list_out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&list_out.stdout)?;
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    Ok(())
}

/// Runs a command that must fail, and returns the error that it prints to stdout as JSON.
fn failure(
    args: &[&str],
    dir: &std::path::Path,
    code: i32,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let out = Command::new(gantry_bin())
        .args(args)
        .current_dir(dir)
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .output()?;
    assert_eq!(out.status.code(), Some(code), "{args:?}: {out:?}");
    assert!(!out.stderr.is_empty(), "{args:?}");
    if !args.contains(&"--json") {
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
        return Ok(serde_json::Value::Null);
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

#[test]
fn host_commands_tell_usage_errors_from_host_failures() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    std::fs::write(dir.join("gantry.toml"), "host = 1")?;
    std::fs::write(dir.join("file"), "")?;
    for args in [
        &["config", "check", "--json"][..],
        &["config", "check", "missing.toml", "--json"],
        &["probe-scaleset", "a/b", "--json"],
        &[
            "lease",
            "--state-dir",
            "s",
            "create",
            "--owner",
            "",
            "--json",
        ],
        &["doctor", "--json", "--no-such-flag"],
        &["init", "a/b"],
        &["init", "not-a-repo", "--output", "new.toml"],
        &["firewall", "preview", "--vm-id", "a b"],
        &["no-such-command"],
        &[],
    ] {
        let err = failure(args, dir, 2)?;
        assert!(err.is_null() || err["outcome_kind"] == "usage", "{err}");
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("gantry.toml"))?,
        "host = 1"
    );

    let err = failure(&["lease", "--state-dir", "file", "list", "--json"], dir, 70)?;
    assert_eq!(err["outcome_kind"], "infra_failed");
    failure(&["init", "a/b", "--output", "file/x.toml"], dir, 70)?;
    Ok(())
}

struct ProbeFailure {
    stderr: String,
    json_stderr: String,
    json_message: String,
}

impl ProbeFailure {
    fn channels(&self) -> [(&'static str, &str); 3] {
        [
            ("stderr", self.stderr.as_str()),
            ("json.stderr", self.json_stderr.as_str()),
            ("json.message", self.json_message.as_str()),
        ]
    }
}

/// Runs a probe that must fail, with and without `--json`, and returns stderr and the JSON error
/// `message` separately. No output may contain a canary.
fn failed_probe(target: &str, code: i32) -> Result<ProbeFailure, Box<dyn Error>> {
    let mut stderr_plain = None;
    let mut json_stderr = None;
    let mut json_message = None;
    for options in [&["--json"][..], &[]] {
        let out = Command::new(gantry_bin())
            .args(["probe-scaleset", target])
            .args(options)
            .env("GH_TOKEN", "dummy")
            .output()?;
        let (stdout, stderr) = (
            String::from_utf8(out.stdout)?,
            String::from_utf8(out.stderr)?,
        );
        assert_eq!(out.status.code(), Some(code), "{target}: {stderr}");
        assert!(!stdout.contains("CANARY"), "{target}: {stdout}");
        assert!(!stderr.contains("CANARY"), "{target}: {stderr}");
        if options.is_empty() {
            assert!(stdout.is_empty(), "{target}: {stdout}");
            assert!(!stderr.is_empty(), "{target}: expected non-empty stderr");
            stderr_plain = Some(stderr);
        } else {
            let err: serde_json::Value = serde_json::from_str(&stdout)?;
            let kind = if code == 2 { "usage" } else { "infra_failed" };
            assert_eq!(err["outcome_kind"], kind, "{err}");
            let message = err["message"]
                .as_str()
                .ok_or_else(|| format!("{target}: missing JSON error message in {err}"))?;
            assert!(
                !message.is_empty(),
                "{target}: empty JSON error message in {err}"
            );
            assert!(
                !stderr.is_empty(),
                "{target}: expected non-empty --json stderr"
            );
            json_message = Some(message.to_owned());
            json_stderr = Some(stderr);
        }
    }
    Ok(ProbeFailure {
        stderr: stderr_plain.ok_or("missing plain stderr")?,
        json_stderr: json_stderr.ok_or("missing --json stderr")?,
        json_message: json_message.ok_or("missing --json error message")?,
    })
}

fn assert_probe_channels(
    context: &str,
    failure: &ProbeFailure,
    required: &[&str],
    forbidden: &[&str],
) {
    for (label, text) in failure.channels() {
        for &needle in required {
            assert!(
                text.contains(needle),
                "{context} ({label}): expected {needle:?} in {text:?}"
            );
        }
        for &bad in forbidden {
            assert!(
                !text.contains(bad),
                "{context} ({label}): unexpected {bad:?} in {text:?}"
            );
        }
    }
}

#[test]
fn probe_scaleset_refuses_targets_that_can_hold_secrets() -> TestResult {
    for target in [
        "https://user:CANARY@github.com/a/b/c",
        "https://user:CANARY@github.com/a/b",
        "https://github.com/a/b/c?key=CANARY",
        "https://github.com/a/b/c#CANARY",
        "https://github.com/a/b/c?x=` ') CANARY",
        "HTTP://127.0.0.1:1/bad/b?key=val)QUERY_CANARY",
        "a/b?key=CANARY",
    ] {
        let failure = failed_probe(target, 2)?;
        assert_probe_channels(target, &failure, &["without credentials"], &[]);
    }
    Ok(())
}

#[test]
fn probe_scaleset_errors_name_a_target_without_secrets() -> TestResult {
    let failure = failed_probe("https://github.com/a/b/c", 2)?;
    assert_probe_channels(
        "https://github.com/a/b/c",
        &failure,
        &["`https://github.com/a/b/c`"],
        &[],
    );
    // Nothing listens at this port.
    let failure = failed_probe("http://127.0.0.1:1/a/b", 70)?;
    assert_probe_channels("http://127.0.0.1:1/a/b", &failure, &["127.0.0.1"], &[]);
    Ok(())
}

#[test]
fn probe_scaleset_refuses_a_secret_target_before_it_connects() -> TestResult {
    let server = TcpListener::bind("127.0.0.1:0")?;
    server.set_nonblocking(true)?;
    let address = server.local_addr()?;
    let target = format!("http://user:PASS_CANARY@{address}/owner/repo?k=Q_CANARY#F_CANARY");
    let failure = failed_probe(&target, 2)?;
    assert_probe_channels(&target, &failure, &["without credentials"], &[]);
    // A connection would wait here, even if its client is gone.
    let accepted = server.accept().map_err(|err| err.kind());
    assert!(
        matches!(accepted, Err(io::ErrorKind::WouldBlock)),
        "{accepted:?}"
    );
    Ok(())
}

/// Answers every request with the given HTTP status line and body, until the test process ends.
fn respond_with(server: TcpListener, status_line: &'static str, body: String) {
    thread::spawn(move || -> io::Result<()> {
        loop {
            let (mut stream, _) = server.accept()?;
            let mut lines = BufReader::new(stream.try_clone()?).lines();
            while lines
                .next()
                .transpose()?
                .is_some_and(|line| !line.is_empty())
            {}
            write!(
                stream,
                "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )?;
        }
    });
}

#[test]
fn probe_scaleset_omits_untrusted_http_error_bodies() -> TestResult {
    for body in [
        "HTTP://user:PASS_CANARY@127.0.0.1/bad?key=val)QUERY_CANARY#FRAG_CANARY".to_owned(),
        r#"{"url":"http:\/\/user:PASS_CANARY@host\/p?k=QUERY_CANARY"}"#.to_owned(),
        // "a" * 485 (485) + "http://user:" (12) = 497; "CANARY" sits at 497..503 (< 512), while
        // "@host" sits at byte 520 (> 512) and gets truncated off by gantry-scaleset.
        format!(
            "{}http://user:CANARY_TRUNCATED_SECRET@host/p?k=Q",
            "a".repeat(485)
        ),
        "http://c.example/https://user:CANARY@CANARY@d.example/@scope/z done".to_owned(),
    ] {
        let server = TcpListener::bind("127.0.0.1:0")?;
        let target = format!("http://{}/owner/repo", server.local_addr()?);
        respond_with(server, "400 Bad Request", body);
        let failure = failed_probe(&target, 70)?;
        assert_probe_channels(
            &target,
            &failure,
            &["HTTP 400", "127.0.0.1", "response body omitted"],
            &[],
        );
    }
    Ok(())
}

#[test]
fn probe_scaleset_omits_raw_decode_payloads() -> TestResult {
    for body in [
        r#""CANARY_INVALID_TYPE""#.to_owned(),
        r#"{"token":"CANARY_EOF""#.to_owned(),
        r#"{"token":"CANARY_SYNTAX" bogus}"#.to_owned(),
    ] {
        let server = TcpListener::bind("127.0.0.1:0")?;
        let target = format!("http://{}/owner/repo", server.local_addr()?);
        respond_with(server, "200 OK", body);
        let failure = failed_probe(&target, 70)?;
        assert_probe_channels(
            &target,
            &failure,
            &[
                "failed to decode JSON",
                "127.0.0.1",
                "line 1",
                "response body omitted",
            ],
            &[],
        );
    }
    Ok(())
}

/// Runs the `probe_connectivity` handshake on loopback, returning `service_url` as the Actions
/// service URL, and applying `final_reply` to `_apis/runtime/runnergroups`.
fn serve_nested_service(
    server: TcpListener,
    service_url: String,
    final_reply: Option<(&'static str, &'static str)>,
) {
    thread::spawn(move || -> io::Result<()> {
        loop {
            let (mut stream, _) = server.accept()?;
            let mut reader = BufReader::new(stream.try_clone()?);
            let mut request_line = String::new();
            if reader.read_line(&mut request_line)? == 0 {
                continue;
            }
            let mut content_length = 0usize;
            let mut header = String::new();
            while reader.read_line(&mut header)? > 0 {
                let trimmed = header.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((name, value)) = trimmed.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse().unwrap_or(0);
                }
                header.clear();
            }
            if content_length > 0 {
                let mut body = vec![0; content_length];
                reader.read_exact(&mut body)?;
            }

            let (status, body) = if request_line.contains("/actions/runners/registration-token") {
                ("200 OK", r#"{"token":"reg-tok"}"#.to_owned())
            } else if request_line.contains("/actions/runner-registration") {
                (
                    "200 OK",
                    format!(r#"{{"url":"{service_url}","token":"admin-tok"}}"#),
                )
            } else if let Some((status, body)) = final_reply {
                (status, body.to_owned())
            } else {
                drop(reader);
                drop(stream);
                continue;
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )?;
        }
    });
}

fn probe_nested_service(service_url: &str) -> Result<(String, ProbeFailure), Box<dyn Error>> {
    let server = TcpListener::bind("127.0.0.1:0")?;
    let addr = server.local_addr()?.to_string();
    let target = format!("http://{addr}/owner/repo");
    serve_nested_service(server, service_url.to_owned(), None);
    let failure = failed_probe(&target, 70)?;
    Ok((addr, failure))
}

#[test]
fn probe_scaleset_redacts_nested_service_endpoint_urls() -> TestResult {
    for (reply, required_extra) in [
        (
            Some(("400 Bad Request", "BODY_CANARY")),
            &["HTTP 400", "response body omitted"][..],
        ),
        (
            Some(("200 OK", r#""DECODE_CANARY""#)),
            &["failed to decode JSON", "response body omitted", "line 1"],
        ),
        (None, &["HTTP request to"]),
    ] {
        let server = TcpListener::bind("127.0.0.1:0")?;
        let addr = server.local_addr()?.to_string();
        let target = format!("http://{addr}/owner/repo");
        let service_url = format!("http://{addr}/https://user:PASS_CANARY@d.example/actions");
        serve_nested_service(server, service_url, reply);
        let failure = failed_probe(&target, 70)?;
        let mut required = vec![addr.as_str()];
        required.extend_from_slice(required_extra);
        assert_probe_channels(&target, &failure, &required, &["d.example"]);
    }

    for invalid_url in [
        "urn:PATH_CANARY/https://user:PASS_CANARY@d.example/actions",
        "http://bad..invalid/actions",
        "https://-bad.invalid:8443/actions",
        "http://127.0.0.1:0/actions",
        "http://[::1]:0/actions",
    ] {
        let (_, failure) = probe_nested_service(invalid_url)?;
        assert_probe_channels(
            invalid_url,
            &failure,
            &["HTTP request to <redacted-endpoint> failed"],
            &[
                "d.example",
                "urn:",
                "bad..invalid",
                "-bad.invalid",
                "::1",
                ":0",
            ],
        );
    }

    for (malformed_url, expected_reason) in [
        ("http://[::1/actions", "invalid IPv6 address"),
        ("http://[gggg::1]/actions", "invalid IPv6 address"),
        ("http://[::1]:99999/actions", "invalid port number"),
    ] {
        let (addr, failure) = probe_nested_service(malformed_url)?;
        let expected = format!(
            "incomplete response from http://{addr}: invalid Actions service URL: {expected_reason}"
        );
        assert_probe_channels(
            malformed_url,
            &failure,
            &[expected.as_str()],
            &["::1", "gggg", "99999"],
        );
    }

    for (service_url, expected_endpoint) in [
        (
            "http://[::1]:1/https://user:PASS_CANARY@d.example/actions",
            "http://[::1]:1",
        ),
        (
            "http://localhost:1/https://user:PASS_CANARY@d.example/actions",
            "http://localhost:1",
        ),
    ] {
        let (_, failure) = probe_nested_service(service_url)?;
        let expected = format!("HTTP request to {expected_endpoint} failed");
        assert_probe_channels(
            service_url,
            &failure,
            &[expected.as_str()],
            &["d.example", "PASS_CANARY"],
        );
    }
    Ok(())
}

#[test]
fn a_closed_stdout_is_an_error_and_not_a_panic() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let gantry = |line: &str| {
        let mut command = Command::new(gantry_bin());
        command.args(line.split(' ')).current_dir(tmp.path());
        command
    };
    assert!(gantry("init a/b").output()?.status.success());
    for line in [
        "doctor --json",
        "doctor",
        "config check --json",
        "config check",
        "firewall preview",
        "lease --state-dir s list --json",
        "lease --state-dir s list",
        "lease --state-dir s create --owner o --json",
        "lease --state-dir s create --owner o",
        "lease --state-dir s list",
        "lease --state-dir s reconcile --json",
        "lease --state-dir s reconcile",
        "init a/b --force",
    ] {
        let (reader, writer) = std::io::pipe()?;
        drop(reader);
        let out = gantry(line).stdout(writer).output()?;
        let stderr = String::from_utf8(out.stderr)?;
        assert_eq!(out.status.code(), Some(70), "{line}: {stderr}");
        assert!(stderr.contains("Broken pipe"), "{line}: {stderr}");
        assert!(!stderr.contains("panicked"), "{line}: {stderr}");
    }
    Ok(())
}

#[test]
fn help_and_version_exit_0() -> TestResult {
    for args in [
        &["--help"][..],
        &["--version"],
        &["exec", "--help"],
        &["template", "verify", "--help"],
    ] {
        let out = Command::new(gantry_bin()).args(args).output()?;
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(out.stderr.is_empty() && !out.stdout.is_empty(), "{args:?}");
    }
    let create_help = Command::new(gantry_bin())
        .args(["create", "--help"])
        .output()?;
    assert_eq!(create_help.status.code(), Some(0));
    let help_text = String::from_utf8(create_help.stdout)?;
    assert!(help_text.contains("Milestone 3"), "{help_text}");
    assert!(
        !help_text.contains("The guest reaches host brokers over vsock"),
        "{help_text}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_is_read_only_and_lease_creates_private_0700_dirs() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let fresh_doctor = tmp.path().join("doctor-fresh");
    let out = Command::new(gantry_bin())
        .args(["doctor", "--data-dir"])
        .arg(&fresh_doctor)
        .arg("--json")
        .output()?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!fresh_doctor.exists(), "doctor must not create data_dir");
    let fresh_parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(fresh_parsed["committed_memory_mib"].as_u64(), Some(0));
    assert!(
        fresh_parsed
            .as_object()
            .is_some_and(|obj| !obj.contains_key("committed_memory_error")),
        "{fresh_parsed}"
    );

    let lease_dir = tmp.path().join("lease-state");
    let list = Command::new(gantry_bin())
        .arg("lease")
        .arg("--state-dir")
        .arg(&lease_dir)
        .arg("list")
        .output()?;
    assert!(
        list.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    for path in [
        lease_dir.as_path(),
        &lease_dir.join("leases"),
        &lease_dir.join("runtime"),
    ] {
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{}", path.display());
    }

    let created = Command::new(gantry_bin())
        .arg("lease")
        .arg("--state-dir")
        .arg(&lease_dir)
        .args(["create", "--owner", "doc-check", "--memory-mib", "2048"])
        .output()?;
    assert!(
        created.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    let doctor_existing = Command::new(gantry_bin())
        .args(["doctor", "--data-dir"])
        .arg(&lease_dir)
        .arg("--json")
        .output()?;
    assert!(doctor_existing.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&doctor_existing.stdout)?;
    assert_eq!(parsed["committed_memory_mib"], 2048);

    let leases_only = tmp.path().join("leases-only");
    std::fs::create_dir_all(leases_only.join("leases"))?;
    let doctor_leases_only = Command::new(gantry_bin())
        .args(["doctor", "--data-dir"])
        .arg(&leases_only)
        .arg("--json")
        .output()?;
    assert!(doctor_leases_only.status.success());
    assert!(
        !leases_only.join("runtime").exists(),
        "doctor must not create runtime/ when leases/ already exists"
    );
    Ok(())
}

fn assert_doctor_ledger_error(dir: &std::path::Path, expected_substr: &str) -> TestResult {
    let out = Command::new(gantry_bin())
        .args(["doctor", "--data-dir"])
        .arg(dir)
        .arg("--json")
        .output()?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        parsed.get("committed_memory_mib"),
        Some(&serde_json::Value::Null),
        "{parsed}"
    );
    assert_eq!(
        parsed.get("fallback_capacity"),
        Some(&serde_json::Value::Null),
        "{parsed}"
    );
    assert!(
        parsed["committed_memory_error"]
            .as_str()
            .is_some_and(|err| !err.is_empty() && err.contains(expected_substr)),
        "{parsed}"
    );
    Ok(())
}

#[test]
fn doctor_reports_corrupt_or_unreadable_lease_ledger() -> TestResult {
    let tmp = tempfile::tempdir()?;

    let corrupt_dir = tmp.path().join("corrupt");
    std::fs::create_dir_all(corrupt_dir.join("leases"))?;
    std::fs::write(corrupt_dir.join("leases/l_bad.json"), "{not json")?;
    assert_doctor_ledger_error(&corrupt_dir, "corrupt lease")?;

    let corrupt_text = Command::new(gantry_bin())
        .args(["doctor", "--data-dir"])
        .arg(&corrupt_dir)
        .output()?;
    assert!(corrupt_text.status.success());
    let text = String::from_utf8(corrupt_text.stdout)?;
    assert!(
        text.contains("lease-ledger") && text.contains("corrupt lease"),
        "{text}"
    );
    assert!(!text.contains("committed=0 MiB"), "{text}");

    let file_leases_dir = tmp.path().join("file-leases");
    std::fs::create_dir_all(&file_leases_dir)?;
    std::fs::write(file_leases_dir.join("leases"), "not a directory")?;
    assert_doctor_ledger_error(&file_leases_dir, "")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let is_root = Command::new("id")
            .arg("-u")
            .output()
            .is_ok_and(|out| out.status.success() && out.stdout.trim_ascii() == b"0");
        if !is_root {
            let unreadable_dir = tmp.path().join("unreadable");
            let leases = unreadable_dir.join("leases");
            std::fs::create_dir_all(&leases)?;
            std::fs::set_permissions(&leases, std::fs::Permissions::from_mode(0o000))?;
            let result = assert_doctor_ledger_error(&unreadable_dir, "");
            let _ = std::fs::set_permissions(&leases, std::fs::Permissions::from_mode(0o700));
            result?;
        }
    }
    Ok(())
}

const TEST_ROOTFS_SHA: &str = "b84f226b8b9f41131d31db0ad153a2f6787fc386b466b70e3c5414a3d8781405";
const TEST_ROOTFS_TAMPERED_SHA: &str =
    "782e631c06ccfaf24c5393b5ead20ace3132730f7c1622b05859e9ab516bdc31";
const TEST_VMLINUZ_SHA: &str = "42f083196bf0997a4f9c37295e311eb5012aa59e383c15b8ba466070af14cd8f";
const TEST_INITRD_SHA: &str = "624440d5da7863dae160ded89728f18f353557a2e0f73ab137b7bd9272fde195";

fn write_test_template(
    templates_dir: &std::path::Path,
) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let tpl = templates_dir.join("linux-vm");
    std::fs::create_dir_all(&tpl)?;
    for name in ["rootfs.raw", "vmlinuz", "initrd.img"] {
        std::fs::write(tpl.join(name), name)?;
    }
    let manifest = serde_json::json!({
        "schema": "gantry.template/v1",
        "os": "linux",
        "boot": {"kind": "linux-direct", "kernel_path": "vmlinuz",
                 "initramfs_path": "initrd.img", "base_rootfs_path": "rootfs.raw"},
        "sha256": {
            "rootfs.raw": TEST_ROOTFS_SHA,
            "vmlinuz": TEST_VMLINUZ_SHA,
            "initrd.img": TEST_INITRD_SHA,
        },
    });
    std::fs::write(tpl.join("manifest.json"), manifest.to_string())?;
    Ok(tpl)
}

#[test]
fn template_verify_succeeds_and_handles_broken_pipe() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let templates_dir = tmp.path().join("templates");
    write_test_template(&templates_dir)?;

    let ok_json = Command::new(gantry_bin())
        .args(["template", "verify", "linux-vm", "--templates-dir"])
        .arg(&templates_dir)
        .arg("--json")
        .output()?;
    assert!(
        ok_json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_json.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&ok_json.stdout)?;
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["total_bytes"], 27);
    assert_eq!(parsed["files"].as_array().map(Vec::len), Some(3));

    let ok_text = Command::new(gantry_bin())
        .args(["template", "verify", "linux-vm", "--templates-dir"])
        .arg(&templates_dir)
        .output()?;
    assert!(ok_text.status.success());
    let text = String::from_utf8(ok_text.stdout)?;
    assert!(text.contains("Verified template linux-vm"), "{text}");
    assert!(text.contains(TEST_ROOTFS_SHA), "{text}");

    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let broken = Command::new(gantry_bin())
        .args(["template", "verify", "linux-vm", "--templates-dir"])
        .arg(&templates_dir)
        .stdout(writer)
        .output()?;
    let broken_stderr = String::from_utf8(broken.stderr)?;
    assert_eq!(broken.status.code(), Some(70), "{broken_stderr}");
    assert!(broken_stderr.contains("Broken pipe"), "{broken_stderr}");
    Ok(())
}

#[test]
fn template_verify_reports_mismatch_usage_and_io_errors() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let templates_dir = tmp.path().join("templates");
    let tpl = write_test_template(&templates_dir)?;

    let bad_dir = templates_dir.to_string_lossy().into_owned();
    for name in ["../bad", "missing"] {
        let err = failure(
            &[
                "template",
                "verify",
                name,
                "--templates-dir",
                &bad_dir,
                "--json",
            ],
            tmp.path(),
            2,
        )?;
        assert_eq!(err["outcome_kind"], "usage", "{err}");
    }

    std::fs::write(tpl.join("rootfs.raw"), "rootfs.raX")?;
    let mismatch_json = failure(
        &[
            "template",
            "verify",
            "linux-vm",
            "--templates-dir",
            &bad_dir,
            "--json",
        ],
        tmp.path(),
        77,
    )?;
    assert_eq!(mismatch_json["outcome_kind"], "policy_denied");
    assert_eq!(mismatch_json["retryable"], false);
    let message = mismatch_json["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("rootfs.raw")
            && message.contains(TEST_ROOTFS_SHA)
            && message.contains(TEST_ROOTFS_TAMPERED_SHA),
        "{mismatch_json}"
    );
    failure(
        &[
            "template",
            "verify",
            "linux-vm",
            "--templates-dir",
            &bad_dir,
        ],
        tmp.path(),
        77,
    )?;

    let manifest_path = tpl.join("manifest.json");
    let valid_manifest = std::fs::read_to_string(&manifest_path)?;
    let mut nul_manifest: serde_json::Value = serde_json::from_str(&valid_manifest)?;
    nul_manifest["sha256"]["bad\0key"] = serde_json::json!("d".repeat(64));
    std::fs::write(&manifest_path, nul_manifest.to_string())?;
    let nul_err = failure(
        &[
            "template",
            "verify",
            "linux-vm",
            "--templates-dir",
            &bad_dir,
            "--json",
        ],
        tmp.path(),
        2,
    )?;
    assert_eq!(nul_err["outcome_kind"], "usage", "{nul_err}");
    std::fs::write(&manifest_path, valid_manifest)?;

    #[cfg(unix)]
    {
        let is_root = Command::new("id")
            .arg("-u")
            .output()
            .is_ok_and(|out| out.status.success() && out.stdout.trim_ascii() == b"0");
        if !is_root {
            assert_template_unreadable_exit_70(tmp.path(), &bad_dir, &tpl.join("vmlinuz"))?;
            assert_template_unreadable_exit_70(tmp.path(), &bad_dir, &manifest_path)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn assert_template_unreadable_exit_70(
    cwd: &std::path::Path,
    templates_dir: &str,
    path: &std::path::Path,
) -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let orig_mode = std::fs::metadata(path)?.permissions().mode();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000))?;
    let result = failure(
        &[
            "template",
            "verify",
            "linux-vm",
            "--templates-dir",
            templates_dir,
            "--json",
        ],
        cwd,
        70,
    );
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(orig_mode))?;
    let err = result?;
    assert_eq!(err["outcome_kind"], "infra_failed");
    let message = err["message"].as_str().unwrap_or_default();
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("expected UTF-8 filename")?;
    assert!(
        message.contains(&format!("(linux-vm: {file_name})")),
        "{err}"
    );
    Ok(())
}

fn assert_template_verify_dir(
    args: &[&str],
    extra_arg: Option<&std::path::Path>,
    env_state: Option<&std::path::Path>,
    expected_dir: &std::path::Path,
) -> TestResult {
    let mut cmd = Command::new(gantry_bin());
    cmd.args(args);
    if let Some(path) = extra_arg {
        cmd.arg(path);
    }
    cmd.arg("--json");
    match env_state {
        None => {
            cmd.env_remove("GANTRY_STATE_DIR");
        }
        Some(dir) => {
            cmd.env("GANTRY_STATE_DIR", dir);
        }
    }
    let out = cmd.output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["ok"], true);
    assert_eq!(
        parsed["dir"],
        std::fs::canonicalize(expected_dir)?
            .to_string_lossy()
            .as_ref()
    );
    Ok(())
}

#[test]
fn template_verify_resolves_state_dir_and_templates_dir_precedence() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let absent = tmp.path().join("absent-state");
    let env_state = tmp.path().join("env-state");
    let flag_state = tmp.path().join("flag-state");
    let override_templates = tmp.path().join("override-templates");
    write_test_template(&env_state.join("templates"))?;
    write_test_template(&flag_state.join("templates"))?;
    write_test_template(&override_templates)?;

    for name in ["windows", "linux-vm"] {
        let missing = Command::new(gantry_bin())
            .args(["template", "verify", name, "--json"])
            .env("GANTRY_STATE_DIR", &absent)
            .output()?;
        assert_eq!(
            missing.status.code(),
            Some(2),
            "name={name} stderr={}",
            String::from_utf8_lossy(&missing.stderr)
        );
        let err: serde_json::Value = serde_json::from_slice(&missing.stdout)?;
        assert_eq!(err["outcome_kind"], "usage", "{err}");
    }

    assert_template_verify_dir(
        &["template", "verify", "linux-vm"],
        None,
        Some(&env_state),
        &env_state.join("templates/linux-vm"),
    )?;
    assert_template_verify_dir(
        &["template", "verify", "linux-vm", "--state-dir"],
        Some(&flag_state),
        Some(&absent),
        &flag_state.join("templates/linux-vm"),
    )?;
    assert_template_verify_dir(
        &[
            "template",
            "verify",
            "linux-vm",
            "--state-dir",
            absent.to_str().ok_or("non-UTF-8 temp path")?,
            "--templates-dir",
        ],
        Some(&override_templates),
        Some(&absent),
        &override_templates.join("linux-vm"),
    )?;

    assert_template_verify_default_fallback()
}

fn assert_template_verify_default_fallback() -> TestResult {
    let probe = format!("nonexistent-fallback-probe-{}", std::process::id());
    let expected = std::path::Path::new("/var/tmp/gantry")
        .join("templates")
        .join(&probe)
        .display()
        .to_string();
    let baseline = Command::new(gantry_bin())
        .args([
            "template",
            "verify",
            &probe,
            "--state-dir",
            "/var/tmp/gantry",
            "--json",
        ])
        .env_remove("GANTRY_STATE_DIR")
        .output()?;
    let baseline_code = baseline.status.code();
    assert!(
        matches!(baseline_code, Some(2 | 70)),
        "baseline status={baseline_code:?} stderr={}",
        String::from_utf8_lossy(&baseline.stderr)
    );
    let baseline_json: serde_json::Value = serde_json::from_slice(&baseline.stdout)?;
    for env_value in [None, Some("")] {
        let mut cmd = Command::new(gantry_bin());
        cmd.args(["template", "verify", &probe, "--json"]);
        match env_value {
            None => {
                cmd.env_remove("GANTRY_STATE_DIR");
            }
            Some(val) => {
                cmd.env("GANTRY_STATE_DIR", val);
            }
        }
        let out = cmd.output()?;
        let stderr = String::from_utf8(out.stderr)?;
        assert_eq!(
            out.status.code(),
            baseline_code,
            "env={env_value:?} {stderr}"
        );
        let err: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(err["outcome_kind"], baseline_json["outcome_kind"], "{err}");
        assert_eq!(err["message"], baseline_json["message"], "{err}");
        let message = err["message"].as_str().unwrap_or_default();
        assert!(message.contains(&expected), "env={env_value:?} {err}");
        assert!(stderr.contains(&expected), "env={env_value:?} {stderr}");
    }
    Ok(())
}

#[test]
fn vm_ssh_config_emits_hardened_stanzas_and_validates_inputs() -> TestResult {
    let both = Command::new(gantry_bin())
        .args(["vm", "ssh-config"])
        .output()?;
    assert!(
        both.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&both.stderr)
    );
    let text = String::from_utf8(both.stdout)?;
    for name in ["linux-vm", "windows-vm"] {
        assert!(text.contains(&format!("Host {name}\n")), "{text}");
        assert!(
            text.contains(&format!("    HostKeyAlias {name}\n")),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "    ProxyCommand gantry vm proxy {name} --port %p \
                 --known-hosts='~/.ssh/known_hosts.vms'\n"
            )),
            "{text}"
        );
    }
    for directive in [
        "    Port 22\n",
        "    ForwardAgent no\n",
        "    ClearAllForwardings yes\n",
        "    IdentitiesOnly yes\n",
        "    IdentityAgent none\n",
        "    ForwardX11 no\n",
        "    PermitLocalCommand no\n",
        "    Tunnel no\n",
        "    HashKnownHosts no\n",
        "    StrictHostKeyChecking accept-new\n",
        "    UserKnownHostsFile ~/.ssh/known_hosts.vms\n",
    ] {
        assert!(
            text.contains(directive),
            "missing {directive:?} in:\n{text}"
        );
    }

    let only_win = Command::new(gantry_bin())
        .args(["vm", "ssh-config", "windows"])
        .output()?;
    assert!(only_win.status.success());
    let win_text = String::from_utf8(only_win.stdout)?;
    assert!(win_text.contains("Host windows-vm\n") && !win_text.contains("Host linux-vm\n"));

    for special_kh in ["/dev/null", "none"] {
        let out = Command::new(gantry_bin())
            .args(["vm", "ssh-config", "linux", "--known-hosts", special_kh])
            .output()?;
        assert!(out.status.success());
        let kh_text = String::from_utf8(out.stdout)?;
        assert!(
            kh_text.contains(&format!("    UserKnownHostsFile {special_kh}\n"))
                && !kh_text.contains("--known-hosts="),
            "{special_kh}: {kh_text}"
        );
    }

    assert_vm_ssh_config_custom_quoting()?;
    assert_vm_ssh_config_invalid_and_broken_pipe()
}

fn assert_vm_ssh_config_custom_quoting() -> TestResult {
    let custom = Command::new(gantry_bin())
        .args([
            "vm",
            "ssh-config",
            "linux",
            "--user",
            "alice",
            "--identity-file",
            "/tmp/my keys/id_ed25519",
            "--known-hosts",
            "/tmp/my hosts/vms",
            "--proxy-bin",
            "/tmp/it's bin/gantry",
            "--state-dir",
            "/tmp/my state",
            "--socket",
            "/tmp/my sock/gantryd.sock",
        ])
        .output()?;
    assert!(
        custom.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&custom.stderr)
    );
    let custom_text = String::from_utf8(custom.stdout)?;
    assert!(custom_text.contains("    User alice\n"), "{custom_text}");
    assert!(
        custom_text.contains("    IdentityFile \"/tmp/my keys/id_ed25519\"\n"),
        "{custom_text}"
    );
    assert!(
        custom_text.contains("    UserKnownHostsFile \"/tmp/my hosts/vms\"\n"),
        "{custom_text}"
    );
    assert!(
        custom_text.contains(
            "    ProxyCommand '/tmp/it'\\''s bin/gantry' vm proxy linux-vm --port %p \
             --state-dir='/tmp/my state' --socket='/tmp/my sock/gantryd.sock' \
             --known-hosts='/tmp/my hosts/vms'\n"
        ),
        "{custom_text}"
    );
    Ok(())
}

const INVALID_SSH_CONFIG_CASES: &[(&[&str], &str)] = &[
    (
        &["vm", "ssh-config", "--user", "bad\nline"],
        "invalid SSH user",
    ),
    (
        &["vm", "ssh-config", "--user", "bad user"],
        "invalid SSH user",
    ),
    (&["vm", "ssh-config", "--user=-leading"], "invalid SSH user"),
    (&["vm", "ssh-config", "--user", "pct%u"], "invalid SSH user"),
    (
        &["vm", "ssh-config", "--user", "bad\\user"],
        "invalid SSH user",
    ),
    (
        &["vm", "ssh-config", "--user", "bad$user"],
        "invalid SSH user",
    ),
    (
        &["vm", "ssh-config", "--identity-file", "bad\"quote"],
        "invalid path for --identity-file",
    ),
    (
        &["vm", "ssh-config", "--identity-file", "/tmp/it's/key"],
        "invalid path for --identity-file",
    ),
    (
        &["vm", "ssh-config", "--identity-file", "/tmp/dir\\"],
        "invalid path for --identity-file",
    ),
    (
        &["vm", "ssh-config", "--identity-file", "/tmp/${HOME}/key"],
        "invalid path for --identity-file",
    ),
    (
        &["vm", "ssh-config", "--identity-file", "bad%h"],
        "invalid path for --identity-file",
    ),
    (
        &["vm", "ssh-config", "--identity-file", "bad\npath"],
        "invalid path for --identity-file",
    ),
    (
        &["vm", "ssh-config", "--known-hosts", "bad%p"],
        "invalid path for --known-hosts",
    ),
    (
        &["vm", "ssh-config", "--known-hosts", "/tmp/${HOME}/hosts"],
        "invalid path for --known-hosts",
    ),
    (
        &["vm", "ssh-config", "--known-hosts", "~other/hosts"],
        "invalid path for --known-hosts",
    ),
    (
        &["vm", "ssh-config", "--known-hosts", "/tmp/it's/hosts"],
        "invalid path for --known-hosts",
    ),
    (
        &["vm", "ssh-config", "--proxy-bin", "bad%p"],
        "invalid value for --proxy-bin",
    ),
    (
        &["vm", "ssh-config", "--proxy-bin=-dash"],
        "invalid value for --proxy-bin",
    ),
    (
        &["vm", "ssh-config", "--proxy-bin", "bad\nbin"],
        "invalid value for --proxy-bin",
    ),
    (
        &["vm", "ssh-config", "--state-dir", "bad%h"],
        "invalid value for --state-dir",
    ),
    (
        &["vm", "ssh-config", "--state-dir", "bad\nstate"],
        "invalid value for --state-dir",
    ),
    (
        &["vm", "ssh-config", "--socket", "bad%h"],
        "invalid value for --socket",
    ),
];

fn assert_vm_ssh_config_invalid_and_broken_pipe() -> TestResult {
    let valid = Command::new(gantry_bin())
        .args(["vm", "ssh-config", "--user", "alice"])
        .output()?;
    assert!(
        valid.status.success(),
        "valid control failed: {}",
        String::from_utf8_lossy(&valid.stderr)
    );

    for (args, expected_msg) in INVALID_SSH_CONFIG_CASES {
        let out = Command::new(gantry_bin()).args(*args).output()?;
        let stderr = String::from_utf8(out.stderr)?;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(out.stdout.is_empty(), "{args:?}: unexpected stdout");
        assert!(
            stderr.contains(expected_msg) && !stderr.contains("unexpected argument"),
            "{args:?}: expected {expected_msg:?} in {stderr:?}"
        );
    }

    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let broken = Command::new(gantry_bin())
        .args(["vm", "ssh-config"])
        .stdout(writer)
        .output()?;
    let broken_stderr = String::from_utf8(broken.stderr)?;
    assert_eq!(broken.status.code(), Some(70), "{broken_stderr}");
    assert!(broken_stderr.contains("Broken pipe"), "{broken_stderr}");
    Ok(())
}

fn assert_openssh_enforced_vm(cfg_path: &std::path::Path, vm: &str, kh_text: &str) -> TestResult {
    let out = Command::new("ssh")
        .args(["-G", "-F"])
        .arg(cfg_path)
        .args(["-L", "7070:127.0.0.1:70", vm])
        .output()?;
    assert!(
        out.status.success(),
        "vm={vm} stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let resolved = String::from_utf8(out.stdout)?;
    let lines: Vec<&str> = resolved.lines().collect();
    for required in [
        "forwardagent no",
        "clearallforwardings yes",
        "identitiesonly yes",
        "identityagent none",
        "forwardx11 no",
        "permitlocalcommand no",
        "hashknownhosts no",
        "stricthostkeychecking accept-new",
        "user tester",
        "identityfile /tmp/my#keys/id=1",
    ] {
        assert!(
            lines.contains(&required),
            "vm={vm} missing {required:?} in:\n{resolved}"
        );
    }
    assert!(
        lines.contains(&format!("userknownhostsfile {kh_text}").as_str()),
        "vm={vm} missing userknownhostsfile:\n{resolved}"
    );
    assert!(
        lines.contains(&format!("hostkeyalias {vm}").as_str()),
        "vm={vm} missing hostkeyalias:\n{resolved}"
    );
    assert!(
        lines
            .iter()
            .any(|l| *l == "tunnel no" || *l == "tunnel false"),
        "vm={vm} missing tunnel no/false:\n{resolved}"
    );
    let expected_proxy = format!(
        "proxycommand '/tmp/my bin/gantry' vm proxy {vm} --port %p \
         --state-dir='/tmp/my state' --known-hosts='{kh_text}'"
    );
    assert!(
        lines.contains(&expected_proxy.as_str()),
        "vm={vm} expected {expected_proxy:?} in:\n{resolved}"
    );
    for forbidden in ["localforward ", "remoteforward ", "dynamicforward "] {
        assert!(
            !lines.iter().any(|l| l.starts_with(forbidden)),
            "vm={vm} kept forbidden {forbidden:?} in:\n{resolved}"
        );
    }
    Ok(())
}

#[test]
fn vm_ssh_config_is_enforced_by_real_openssh() -> TestResult {
    let has_ssh = Command::new("ssh")
        .arg("-V")
        .output()
        .is_ok_and(|out| out.status.success());
    if !has_ssh {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let known_hosts = tmp.path().join("my hosts/vms");
    let generated = Command::new(gantry_bin())
        .args([
            "vm",
            "ssh-config",
            "--user",
            "tester",
            "--identity-file",
            "/tmp/my#keys/id=1",
            "--known-hosts",
        ])
        .arg(&known_hosts)
        .args([
            "--proxy-bin",
            "/tmp/my bin/gantry",
            "--state-dir",
            "/tmp/my state",
        ])
        .output()?;
    assert!(
        generated.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let mut cfg = String::from_utf8(generated.stdout)?;
    cfg.push_str(
        "\nHost *\n\
         \x20   ForwardAgent yes\n\
         \x20   ForwardX11 yes\n\
         \x20   LocalForward 8080 127.0.0.1:80\n\
         \x20   RemoteForward 9090 127.0.0.1:90\n\
         \x20   PermitLocalCommand yes\n\
         \x20   Tunnel yes\n",
    );
    let cfg_path = tmp.path().join("ssh_config");
    std::fs::write(&cfg_path, cfg)?;

    let kh_text = known_hosts.to_string_lossy();
    for vm in ["linux-vm", "windows-vm"] {
        assert_openssh_enforced_vm(&cfg_path, vm, &kh_text)?;
    }
    Ok(())
}
