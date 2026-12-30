//! What the daemon commands print.

use std::fmt::{Display, Write as _};
use std::io::{self, Write as _};

use gantry_daemon::{
    DaemonError, DaemonRequest, DaemonResponse, ExecResult, PlanKind, RUN_PLAN_SCHEMA_V1,
};
use gantry_vm::{
    GantryExitCode, GantryReceipt, LeaseRecord, LeaseState, ScreenshotEvidence, now_epoch_secs,
};
use serde::Serialize;

pub(crate) fn print(text: &str) -> Result<(), DaemonError> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    Ok(stdout.flush()?)
}

pub(crate) fn print_json(value: &impl Serialize) -> Result<(), DaemonError> {
    let text = serde_json::to_string_pretty(value).map_err(io::Error::from)?;
    print(&format!("{text}\n"))
}

/// Writes a line to stderr. Unlike `eprintln!` it does not panic if nobody reads it.
pub(crate) fn note(line: impl Display) {
    let _ = writeln!(io::stderr(), "{line}");
}

pub(crate) fn diagnose(problem: impl Display) {
    note(format_args!("gantry: {problem}"));
}

/// Prints the response and returns the exit code.
pub(crate) fn respond(
    request: &DaemonRequest,
    response: DaemonResponse,
    json: bool,
) -> Result<u8, DaemonError> {
    if !answers(request, &response) {
        return Err(unexpected());
    }
    match response {
        DaemonResponse::RunPlanned { plan } => {
            print_json(&plan)?;
            Ok(GantryExitCode::Ok as u8)
        }
        DaemonResponse::RunFinished { receipt, message } => {
            if let Some(message) = message {
                diagnose(message);
            }
            let printed = if json {
                print_json(&receipt)
            } else {
                print(&summarize(&receipt))
            };
            // A code that is out of range says nothing, least of all success.
            let code = u8::try_from(receipt.exit_code);
            exit_with(code.unwrap_or(GantryExitCode::Undetermined as u8), printed)
        }
        DaemonResponse::ExecFinished(result) => {
            let printed = if json {
                print_json(&result)
            } else {
                let _ = io::stderr().write_all(result.stderr.as_bytes());
                print(&result.stdout)
            };
            explain_exec(&result);
            exit_with(result.exit_code as u8, printed)
        }
        response => {
            let text = describe(&response)?;
            let printed = if json {
                print_json(&response)
            } else {
                print(&text)
            };
            let code = match &response {
                DaemonResponse::Reconciled { pending, .. } if !pending.is_empty() => {
                    diagnose(format_args!(
                        "leases still pending: {}; gantryd will retry them",
                        pending.len()
                    ));
                    GantryExitCode::Undetermined
                }
                _ => GantryExitCode::Ok,
            };
            exit_with(code as u8, printed)
        }
    }
}

/// Whether the response is of the kind that the request asks for.
fn answers(request: &DaemonRequest, response: &DaemonResponse) -> bool {
    use {DaemonRequest as Req, DaemonResponse as Res};
    if let Res::RunPlanned { plan } = response {
        return plan.schema == RUN_PLAN_SCHEMA_V1
            && matches!(
                (request, plan.kind),
                (Req::PlanRun { .. }, PlanKind::Run) | (Req::PlanLease(_), PlanKind::Lease)
            );
    }
    matches!(
        (request, response),
        (Req::Ping, Res::Pong { .. })
            | (Req::Run { .. }, Res::RunFinished { .. })
            | (Req::CreateLease { .. }, Res::LeaseCreated { .. })
            | (Req::ListLeases { .. }, Res::Leases { .. })
            | (Req::InspectLease { .. }, Res::Lease { .. })
            | (Req::SyncIn { .. } | Req::SyncOut { .. }, Res::Synced { .. })
            | (Req::Diff { .. }, Res::DiffReady { .. })
            | (Req::Exec(_), Res::ExecFinished(_))
            | (Req::GuiLaunch { .. }, Res::GuiLaunched { .. })
            | (Req::Screenshot { .. }, Res::ScreenshotSaved { .. })
            | (Req::DestroyLease { .. }, Res::LeaseDestroyed { .. })
            | (Req::Reconcile, Res::Reconciled { .. })
            | (Req::Shutdown, Res::ShuttingDown)
    )
}

/// The request may have been carried out all the same.
fn unexpected() -> DaemonError {
    DaemonError::new(
        GantryExitCode::Undetermined,
        "unexpected response from gantryd",
    )
}

/// Output that cannot be written is a failure, unless the command failed already. Reporting that as
/// `infra_failed` would invite the caller to run it again.
fn exit_with(code: u8, printed: Result<(), DaemonError>) -> Result<u8, DaemonError> {
    match printed {
        Err(err) if code != GantryExitCode::Ok as u8 => {
            diagnose(err);
            Ok(code)
        }
        printed => printed.map(|()| code),
    }
}

fn explain_exec(result: &ExecResult) {
    if result.exit_code != GantryExitCode::Ok {
        diagnose(&result.detail);
    }
    if result.truncated {
        diagnose("the output is incomplete");
    }
}

fn describe(response: &DaemonResponse) -> Result<String, DaemonError> {
    Ok(match response {
        DaemonResponse::Pong {
            schema,
            version,
            admission,
        } => format!(
            "gantryd {version} answers ({schema}, {} admission)\n",
            name(admission)
        ),
        DaemonResponse::LeaseCreated { lease, created } => format!(
            "{} lease {} (owner={}, os={}, backend={}, state={})\n",
            if *created { "Created" } else { "Reused" },
            lease.lease_id,
            lease.owner,
            name(&lease.os),
            lease.backend,
            name(&lease.state),
        ),
        DaemonResponse::Lease {
            lease,
            vm_state,
            cede_pause,
        } => {
            let mut fields = Fields::of(lease);
            fields.add(
                "vm_state",
                match vm_state {
                    Some(state) => name(state),
                    None if lease.pid.is_none() => "no VM".to_owned(),
                    None => "unknown".to_owned(),
                },
            );
            fields.add(
                "cede_pause",
                format_args!(
                    "{} ({} pauses, {} ms in total)",
                    if cede_pause.paused {
                        "paused"
                    } else {
                        "not paused"
                    },
                    cede_pause.pause_count,
                    cede_pause.pause_total_ms
                ),
            );
            fields.0
        }
        DaemonResponse::Synced { archive_bytes } => {
            format!("Copied an archive of {archive_bytes} bytes\n")
        }
        DaemonResponse::DiffReady {
            diff_path,
            diff_bytes,
        } => format!("Wrote {} ({diff_bytes} bytes)\n", diff_path.display()),
        DaemonResponse::GuiLaunched { pid, desktop_state } => format!(
            "Launched {} (desktop: {})\n",
            pid.map_or_else(|| "the program".to_owned(), |pid| format!("PID {pid}")),
            name(desktop_state)
        ),
        DaemonResponse::ScreenshotSaved { screenshot } => format!("Saved {}\n", shot(screenshot)),
        DaemonResponse::LeaseDestroyed { lease } => format!(
            "Destroyed the VM of lease {} (state={})\n",
            lease.lease_id,
            name(&lease.state)
        ),
        DaemonResponse::Reconciled { released, pending } => {
            let mut fields = Fields::default();
            fields.add("released", list(released));
            fields.add("pending", list(pending));
            fields.0
        }
        DaemonResponse::ShuttingDown => "gantryd is shutting down\n".to_owned(),
        _ => return Err(unexpected()),
    })
}

/// A receipt for people.
pub(crate) fn summarize(receipt: &GantryReceipt) -> String {
    let (host, guest) = (&receipt.host_observed, &receipt.guest_reported);
    let mut fields = Fields::default();
    fields.add("lease_id", &receipt.lease_id);
    fields.add("owner", &receipt.owner);
    fields.add("os", name(&receipt.os));
    fields.add("backend", &receipt.backend);
    fields.add("outcome", &receipt.outcome_kind);
    fields.add("exit_code", receipt.exit_code);
    if let Some(code) = guest.exit_code {
        fields.add("guest_exit_code", code);
    }
    fields.add("destroyed", host.destroyed);
    if let Some(until) = host.kept_until_epoch_s {
        let left = until.saturating_sub(now_epoch_secs());
        fields.add("kept_until", format_args!("{until} (for {left} s)"));
    }
    fields.add("vcpus", host.effective_vcpus);
    fields.add("memory", format_args!("{} MiB", host.effective_memory_mib));
    fields.add("egress", &host.egress_mode);
    if let Some(digest) = &host.image_digest {
        fields.add("image_digest", digest);
    }
    let (started, finished) = (host.started_at_epoch_s, host.finished_at_epoch_s);
    let elapsed = finished.saturating_sub(started);
    fields.add("started_at", started);
    fields.add(
        "finished_at",
        format_args!("{finished} (after {elapsed} s)"),
    );
    if let Some(state) = &host.desktop_state {
        fields.add("desktop_state", state);
    }
    if let Some(dir) = &host.artifact_dir {
        fields.add("artifact_dir", dir.display());
    }
    for screenshot in host.screenshots.iter().chain(&guest.screenshots) {
        fields.add("screenshot", shot(screenshot));
    }
    if let Some(path) = &host.diff_path {
        fields.add("diff_path", path.display());
    }
    if !receipt.permitted_next_actions.is_empty() {
        fields.add("next_actions", list(&receipt.permitted_next_actions));
    }
    let mut text = fields.0;
    for (stream, tail) in [
        ("stdout", &guest.stdout_tail),
        ("stderr", &guest.stderr_tail),
    ] {
        if let Some(tail) = tail.as_deref().filter(|tail| !tail.is_empty()) {
            let _ = writeln!(
                text,
                "--- guest {stream} ---\n{}",
                tail.trim_end_matches('\n')
            );
        }
    }
    text
}

/// Lines with a name and a value.
#[derive(Default)]
struct Fields(String);

impl Fields {
    fn add(&mut self, name: &str, value: impl Display) {
        let _ = writeln!(self.0, "{name:<16} {value}");
    }

    fn of(lease: &LeaseRecord) -> Self {
        let mut fields = Self::default();
        fields.add("lease_id", &lease.lease_id);
        fields.add("owner", &lease.owner);
        fields.add("os", name(&lease.os));
        fields.add("backend", &lease.backend);
        fields.add("vcpus", lease.vcpus);
        fields.add("memory_mib", lease.memory_mib);
        fields.add("state", name(&lease.state));
        if lease.state != LeaseState::Released {
            let left = lease.hard_deadline_epoch_s.saturating_sub(now_epoch_secs());
            fields.add("hard_ttl_left", format_args!("{left} s"));
        }
        if let Some(dir) = &lease.artifact_dir {
            fields.add("artifact_dir", dir.display());
        }
        fields
    }
}

fn shot(screenshot: &ScreenshotEvidence) -> String {
    let path = screenshot.path.display();
    let source = name(&screenshot.source);
    match (screenshot.width, screenshot.height) {
        (Some(width), Some(height)) => format!("{path} ({source}, {width}x{height})"),
        _ => format!("{path} ({source})"),
    }
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        return "none".to_owned();
    }
    items.join(", ")
}

/// The name of a unit variant in the JSON output.
fn name(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".to_owned(),
    }
}
