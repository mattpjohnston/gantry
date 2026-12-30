#![forbid(unsafe_code)]
//! The `gantry` command. Exit codes are those of [`GantryExitCode`]. With `--json`, stdout carries
//! one JSON document, also for errors, and everything meant for people goes to stderr.

mod args;
mod daemon;
mod format;
mod legacy;
mod request;
mod vm;

use std::env;
use std::ffi::OsString;
use std::process::ExitCode;

use clap::Parser;
use gantry_daemon::{DaemonError, DaemonRequest};
use gantry_vm::GantryExitCode;

use crate::args::{Cli, Commands, DaemonAction};
use crate::format::{diagnose, print, print_json, summarize};

#[tokio::main]
async fn main() -> ExitCode {
    let json = wants_json(env::args_os());
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => return explain(&err, json),
    };
    match run(cli.command).await {
        Ok(code) => ExitCode::from(code),
        Err(err) => report(&err, json),
    }
}

/// Whether `--json` was given, also if the rest of the command line is invalid. What follows `--`
/// belongs to the guest.
fn wants_json(args: impl Iterator<Item = OsString>) -> bool {
    args.take_while(|arg| arg != "--")
        .any(|arg| arg == "--json")
}

async fn run(command: Commands) -> Result<u8, DaemonError> {
    let (connection, request) = match command {
        Commands::Host(command) => return legacy::run(command).await.map(|()| 0),
        Commands::Vm { action } => return vm::run(action).await,
        Commands::Daemon { action } => match action {
            DaemonAction::Serve(args) => return daemon::serve(args).await.map(|()| 0),
            DaemonAction::Ping(connection) => (connection, DaemonRequest::Ping),
            DaemonAction::Reconcile(connection) => (connection, DaemonRequest::Reconcile),
            DaemonAction::Stop(connection) => (connection, DaemonRequest::Shutdown),
        },
        Commands::Lease(command) => command.into_request()?,
    };
    let response = daemon::call(&connection.target, &request).await?;
    format::respond(&request, response, connection.json)
}

/// Prints help, the version, or what is wrong with the command line.
fn explain(err: &clap::Error, json: bool) -> ExitCode {
    let shown = err.print();
    if !err.use_stderr() {
        return shown.map_or_else(|err| report(&err.into(), json), |()| ExitCode::SUCCESS);
    }
    if json {
        let text = err.render().to_string();
        let err = DaemonError::new(GantryExitCode::Usage, text.trim());
        let _ = print_json(&err);
    }
    ExitCode::from(GantryExitCode::Usage as u8)
}

fn report(err: &DaemonError, json: bool) -> ExitCode {
    diagnose(err);
    let printed = match &err.receipt {
        Some(receipt) if json => print_json(receipt),
        Some(receipt) => print(&summarize(receipt)),
        None if json => print_json(err),
        None => Ok(()),
    };
    if let Err(err) = printed {
        diagnose(err);
    }
    ExitCode::from(err.exit_code as u8)
}
