use crate::windows_command::plan_launch;
use gantry_guest_protocol::SecretEnv;
use std::{
    collections::BTreeMap,
    env, io,
    os::windows::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::ExitStatus,
};
use tokio::{fs::File, task::JoinHandle};
use win_custody::{Job, JobLimits, Launch, anonymous_pipe};

pub(super) struct Group {
    // Dropping the exec future on disconnect closes the only job handle.
    job: Option<Job>,
    exit: JoinHandle<io::Result<ExitStatus>>,
}

impl Group {
    pub(super) fn spawn(
        argv: &[String],
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        secret_env: SecretEnv,
    ) -> io::Result<(Self, File, File, File)> {
        let inherited_path: Vec<PathBuf> =
            env::var_os("PATH").map_or_else(Vec::new, |raw| env::split_paths(&raw).collect());
        let comspec = env::var_os("ComSpec").map(PathBuf::from);
        let plan = plan_launch(
            argv,
            cwd.as_deref().map(Path::new),
            &env,
            &secret_env.0,
            comspec.as_deref(),
            &inherited_path,
            true,
            Path::is_file,
        )?;
        let mut command = Launch::new(plan.program);
        command.args(plan.args);
        command.create_no_window(plan.create_no_window);
        if let Some(dir) = cwd {
            command.current_dir(dir);
        }
        for (key, value) in env.into_iter().chain(secret_env.0) {
            command.env(key, value);
        }
        let job = Job::create(&JobLimits::new().kill_on_close(true))?;
        let (input, stdin) = anonymous_pipe()?;
        let (stdout, output) = anonymous_pipe()?;
        let (stderr, error) = anonymous_pipe()?;
        // Assign at creation so even an immediately spawned descendant belongs
        // to the job. Drop the service's copies of the child ends before reads.
        let child = command
            .stdin(&input)
            .stdout(&output)
            .stderr(&error)
            .spawn_in_job(&job)?;
        let exit = tokio::task::spawn_blocking(move || {
            child.wait(None)?;
            let code = child
                .exit_code()?
                .ok_or_else(|| io::Error::other("missing process exit code"))?;
            Ok(ExitStatus::from_raw(code))
        });
        Ok((
            Self {
                job: Some(job),
                exit,
            },
            File::from_std(stdin.into()),
            File::from_std(stdout.into()),
            File::from_std(stderr.into()),
        ))
    }

    pub(super) fn kill(&mut self) {
        if let Some(job) = self.job.take() {
            // Closing alone reports exit code 0 on Windows 11. Preserve the
            // previous kill status, with kill-on-close as the fallback.
            let _ = job.terminate(1);
        }
    }

    pub(super) async fn wait(&mut self) -> io::Result<ExitStatus> {
        (&mut self.exit).await?
    }
}
