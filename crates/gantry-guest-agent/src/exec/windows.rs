use gantry_guest_protocol::SecretEnv;
use std::{
    collections::BTreeMap, env, io, os::windows::process::ExitStatusExt, path::PathBuf,
    process::ExitStatus,
};
use tokio::{fs::File, task::JoinHandle};
use win_custody::{Job, JobLimits, Launch, anonymous_pipe};

// Launch passes an explicit application path to CreateProcess.
pub(crate) fn executable(name: &str, search: Option<&str>) -> PathBuf {
    let mut path = PathBuf::from(name);
    if path.extension().is_none() {
        path.set_extension("exe");
    }
    if path.components().count() == 1 {
        let inherited = env::var_os("PATH");
        for dirs in [search.map(std::ffi::OsStr::new), inherited.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Some(found) = env::split_paths(dirs)
                .map(|dir| dir.join(&path))
                .find(|candidate| candidate.is_file())
            {
                return found;
            }
        }
    }
    path
}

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
        let search = env
            .iter()
            .chain(&secret_env.0)
            .rev()
            .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
            .map(|(_, value)| value.as_str());
        let mut command = Launch::new(executable(&argv[0], search));
        command.args(&argv[1..]);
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
