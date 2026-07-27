//! Bounded, policy-locked OCI execution for dynamic-analysis jobs.
//!
//! This crate deliberately builds an argument vector and invokes the container
//! engine directly. No command is ever routed through a shell.

pub mod hyperv;

use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_IMAGE: &str = "flence-runtime:1";
pub const DEFAULT_MEMORY_MIB: u64 = 256;
pub const DEFAULT_CPU_MILLIS: u64 = 1_000;
pub const DEFAULT_PIDS_LIMIT: u32 = 64;
pub const DEFAULT_OUTPUT_LIMIT: usize = 64 * 1024;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

const DEFAULT_SCRATCH_MIB: u64 = 256;
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(20);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);
const PROCESS_STOP_TIMEOUT: Duration = Duration::from_secs(2);
const CAPTURE_TAIL_BYTES: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackendProbe {
    pub version: String,
    pub guest_os: String,
    pub guest_architecture: String,
    pub image_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchRequest {
    pub job_key: String,
    pub staged_input_dir: PathBuf,
    pub arguments: Vec<OsString>,
    pub timeout: Duration,
}

impl LaunchRequest {
    #[must_use]
    pub fn new(job_key: impl Into<String>, staged_input_dir: impl Into<PathBuf>) -> Self {
        Self {
            job_key: job_key.into(),
            staged_input_dir: staged_input_dir.into(),
            arguments: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CapturedOutput {
    pub bytes: Vec<u8>,
    /// The final bytes are retained separately so the service can validate a
    /// trusted entrypoint completion record even when the display prefix was
    /// truncated.
    pub tail: Vec<u8>,
    pub truncated: bool,
}

impl CapturedOutput {
    #[must_use]
    pub fn as_lossy(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchOutput {
    pub exit_code: Option<i32>,
    pub stdout: CapturedOutput,
    pub stderr: CapturedOutput,
    pub elapsed: Duration,
    pub timed_out: bool,
}

#[derive(Debug)]
pub enum SandboxError {
    InvalidRequest(String),
    BackendUnavailable(String),
    Spawn {
        program: PathBuf,
        source: io::Error,
    },
    Monitor(String),
    Cancelled {
        stdout: Box<CapturedOutput>,
        stderr: Box<CapturedOutput>,
        cleanup_error: Option<String>,
    },
}

impl fmt::Display for SandboxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => {
                write!(formatter, "invalid sandbox request: {message}")
            }
            Self::BackendUnavailable(message) => {
                write!(formatter, "OCI backend is unavailable: {message}")
            }
            Self::Spawn { program, source } => {
                write!(formatter, "could not start {}: {source}", program.display())
            }
            Self::Monitor(message) => {
                write!(formatter, "sandbox process monitor failed: {message}")
            }
            Self::Cancelled { cleanup_error, .. } => {
                formatter.write_str("sandbox execution was cancelled")?;
                if let Some(error) = cleanup_error {
                    write!(formatter, "; forced container cleanup failed: {error}")?;
                }
                Ok(())
            }
        }
    }
}

impl Error for SandboxError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Spawn { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DockerLauncher {
    executable: PathBuf,
    image: String,
    output_limit: usize,
    poll_interval: Duration,
}

impl DockerLauncher {
    #[must_use]
    pub fn new(executable: impl Into<PathBuf>, image: impl Into<String>) -> Self {
        Self {
            executable: executable.into(),
            image: image.into(),
            output_limit: DEFAULT_OUTPUT_LIMIT,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }

    #[must_use]
    pub fn image(&self) -> &str {
        &self.image
    }

    #[must_use]
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    #[must_use]
    pub const fn memory_mib(&self) -> u64 {
        DEFAULT_MEMORY_MIB
    }

    #[must_use]
    pub const fn cpu_millis(&self) -> u64 {
        DEFAULT_CPU_MILLIS
    }

    #[must_use]
    pub const fn pids_limit(&self) -> u32 {
        DEFAULT_PIDS_LIMIT
    }

    #[must_use]
    pub const fn output_limit(&self) -> usize {
        self.output_limit
    }

    #[must_use]
    pub const fn default_timeout(&self) -> Duration {
        DEFAULT_TIMEOUT
    }

    /// Checks that the Docker-compatible daemon is reachable and the pinned
    /// local image exists. The launcher never pulls images implicitly.
    pub fn probe(&self) -> Result<BackendProbe, SandboxError> {
        self.validate_configuration()?;
        let version = self.run_probe([
            OsString::from("version"),
            OsString::from("--format"),
            OsString::from("{{.Server.Version}}|{{.Server.Os}}|{{.Server.Arch}}"),
        ])?;
        let version_text = version.stdout.as_lossy();
        let fields: Vec<_> = version_text.trim().split('|').collect();
        if fields.len() != 3 || fields.iter().any(|field| field.is_empty()) {
            return Err(SandboxError::BackendUnavailable(
                "backend returned an invalid version response".into(),
            ));
        }
        if !supported_runtime_platform(fields[1], fields[2]) {
            return Err(SandboxError::BackendUnavailable(format!(
                "runtime image requires a linux/amd64 daemon, found {}/{}",
                fields[1], fields[2]
            )));
        }
        let image = self.run_probe([
            OsString::from("image"),
            OsString::from("inspect"),
            OsString::from("--format"),
            OsString::from("{{.Id}}|{{.Os}}|{{.Architecture}}"),
            OsString::from(&self.image),
        ])?;
        let image_text = image.stdout.as_lossy();
        let image_fields: Vec<_> = image_text.trim().split('|').collect();
        if image_fields.len() != 3 || !supported_runtime_platform(image_fields[1], image_fields[2])
        {
            return Err(SandboxError::BackendUnavailable(
                "runtime image is not linux/amd64".into(),
            ));
        }
        let image_id = image_fields[0].to_owned();
        let valid_image_id = image_id
            .strip_prefix("sha256:")
            .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if !valid_image_id {
            return Err(SandboxError::BackendUnavailable(
                "runtime image did not resolve to a SHA-256 image ID".into(),
            ));
        }
        Ok(BackendProbe {
            version: fields[0].to_owned(),
            guest_os: "linux".into(),
            guest_architecture: "x86_64".into(),
            image_id,
        })
    }

    /// Builds the exact arguments passed to the container engine. Target
    /// arguments are appended only after the image name, so strings beginning
    /// with `--` cannot change the container policy.
    pub fn build_argv(&self, request: &LaunchRequest) -> Result<Vec<OsString>, SandboxError> {
        self.validate_configuration()?;
        validate_request(request)?;
        let name = container_name(&request.job_key)?;
        let mount = bind_mount_argument(&request.staged_input_dir)?;
        let cpu = format_cpu_limit(DEFAULT_CPU_MILLIS);
        let scratch = format!(
            "/scratch:rw,nosuid,nodev,size={}m,uid=65534,gid=65534,mode=0700",
            DEFAULT_SCRATCH_MIB
        );
        let mut arguments = vec![
            OsString::from("run"),
            OsString::from("--rm"),
            OsString::from("--name"),
            OsString::from(name),
            OsString::from("--label"),
            OsString::from("com.flence.managed=true"),
            OsString::from("--label"),
            OsString::from(format!("com.flence.job={}", request.job_key)),
            OsString::from("--log-driver"),
            OsString::from("none"),
            OsString::from("--pull"),
            OsString::from("never"),
            OsString::from("--network"),
            OsString::from("none"),
            OsString::from("--read-only"),
            OsString::from("--cap-drop"),
            OsString::from("ALL"),
            OsString::from("--security-opt"),
            OsString::from("no-new-privileges=true"),
            OsString::from("--user"),
            OsString::from("65534:65534"),
            OsString::from("--memory"),
            OsString::from(format!("{}m", DEFAULT_MEMORY_MIB)),
            OsString::from("--memory-swap"),
            OsString::from(format!("{}m", DEFAULT_MEMORY_MIB)),
            OsString::from("--cpus"),
            OsString::from(cpu),
            OsString::from("--pids-limit"),
            OsString::from(DEFAULT_PIDS_LIMIT.to_string()),
            OsString::from("--ulimit"),
            OsString::from("nofile=64:64"),
            OsString::from("--ulimit"),
            OsString::from("core=0"),
            OsString::from("--stop-timeout"),
            OsString::from("1"),
            OsString::from("--init"),
            OsString::from("--tmpfs"),
            OsString::from(scratch),
            OsString::from("--mount"),
            mount,
            OsString::from(&self.image),
        ];
        arguments.extend(request.arguments.iter().cloned());
        Ok(arguments)
    }

    /// Runs one container with bounded output, wall-clock timeout, cooperative
    /// cancellation polling, and forced cleanup after abnormal termination.
    pub fn launch(
        &self,
        request: &LaunchRequest,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<LaunchOutput, SandboxError> {
        let arguments = self.build_argv(request)?;
        let input = request.staged_input_dir.join("input.blob");
        if !input.is_file() {
            return Err(SandboxError::InvalidRequest(format!(
                "staged input is not a regular file: {}",
                input.display()
            )));
        }
        let name = container_name(&request.job_key)?;
        // Remove a stale container left by a crashed prior attempt of this
        // same persisted job. The name is derived only from a validated job ID.
        self.force_remove(&name).map_err(|error| {
            SandboxError::Monitor(format!(
                "could not establish a clean container slot before launch: {error}"
            ))
        })?;
        let start = Instant::now();
        let mut command = Command::new(&self.executable);
        command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        lock_command_environment(&mut command);
        let child = command.spawn().map_err(|source| SandboxError::Spawn {
            program: self.executable.clone(),
            source,
        })?;
        let monitored = match monitor_child(
            child,
            self.output_limit,
            request.timeout,
            self.poll_interval,
            &mut cancelled,
        ) {
            Ok(monitored) => monitored,
            Err(error) => {
                let cleanup = self.force_remove(&name).err();
                let message = match cleanup {
                    Some(cleanup) => format!("{error}; forced container cleanup failed: {cleanup}"),
                    None => error.to_string(),
                };
                return Err(SandboxError::Monitor(message));
            }
        };
        match monitored {
            Monitored::Exited {
                status,
                stdout,
                stderr,
            } => Ok(LaunchOutput {
                exit_code: status.code(),
                stdout,
                stderr,
                elapsed: start.elapsed(),
                timed_out: false,
            }),
            Monitored::Stopped {
                reason: StopReason::TimedOut,
                stdout,
                stderr,
            } => {
                let cleanup_error = self.force_remove(&name).err();
                if let Some(error) = cleanup_error {
                    return Err(SandboxError::Monitor(format!(
                        "execution timed out and forced container cleanup failed: {error}"
                    )));
                }
                Ok(LaunchOutput {
                    exit_code: None,
                    stdout,
                    stderr,
                    elapsed: start.elapsed(),
                    timed_out: true,
                })
            }
            Monitored::Stopped {
                reason: StopReason::Cancelled,
                stdout,
                stderr,
            } => Err(SandboxError::Cancelled {
                stdout: Box::new(stdout),
                stderr: Box::new(stderr),
                cleanup_error: self.force_remove(&name).err(),
            }),
        }
    }

    fn validate_configuration(&self) -> Result<(), SandboxError> {
        if self.executable.as_os_str().is_empty() {
            return Err(SandboxError::InvalidRequest(
                "container engine executable is empty".into(),
            ));
        }
        if !self.executable.is_absolute() {
            return Err(SandboxError::InvalidRequest(
                "container engine executable must be an absolute path".into(),
            ));
        }
        if self.image.trim().is_empty()
            || self.image.chars().any(char::is_whitespace)
            || self.image.chars().any(char::is_control)
        {
            return Err(SandboxError::InvalidRequest(
                "container image reference is empty or contains whitespace/control characters"
                    .into(),
            ));
        }
        if self.output_limit == 0 {
            return Err(SandboxError::InvalidRequest(
                "output limit must be non-zero".into(),
            ));
        }
        Ok(())
    }

    fn run_probe<const N: usize>(
        &self,
        arguments: [OsString; N],
    ) -> Result<LaunchOutput, SandboxError> {
        let mut command = Command::new(&self.executable);
        command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        lock_command_environment(&mut command);
        let child = command.spawn().map_err(|source| SandboxError::Spawn {
            program: self.executable.clone(),
            source,
        })?;
        let start = Instant::now();
        match monitor_child(
            child,
            self.output_limit,
            PROBE_TIMEOUT,
            self.poll_interval,
            &mut || false,
        )? {
            Monitored::Exited {
                status,
                stdout,
                stderr,
            } if status.success() => Ok(LaunchOutput {
                exit_code: status.code(),
                stdout,
                stderr,
                elapsed: start.elapsed(),
                timed_out: false,
            }),
            Monitored::Exited { status, stderr, .. } => {
                Err(SandboxError::BackendUnavailable(format!(
                    "backend command exited with {status}: {}",
                    stderr.as_lossy().trim()
                )))
            }
            Monitored::Stopped { .. } => Err(SandboxError::BackendUnavailable(
                "backend probe timed out".into(),
            )),
        }
    }

    fn force_remove(&self, name: &str) -> Result<(), String> {
        let removal = self.run_cleanup_command([
            OsString::from("rm"),
            OsString::from("--force"),
            OsString::from(name),
        ])?;
        let removal_error = match removal {
            Monitored::Exited { status, .. } if status.success() => None,
            Monitored::Exited { status, stderr, .. } => Some(format!(
                "cleanup command exited with {status}: {}",
                stderr.as_lossy().trim()
            )),
            Monitored::Stopped { .. } => Some("cleanup command timed out".into()),
        };
        let verification = self.run_cleanup_command([
            OsString::from("container"),
            OsString::from("ls"),
            OsString::from("--all"),
            OsString::from("--quiet"),
            OsString::from("--filter"),
            OsString::from(format!("name=^/{name}$")),
        ])?;
        match verification {
            Monitored::Exited { status, stdout, .. }
                if status.success() && stdout.as_lossy().trim().is_empty() =>
            {
                Ok(())
            }
            Monitored::Exited { status, stdout, .. } if status.success() => {
                let id = stdout.as_lossy();
                Err(format!(
                    "container remained after forced cleanup (id {})",
                    id.trim()
                ))
            }
            Monitored::Exited { status, stderr, .. } => Err(format!(
                "could not verify container cleanup ({status}): {}{}",
                stderr.as_lossy().trim(),
                removal_error
                    .as_deref()
                    .map_or_else(String::new, |error| format!("; {error}"))
            )),
            Monitored::Stopped { .. } => Err(format!(
                "container cleanup verification timed out{}",
                removal_error
                    .as_deref()
                    .map_or_else(String::new, |error| format!("; {error}"))
            )),
        }
    }

    fn run_cleanup_command<const N: usize>(
        &self,
        arguments: [OsString; N],
    ) -> Result<Monitored, String> {
        let mut command = Command::new(&self.executable);
        command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        lock_command_environment(&mut command);
        let child = command.spawn().map_err(|error| error.to_string())?;
        monitor_child(
            child,
            16 * 1024,
            CLEANUP_TIMEOUT,
            DEFAULT_POLL_INTERVAL,
            &mut || false,
        )
        .map_err(|error| error.to_string())
    }
}

fn lock_command_environment(command: &mut Command) {
    command.env_clear();
    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", system_root);
    }
}

impl Default for DockerLauncher {
    fn default() -> Self {
        Self::new(default_docker_executable(), DEFAULT_IMAGE)
    }
}

#[cfg(windows)]
fn default_docker_executable() -> PathBuf {
    PathBuf::from(r"C:\Program Files\Docker\Docker\resources\bin\docker.exe")
}

#[cfg(not(windows))]
fn default_docker_executable() -> PathBuf {
    PathBuf::from("/usr/bin/docker")
}

fn validate_request(request: &LaunchRequest) -> Result<(), SandboxError> {
    if request.timeout.is_zero() {
        return Err(SandboxError::InvalidRequest(
            "wall-clock timeout must be non-zero".into(),
        ));
    }
    if !request.staged_input_dir.is_absolute() {
        return Err(SandboxError::InvalidRequest(
            "staged input directory must be absolute".into(),
        ));
    }
    Ok(())
}

fn container_name(job_key: &str) -> Result<String, SandboxError> {
    if job_key.is_empty() || job_key.len() > 96 {
        return Err(SandboxError::InvalidRequest(
            "job key must contain 1 to 96 bytes".into(),
        ));
    }
    if !job_key
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(SandboxError::InvalidRequest(
            "job key contains a character that is unsafe in a container name".into(),
        ));
    }
    let normalized: String = job_key
        .chars()
        .take(96)
        .map(|character| match character {
            '_' | '.' => '-',
            other => other.to_ascii_lowercase(),
        })
        .collect();
    Ok(format!("flence-{normalized}"))
}

fn bind_mount_argument(path: &Path) -> Result<OsString, SandboxError> {
    let rendered = path.as_os_str().to_string_lossy();
    if rendered.contains(',') || rendered.contains('\0') {
        return Err(SandboxError::InvalidRequest(
            "staged input directory contains a character unsupported by Docker --mount".into(),
        ));
    }
    Ok(OsString::from(format!(
        "type=bind,source={rendered},target=/input,readonly"
    )))
}

fn format_cpu_limit(cpu_millis: u64) -> String {
    format!("{}.{:03}", cpu_millis / 1_000, cpu_millis % 1_000)
}

fn supported_runtime_platform(os: &str, architecture: &str) -> bool {
    os.eq_ignore_ascii_case("linux")
        && (architecture.eq_ignore_ascii_case("amd64")
            || architecture.eq_ignore_ascii_case("x86_64"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopReason {
    TimedOut,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PollAction {
    Continue,
    Stop(StopReason),
}

fn poll_action(elapsed: Duration, timeout: Duration, cancelled: bool) -> PollAction {
    if cancelled {
        PollAction::Stop(StopReason::Cancelled)
    } else if elapsed >= timeout {
        PollAction::Stop(StopReason::TimedOut)
    } else {
        PollAction::Continue
    }
}

enum Monitored {
    Exited {
        status: ExitStatus,
        stdout: CapturedOutput,
        stderr: CapturedOutput,
    },
    Stopped {
        reason: StopReason,
        stdout: CapturedOutput,
        stderr: CapturedOutput,
    },
}

fn monitor_child(
    mut child: Child,
    output_limit: usize,
    timeout: Duration,
    poll_interval: Duration,
    cancelled: &mut impl FnMut() -> bool,
) -> Result<Monitored, SandboxError> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SandboxError::Monitor("child stdout was unavailable".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SandboxError::Monitor("child stderr was unavailable".into()))?;
    let stdout_reader = thread::spawn(move || capture_reader(stdout, output_limit));
    let stderr_reader = thread::spawn(move || capture_reader(stderr, output_limit));
    let start = Instant::now();
    let completion = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok((Some(status), None)),
            Ok(None) => match poll_action(start.elapsed(), timeout, cancelled()) {
                PollAction::Continue => thread::sleep(poll_interval),
                PollAction::Stop(reason) => {
                    if let Err(error) = stop_child_with_deadline(&mut child, poll_interval) {
                        reap_child_async(child, stdout_reader, stderr_reader);
                        return Err(SandboxError::Monitor(error));
                    }
                    break Ok((None, Some(reason)));
                }
            },
            Err(error) => break Err(error),
        }
    };
    let stdout = stdout_reader
        .join()
        .map_err(|_| SandboxError::Monitor("stdout reader panicked".into()))?
        .map_err(|error| SandboxError::Monitor(format!("could not read stdout: {error}")))?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| SandboxError::Monitor("stderr reader panicked".into()))?
        .map_err(|error| SandboxError::Monitor(format!("could not read stderr: {error}")))?;
    let (status, reason) = completion
        .map_err(|error| SandboxError::Monitor(format!("could not wait for child: {error}")))?;
    match (status, reason) {
        (Some(status), None) => Ok(Monitored::Exited {
            status,
            stdout,
            stderr,
        }),
        (None, Some(reason)) => Ok(Monitored::Stopped {
            reason,
            stdout,
            stderr,
        }),
        _ => Err(SandboxError::Monitor(
            "child completed without an exit status or stop reason".into(),
        )),
    }
}

fn reap_child_async(
    mut child: Child,
    stdout_reader: thread::JoinHandle<io::Result<CapturedOutput>>,
    stderr_reader: thread::JoinHandle<io::Result<CapturedOutput>>,
) {
    let _ = thread::Builder::new()
        .name("flence-container-cli-reaper".into())
        .spawn(move || {
            loop {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => {
                        let _ = child.kill();
                        thread::sleep(DEFAULT_POLL_INTERVAL);
                    }
                }
            }
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
        });
}

fn stop_child_with_deadline(child: &mut Child, poll_interval: Duration) -> Result<(), String> {
    let kill_error = child.kill().err();
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if start.elapsed() < PROCESS_STOP_TIMEOUT => thread::sleep(poll_interval),
            Ok(None) => {
                let detail = kill_error.as_ref().map_or_else(String::new, |error| {
                    format!("; initial kill failed: {error}")
                });
                return Err(format!(
                    "container CLI did not stop within {} ms{detail}",
                    PROCESS_STOP_TIMEOUT.as_millis()
                ));
            }
            Err(error) => return Err(format!("could not observe container CLI shutdown: {error}")),
        }
    }
}

fn capture_reader(mut reader: impl Read, limit: usize) -> io::Result<CapturedOutput> {
    let mut output = CapturedOutput {
        bytes: Vec::with_capacity(limit.min(16 * 1024)),
        tail: Vec::with_capacity(CAPTURE_TAIL_BYTES),
        truncated: false,
    };
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = limit.saturating_sub(output.bytes.len());
        let retained = count.min(remaining);
        output.bytes.extend_from_slice(&buffer[..retained]);
        output.truncated |= retained < count;
        retain_tail(&mut output.tail, &buffer[..count]);
    }
    Ok(output)
}

fn retain_tail(tail: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() >= CAPTURE_TAIL_BYTES {
        tail.clear();
        tail.extend_from_slice(&bytes[bytes.len() - CAPTURE_TAIL_BYTES..]);
        return;
    }
    let overflow = tail
        .len()
        .saturating_add(bytes.len())
        .saturating_sub(CAPTURE_TAIL_BYTES);
    if overflow != 0 {
        tail.drain(..overflow);
    }
    tail.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::io::Cursor;

    fn absolute_stage() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\flence-stage\job-1")
        } else {
            PathBuf::from("/flence-stage/job-1")
        }
    }

    #[test]
    fn docker_arguments_lock_every_security_control() {
        let launcher = DockerLauncher::default();
        let request = LaunchRequest::new("job-ABC_1", absolute_stage());
        let arguments = launcher.build_argv(&request).unwrap();
        let mount = format!(
            "type=bind,source={},target=/input,readonly",
            absolute_stage().display()
        );
        let expected: Vec<OsString> = [
            "run",
            "--rm",
            "--name",
            "flence-job-abc-1",
            "--label",
            "com.flence.managed=true",
            "--label",
            "com.flence.job=job-ABC_1",
            "--log-driver",
            "none",
            "--pull",
            "never",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges=true",
            "--user",
            "65534:65534",
            "--memory",
            "256m",
            "--memory-swap",
            "256m",
            "--cpus",
            "1.000",
            "--pids-limit",
            "64",
            "--ulimit",
            "nofile=64:64",
            "--ulimit",
            "core=0",
            "--stop-timeout",
            "1",
            "--init",
            "--tmpfs",
            "/scratch:rw,nosuid,nodev,size=256m,uid=65534,gid=65534,mode=0700",
            "--mount",
        ]
        .into_iter()
        .map(OsString::from)
        .chain([OsString::from(mount), OsString::from(DEFAULT_IMAGE)])
        .collect();
        assert_eq!(arguments, expected);
    }

    #[test]
    fn hostile_target_arguments_remain_separate_after_the_image() {
        let launcher = DockerLauncher::default();
        let mut request = LaunchRequest::new("job-hostile", absolute_stage());
        request.arguments = [
            "--network=host",
            "$(touch owned)",
            "value; rm -rf /",
            "argument with spaces",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let arguments = launcher.build_argv(&request).unwrap();
        let image = arguments
            .iter()
            .position(|argument| argument == OsStr::new(DEFAULT_IMAGE))
            .unwrap();
        assert_eq!(&arguments[image + 1..], request.arguments);
        assert_eq!(
            arguments
                .iter()
                .filter(|item| *item == "--network=host")
                .count(),
            1
        );
    }

    #[test]
    fn output_is_bounded_but_the_reader_drains_to_eof() {
        let output = capture_reader(Cursor::new(b"0123456789"), 4).unwrap();
        assert_eq!(output.bytes, b"0123");
        assert_eq!(output.tail, b"0123456789");
        assert!(output.truncated);

        let complete = capture_reader(Cursor::new(b"okay"), 4).unwrap();
        assert_eq!(complete.bytes, b"okay");
        assert_eq!(complete.tail, b"okay");
        assert!(!complete.truncated);
    }

    #[test]
    fn capture_tail_retains_only_the_final_bytes() {
        let input = vec![b'x'; CAPTURE_TAIL_BYTES + 20];
        let output = capture_reader(Cursor::new(&input), 4).unwrap();
        assert_eq!(output.tail.len(), CAPTURE_TAIL_BYTES);
        assert_eq!(output.tail, input[20..]);
    }

    #[test]
    fn timeout_and_cancellation_decisions_are_deterministic() {
        let timeout = Duration::from_secs(2);
        assert_eq!(
            poll_action(Duration::from_millis(1999), timeout, false),
            PollAction::Continue
        );
        assert_eq!(
            poll_action(timeout, timeout, false),
            PollAction::Stop(StopReason::TimedOut)
        );
        assert_eq!(
            poll_action(Duration::ZERO, timeout, true),
            PollAction::Stop(StopReason::Cancelled)
        );
        assert_eq!(
            poll_action(timeout, timeout, true),
            PollAction::Stop(StopReason::Cancelled),
            "cancellation remains distinguishable at the timeout boundary"
        );
    }

    #[test]
    fn runtime_platform_is_limited_to_the_image_supported_guest() {
        assert!(supported_runtime_platform("linux", "amd64"));
        assert!(supported_runtime_platform("LINUX", "x86_64"));
        assert!(!supported_runtime_platform("windows", "amd64"));
        assert!(!supported_runtime_platform("linux", "arm64"));
    }

    #[test]
    fn invalid_names_paths_and_timeouts_are_rejected() {
        let launcher = DockerLauncher::default();
        let mut request = LaunchRequest::new("../escape", absolute_stage());
        assert!(launcher.build_argv(&request).is_err());
        request.job_key = "job-safe".into();
        request.timeout = Duration::ZERO;
        assert!(launcher.build_argv(&request).is_err());
        request.timeout = DEFAULT_TIMEOUT;
        request.staged_input_dir = PathBuf::from("relative");
        assert!(launcher.build_argv(&request).is_err());
    }

    #[test]
    fn relative_container_engine_executable_is_rejected() {
        let launcher = DockerLauncher::new("docker", DEFAULT_IMAGE);
        let request = LaunchRequest::new("job-safe", absolute_stage());
        assert!(launcher.build_argv(&request).is_err());
    }
}
