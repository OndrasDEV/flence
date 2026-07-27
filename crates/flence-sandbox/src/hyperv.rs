//! Native Windows dynamic analysis in disposable Hyper-V virtual machines.
//!
//! The launcher never places an artifact in a host command line and never
//! mounts a host directory in the guest. A fixed, embedded PowerShell control
//! program consumes bounded JSON, uses PowerShell Direct as the only channel,
//! and removes the VM plus its differencing disk before returning a terminal
//! job outcome.

use std::env;
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use super::{CapturedOutput, Monitored, StopReason, monitor_child};

pub const HYPERV_MEMORY_MIB: u64 = 4_096;
pub const HYPERV_CPU_MILLIS: u64 = 2_000;
pub const HYPERV_PROCESSOR_COUNT: u8 = 2;
pub const HYPERV_OUTPUT_LIMIT: usize = 64 * 1024;
pub const HYPERV_TARGET_TIMEOUT: Duration = Duration::from_secs(60);
pub const HYPERV_BOOT_TIMEOUT: Duration = Duration::from_secs(120);
pub const HYPERV_HOST_TIMEOUT: Duration = Duration::from_secs(210);
pub const HYPERV_MAX_CHILD_VHDX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
pub const HYPERV_MINIMUM_FREE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

const HOST_OUTPUT_LIMIT: usize = 512 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const HOST_SCRIPT: &str = include_str!("../assets/hyperv-host.ps1");
const PROBE_PREFIX: &str = "FLENCE_HYPERV_PROBE:";
const RESULT_PREFIX: &str = "FLENCE_HYPERV_RESULT:";
const CLEANUP_PREFIX: &str = "FLENCE_HYPERV_CLEANUP:";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HyperVConfig {
    pub powershell_executable: PathBuf,
    pub module_manifest: PathBuf,
    pub base_vhdx: PathBuf,
    pub image_manifest: PathBuf,
    pub credential_file: PathBuf,
    pub work_root: PathBuf,
}

impl HyperVConfig {
    pub fn from_environment() -> Result<Self, HyperVError> {
        // Do not trust the caller's mutable SystemRoot environment variable to
        // select the executable that receives the privileged control script.
        let system_root = PathBuf::from(r"C:\Windows");
        Ok(Self {
            powershell_executable: system_root
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe"),
            module_manifest: system_root
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("Modules")
                .join("Hyper-V")
                .join("Hyper-V.psd1"),
            base_vhdx: required_path("FLENCE_HYPERV_BASE_VHDX")?,
            image_manifest: required_path("FLENCE_HYPERV_IMAGE_MANIFEST")?,
            credential_file: required_path("FLENCE_HYPERV_CREDENTIAL")?,
            work_root: required_path("FLENCE_HYPERV_WORK_ROOT")?,
        })
    }
}

fn required_path(variable: &str) -> Result<PathBuf, HyperVError> {
    env::var_os(variable)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            HyperVError::InvalidConfiguration(format!("{variable} must contain an absolute path"))
        })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HyperVProbe {
    pub module_version: String,
    pub windows_build: String,
    pub image_id: String,
    pub image_name: String,
    pub runner_version: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HyperVLaunchRequest {
    pub job_key: String,
    pub staged_input: PathBuf,
    pub input_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HyperVLaunchOutput {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration: Duration,
    pub stdout: CapturedOutput,
    pub stderr: CapturedOutput,
}

#[derive(Debug)]
pub enum HyperVError {
    InvalidConfiguration(String),
    BackendUnavailable(String),
    Io { context: String, source: io::Error },
    Monitor(String),
    Protocol(String),
    Cancelled,
    Cleanup(String),
}

impl fmt::Display for HyperVError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(message) => {
                write!(formatter, "invalid Hyper-V configuration: {message}")
            }
            Self::BackendUnavailable(message) => {
                write!(formatter, "Hyper-V backend is unavailable: {message}")
            }
            Self::Io { context, source } => write!(formatter, "{context}: {source}"),
            Self::Monitor(message) => write!(formatter, "Hyper-V monitor failed: {message}"),
            Self::Protocol(message) => write!(formatter, "invalid Hyper-V result: {message}"),
            Self::Cancelled => formatter.write_str("Hyper-V execution was cancelled"),
            Self::Cleanup(message) => write!(formatter, "Hyper-V cleanup failed: {message}"),
        }
    }
}

impl Error for HyperVError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HyperVLauncher {
    config: HyperVConfig,
}

impl HyperVLauncher {
    #[must_use]
    pub const fn new(config: HyperVConfig) -> Self {
        Self { config }
    }

    pub fn from_environment() -> Result<Self, HyperVError> {
        HyperVConfig::from_environment().map(Self::new)
    }

    #[must_use]
    pub const fn memory_mib(&self) -> u64 {
        HYPERV_MEMORY_MIB
    }

    #[must_use]
    pub const fn cpu_millis(&self) -> u64 {
        HYPERV_CPU_MILLIS
    }

    #[must_use]
    pub const fn output_limit(&self) -> usize {
        HYPERV_OUTPUT_LIMIT
    }

    #[must_use]
    pub const fn target_timeout(&self) -> Duration {
        HYPERV_TARGET_TIMEOUT
    }

    pub fn probe(&self) -> Result<HyperVProbe, HyperVError> {
        let _lock = self.acquire_work_root_lock()?;
        self.reconcile_owned_state()?;
        let manifest = self.verify_configuration_and_image()?;
        let control = self.control_path("probe");
        let request = HostRequest::probe(&self.config, &manifest);
        let request_digest = write_json(&control, &request)?;
        let monitored = self.invoke(
            &control,
            &request_digest,
            &self.config.work_root,
            CONTROL_TIMEOUT,
            &mut || false,
        );
        let _ = fs::remove_file(&control);
        let monitored = monitored?;
        match monitored {
            Monitored::Exited {
                status,
                stdout,
                stderr: _,
            } if status.success() => {
                let record: ProbeRecord = parse_record(&stdout, PROBE_PREFIX)?;
                if record.schema != "flence.hyperv.probe.v1" || record.network_adapter_count != 0 {
                    return Err(HyperVError::Protocol(
                        "probe returned the wrong schema or an unsafe template network state"
                            .into(),
                    ));
                }
                Ok(HyperVProbe {
                    module_version: record.module_version,
                    windows_build: manifest.windows_build,
                    image_id: format!("sha256:{}", manifest.base_vhdx_sha256),
                    image_name: manifest.name,
                    runner_version: manifest.runner_version,
                })
            }
            Monitored::Exited { status, stderr, .. } => {
                Err(HyperVError::BackendUnavailable(format!(
                    "control probe exited with {status}: {}",
                    bounded_error(&stderr)
                )))
            }
            Monitored::Stopped { .. } => Err(HyperVError::BackendUnavailable(
                "control probe timed out".into(),
            )),
        }
    }

    pub fn launch(
        &self,
        request: &HyperVLaunchRequest,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<HyperVLaunchOutput, HyperVError> {
        validate_job_key(&request.job_key)?;
        if !request.staged_input.is_absolute() || !request.staged_input.is_file() {
            return Err(HyperVError::InvalidConfiguration(
                "staged Hyper-V input must be an absolute regular file".into(),
            ));
        }
        let _lock = self.acquire_work_root_lock()?;
        self.reconcile_owned_state()?;
        let manifest = self.verify_configuration_and_image()?;
        let input_hex = qualified_digest_hex(&request.input_digest)?;
        let paths = JobPaths::new(&self.config.work_root, &request.job_key)?;
        if paths.directory.exists() {
            return Err(HyperVError::BackendUnavailable(format!(
                "owned state already exists for {}; reconcile it before running another job",
                request.job_key
            )));
        }
        fs::create_dir(&paths.directory).map_err(|source| HyperVError::Io {
            context: format!(
                "could not create Hyper-V job directory {}",
                paths.directory.display()
            ),
            source,
        })?;

        let nonce = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let owner = OwnerRecord::new(&request.job_key, &paths, &self.config);
        let guest = GuestRequest {
            schema: "flence.hyperv.request.v1",
            job_id: &request.job_key,
            nonce: &nonce,
            input_sha256: input_hex,
            arguments: &[],
            timeout_ms: HYPERV_TARGET_TIMEOUT.as_millis() as u64,
            output_limit_bytes: HYPERV_OUTPUT_LIMIT as u64,
        };
        let host_request_digest = (|| {
            write_json(&paths.owner, &owner)?;
            let guest_request_digest = write_json(&paths.guest_request, &guest)?;
            let host = HostRequest::run(
                &self.config,
                &manifest,
                &paths,
                request,
                &owner,
                &nonce,
                &guest_request_digest,
            );
            write_json(&paths.host_request, &host)
        })();
        let host_request_digest = match host_request_digest {
            Ok(digest) => digest,
            Err(error) => {
                let _ = fs::remove_dir_all(&paths.directory);
                return Err(error);
            }
        };

        let mut disk_limit_reached = false;
        let monitored = self.invoke(
            &paths.host_request,
            &host_request_digest,
            &paths.directory,
            HYPERV_HOST_TIMEOUT,
            &mut || {
                disk_limit_reached = fs::metadata(&paths.child_vhdx)
                    .is_ok_and(|metadata| metadata.len() > HYPERV_MAX_CHILD_VHDX_BYTES);
                disk_limit_reached || cancelled()
            },
        );

        let outcome = match monitored {
            Ok(Monitored::Exited {
                status,
                stdout,
                stderr: _,
            }) if status.success() => parse_guest_output(&stdout, request, &manifest, &nonce),
            Ok(Monitored::Exited { status, stderr, .. }) => Err(HyperVError::Monitor(format!(
                "host control exited with {status}: {}",
                bounded_error(&stderr)
            ))),
            Ok(Monitored::Stopped {
                reason: StopReason::TimedOut,
                ..
            }) => Err(HyperVError::Monitor(
                "host-enforced Hyper-V orchestration timeout expired".into(),
            )),
            Ok(Monitored::Stopped {
                reason: StopReason::Cancelled,
                ..
            }) if disk_limit_reached => Err(HyperVError::Monitor(format!(
                "differencing disk exceeded its {} byte host limit",
                HYPERV_MAX_CHILD_VHDX_BYTES
            ))),
            Ok(Monitored::Stopped {
                reason: StopReason::Cancelled,
                ..
            }) => Err(HyperVError::Cancelled),
            Err(error) => Err(HyperVError::Monitor(error.to_string())),
        };

        let cleanup = self.cleanup_job(&paths, &owner);
        if let Err(error) = cleanup {
            return Err(HyperVError::Cleanup(error.to_string()));
        }
        outcome
    }

    fn cleanup_job(&self, paths: &JobPaths, owner: &OwnerRecord<'_>) -> Result<(), HyperVError> {
        let request_path = self.control_path("cleanup");
        let request = HostRequest::cleanup(&self.config, paths, owner);
        let request_digest = write_json(&request_path, &request)?;
        let monitored = self.invoke(
            &request_path,
            &request_digest,
            &self.config.work_root,
            CONTROL_TIMEOUT,
            &mut || false,
        );
        let _ = fs::remove_file(&request_path);
        match monitored? {
            Monitored::Exited { status, stdout, .. } if status.success() => {
                let record: CleanupRecord = parse_record(&stdout, CLEANUP_PREFIX)?;
                if record.schema != "flence.hyperv.cleanup.v1"
                    || !record.vm_absent
                    || !record.state_absent
                    || paths.directory.exists()
                {
                    return Err(HyperVError::Cleanup(
                        "control plane did not verify complete VM and state removal".into(),
                    ));
                }
                Ok(())
            }
            Monitored::Exited { status, stderr, .. } => Err(HyperVError::Cleanup(format!(
                "cleanup control exited with {status}: {}",
                bounded_error(&stderr)
            ))),
            Monitored::Stopped { .. } => {
                Err(HyperVError::Cleanup("cleanup control timed out".into()))
            }
        }
    }

    fn acquire_work_root_lock(&self) -> Result<File, HyperVError> {
        validate_cleanup_config(&self.config)?;
        let path = self.config.work_root.join(".flence-hyperv.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|source| HyperVError::Io {
                context: format!("could not open Hyper-V work-root lock {}", path.display()),
                source,
            })?;
        File::try_lock(&file).map_err(|source| match source {
            fs::TryLockError::WouldBlock => HyperVError::BackendUnavailable(
                "the configured Hyper-V work root is active in another service process".into(),
            ),
            fs::TryLockError::Error(source) => HyperVError::Io {
                context: format!(
                    "could not lock the Hyper-V work root {}",
                    self.config.work_root.display()
                ),
                source,
            },
        })?;
        Ok(file)
    }

    fn reconcile_owned_state(&self) -> Result<usize, HyperVError> {
        let mut removed = 0;
        let entries = fs::read_dir(&self.config.work_root).map_err(|source| HyperVError::Io {
            context: format!(
                "could not enumerate Hyper-V work root {}",
                self.config.work_root.display()
            ),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| HyperVError::Io {
                context: "could not enumerate a Hyper-V work-root entry".into(),
                source,
            })?;
            let file_type = entry.file_type().map_err(|source| HyperVError::Io {
                context: format!("could not inspect {}", entry.path().display()),
                source,
            })?;
            if !file_type.is_dir() || file_type.is_symlink() {
                continue;
            }
            let owner_path = entry.path().join(".flence-owner.json");
            if !owner_path.is_file() {
                continue;
            }
            reject_reparse_path(&entry.path(), "owned Hyper-V job directory")?;
            let bytes = read_bounded(&owner_path, 64 * 1024)?;
            let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
            let stored: StoredOwnerRecord = serde_json::from_slice(bytes).map_err(|error| {
                HyperVError::Cleanup(format!(
                    "owned state {} has an invalid ownership manifest: {error}",
                    entry.path().display()
                ))
            })?;
            validate_job_key(&stored.job_id)?;
            let paths = JobPaths::new(&self.config.work_root, &stored.job_id)?;
            let owner = OwnerRecord::new(&stored.job_id, &paths, &self.config);
            stored.validate(&owner, &paths, &entry.path())?;
            self.cleanup_job(&paths, &owner)?;
            removed += 1;
        }
        Ok(removed)
    }

    fn invoke(
        &self,
        request_path: &Path,
        request_digest: &str,
        working_directory: &Path,
        timeout: Duration,
        cancelled: &mut impl FnMut() -> bool,
    ) -> Result<Monitored, HyperVError> {
        let mut command = Command::new(&self.config.powershell_executable);
        command
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "-",
            ])
            .current_dir(working_directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();
        if let Some(system_root) = self
            .config
            .powershell_executable
            .ancestors()
            .nth(4)
            .map(Path::to_path_buf)
        {
            command.env("SystemRoot", system_root);
        }
        command.env("FLENCE_HYPERV_REQUEST", request_path);
        command.env("FLENCE_HYPERV_REQUEST_SHA256", request_digest);
        let mut child = command.spawn().map_err(|source| HyperVError::Io {
            context: format!(
                "could not start trusted PowerShell {}",
                self.config.powershell_executable.display()
            ),
            source,
        })?;
        child
            .stdin
            .take()
            .ok_or_else(|| HyperVError::Monitor("PowerShell stdin was unavailable".into()))?
            .write_all(HOST_SCRIPT.as_bytes())
            .map_err(|source| HyperVError::Io {
                context: "could not send the embedded Hyper-V control script".into(),
                source,
            })?;
        monitor_child(child, HOST_OUTPUT_LIMIT, timeout, POLL_INTERVAL, cancelled)
            .map_err(|error| HyperVError::Monitor(error.to_string()))
    }

    fn verify_configuration_and_image(&self) -> Result<ImageManifest, HyperVError> {
        validate_config(&self.config)?;
        let bytes = read_bounded(&self.config.image_manifest, 64 * 1024)?;
        let manifest: ImageManifest = serde_json::from_slice(&bytes).map_err(|error| {
            HyperVError::InvalidConfiguration(format!("image manifest is invalid JSON: {error}"))
        })?;
        manifest.validate()?;
        let actual = sha256_file(&self.config.base_vhdx)?;
        if actual != manifest.base_vhdx_sha256 {
            return Err(HyperVError::BackendUnavailable(
                "base VHDX SHA-256 does not match its sealed image manifest".into(),
            ));
        }
        Ok(manifest)
    }

    fn control_path(&self, operation: &str) -> PathBuf {
        self.config.work_root.join(format!(
            ".flence-{operation}-{}.json",
            Uuid::new_v4().simple()
        ))
    }
}

#[derive(Clone, Debug, Deserialize)]
struct ImageManifest {
    schema: String,
    name: String,
    generation: u8,
    guest_os: String,
    guest_architecture: String,
    windows_build: String,
    base_vhdx_sha256: String,
    guest_protocol: u32,
    runner_version: String,
    guest_runner_sha256: String,
}

impl ImageManifest {
    fn validate(&self) -> Result<(), HyperVError> {
        let valid_digest =
            |value: &str| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
        if self.schema != "flence.hyperv.image.v1"
            || self.name.is_empty()
            || self.name.len() > 128
            || self.name.chars().any(char::is_control)
            || self.generation != 2
            || self.guest_os != "windows"
            || self.guest_architecture != "x86_64"
            || self.windows_build.is_empty()
            || self.guest_protocol != 1
            || self.runner_version != "1"
            || !valid_digest(&self.base_vhdx_sha256)
            || !valid_digest(&self.guest_runner_sha256)
        {
            return Err(HyperVError::InvalidConfiguration(
                "image manifest violates the Hyper-V v1 contract".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
struct HostRequest<'a> {
    operation: &'static str,
    module_manifest: &'a Path,
    base_vhdx: &'a Path,
    image_manifest: &'a Path,
    base_digest: &'a str,
    credential_file: &'a Path,
    work_root: &'a Path,
    job_id: Option<&'a str>,
    vm_name: Option<&'a str>,
    marker: Option<&'a str>,
    job_directory: Option<&'a Path>,
    child_vhdx: Option<&'a Path>,
    owner_file: Option<&'a Path>,
    guest_request_file: Option<&'a Path>,
    guest_request_sha256: Option<&'a str>,
    input_file: Option<&'a Path>,
    input_sha256: Option<&'a str>,
    nonce: Option<&'a str>,
    guest_runner_sha256: &'a str,
    memory_mib: u64,
    processor_count: u8,
    boot_timeout_ms: u64,
    target_timeout_ms: u64,
    output_limit_bytes: u64,
    maximum_child_vhdx_bytes: u64,
    minimum_free_bytes: u64,
}

impl<'a> HostRequest<'a> {
    fn common(
        operation: &'static str,
        config: &'a HyperVConfig,
        base_digest: &'a str,
        guest_runner_sha256: &'a str,
    ) -> Self {
        Self {
            operation,
            module_manifest: &config.module_manifest,
            base_vhdx: &config.base_vhdx,
            image_manifest: &config.image_manifest,
            base_digest,
            credential_file: &config.credential_file,
            work_root: &config.work_root,
            job_id: None,
            vm_name: None,
            marker: None,
            job_directory: None,
            child_vhdx: None,
            owner_file: None,
            guest_request_file: None,
            guest_request_sha256: None,
            input_file: None,
            input_sha256: None,
            nonce: None,
            guest_runner_sha256,
            memory_mib: HYPERV_MEMORY_MIB,
            processor_count: HYPERV_PROCESSOR_COUNT,
            boot_timeout_ms: HYPERV_BOOT_TIMEOUT.as_millis() as u64,
            target_timeout_ms: HYPERV_TARGET_TIMEOUT.as_millis() as u64,
            output_limit_bytes: HYPERV_OUTPUT_LIMIT as u64,
            maximum_child_vhdx_bytes: HYPERV_MAX_CHILD_VHDX_BYTES,
            minimum_free_bytes: HYPERV_MINIMUM_FREE_BYTES,
        }
    }

    fn probe(config: &'a HyperVConfig, manifest: &'a ImageManifest) -> Self {
        Self::common(
            "probe",
            config,
            &manifest.base_vhdx_sha256,
            &manifest.guest_runner_sha256,
        )
    }

    fn run(
        config: &'a HyperVConfig,
        manifest: &'a ImageManifest,
        paths: &'a JobPaths,
        request: &'a HyperVLaunchRequest,
        owner: &'a OwnerRecord<'a>,
        nonce: &'a str,
        guest_request_digest: &'a str,
    ) -> Self {
        let mut value = Self::common(
            "run",
            config,
            &manifest.base_vhdx_sha256,
            &manifest.guest_runner_sha256,
        );
        value.job_id = Some(&request.job_key);
        value.vm_name = Some(&owner.vm_name);
        value.marker = Some(&owner.marker);
        value.job_directory = Some(&paths.directory);
        value.child_vhdx = Some(&paths.child_vhdx);
        value.owner_file = Some(&paths.owner);
        value.guest_request_file = Some(&paths.guest_request);
        value.guest_request_sha256 = Some(guest_request_digest);
        value.input_file = Some(&request.staged_input);
        value.input_sha256 = Some(&request.input_digest);
        value.nonce = Some(nonce);
        value
    }

    fn cleanup(config: &'a HyperVConfig, paths: &'a JobPaths, owner: &'a OwnerRecord<'a>) -> Self {
        let mut value = Self::common("cleanup", config, "", "");
        value.job_id = Some(owner.job_id);
        value.vm_name = Some(&owner.vm_name);
        value.marker = Some(&owner.marker);
        value.job_directory = Some(&paths.directory);
        value.child_vhdx = Some(&paths.child_vhdx);
        value.owner_file = Some(&paths.owner);
        value
    }
}

#[derive(Debug, Serialize)]
struct GuestRequest<'a> {
    schema: &'static str,
    job_id: &'a str,
    nonce: &'a str,
    input_sha256: &'a str,
    arguments: &'a [&'a str],
    timeout_ms: u64,
    output_limit_bytes: u64,
}

#[derive(Debug, Serialize)]
struct OwnerRecord<'a> {
    schema: &'static str,
    job_id: &'a str,
    vm_name: String,
    marker: String,
    base_vhdx: &'a Path,
    child_vhdx: &'a Path,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredOwnerRecord {
    schema: String,
    job_id: String,
    vm_name: String,
    marker: String,
    base_vhdx: PathBuf,
    child_vhdx: PathBuf,
    vm_id: Option<String>,
}

impl StoredOwnerRecord {
    fn validate(
        &self,
        expected: &OwnerRecord<'_>,
        paths: &JobPaths,
        discovered_directory: &Path,
    ) -> Result<(), HyperVError> {
        let valid_vm_id = self
            .vm_id
            .as_deref()
            .is_none_or(|value| Uuid::parse_str(value).is_ok());
        if self.schema != expected.schema
            || self.job_id != expected.job_id
            || self.vm_name != expected.vm_name
            || self.marker != expected.marker
            || !same_path(&self.base_vhdx, expected.base_vhdx)
            || !same_path(&self.child_vhdx, expected.child_vhdx)
            || !same_path(discovered_directory, &paths.directory)
            || !valid_vm_id
        {
            return Err(HyperVError::Cleanup(format!(
                "owned state {} does not match its deterministic Flence identity",
                discovered_directory.display()
            )));
        }
        Ok(())
    }
}

impl<'a> OwnerRecord<'a> {
    fn new(job_id: &'a str, paths: &'a JobPaths, config: &'a HyperVConfig) -> Self {
        Self {
            schema: "flence.hyperv.owner.v1",
            job_id,
            vm_name: vm_name(job_id),
            marker: format!("flence-runtime:v1:{job_id}"),
            base_vhdx: &config.base_vhdx,
            child_vhdx: &paths.child_vhdx,
        }
    }
}

#[derive(Clone, Debug)]
struct JobPaths {
    directory: PathBuf,
    child_vhdx: PathBuf,
    owner: PathBuf,
    guest_request: PathBuf,
    host_request: PathBuf,
}

impl JobPaths {
    fn new(root: &Path, job_key: &str) -> Result<Self, HyperVError> {
        validate_job_key(job_key)?;
        let directory = root.join(job_key);
        if directory.parent() != Some(root) {
            return Err(HyperVError::InvalidConfiguration(
                "Hyper-V job directory escaped its configured root".into(),
            ));
        }
        Ok(Self {
            child_vhdx: directory.join("child.vhdx"),
            owner: directory.join(".flence-owner.json"),
            guest_request: directory.join("guest-request.json"),
            host_request: directory.join("host-request.json"),
            directory,
        })
    }
}

#[derive(Debug, Deserialize)]
struct ProbeRecord {
    schema: String,
    module_version: String,
    network_adapter_count: u32,
}

#[derive(Debug, Deserialize)]
struct CleanupRecord {
    schema: String,
    vm_absent: bool,
    state_absent: bool,
}

#[derive(Debug, Deserialize)]
struct GuestResult {
    schema: String,
    job_id: String,
    nonce: String,
    input_sha256: String,
    runner_version: String,
    exit_code: Option<i32>,
    timed_out: bool,
    duration_ms: u64,
    stdout_base64: String,
    stderr_base64: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

fn parse_guest_output(
    output: &CapturedOutput,
    request: &HyperVLaunchRequest,
    manifest: &ImageManifest,
    nonce: &str,
) -> Result<HyperVLaunchOutput, HyperVError> {
    let result: GuestResult = parse_record(output, RESULT_PREFIX)?;
    let input_hex = qualified_digest_hex(&request.input_digest)?;
    if result.schema != "flence.hyperv.result.v1"
        || result.job_id != request.job_key
        || result.nonce != nonce
        || result.input_sha256 != input_hex
        || result.runner_version != manifest.runner_version
        || result.duration_ms > HYPERV_TARGET_TIMEOUT.as_millis() as u64 + 5_000
        || (result.timed_out && result.exit_code.is_some())
        || (!result.timed_out && result.exit_code.is_none())
    {
        return Err(HyperVError::Protocol(
            "guest completion provenance or exit state did not match the request".into(),
        ));
    }
    let stdout = decode_base64(&result.stdout_base64)?;
    let stderr = decode_base64(&result.stderr_base64)?;
    if stdout.len() > HYPERV_OUTPUT_LIMIT || stderr.len() > HYPERV_OUTPUT_LIMIT {
        return Err(HyperVError::Protocol(
            "guest output exceeded the fixed result limit".into(),
        ));
    }
    Ok(HyperVLaunchOutput {
        exit_code: result.exit_code,
        timed_out: result.timed_out,
        duration: Duration::from_millis(result.duration_ms),
        stdout: captured_bytes(stdout, result.stdout_truncated),
        stderr: captured_bytes(stderr, result.stderr_truncated),
    })
}

fn captured_bytes(bytes: Vec<u8>, truncated: bool) -> CapturedOutput {
    let tail_start = bytes.len().saturating_sub(512);
    CapturedOutput {
        tail: bytes[tail_start..].to_vec(),
        bytes,
        truncated,
    }
}

fn parse_record<T: for<'de> Deserialize<'de>>(
    output: &CapturedOutput,
    prefix: &str,
) -> Result<T, HyperVError> {
    if output.truncated {
        return Err(HyperVError::Protocol(
            "host control output was truncated".into(),
        ));
    }
    let text = std::str::from_utf8(&output.bytes)
        .map_err(|_| HyperVError::Protocol("host control output was not UTF-8".into()))?;
    let line = text
        .lines()
        .rev()
        .find(|line| line.starts_with(prefix))
        .ok_or_else(|| HyperVError::Protocol("trusted host completion record is missing".into()))?;
    serde_json::from_str(&line[prefix.len()..])
        .map_err(|error| HyperVError::Protocol(format!("completion JSON is invalid: {error}")))
}

fn validate_config(config: &HyperVConfig) -> Result<(), HyperVError> {
    validate_cleanup_config(config)?;
    for (field, path) in [
        ("base VHDX", &config.base_vhdx),
        ("image manifest", &config.image_manifest),
        ("DPAPI credential", &config.credential_file),
    ] {
        if !path.is_absolute() {
            return Err(HyperVError::InvalidConfiguration(format!(
                "{field} path must be absolute"
            )));
        }
        reject_reparse_path(path, field)?;
    }
    for (field, path) in [
        ("base VHDX", &config.base_vhdx),
        ("image manifest", &config.image_manifest),
        ("DPAPI credential", &config.credential_file),
    ] {
        if !path.is_file() {
            return Err(HyperVError::BackendUnavailable(format!(
                "{field} is missing: {}",
                path.display()
            )));
        }
    }
    if !fs::metadata(&config.base_vhdx)
        .map_err(|source| HyperVError::Io {
            context: "could not inspect base VHDX permissions".into(),
            source,
        })?
        .permissions()
        .readonly()
    {
        return Err(HyperVError::InvalidConfiguration(
            "base VHDX must have its read-only file attribute set".into(),
        ));
    }
    let root = fs::canonicalize(&config.work_root).map_err(|source| HyperVError::Io {
        context: "could not canonicalize Hyper-V work root".into(),
        source,
    })?;
    for protected in [
        &config.base_vhdx,
        &config.image_manifest,
        &config.credential_file,
    ] {
        let protected = fs::canonicalize(protected).map_err(|source| HyperVError::Io {
            context: format!(
                "could not canonicalize protected path {}",
                protected.display()
            ),
            source,
        })?;
        if protected.starts_with(&root) {
            return Err(HyperVError::InvalidConfiguration(
                "base image, manifest, and credential must be outside the disposable work root"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn validate_cleanup_config(config: &HyperVConfig) -> Result<(), HyperVError> {
    for (field, path) in [
        ("PowerShell executable", &config.powershell_executable),
        ("Hyper-V module manifest", &config.module_manifest),
        ("work root", &config.work_root),
        ("base VHDX", &config.base_vhdx),
    ] {
        if !path.is_absolute() {
            return Err(HyperVError::InvalidConfiguration(format!(
                "{field} path must be absolute"
            )));
        }
        reject_reparse_path(path, field)?;
    }
    for (field, path) in [
        ("PowerShell executable", &config.powershell_executable),
        ("Hyper-V module manifest", &config.module_manifest),
    ] {
        if !path.is_file() {
            return Err(HyperVError::BackendUnavailable(format!(
                "{field} is missing: {}",
                path.display()
            )));
        }
    }
    if !config.work_root.is_dir() {
        return Err(HyperVError::BackendUnavailable(format!(
            "work root is missing: {}",
            config.work_root.display()
        )));
    }
    Ok(())
}

fn same_path(left: &Path, right: &Path) -> bool {
    left.to_string_lossy()
        .eq_ignore_ascii_case(&right.to_string_lossy())
}

fn reject_reparse_path(path: &Path, field: &str) -> Result<(), HyperVError> {
    for ancestor in path.ancestors().filter(|ancestor| ancestor.exists()) {
        let metadata = fs::symlink_metadata(ancestor).map_err(|source| HyperVError::Io {
            context: format!("could not inspect {field} path {}", ancestor.display()),
            source,
        })?;
        if metadata.file_type().is_symlink() || has_reparse_attribute(&metadata) {
            return Err(HyperVError::InvalidConfiguration(format!(
                "{field} path contains a symbolic link or reparse point"
            )));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn has_reparse_attribute(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
const fn has_reparse_attribute(_: &fs::Metadata) -> bool {
    false
}

fn validate_job_key(job_key: &str) -> Result<(), HyperVError> {
    if job_key.is_empty()
        || job_key.len() > 80
        || !job_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(HyperVError::InvalidConfiguration(
            "Hyper-V job key must contain only 1 to 80 ASCII letters, digits, or hyphens".into(),
        ));
    }
    Ok(())
}

fn vm_name(job_key: &str) -> String {
    format!("flence-hv-{job_key}")
}

fn qualified_digest_hex(value: &str) -> Result<&str, HyperVError> {
    value
        .strip_prefix("sha256:")
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| HyperVError::InvalidConfiguration("input digest is not SHA-256".into()))
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<String, HyperVError> {
    let bytes = serde_json::to_vec(value).map_err(|error| {
        HyperVError::Protocol(format!("could not encode control JSON: {error}"))
    })?;
    if bytes.len() > 64 * 1024 {
        return Err(HyperVError::Protocol(
            "control JSON exceeded its byte limit".into(),
        ));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| HyperVError::Io {
            context: format!("could not create control file {}", path.display()),
            source,
        })?;
    file.write_all(&bytes).map_err(|source| HyperVError::Io {
        context: format!("could not write control file {}", path.display()),
        source,
    })?;
    Ok(Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, HyperVError> {
    let metadata = fs::metadata(path).map_err(|source| HyperVError::Io {
        context: format!("could not inspect {}", path.display()),
        source,
    })?;
    if metadata.len() > limit as u64 {
        return Err(HyperVError::InvalidConfiguration(format!(
            "{} exceeds its byte limit",
            path.display()
        )));
    }
    fs::read(path).map_err(|source| HyperVError::Io {
        context: format!("could not read {}", path.display()),
        source,
    })
}

fn sha256_file(path: &Path) -> Result<String, HyperVError> {
    let mut file = File::open(path).map_err(|source| HyperVError::Io {
        context: format!("could not open base VHDX {}", path.display()),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 1024 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(|source| HyperVError::Io {
            context: "could not hash base VHDX".into(),
            source,
        })?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn bounded_error(output: &CapturedOutput) -> String {
    String::from_utf8_lossy(&output.bytes)
        .chars()
        .take(512)
        .flat_map(char::escape_default)
        .collect()
}

fn decode_base64(value: &str) -> Result<Vec<u8>, HyperVError> {
    if value.len() > HYPERV_OUTPUT_LIMIT.div_ceil(3) * 4 + 4 {
        return Err(HyperVError::Protocol(
            "base64 output exceeded its encoded limit".into(),
        ));
    }
    let mut output = Vec::with_capacity(value.len() / 4 * 3);
    let mut quartet = [0_u8; 4];
    let mut count = 0;
    for byte in value.bytes() {
        let decoded = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 64,
            _ => return Err(HyperVError::Protocol("output base64 is invalid".into())),
        };
        quartet[count] = decoded;
        count += 1;
        if count == 4 {
            if quartet[0] == 64 || quartet[1] == 64 {
                return Err(HyperVError::Protocol(
                    "output base64 padding is invalid".into(),
                ));
            }
            output.push((quartet[0] << 2) | (quartet[1] >> 4));
            if quartet[2] != 64 {
                output.push((quartet[1] << 4) | (quartet[2] >> 2));
            }
            if quartet[3] != 64 {
                if quartet[2] == 64 {
                    return Err(HyperVError::Protocol(
                        "output base64 padding is invalid".into(),
                    ));
                }
                output.push((quartet[2] << 6) | quartet[3]);
            }
            count = 0;
        }
    }
    if count != 0 {
        return Err(HyperVError::Protocol(
            "output base64 length is invalid".into(),
        ));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUEST_RUNNER: &str = include_str!("../../../virtualization/hyperv/guest-runner.ps1");
    const PREPARE_TEMPLATE: &str =
        include_str!("../../../virtualization/hyperv/prepare-template.ps1");

    fn absolute(path: &str) -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(format!(r"C:\{path}"))
        } else {
            PathBuf::from(format!("/{path}"))
        }
    }

    #[test]
    fn job_paths_and_names_reject_control_plane_injection() {
        let root = absolute("ProgramData/Flence/HyperV/jobs");
        let paths = JobPaths::new(&root, "job-ABC123").unwrap();
        assert_eq!(paths.directory, root.join("job-ABC123"));
        assert_eq!(vm_name("job-ABC123"), "flence-hv-job-ABC123");
        for hostile in ["../escape", "job_underscore", "$(calc)", "job\nnext", ""] {
            assert!(JobPaths::new(&root, hostile).is_err());
        }
    }

    #[test]
    fn relative_configuration_paths_are_rejected_before_execution() {
        let config = HyperVConfig {
            powershell_executable: PathBuf::from("powershell.exe"),
            module_manifest: absolute("Hyper-V.psd1"),
            base_vhdx: absolute("base.vhdx"),
            image_manifest: absolute("image.json"),
            credential_file: absolute("credential.xml"),
            work_root: absolute("jobs"),
        };
        let error = validate_config(&config).unwrap_err();
        assert!(error.to_string().contains("must be absolute"));
    }

    #[test]
    fn stale_owner_manifests_must_match_the_exact_deterministic_state() {
        let root = absolute("ProgramData/Flence/HyperV/jobs");
        let config = HyperVConfig {
            powershell_executable: absolute("Windows/System32/powershell.exe"),
            module_manifest: absolute("Windows/System32/Hyper-V.psd1"),
            base_vhdx: absolute("FlenceImages/base.vhdx"),
            image_manifest: absolute("FlenceImages/image.json"),
            credential_file: absolute("FlenceImages/credential.xml"),
            work_root: root.clone(),
        };
        let paths = JobPaths::new(&root, "job-ABC123").unwrap();
        let expected = OwnerRecord::new("job-ABC123", &paths, &config);
        let mut stored = StoredOwnerRecord {
            schema: expected.schema.into(),
            job_id: expected.job_id.into(),
            vm_name: expected.vm_name.clone(),
            marker: expected.marker.clone(),
            base_vhdx: expected.base_vhdx.into(),
            child_vhdx: expected.child_vhdx.into(),
            vm_id: Some(Uuid::new_v4().to_string()),
        };
        stored
            .validate(&expected, &paths, &paths.directory)
            .unwrap();
        stored.child_vhdx = root.join("someone-elses-disk.vhdx");
        assert!(
            stored
                .validate(&expected, &paths, &paths.directory)
                .is_err()
        );
    }

    #[test]
    fn base64_decoder_is_bounded_and_strict() {
        assert_eq!(decode_base64("SGVsbG8=").unwrap(), b"Hello");
        assert!(decode_base64("SGV sbG8=").is_err());
        assert!(decode_base64("abc").is_err());
        assert!(decode_base64(&"A".repeat(HYPERV_OUTPUT_LIMIT * 2)).is_err());
    }

    #[test]
    fn guest_result_requires_exact_nonce_digest_and_runner() {
        let manifest = ImageManifest {
            schema: "flence.hyperv.image.v1".into(),
            name: "flence-windows-runtime:1".into(),
            generation: 2,
            guest_os: "windows".into(),
            guest_architecture: "x86_64".into(),
            windows_build: "26100".into(),
            base_vhdx_sha256: "a".repeat(64),
            guest_protocol: 1,
            runner_version: "1".into(),
            guest_runner_sha256: "b".repeat(64),
        };
        let request = HyperVLaunchRequest {
            job_key: "job-result".into(),
            staged_input: absolute("input.exe"),
            input_digest: format!("sha256:{}", "c".repeat(64)),
        };
        let json = serde_json::json!({
            "schema": "flence.hyperv.result.v1",
            "job_id": "job-result",
            "nonce": "nonce",
            "input_sha256": "c".repeat(64),
            "runner_version": "1",
            "exit_code": 7,
            "timed_out": false,
            "duration_ms": 50,
            "stdout_base64": "b2s=",
            "stderr_base64": "",
            "stdout_truncated": false,
            "stderr_truncated": false
        });
        let output = CapturedOutput {
            bytes: format!("{RESULT_PREFIX}{json}\n").into_bytes(),
            tail: Vec::new(),
            truncated: false,
        };
        let parsed = parse_guest_output(&output, &request, &manifest, "nonce").unwrap();
        assert_eq!(parsed.exit_code, Some(7));
        assert_eq!(parsed.stdout.bytes, b"ok");
        assert!(parse_guest_output(&output, &request, &manifest, "wrong").is_err());
    }

    #[test]
    fn embedded_host_script_never_contains_job_or_artifact_placeholders() {
        assert!(!HOST_SCRIPT.contains("$(job_id)"));
        assert!(!HOST_SCRIPT.contains("Invoke-Expression"));
        assert!(!HOST_SCRIPT.contains("-Command $"));
        assert!(HOST_SCRIPT.contains("ConvertFrom-Json"));
        assert!(HOST_SCRIPT.contains("-LiteralPath"));
        assert!(HOST_SCRIPT.contains("Assert-ProtectedPath"));
        assert!(HOST_SCRIPT.contains("Assert-OwnedVm"));
        assert!(HOST_SCRIPT.contains("FLENCE_HYPERV_REQUEST_SHA256"));
        assert!(HOST_SCRIPT.contains("guest_request_sha256"));
        assert!(HOST_SCRIPT.contains("Set-VM -VM $vm -Notes $Request.marker"));
        assert!(HOST_SCRIPT.find("Get-FileHash").unwrap() < HOST_SCRIPT.find("New-VHD").unwrap());
    }

    #[test]
    fn guest_broker_separates_trust_zones_and_assigns_before_resume() {
        assert!(GUEST_RUNNER.contains("C:\\ProgramData\\Flence\\Broker"));
        assert!(GUEST_RUNNER.contains("C:\\ProgramData\\Flence\\Sample"));
        assert!(GUEST_RUNNER.contains("C:\\ProgramData\\Flence\\Scratch"));
        assert!(GUEST_RUNNER.contains("CREATE_SUSPENDED"));
        assert!(GUEST_RUNNER.contains("CreateProcessAsUser"));
        assert!(GUEST_RUNNER.contains("TerminateProcess"));
        assert!(!GUEST_RUNNER.contains("ReadToEnd"));
        assert!(
            GUEST_RUNNER
                .find("Require(AssignProcessToJobObject")
                .unwrap()
                < GUEST_RUNNER
                    .find("ResumeThread(processInfo.thread)")
                    .unwrap()
        );
        assert!(PREPARE_TEMPLATE.contains("-UserId 'SYSTEM'"));
        assert!(PREPARE_TEMPLATE.contains("DataProtectionScope]::LocalMachine"));
        assert!(!PREPARE_TEMPLATE.contains("-LogonType S4U"));
    }
}
