//! Local project authority, scheduler, and worker supervisor.

use std::collections::BTreeMap;
use std::env;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use flence_engine::{EngineError, ImportOptions, ProjectStore, StagedInput};
use flence_model::{AnalysisJob, Architecture, Artifact, BinaryFormat, JobState, Progress};
use flence_protocol::{
    AnalysisRequest, AnalysisResponse, AnalysisTask, AnalyzerSpec, ArtifactRequest,
    ArtifactResponse, BlobRef, CURRENT_PROTOCOL_VERSION, ClientRequest, ClientResponse, ErrorCode,
    EventEnvelope, JobRequest, JobResponse, JobResult, MAX_DUMP_SECTIONS, MAX_DUMP_STRING_BYTES,
    MAX_DUMP_STRINGS, MAX_DUMP_SYMBOL_NAME_BYTES, MAX_DUMP_SYMBOLS, MAX_DUMP_TEXT_BYTES,
    MAX_RESULT_BYTES, MAX_SIGNATURE_BYTES, Page, ProjectRequest, ProjectResponse, ProjectSummary,
    ProtocolError, RequestId, RuntimeBackendInfo, RuntimeBackendStatus, RuntimePolicy,
    RuntimeReport, WorkerAnalysisResult, WorkerCommand, WorkerCommandEnvelope, WorkerEvent,
    WorkerFrame, WorkerReply, read_json_frame, write_json_frame,
};
use flence_sandbox::hyperv::{
    HYPERV_CPU_MILLIS, HYPERV_MEMORY_MIB, HYPERV_OUTPUT_LIMIT, HYPERV_TARGET_TIMEOUT, HyperVConfig,
    HyperVError, HyperVLaunchRequest, HyperVLauncher,
};
use flence_sandbox::{DockerLauncher, LaunchOutput, LaunchRequest, SandboxError};

const WORKER_TIMEOUT: Duration = Duration::from_secs(10);
const METADATA_DUMP_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_WORKER_OUTPUT: usize = 4 * flence_protocol::MAX_FRAME_SIZE;
const RUNTIME_RESULT_MARKER: &str = "FLENCE_RUNTIME_RESULT:v1:";

#[derive(Clone, Debug)]
struct OpenProject {
    summary: ProjectSummary,
    store: ProjectStore,
}

pub struct LocalService {
    current_project: Option<OpenProject>,
    worker_executable: Option<PathBuf>,
    runtime_executable: Option<PathBuf>,
    hyperv_config: Option<HyperVConfig>,
    scheduler: Option<SchedulerHandle>,
}

struct SchedulerHandle {
    commands: mpsc::Sender<SchedulerCommand>,
    thread: thread::JoinHandle<()>,
}

enum SchedulerCommand {
    Wake,
    Shutdown,
}

impl LocalService {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current_project: None,
            worker_executable: None,
            runtime_executable: None,
            hyperv_config: None,
            scheduler: None,
        }
    }

    #[must_use]
    pub fn with_worker_executable(mut self, executable: PathBuf) -> Self {
        self.worker_executable = Some(executable);
        self
    }

    #[must_use]
    pub fn with_runtime_executable(mut self, executable: PathBuf) -> Self {
        self.runtime_executable = Some(executable);
        self
    }

    #[must_use]
    pub fn with_hyperv_config(mut self, config: HyperVConfig) -> Self {
        self.hyperv_config = Some(config);
        self
    }

    pub fn handle(&mut self, request: ClientRequest) -> Result<ClientResponse, ProtocolError> {
        match request {
            ClientRequest::Negotiate(request) => {
                let protocol = CURRENT_PROTOCOL_VERSION
                    .negotiate(request.protocol)
                    .ok_or_else(|| {
                        ProtocolError::new(
                            ErrorCode::IncompatibleProtocol,
                            "client and service protocol versions are incompatible",
                        )
                    })?;
                let mut capabilities = vec![
                    flence_protocol::ServiceCapability::AnalysisWorkers,
                    flence_protocol::ServiceCapability::ReadOnlyProjects,
                ];
                if self
                    .runtime_backend_infos()
                    .iter()
                    .any(|backend| backend.status == RuntimeBackendStatus::Available)
                {
                    capabilities.push(flence_protocol::ServiceCapability::DynamicRuntime);
                }
                Ok(ClientResponse::Negotiated(flence_protocol::Negotiated {
                    protocol,
                    service_version: env!("CARGO_PKG_VERSION").into(),
                    capabilities,
                }))
            }
            ClientRequest::Project(request) => {
                self.handle_project(request).map(ClientResponse::Project)
            }
            ClientRequest::Artifact(request) => {
                self.handle_artifact(request).map(ClientResponse::Artifact)
            }
            ClientRequest::Analysis(request) => {
                self.handle_analysis(request).map(ClientResponse::Analysis)
            }
            ClientRequest::Jobs(request) => self.handle_jobs(request).map(ClientResponse::Jobs),
        }
    }

    pub fn handle_project(
        &mut self,
        request: ProjectRequest,
    ) -> Result<ProjectResponse, ProtocolError> {
        match request {
            ProjectRequest::Create { path, name } => {
                self.stop_scheduler();
                flence_engine::create_project(&path, &name).map_err(map_store_error)?;
                self.open(path, false)
            }
            ProjectRequest::Open { path, read_only } => {
                self.stop_scheduler();
                self.open(path, read_only)
            }
            ProjectRequest::Discover { root } => {
                let projects = flence_engine::list_projects(&root)
                    .map_err(map_store_error)?
                    .into_iter()
                    .map(|(path, metadata)| ProjectSummary {
                        id: metadata.id,
                        name: metadata.name,
                        path,
                        read_only: true,
                    })
                    .collect();
                Ok(ProjectResponse::Discovered(projects))
            }
            ProjectRequest::GetCurrent => Ok(ProjectResponse::Current(
                self.current_project
                    .as_ref()
                    .map(|project| project.summary.clone()),
            )),
            ProjectRequest::Close => {
                self.stop_scheduler();
                self.current_project = None;
                Ok(ProjectResponse::Closed)
            }
        }
    }

    pub fn handle_artifact(
        &mut self,
        request: ArtifactRequest,
    ) -> Result<ArtifactResponse, ProtocolError> {
        let project = self.project()?;
        match request {
            ArtifactRequest::Import {
                source,
                display_name,
            } => {
                require_writable(&project.summary)?;
                let artifact = project
                    .store
                    .import_artifact(&source, display_name.as_deref(), ImportOptions::default())
                    .map_err(map_store_error)?;
                Ok(ArtifactResponse::Imported(artifact))
            }
            ArtifactRequest::List { page } => {
                let (items, total) = project
                    .store
                    .list_artifacts(page.offset, page.limit)
                    .map_err(map_store_error)?;
                Ok(ArtifactResponse::Listed(Page::new(
                    items,
                    total,
                    page.offset,
                    page.limit,
                )))
            }
            ArtifactRequest::Get { artifact_id } => Ok(ArtifactResponse::Found(
                project
                    .store
                    .get_artifact(&artifact_id)
                    .map_err(map_store_error)?,
            )),
            ArtifactRequest::PatchBytes {
                artifact_id,
                offset,
                expected,
                replacement,
                display_name,
            } => {
                require_writable(&project.summary)?;
                let artifact = project
                    .store
                    .patch_artifact(
                        &artifact_id,
                        offset,
                        &expected,
                        &replacement,
                        display_name.as_deref(),
                    )
                    .map_err(map_store_error)?;
                Ok(ArtifactResponse::Patched(artifact))
            }
        }
    }

    pub fn handle_analysis(
        &mut self,
        request: AnalysisRequest,
    ) -> Result<AnalysisResponse, ProtocolError> {
        match request {
            AnalysisRequest::RuntimeBackends => Ok(AnalysisResponse::RuntimeBackends(
                self.runtime_backend_infos(),
            )),
            AnalysisRequest::Start {
                artifact_id,
                analyzers,
                priority,
            } => {
                let project = self.project()?.clone();
                require_writable(&project.summary)?;
                if analyzers.is_empty() {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidRequest,
                        "at least one analyzer is required",
                    ));
                }
                if analyzers
                    .iter()
                    .any(|analyzer| analyzer == flence_engine::RUNTIME_TRACE_ANALYZER)
                {
                    let artifact = project
                        .store
                        .get_artifact(&artifact_id)
                        .map_err(map_store_error)?
                        .ok_or_else(|| {
                            ProtocolError::new(
                                ErrorCode::NotFound,
                                format!("artifact not found: {artifact_id}"),
                            )
                        })?;
                    let backend = self.runtime_backend_info();
                    if backend.status != RuntimeBackendStatus::Available {
                        let reason = backend
                            .reason
                            .unwrap_or_else(|| "Docker runtime is unavailable".into());
                        let mut error = ProtocolError::new(
                            ErrorCode::BackendUnavailable,
                            format!("runtime-trace requires the Docker backend: {reason}"),
                        );
                        error.details.insert("backend".into(), backend.id);
                        error.details.insert(
                            "remediation".into(),
                            "start Docker Desktop and build containers/runtime as flence-runtime:1"
                                .into(),
                        );
                        return Err(error);
                    }
                    validate_runtime_artifact(&artifact)?;
                }
                if analyzers
                    .iter()
                    .any(|analyzer| analyzer == flence_engine::RUNTIME_WINDOWS_ANALYZER)
                {
                    let artifact = project
                        .store
                        .get_artifact(&artifact_id)
                        .map_err(map_store_error)?
                        .ok_or_else(|| {
                            ProtocolError::new(
                                ErrorCode::NotFound,
                                format!("artifact not found: {artifact_id}"),
                            )
                        })?;
                    let backend = self.hyperv_backend_info();
                    if backend.status != RuntimeBackendStatus::Available {
                        let reason = backend
                            .reason
                            .unwrap_or_else(|| "Hyper-V runtime is unavailable".into());
                        let mut error = ProtocolError::new(
                            ErrorCode::BackendUnavailable,
                            format!("runtime-windows requires the Hyper-V backend: {reason}"),
                        );
                        error.details.insert("backend".into(), backend.id);
                        error.details.insert(
                            "remediation".into(),
                            "enable Hyper-V, provision the sealed Windows VHDX, and configure FLENCE_HYPERV_* paths"
                                .into(),
                        );
                        return Err(error);
                    }
                    validate_windows_runtime_artifact(&artifact)?;
                }
                let mut job_ids = Vec::with_capacity(analyzers.len());
                for analyzer in analyzers {
                    let job = flence_engine::enqueue_analysis(
                        &project.store,
                        artifact_id.clone(),
                        &analyzer,
                        priority,
                    )
                    .map_err(map_engine_error)?;
                    job_ids.push(job.id);
                }
                self.wake_scheduler(project.store.clone())?;
                Ok(AnalysisResponse::Queued { job_ids })
            }
        }
    }

    fn runtime_launcher(&self) -> DockerLauncher {
        configured_runtime_launcher(self.runtime_executable.as_deref())
    }

    fn runtime_backend_info(&self) -> RuntimeBackendInfo {
        match self.runtime_launcher().probe() {
            Ok(probe) => RuntimeBackendInfo {
                id: "docker".into(),
                kind: "oci-container".into(),
                status: RuntimeBackendStatus::Available,
                version: Some(probe.version),
                reason: None,
                guest_os: probe.guest_os,
                guest_architecture: probe.guest_architecture,
            },
            Err(error) => RuntimeBackendInfo {
                id: "docker".into(),
                kind: "oci-container".into(),
                status: RuntimeBackendStatus::Unavailable,
                version: None,
                reason: Some(error.to_string()),
                guest_os: "linux".into(),
                guest_architecture: "x86_64".into(),
            },
        }
    }

    fn hyperv_launcher(&self) -> Result<HyperVLauncher, HyperVError> {
        self.hyperv_config
            .clone()
            .map(HyperVLauncher::new)
            .map_or_else(HyperVLauncher::from_environment, Ok)
    }

    fn hyperv_backend_info(&self) -> RuntimeBackendInfo {
        match self.hyperv_launcher().and_then(|launcher| launcher.probe()) {
            Ok(probe) => RuntimeBackendInfo {
                id: "hyper-v".into(),
                kind: "virtual-machine".into(),
                status: RuntimeBackendStatus::Available,
                version: Some(probe.module_version),
                reason: None,
                guest_os: "windows".into(),
                guest_architecture: "x86_64".into(),
            },
            Err(error) => RuntimeBackendInfo {
                id: "hyper-v".into(),
                kind: "virtual-machine".into(),
                status: RuntimeBackendStatus::Unavailable,
                version: None,
                reason: Some(error.to_string()),
                guest_os: "windows".into(),
                guest_architecture: "x86_64".into(),
            },
        }
    }

    fn runtime_backend_infos(&self) -> Vec<RuntimeBackendInfo> {
        vec![self.runtime_backend_info(), self.hyperv_backend_info()]
    }

    pub fn handle_jobs(&mut self, request: JobRequest) -> Result<JobResponse, ProtocolError> {
        let project = self.project()?.clone();
        match request {
            JobRequest::Get { job_id } => Ok(JobResponse::Found(
                project.store.get_job(&job_id).map_err(map_store_error)?,
            )),
            JobRequest::List {
                include_finished,
                page,
            } => {
                let (items, total) = project
                    .store
                    .list_jobs(include_finished, page.offset, page.limit)
                    .map_err(map_store_error)?;
                Ok(JobResponse::Listed(Page::new(
                    items,
                    total,
                    page.offset,
                    page.limit,
                )))
            }
            JobRequest::Cancel { job_id } => {
                require_writable(&project.summary)?;
                let job = project.store.cancel_job(&job_id).map_err(map_store_error)?;
                Ok(JobResponse::CancellationRequested(job))
            }
            JobRequest::GetResult { job_id } => {
                Self::get_job_result(&project.store, &job_id).map(JobResponse::Result)
            }
        }
    }

    fn get_job_result(
        store: &ProjectStore,
        job_id: &flence_model::JobId,
    ) -> Result<JobResult, ProtocolError> {
        let job = store
            .get_job(job_id)
            .map_err(map_store_error)?
            .ok_or_else(|| {
                ProtocolError::new(ErrorCode::NotFound, format!("job not found: {job_id}"))
            })?;
        if job.state != JobState::Completed {
            let mut error = ProtocolError::new(
                ErrorCode::Conflict,
                format!(
                    "analysis result is not available while job is {}",
                    job.state
                ),
            );
            error.details.insert("state".into(), job.state.to_string());
            return Err(error);
        }
        let stored = store
            .get_analysis_result(job_id)
            .map_err(map_store_error)?
            .ok_or_else(|| corrupt_result("completed job has no persisted analysis result"))?;
        if stored.job_id != job.id || stored.artifact_id != job.artifact_id {
            return Err(corrupt_result(
                "persisted analysis result identity does not match its job",
            ));
        }
        if job.result_digest.as_ref() != Some(&stored.result_digest) {
            return Err(corrupt_result(
                "persisted analysis result digest does not match its job",
            ));
        }
        if stored.result_json.len() > MAX_RESULT_BYTES {
            return Err(corrupt_result(
                "persisted analysis result exceeds the configured size limit",
            ));
        }
        let actual_digest = flence_engine::digest_bytes(stored.result_json.as_bytes());
        if actual_digest != stored.result_digest {
            return Err(corrupt_result(
                "persisted analysis result content does not match its digest",
            ));
        }
        let result: WorkerAnalysisResult = serde_json::from_str(&stored.result_json)
            .map_err(|_| corrupt_result("persisted analysis result is not valid JSON"))?;
        let artifact = store
            .get_artifact(&job.artifact_id)
            .map_err(map_store_error)?
            .ok_or_else(|| corrupt_result("analysis result references a missing artifact"))?;
        validate_worker_result(&job, &artifact, &result).map_err(|reason| {
            corrupt_result(format!("persisted analysis result is invalid: {reason}"))
        })?;
        Ok(JobResult {
            job_id: stored.job_id,
            artifact_id: stored.artifact_id,
            result_digest: stored.result_digest,
            created_at: stored.created_at,
            result,
        })
    }

    fn open(&mut self, path: PathBuf, read_only: bool) -> Result<ProjectResponse, ProtocolError> {
        let store = flence_engine::open_store(&path).map_err(map_store_error)?;
        if !read_only {
            store.recover_abandoned_jobs().map_err(map_store_error)?;
        }
        let summary = ProjectSummary {
            id: store.metadata().id.clone(),
            name: store.metadata().name.clone(),
            path,
            read_only,
        };
        self.current_project = Some(OpenProject {
            summary: summary.clone(),
            store,
        });
        Ok(ProjectResponse::Opened(summary))
    }

    fn project(&self) -> Result<&OpenProject, ProtocolError> {
        self.current_project
            .as_ref()
            .ok_or_else(|| ProtocolError::new(ErrorCode::NoOpenProject, "no project is open"))
    }

    fn wake_scheduler(&mut self, store: ProjectStore) -> Result<(), ProtocolError> {
        if let Some(scheduler) = &self.scheduler
            && scheduler.commands.send(SchedulerCommand::Wake).is_ok()
        {
            return Ok(());
        }
        if let Some(scheduler) = self.scheduler.take() {
            let _ = scheduler.thread.join();
        }
        let (commands, receiver) = mpsc::channel();
        let worker_executable = self.worker_executable.clone();
        let runtime_executable = self.runtime_executable.clone();
        let hyperv_config = self.hyperv_config.clone();
        let scheduler_thread = thread::Builder::new()
            .name("flence-scheduler".into())
            .spawn(move || {
                while let Ok(command) = receiver.recv() {
                    match command {
                        SchedulerCommand::Wake => {
                            let _ = LocalService::run_scheduler(
                                &store,
                                worker_executable.as_deref(),
                                runtime_executable.as_deref(),
                                hyperv_config.as_ref(),
                            );
                        }
                        SchedulerCommand::Shutdown => break,
                    }
                }
            })
            .map_err(|error| {
                ProtocolError::new(
                    ErrorCode::Internal,
                    format!("could not start scheduler: {error}"),
                )
            })?;
        let scheduler = SchedulerHandle {
            commands,
            thread: scheduler_thread,
        };
        scheduler
            .commands
            .send(SchedulerCommand::Wake)
            .map_err(|_| {
                ProtocolError::new(ErrorCode::Internal, "scheduler stopped unexpectedly")
            })?;
        self.scheduler = Some(scheduler);
        Ok(())
    }

    fn stop_scheduler(&mut self) {
        if let Some(scheduler) = self.scheduler.take() {
            let _ = scheduler.commands.send(SchedulerCommand::Shutdown);
            let _ = scheduler.thread.join();
        }
    }

    fn run_scheduler(
        store: &ProjectStore,
        worker_executable: Option<&Path>,
        runtime_executable: Option<&Path>,
        hyperv_config: Option<&HyperVConfig>,
    ) -> Result<(), ProtocolError> {
        while let Some(job) = store.claim_next_job().map_err(map_store_error)? {
            if let Err(error) = Self::run_job(
                store,
                &job,
                worker_executable,
                runtime_executable,
                hyperv_config,
            ) {
                store
                    .fail_job(&job.id, "worker-failed", &error.message)
                    .map_err(map_store_error)?;
            }
        }
        Ok(())
    }

    fn run_job(
        store: &ProjectStore,
        job: &AnalysisJob,
        worker_executable: Option<&Path>,
        runtime_executable: Option<&Path>,
        hyperv_config: Option<&HyperVConfig>,
    ) -> Result<(), ProtocolError> {
        let artifact = store
            .get_artifact(&job.artifact_id)
            .map_err(map_store_error)?
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::NotFound,
                    format!("artifact not found: {}", job.artifact_id),
                )
            })?;
        let staged = StagedInput::create(store, &artifact, &job.id).map_err(map_store_error)?;
        if job.analyzer == flence_engine::RUNTIME_TRACE_ANALYZER {
            return Self::run_runtime_job(store, job, &artifact, &staged, runtime_executable);
        }
        if job.analyzer == flence_engine::RUNTIME_WINDOWS_ANALYZER {
            return Self::run_windows_runtime_job(store, job, &artifact, &staged, hyperv_config);
        }
        let task = AnalysisTask {
            job_id: job.id.clone(),
            artifact_id: artifact.id.clone(),
            input: BlobRef {
                digest: artifact.blob_digest.clone(),
                size: artifact.size,
            },
            staged_input: staged.path().to_path_buf(),
            analyzer: AnalyzerSpec {
                name: job.analyzer.clone(),
                version: job.analyzer_version.clone(),
                options: BTreeMap::new(),
            },
            config_digest: job.config_digest.clone(),
        };
        let frames = match supervise_worker(&task, worker_executable, store) {
            Ok(frames) => frames,
            Err(error) if error.code == ErrorCode::Cancelled => {
                store
                    .finish_cancellation(&job.id)
                    .map_err(map_store_error)?;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let mut terminal: Option<WorkerEvent> = None;
        let mut ready = false;
        let mut accepted = false;
        let mut last_progress = Progress::default();
        let mut last_sequence = 0_u64;
        for frame in frames {
            match frame {
                WorkerFrame::Reply(reply) => match reply.message {
                    Ok(WorkerReply::Ready(info)) if reply.request_id == RequestId(1) => {
                        if info.protocol != CURRENT_PROTOCOL_VERSION
                            || !info.analyzers.iter().any(|item| {
                                item.name == job.analyzer && item.version == job.analyzer_version
                            })
                        {
                            return Err(ProtocolError::new(
                                ErrorCode::IncompatibleProtocol,
                                "worker does not support the requested analyzer contract",
                            ));
                        }
                        ready = true;
                    }
                    Ok(WorkerReply::Accepted { job_id })
                        if reply.request_id == RequestId(2) && job_id == job.id =>
                    {
                        accepted = true;
                    }
                    Err(error) => return Err(error),
                    _ => {}
                },
                WorkerFrame::Event(EventEnvelope { sequence, event }) => {
                    if sequence <= last_sequence {
                        return Err(ProtocolError::new(
                            ErrorCode::AnalyzerFailed,
                            "worker event sequence was not monotonic",
                        ));
                    }
                    if terminal.is_some() {
                        return Err(ProtocolError::new(
                            ErrorCode::AnalyzerFailed,
                            "worker emitted an event after its terminal event",
                        ));
                    }
                    last_sequence = sequence;
                    match &event {
                        WorkerEvent::TaskProgress { job_id, progress } if *job_id == job.id => {
                            if *progress > last_progress
                                && progress
                                    .basis_points()
                                    .saturating_sub(last_progress.basis_points())
                                    >= 100
                            {
                                store
                                    .update_progress(&job.id, *progress)
                                    .map_err(map_store_error)?;
                                last_progress = *progress;
                            }
                        }
                        WorkerEvent::TaskDiagnostic { job_id, diagnostic } if *job_id == job.id => {
                            if diagnostic.source.len() > 128
                                || diagnostic.message.len() > 4096
                                || diagnostic.source.contains('\0')
                                || diagnostic.message.contains('\0')
                            {
                                return Err(ProtocolError::new(
                                    ErrorCode::AnalyzerFailed,
                                    "worker diagnostic exceeds event limits",
                                ));
                            }
                            store
                                .record_diagnostic(
                                    &job.id,
                                    &format!(
                                        "{:?} {}: {}",
                                        diagnostic.severity, diagnostic.source, diagnostic.message
                                    ),
                                )
                                .map_err(map_store_error)?;
                        }
                        WorkerEvent::TaskFinished { .. }
                        | WorkerEvent::TaskFailed { .. }
                        | WorkerEvent::TaskCancelled { .. } => {
                            if terminal.is_some() {
                                return Err(ProtocolError::new(
                                    ErrorCode::AnalyzerFailed,
                                    "worker emitted more than one terminal event",
                                ));
                            }
                            terminal = Some(event);
                        }
                        _ => {}
                    }
                }
            }
        }
        if !ready || !accepted {
            return Err(ProtocolError::new(
                ErrorCode::IncompatibleProtocol,
                "worker did not complete negotiation and task acceptance",
            ));
        }
        if store
            .get_job(&job.id)
            .map_err(map_store_error)?
            .is_some_and(|current| current.state == flence_model::JobState::Cancelling)
        {
            store
                .finish_cancellation(&job.id)
                .map_err(map_store_error)?;
            return Ok(());
        }
        match terminal.ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::AnalyzerFailed,
                "worker exited without a terminal event",
            )
        })? {
            WorkerEvent::TaskFinished { job_id, result } if job_id == job.id => {
                Self::commit_worker_result(store, job, &artifact, result)
            }
            WorkerEvent::TaskFailed { job_id, error } if job_id == job.id => Err(error),
            WorkerEvent::TaskCancelled { job_id } if job_id == job.id => {
                store.cancel_job(&job.id).map_err(map_store_error)?;
                store
                    .finish_cancellation(&job.id)
                    .map_err(map_store_error)?;
                Ok(())
            }
            _ => Err(ProtocolError::new(
                ErrorCode::AnalyzerFailed,
                "worker terminal event referenced the wrong job",
            )),
        }
    }

    fn run_runtime_job(
        store: &ProjectStore,
        job: &AnalysisJob,
        artifact: &Artifact,
        staged: &StagedInput,
        configured_executable: Option<&Path>,
    ) -> Result<(), ProtocolError> {
        let configured_launcher = configured_runtime_launcher(configured_executable);
        let probe = configured_launcher.probe().map_err(map_sandbox_error)?;
        let launcher = DockerLauncher::new(
            configured_launcher.executable().to_path_buf(),
            probe.image_id.clone(),
        );
        let staged_directory = staged.path().parent().ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::Internal,
                "staged runtime input has no parent directory",
            )
        })?;
        let request = LaunchRequest::new(job.id.to_string(), staged_directory);
        store
            .update_progress(&job.id, Progress::from_basis_points(1_000))
            .map_err(map_store_error)?;
        let output = match launcher.launch(&request, || {
            store
                .get_job(&job.id)
                .ok()
                .flatten()
                .is_some_and(|current| current.state == JobState::Cancelling)
        }) {
            Ok(output) => output,
            Err(SandboxError::Cancelled {
                cleanup_error: None,
                ..
            }) => {
                store
                    .finish_cancellation(&job.id)
                    .map_err(map_store_error)?;
                return Ok(());
            }
            Err(SandboxError::Cancelled {
                cleanup_error: Some(error),
                ..
            }) => {
                return Err(ProtocolError::new(
                    ErrorCode::AnalyzerFailed,
                    format!("runtime cancellation could not remove its container: {error}"),
                ));
            }
            Err(error) => return Err(map_sandbox_error(error)),
        };
        if store
            .get_job(&job.id)
            .map_err(map_store_error)?
            .is_some_and(|current| current.state == JobState::Cancelling)
        {
            store
                .finish_cancellation(&job.id)
                .map_err(map_store_error)?;
            return Ok(());
        }
        store
            .update_progress(&job.id, Progress::from_basis_points(9_000))
            .map_err(map_store_error)?;

        let target_exit_code = runtime_target_exit_code(&output)?;
        let mut diagnostics = Vec::new();
        if output.timed_out {
            diagnostics.push(format!(
                "runtime execution reached its {} ms wall-clock limit",
                launcher.default_timeout().as_millis()
            ));
        } else if target_exit_code.is_some_and(|code| code != 0) {
            diagnostics.push(format!(
                "runtime target exited with code {}",
                target_exit_code.unwrap_or_default()
            ));
        }
        let (stdout, stdout_truncated) = bounded_runtime_text(&output.stdout);
        let (mut stderr, stderr_truncated) = bounded_runtime_text(&output.stderr);
        if !stderr_truncated {
            strip_runtime_result_marker(&mut stderr);
        }
        let runtime = RuntimeReport {
            backend: "docker".into(),
            backend_version: probe.version,
            image: probe.image_id,
            guest_os: probe.guest_os,
            policy: RuntimePolicy {
                network_enabled: false,
                read_only_root: true,
                memory_mib: launcher.memory_mib(),
                cpu_millis: launcher.cpu_millis(),
                pids_limit: launcher.pids_limit(),
                timeout_ms: launcher
                    .default_timeout()
                    .as_millis()
                    .try_into()
                    .unwrap_or(u64::MAX),
                output_limit_bytes: launcher.output_limit().try_into().unwrap_or(u64::MAX),
            },
            arguments: Vec::new(),
            exit_code: target_exit_code,
            timed_out: output.timed_out,
            duration_ms: output.elapsed.as_millis().try_into().unwrap_or(u64::MAX),
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
        };
        Self::commit_worker_result(
            store,
            job,
            artifact,
            WorkerAnalysisResult {
                input_digest: artifact.blob_digest.clone(),
                analyzer: job.analyzer.clone(),
                analyzer_version: job.analyzer_version.clone(),
                config_digest: job.config_digest.clone(),
                format: artifact.format,
                architecture: artifact.architecture,
                endianness: artifact.endianness,
                image_base: artifact.image_base,
                diagnostics,
                metadata: None,
                runtime: Some(Box::new(runtime)),
            },
        )
    }

    fn run_windows_runtime_job(
        store: &ProjectStore,
        job: &AnalysisJob,
        artifact: &Artifact,
        staged: &StagedInput,
        configured: Option<&HyperVConfig>,
    ) -> Result<(), ProtocolError> {
        let launcher = configured_hyperv_launcher(configured).map_err(map_hyperv_error)?;
        let probe = launcher.probe().map_err(map_hyperv_error)?;
        let request = HyperVLaunchRequest {
            job_key: job.id.to_string(),
            staged_input: staged.path().to_path_buf(),
            input_digest: artifact.blob_digest.to_string(),
        };
        store
            .update_progress(&job.id, Progress::from_basis_points(1_000))
            .map_err(map_store_error)?;
        let output = match launcher.launch(&request, || {
            store
                .get_job(&job.id)
                .ok()
                .flatten()
                .is_some_and(|current| current.state == JobState::Cancelling)
        }) {
            Ok(output) => output,
            Err(HyperVError::Cancelled) => {
                store
                    .finish_cancellation(&job.id)
                    .map_err(map_store_error)?;
                return Ok(());
            }
            Err(error) => return Err(map_hyperv_error(error)),
        };
        if store
            .get_job(&job.id)
            .map_err(map_store_error)?
            .is_some_and(|current| current.state == JobState::Cancelling)
        {
            store
                .finish_cancellation(&job.id)
                .map_err(map_store_error)?;
            return Ok(());
        }
        store
            .update_progress(&job.id, Progress::from_basis_points(9_000))
            .map_err(map_store_error)?;

        let mut diagnostics = Vec::new();
        if output.timed_out {
            diagnostics.push(format!(
                "native Windows execution reached its {} ms wall-clock limit",
                launcher.target_timeout().as_millis()
            ));
        } else if output.exit_code.is_some_and(|code| code != 0) {
            diagnostics.push(format!(
                "native Windows target exited with code {}",
                output.exit_code.unwrap_or_default()
            ));
        }
        let (stdout, stdout_truncated) = bounded_runtime_text(&output.stdout);
        let (stderr, stderr_truncated) = bounded_runtime_text(&output.stderr);
        let runtime = RuntimeReport {
            backend: "hyper-v".into(),
            backend_version: probe.module_version,
            image: probe.image_id,
            guest_os: "windows".into(),
            policy: RuntimePolicy {
                network_enabled: false,
                read_only_root: false,
                memory_mib: launcher.memory_mib(),
                cpu_millis: launcher.cpu_millis(),
                pids_limit: 64,
                timeout_ms: launcher
                    .target_timeout()
                    .as_millis()
                    .try_into()
                    .unwrap_or(u64::MAX),
                output_limit_bytes: launcher.output_limit().try_into().unwrap_or(u64::MAX),
            },
            arguments: Vec::new(),
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            duration_ms: output.duration.as_millis().try_into().unwrap_or(u64::MAX),
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
        };
        Self::commit_worker_result(
            store,
            job,
            artifact,
            WorkerAnalysisResult {
                input_digest: artifact.blob_digest.clone(),
                analyzer: job.analyzer.clone(),
                analyzer_version: job.analyzer_version.clone(),
                config_digest: job.config_digest.clone(),
                format: artifact.format,
                architecture: artifact.architecture,
                endianness: artifact.endianness,
                image_base: artifact.image_base,
                diagnostics,
                metadata: None,
                runtime: Some(Box::new(runtime)),
            },
        )
    }

    fn commit_worker_result(
        store: &ProjectStore,
        job: &AnalysisJob,
        artifact: &Artifact,
        result: WorkerAnalysisResult,
    ) -> Result<(), ProtocolError> {
        validate_worker_result(job, artifact, &result)
            .map_err(|reason| ProtocolError::new(ErrorCode::AnalyzerFailed, reason))?;
        let result_json = serde_json::to_string(&result).map_err(|error| {
            ProtocolError::new(
                ErrorCode::Internal,
                format!("could not encode validated result: {error}"),
            )
        })?;
        if result_json.len() > MAX_RESULT_BYTES {
            return Err(ProtocolError::new(
                ErrorCode::AnalyzerFailed,
                "worker result exceeds the configured size limit",
            ));
        }
        for diagnostic in &result.diagnostics {
            store
                .record_diagnostic(&job.id, diagnostic)
                .map_err(map_store_error)?;
        }
        let result_digest = flence_engine::digest_bytes(result_json.as_bytes());
        store
            .commit_analysis_result(
                &job.id,
                &result_digest,
                &result_json,
                flence_engine::ArtifactInspection {
                    format: result.format,
                    architecture: result.architecture,
                    endianness: result.endianness,
                    image_base: result.image_base,
                },
            )
            .map_err(map_store_error)?;
        Ok(())
    }
}

impl Default for LocalService {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LocalService {
    fn drop(&mut self) {
        self.stop_scheduler();
    }
}

fn validate_worker_result(
    job: &AnalysisJob,
    artifact: &Artifact,
    result: &WorkerAnalysisResult,
) -> Result<(), String> {
    if result.input_digest != artifact.blob_digest
        || result.analyzer != job.analyzer
        || result.analyzer_version != job.analyzer_version
        || result.config_digest != job.config_digest
    {
        return Err("worker result provenance does not match the claimed job".into());
    }
    if result.diagnostics.len() > 64
        || result
            .diagnostics
            .iter()
            .any(|message| message.len() > 4096 || message.contains('\0'))
    {
        return Err("worker diagnostics exceed result limits".into());
    }
    match (
        job.analyzer.as_str(),
        result.metadata.as_ref(),
        result.runtime.as_ref(),
    ) {
        ("inspect-header", None, None) => {}
        ("metadata-dump", Some(_), None) => {}
        ("runtime-trace", None, Some(runtime)) => validate_runtime_report(runtime)?,
        ("runtime-windows", None, Some(runtime)) => validate_windows_runtime_report(runtime)?,
        ("inspect-header", _, _) => {
            return Err("inspect-header result contains an unexpected payload".into());
        }
        ("metadata-dump", _, _) => {
            return Err("metadata-dump result is missing or mixes its structured output".into());
        }
        ("runtime-trace", _, _) => {
            return Err("runtime-trace result is missing or mixes its runtime report".into());
        }
        ("runtime-windows", _, _) => {
            return Err("runtime-windows result is missing or mixes its runtime report".into());
        }
        _ => return Err("worker result uses an unknown analyzer payload contract".into()),
    }
    let Some(metadata) = &result.metadata else {
        return Ok(());
    };
    if metadata.scanned_bytes > artifact.size {
        return Err("metadata-dump scanned byte count exceeds the artifact size".into());
    }
    if metadata.sections.len() > MAX_DUMP_SECTIONS
        || metadata.strings.len() > MAX_DUMP_STRINGS
        || metadata.symbols.len() > MAX_DUMP_SYMBOLS
    {
        return Err("metadata-dump item count exceeds result limits".into());
    }

    for section in &metadata.sections {
        validate_dump_text(&section.name, "section name")?;
        validate_dump_text(&section.kind, "section kind")?;
        if let Some(offset) = section.file_offset {
            validate_file_range(offset, section.file_size, artifact.size, "section")?;
        } else if section.file_size != 0 {
            return Err("section with file bytes is missing its file offset".into());
        }
    }

    let mut total_string_bytes = 0_usize;
    for string in &metadata.strings {
        validate_dump_text(&string.value, "string value")?;
        if let Some(section) = &string.section {
            validate_dump_text(section, "string section")?;
        }
        if string.byte_length == 0 {
            return Err("extracted string byte length must not be zero".into());
        }
        validate_file_range(
            string.file_offset,
            u64::from(string.byte_length),
            artifact.size,
            "string",
        )?;
        total_string_bytes = total_string_bytes
            .checked_add(string.value.len())
            .ok_or_else(|| "metadata-dump string byte count overflowed".to_owned())?;
    }
    if total_string_bytes > MAX_DUMP_STRING_BYTES {
        return Err("metadata-dump string values exceed the total byte limit".into());
    }

    let mut total_symbol_name_bytes = 0_usize;
    for symbol in &metadata.symbols {
        validate_dump_text(&symbol.name, "symbol name")?;
        if let Some(section) = &symbol.section {
            validate_dump_text(section, "symbol section")?;
        }
        total_symbol_name_bytes = total_symbol_name_bytes
            .checked_add(symbol.name.len())
            .ok_or_else(|| "metadata-dump symbol-name byte count overflowed".to_owned())?;
        if let Some(offset) = symbol.file_offset {
            let length = symbol.size.unwrap_or(1).max(1);
            validate_file_range(offset, length, artifact.size, "symbol")?;
        }
        if let Some(signature) = &symbol.signature {
            validate_signature(signature)?;
        }
    }
    if total_symbol_name_bytes > MAX_DUMP_SYMBOL_NAME_BYTES {
        return Err("metadata-dump symbol names exceed the total byte limit".into());
    }
    Ok(())
}

fn validate_runtime_report(report: &RuntimeReport) -> Result<(), String> {
    let expected_output_limit = u64::try_from(flence_sandbox::DEFAULT_OUTPUT_LIMIT)
        .map_err(|_| "runtime output limit does not fit in u64".to_owned())?;
    let expected_timeout = flence_sandbox::DEFAULT_TIMEOUT
        .as_millis()
        .try_into()
        .map_err(|_| "runtime timeout does not fit in u64".to_owned())?;
    let expected_policy = RuntimePolicy {
        network_enabled: false,
        read_only_root: true,
        memory_mib: flence_sandbox::DEFAULT_MEMORY_MIB,
        cpu_millis: flence_sandbox::DEFAULT_CPU_MILLIS,
        pids_limit: flence_sandbox::DEFAULT_PIDS_LIMIT,
        timeout_ms: expected_timeout,
        output_limit_bytes: expected_output_limit,
    };
    let valid_image_id = report
        .image
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    if report.backend != "docker"
        || report.backend_version.is_empty()
        || report.backend_version.len() > 128
        || report.backend_version.chars().any(char::is_control)
        || !valid_image_id
        || report.guest_os != "linux"
        || report.policy != expected_policy
        || !report.arguments.is_empty()
    {
        return Err("runtime report provenance or isolation policy is invalid".into());
    }
    let output_limit = flence_sandbox::DEFAULT_OUTPUT_LIMIT;
    if report.stdout.len() > output_limit || report.stderr.len() > output_limit {
        return Err("runtime report output exceeds capture limits".into());
    }
    if report.timed_out && report.exit_code.is_some() {
        return Err("timed-out runtime report must not claim an exit code".into());
    }
    if report.duration_ms > expected_timeout.saturating_add(10_000) {
        return Err("runtime report duration exceeds its bounded execution window".into());
    }
    Ok(())
}

fn validate_windows_runtime_report(report: &RuntimeReport) -> Result<(), String> {
    let expected_policy = RuntimePolicy {
        network_enabled: false,
        read_only_root: false,
        memory_mib: HYPERV_MEMORY_MIB,
        cpu_millis: HYPERV_CPU_MILLIS,
        pids_limit: 64,
        timeout_ms: HYPERV_TARGET_TIMEOUT.as_millis() as u64,
        output_limit_bytes: HYPERV_OUTPUT_LIMIT as u64,
    };
    let valid_image_id = report
        .image
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    if report.backend != "hyper-v"
        || report.backend_version.is_empty()
        || report.backend_version.len() > 128
        || report.backend_version.chars().any(char::is_control)
        || !valid_image_id
        || report.guest_os != "windows"
        || report.policy != expected_policy
        || !report.arguments.is_empty()
    {
        return Err("Windows runtime report provenance or isolation policy is invalid".into());
    }
    if report.stdout.len() > HYPERV_OUTPUT_LIMIT || report.stderr.len() > HYPERV_OUTPUT_LIMIT {
        return Err("Windows runtime report output exceeds capture limits".into());
    }
    if (report.timed_out && report.exit_code.is_some())
        || (!report.timed_out && report.exit_code.is_none())
    {
        return Err("Windows runtime report has an invalid exit state".into());
    }
    if report.duration_ms > expected_policy.timeout_ms.saturating_add(5_000) {
        return Err("Windows runtime report duration exceeds its execution window".into());
    }
    Ok(())
}

fn configured_runtime_launcher(explicit: Option<&Path>) -> DockerLauncher {
    explicit
        .map(Path::to_path_buf)
        .or_else(|| env::var_os("FLENCE_OCI_RUNTIME").map(PathBuf::from))
        .map_or_else(DockerLauncher::default, |executable| {
            DockerLauncher::new(executable, flence_sandbox::DEFAULT_IMAGE)
        })
}

fn configured_hyperv_launcher(
    explicit: Option<&HyperVConfig>,
) -> Result<HyperVLauncher, HyperVError> {
    explicit
        .cloned()
        .map(HyperVLauncher::new)
        .map_or_else(HyperVLauncher::from_environment, Ok)
}

fn validate_runtime_artifact(artifact: &Artifact) -> Result<(), ProtocolError> {
    if !matches!(artifact.format, BinaryFormat::Elf | BinaryFormat::Pe)
        || !matches!(
            artifact.architecture,
            Architecture::X86 | Architecture::X86_64
        )
    {
        let mut error = ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!(
                "runtime-trace supports only x86/x86_64 ELF and PE artifacts; found {}/{}",
                artifact.format, artifact.architecture
            ),
        );
        error
            .details
            .insert("format".into(), artifact.format.to_string());
        error
            .details
            .insert("architecture".into(), artifact.architecture.to_string());
        return Err(error);
    }
    Ok(())
}

fn validate_windows_runtime_artifact(artifact: &Artifact) -> Result<(), ProtocolError> {
    if artifact.format != BinaryFormat::Pe
        || !matches!(
            artifact.architecture,
            Architecture::X86 | Architecture::X86_64
        )
    {
        let mut error = ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!(
                "runtime-windows supports only x86/x86_64 PE artifacts; found {}/{}",
                artifact.format, artifact.architecture
            ),
        );
        error
            .details
            .insert("format".into(), artifact.format.to_string());
        error
            .details
            .insert("architecture".into(), artifact.architecture.to_string());
        return Err(error);
    }
    Ok(())
}

fn runtime_target_exit_code(output: &LaunchOutput) -> Result<Option<i32>, ProtocolError> {
    if output.timed_out {
        return Ok(None);
    }
    let tail = String::from_utf8_lossy(&output.stderr.tail);
    let final_line = tail
        .lines()
        .rev()
        .find(|line| !line.is_empty())
        .ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::AnalyzerFailed,
                "runtime container exited without a trusted completion record",
            )
        })?;
    let code = final_line
        .strip_prefix(RUNTIME_RESULT_MARKER)
        .and_then(|value| value.parse::<i32>().ok())
        .ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::AnalyzerFailed,
                "runtime container returned an invalid completion record",
            )
        })?;
    if output.exit_code != Some(code) {
        return Err(ProtocolError::new(
            ErrorCode::AnalyzerFailed,
            "runtime container exit status did not match its completion record",
        ));
    }
    Ok(Some(code))
}

fn strip_runtime_result_marker(text: &mut String) {
    let end = text.trim_end_matches(['\r', '\n']).len();
    let start = text[..end]
        .rfind('\n')
        .map_or(0, |newline| newline.saturating_add(1));
    let is_marker = text[start..end]
        .strip_prefix(RUNTIME_RESULT_MARKER)
        .is_some_and(|value| value.parse::<i32>().is_ok());
    if is_marker {
        let truncate_at = start.saturating_sub(usize::from(start != 0));
        text.truncate(truncate_at);
    }
}

fn bounded_runtime_text(output: &flence_sandbox::CapturedOutput) -> (String, bool) {
    let mut text = output.as_lossy();
    let mut truncated = output.truncated;
    if text.len() > flence_sandbox::DEFAULT_OUTPUT_LIMIT {
        let mut end = flence_sandbox::DEFAULT_OUTPUT_LIMIT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        truncated = true;
    }
    (text, truncated)
}

fn validate_dump_text(value: &str, field: &str) -> Result<(), String> {
    if value.len() > MAX_DUMP_TEXT_BYTES {
        return Err(format!("{field} exceeds the byte limit"));
    }
    if value.contains('\0') || value.chars().any(char::is_control) {
        return Err(format!("{field} contains a control character"));
    }
    Ok(())
}

fn validate_file_range(
    offset: u64,
    length: u64,
    artifact_size: u64,
    field: &str,
) -> Result<(), String> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| format!("{field} file range overflowed"))?;
    if offset > artifact_size || end > artifact_size {
        return Err(format!("{field} file range exceeds the artifact size"));
    }
    Ok(())
}

fn validate_signature(signature: &flence_protocol::ByteSignature) -> Result<(), String> {
    let byte_length = usize::from(signature.byte_length);
    if byte_length == 0 || byte_length > MAX_SIGNATURE_BYTES {
        return Err("byte signature length exceeds result limits".into());
    }
    let tokens: Vec<_> = signature.pattern.split_ascii_whitespace().collect();
    if tokens.len() != byte_length
        || tokens.iter().any(|token| {
            *token != "??"
                && (token.len() != 2 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        })
    {
        return Err("byte signature pattern does not match its declared length".into());
    }
    Ok(())
}

fn corrupt_result(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::Internal, message)
}

fn require_writable(project: &ProjectSummary) -> Result<(), ProtocolError> {
    if project.read_only {
        Err(ProtocolError::new(
            ErrorCode::ReadOnlyProject,
            "project is open read-only",
        ))
    } else {
        Ok(())
    }
}

fn supervise_worker(
    task: &AnalysisTask,
    configured_executable: Option<&Path>,
    store: &ProjectStore,
) -> Result<Vec<WorkerFrame>, ProtocolError> {
    let executable = configured_executable
        .filter(|path| path.is_file())
        .map(Path::to_path_buf)
        .or_else(find_worker_executable)
        .ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::AnalyzerFailed,
                "flence-worker executable was not found; build the workspace or set FLENCE_WORKER",
            )
        })?;
    let working_directory = task.staged_input.parent().unwrap_or_else(|| Path::new("."));
    let mut command = Command::new(executable);
    command
        .arg("serve")
        .current_dir(working_directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.env_clear();
    #[cfg(windows)]
    if let Some(system_root) = env::var_os("SystemRoot") {
        command.env("SystemRoot", system_root);
    }
    let mut child = command.spawn().map_err(|error| {
        ProtocolError::new(
            ErrorCode::AnalyzerFailed,
            format!("could not start worker: {error}"),
        )
    })?;
    {
        let stdin = child.stdin.as_mut().ok_or_else(|| {
            ProtocolError::new(ErrorCode::Internal, "worker stdin was unavailable")
        })?;
        let negotiate = WorkerCommandEnvelope::new(
            RequestId(1),
            WorkerCommand::Negotiate {
                protocol: CURRENT_PROTOCOL_VERSION,
                service_version: env!("CARGO_PKG_VERSION").into(),
            },
        );
        write_json_frame(&mut *stdin, &negotiate).map_err(worker_io_error)?;
        write_json_frame(
            &mut *stdin,
            &WorkerCommandEnvelope::new(RequestId(2), WorkerCommand::Execute(task.clone())),
        )
        .map_err(worker_io_error)?;
    }
    drop(child.stdin.take());

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ProtocolError::new(ErrorCode::Internal, "worker stdout was unavailable"))?;
    let (frame_sender, frame_receiver) = mpsc::sync_channel(16);
    let reader_thread = thread::Builder::new()
        .name("flence-worker-output".into())
        .spawn(move || read_worker_output(stdout, frame_sender))
        .map_err(|error| {
            ProtocolError::new(
                ErrorCode::Internal,
                format!("could not start worker output reader: {error}"),
            )
        })?;

    let timeout = if task.analyzer.name == "metadata-dump" {
        METADATA_DUMP_TIMEOUT
    } else {
        WORKER_TIMEOUT
    };
    let deadline = Instant::now() + timeout;
    let mut frames = Vec::new();
    loop {
        drain_live_frames(&frame_receiver, &mut frames, store, task)?;
        if store
            .get_job(&task.job_id)
            .map_err(map_store_error)?
            .is_some_and(|job| job.state == flence_model::JobState::Cancelling)
        {
            let _ = child.kill();
            let _ = child.wait();
            while frame_receiver.recv().is_ok() {}
            let _ = reader_thread.join();
            return Err(ProtocolError::new(
                ErrorCode::Cancelled,
                "worker was stopped after cancellation was requested",
            ));
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                while let Ok(frame) = frame_receiver.recv() {
                    accept_live_frame(frame, &mut frames, store, task)?;
                }
                reader_thread.join().map_err(|_| {
                    ProtocolError::new(ErrorCode::AnalyzerFailed, "worker output reader panicked")
                })??;
                let mut stderr = String::new();
                child
                    .stderr
                    .take()
                    .expect("worker stderr is piped")
                    .take(16 * 1024)
                    .read_to_string(&mut stderr)
                    .map_err(worker_io_error)?;
                if !status.success() {
                    return Err(ProtocolError::new(
                        ErrorCode::AnalyzerFailed,
                        format!("worker exited with {status}: {}", stderr.trim()),
                    ));
                }
                return Ok(frames);
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                while frame_receiver.recv().is_ok() {}
                let _ = reader_thread.join();
                return Err(ProtocolError::new(
                    ErrorCode::AnalyzerFailed,
                    "worker timed out",
                ));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                while frame_receiver.recv().is_ok() {}
                let _ = reader_thread.join();
                return Err(worker_io_error(error));
            }
        }
    }
}

fn read_worker_output(
    stdout: std::process::ChildStdout,
    sender: mpsc::SyncSender<WorkerFrame>,
) -> Result<(), ProtocolError> {
    let mut reader = CountingReader {
        inner: stdout,
        bytes_read: 0,
    };
    while let Some(frame) = read_json_frame(&mut reader).map_err(worker_io_error)? {
        if reader.bytes_read > MAX_WORKER_OUTPUT {
            return Err(ProtocolError::new(
                ErrorCode::AnalyzerFailed,
                "worker output exceeded the configured limit",
            ));
        }
        sender.send(frame).map_err(|_| {
            ProtocolError::new(
                ErrorCode::AnalyzerFailed,
                "worker output receiver stopped unexpectedly",
            )
        })?;
    }
    Ok(())
}

fn drain_live_frames(
    receiver: &mpsc::Receiver<WorkerFrame>,
    frames: &mut Vec<WorkerFrame>,
    store: &ProjectStore,
    task: &AnalysisTask,
) -> Result<(), ProtocolError> {
    while let Ok(frame) = receiver.try_recv() {
        accept_live_frame(frame, frames, store, task)?;
    }
    Ok(())
}

fn accept_live_frame(
    frame: WorkerFrame,
    frames: &mut Vec<WorkerFrame>,
    store: &ProjectStore,
    task: &AnalysisTask,
) -> Result<(), ProtocolError> {
    if let WorkerFrame::Event(EventEnvelope {
        event: WorkerEvent::TaskProgress { job_id, progress },
        ..
    }) = &frame
        && *job_id == task.job_id
        && let Some(current) = store.get_job(job_id).map_err(map_store_error)?
        && current.state == flence_model::JobState::Running
        && *progress > current.progress
        && progress
            .basis_points()
            .saturating_sub(current.progress.basis_points())
            >= 100
    {
        store
            .update_progress(job_id, *progress)
            .map_err(map_store_error)?;
    }
    frames.push(frame);
    Ok(())
}

struct CountingReader<R> {
    inner: R,
    bytes_read: usize,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.bytes_read = self.bytes_read.saturating_add(count);
        Ok(count)
    }
}

fn find_worker_executable() -> Option<PathBuf> {
    if let Some(path) = env::var_os("FLENCE_WORKER")
        .map(PathBuf::from)
        .filter(|path| path.is_file())
    {
        return Some(path);
    }
    let binary = if cfg!(windows) {
        "flence-worker.exe"
    } else {
        "flence-worker"
    };
    if let Ok(current) = env::current_exe()
        && let Some(path) = current
            .parent()
            .map(|parent| parent.join(binary))
            .filter(|path| path.is_file())
    {
        return Some(path);
    }
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    [
        workspace.join("target").join("debug").join(binary),
        workspace.join("target").join("release").join(binary),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

fn worker_io_error(error: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::AnalyzerFailed,
        format!("worker transport failed: {error}"),
    )
}

fn map_sandbox_error(error: SandboxError) -> ProtocolError {
    let code = match &error {
        SandboxError::BackendUnavailable(_) | SandboxError::Spawn { .. } => {
            ErrorCode::BackendUnavailable
        }
        SandboxError::Cancelled { .. } => ErrorCode::Cancelled,
        SandboxError::InvalidRequest(_) | SandboxError::Monitor(_) => ErrorCode::AnalyzerFailed,
    };
    ProtocolError::new(code, error.to_string())
}

fn map_hyperv_error(error: HyperVError) -> ProtocolError {
    let code = match &error {
        HyperVError::InvalidConfiguration(_)
        | HyperVError::BackendUnavailable(_)
        | HyperVError::Io { .. } => ErrorCode::BackendUnavailable,
        HyperVError::Cancelled => ErrorCode::Cancelled,
        HyperVError::Monitor(_) | HyperVError::Protocol(_) | HyperVError::Cleanup(_) => {
            ErrorCode::AnalyzerFailed
        }
    };
    ProtocolError::new(code, error.to_string())
}

fn map_engine_error(error: EngineError) -> ProtocolError {
    match error {
        EngineError::UnknownAnalyzer(name) => ProtocolError::new(
            ErrorCode::UnknownAnalyzer,
            format!("unknown analyzer: {name}"),
        ),
        EngineError::ArtifactNotFound(id) => {
            ProtocolError::new(ErrorCode::NotFound, format!("artifact not found: {id}"))
        }
        EngineError::Store(error) => map_store_error(error),
        EngineError::InvalidModel(error) => {
            ProtocolError::new(ErrorCode::InvalidRequest, error.to_string())
        }
    }
}

fn map_store_error(error: flence_engine::StoreError) -> ProtocolError {
    use flence_engine::StoreError;
    let code = match &error {
        StoreError::AlreadyExists(_) => ErrorCode::Conflict,
        StoreError::InvalidName(_)
        | StoreError::InvalidManifest(_)
        | StoreError::InvalidModel(_)
        | StoreError::NotRegularFile(_)
        | StoreError::ImportTooLarge { .. }
        | StoreError::InvalidPatch(_) => ErrorCode::InvalidRequest,
        StoreError::ResultTooLarge { .. } | StoreError::ResultDigestMismatch { .. } => {
            ErrorCode::AnalyzerFailed
        }
        StoreError::NotAProject(_) | StoreError::NotFound(_) => ErrorCode::NotFound,
        StoreError::MissingBlob(_) => ErrorCode::MissingBlob,
        StoreError::CorruptBlob { .. } | StoreError::PatchMismatch { .. } => ErrorCode::Conflict,
        StoreError::InvalidStateTransition { .. } => ErrorCode::InvalidStateTransition,
        StoreError::Io(_) | StoreError::Database(_) => ErrorCode::Internal,
    };
    ProtocolError::new(code, error.to_string())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use flence_protocol::{
        Architecture, ArtifactId, BinaryFormat, ByteSignature, ContentDigest, DumpTruncation,
        Endianness, JobId, MetadataDump, PageRequest, ProjectId, StringEncoding, StringInfo,
        SymbolInfo, SymbolKind, Timestamp,
    };
    use uuid::Uuid;

    use super::*;

    fn temp_project(label: &str) -> PathBuf {
        env::temp_dir().join(format!("flence-service-{label}-{}", Uuid::new_v4()))
    }

    #[test]
    fn service_enforces_open_and_read_only_rules() {
        let mut service = LocalService::new();
        let error = service
            .handle_artifact(ArtifactRequest::List {
                page: PageRequest::default(),
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::NoOpenProject);

        let path = temp_project("readonly");
        service
            .handle_project(ProjectRequest::Create {
                path: path.clone(),
                name: "Test".into(),
            })
            .unwrap();
        service
            .handle_project(ProjectRequest::Open {
                path: path.clone(),
                read_only: true,
            })
            .unwrap();
        let error = service
            .handle_analysis(AnalysisRequest::Start {
                artifact_id: ArtifactId::new("artifact-missing").unwrap(),
                analyzers: vec!["inspect-header".into()],
                priority: flence_model::JobPriority::Normal,
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ReadOnlyProject);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn runtime_backend_catalog_is_queryable_without_a_project() {
        let mut service = LocalService::new()
            .with_runtime_executable(temp_project("missing-runtime").with_extension("exe"));
        let AnalysisResponse::RuntimeBackends(backends) = service
            .handle_analysis(AnalysisRequest::RuntimeBackends)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(backends.len(), 2);
        assert_eq!(backends[0].id, "docker");
        assert_eq!(backends[0].status, RuntimeBackendStatus::Unavailable);
        assert!(backends[0].reason.is_some());
        assert_eq!(backends[1].id, "hyper-v");
        assert_eq!(backends[1].status, RuntimeBackendStatus::Unavailable);
        assert!(backends[1].reason.is_some());
    }

    #[test]
    fn unavailable_runtime_is_rejected_before_a_job_is_created() {
        let path = temp_project("runtime-unavailable");
        let fixture = path.with_extension("bin");
        fs::write(&fixture, b"MZ\x90\0runtime").unwrap();
        let mut service =
            LocalService::new().with_runtime_executable(path.with_extension("missing-runtime.exe"));
        service
            .handle_project(ProjectRequest::Create {
                path: path.clone(),
                name: "Test".into(),
            })
            .unwrap();
        let ArtifactResponse::Imported(artifact) = service
            .handle_artifact(ArtifactRequest::Import {
                source: fixture.clone(),
                display_name: None,
            })
            .unwrap()
        else {
            panic!()
        };
        let error = service
            .handle_analysis(AnalysisRequest::Start {
                artifact_id: artifact.id,
                analyzers: vec![flence_engine::RUNTIME_TRACE_ANALYZER.into()],
                priority: flence_model::JobPriority::Interactive,
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::BackendUnavailable);
        let JobResponse::Listed(jobs) = service
            .handle_jobs(JobRequest::List {
                include_finished: true,
                page: PageRequest::default(),
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(jobs.total, 0);
        fs::remove_file(fixture).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn unavailable_hyperv_is_rejected_before_a_job_is_created() {
        let path = temp_project("hyperv-unavailable");
        let fixture = path.with_extension("exe");
        fs::write(&fixture, b"MZ\x90\0runtime").unwrap();
        let missing = path.with_extension("missing");
        let config = HyperVConfig {
            powershell_executable: missing.join("powershell.exe"),
            module_manifest: missing.join("Hyper-V.psd1"),
            base_vhdx: missing.join("base.vhdx"),
            image_manifest: missing.join("image.json"),
            credential_file: missing.join("credential.xml"),
            work_root: missing.join("jobs"),
        };
        let mut service = LocalService::new().with_hyperv_config(config);
        service
            .handle_project(ProjectRequest::Create {
                path: path.clone(),
                name: "Test".into(),
            })
            .unwrap();
        let ArtifactResponse::Imported(artifact) = service
            .handle_artifact(ArtifactRequest::Import {
                source: fixture.clone(),
                display_name: None,
            })
            .unwrap()
        else {
            panic!()
        };
        let error = service
            .handle_analysis(AnalysisRequest::Start {
                artifact_id: artifact.id,
                analyzers: vec![flence_engine::RUNTIME_WINDOWS_ANALYZER.into()],
                priority: flence_model::JobPriority::Interactive,
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::BackendUnavailable);
        let JobResponse::Listed(jobs) = service
            .handle_jobs(JobRequest::List {
                include_finished: true,
                page: PageRequest::default(),
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(jobs.total, 0);
        fs::remove_file(fixture).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn artifact_import_and_lookup_use_protocol_types() {
        let path = temp_project("artifact");
        let fixture = path.with_extension("bin");
        fs::write(&fixture, b"fixture").unwrap();
        let mut service = LocalService::new();
        service
            .handle_project(ProjectRequest::Create {
                path: path.clone(),
                name: "Test".into(),
            })
            .unwrap();
        let ArtifactResponse::Imported(imported) = service
            .handle_artifact(ArtifactRequest::Import {
                source: fixture.clone(),
                display_name: None,
            })
            .unwrap()
        else {
            panic!()
        };
        let ArtifactResponse::Found(found) = service
            .handle_artifact(ArtifactRequest::Get {
                artifact_id: imported.id.clone(),
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(found, Some(imported));
        fs::remove_file(fixture).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn artifact_patch_uses_the_service_contract_and_respects_read_only_mode() {
        let path = temp_project("artifact-patch");
        let fixture = path.with_extension("bin");
        fs::write(&fixture, b"prefix-secret-suffix").unwrap();
        let mut service = LocalService::new();
        service
            .handle_project(ProjectRequest::Create {
                path: path.clone(),
                name: "Test".into(),
            })
            .unwrap();
        let ArtifactResponse::Imported(original) = service
            .handle_artifact(ArtifactRequest::Import {
                source: fixture.clone(),
                display_name: None,
            })
            .unwrap()
        else {
            panic!()
        };

        let ArtifactResponse::Patched(patched) = service
            .handle_artifact(ArtifactRequest::PatchBytes {
                artifact_id: original.id.clone(),
                offset: 7,
                expected: b"secret".to_vec(),
                replacement: b"public".to_vec(),
                display_name: None,
            })
            .unwrap()
        else {
            panic!()
        };
        let blob = service
            .current_project
            .as_ref()
            .unwrap()
            .store
            .verify_blob(&patched)
            .unwrap();
        assert_eq!(fs::read(blob).unwrap(), b"prefix-public-suffix");

        service
            .handle_project(ProjectRequest::Open {
                path: path.clone(),
                read_only: true,
            })
            .unwrap();
        let error = service
            .handle_artifact(ArtifactRequest::PatchBytes {
                artifact_id: original.id,
                offset: 7,
                expected: b"secret".to_vec(),
                replacement: b"public".to_vec(),
                display_name: None,
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ReadOnlyProject);

        fs::remove_file(fixture).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn completed_results_are_queryable_after_read_only_reopen() {
        let path = temp_project("result-query");
        let fixture = path.with_extension("bin");
        fs::write(&fixture, b"fixture").unwrap();
        let mut service = LocalService::new();
        service
            .handle_project(ProjectRequest::Create {
                path: path.clone(),
                name: "Test".into(),
            })
            .unwrap();
        let ArtifactResponse::Imported(artifact) = service
            .handle_artifact(ArtifactRequest::Import {
                source: fixture.clone(),
                display_name: None,
            })
            .unwrap()
        else {
            panic!()
        };
        let store = service.current_project.as_ref().unwrap().store.clone();
        let config_digest = flence_engine::digest_bytes(b"inspect-header\0v1\0{}");
        let job = AnalysisJob::new(
            JobId::new("job-result-query").unwrap(),
            store.metadata().id.clone(),
            artifact.id.clone(),
            "inspect-header",
            "1",
            config_digest.clone(),
            flence_model::JobPriority::Normal,
        )
        .unwrap();
        store.enqueue_job(&job).unwrap();
        let running = store.claim_next_job().unwrap().unwrap();
        LocalService::commit_worker_result(
            &store,
            &running,
            &artifact,
            WorkerAnalysisResult {
                input_digest: artifact.blob_digest.clone(),
                analyzer: "inspect-header".into(),
                analyzer_version: "1".into(),
                config_digest,
                format: BinaryFormat::Raw,
                architecture: Architecture::Unknown,
                endianness: Endianness::Unknown,
                image_base: None,
                diagnostics: Vec::new(),
                metadata: None,
                runtime: None,
            },
        )
        .unwrap();

        service
            .handle_project(ProjectRequest::Open {
                path: path.clone(),
                read_only: true,
            })
            .unwrap();
        let JobResponse::Result(result) = service
            .handle_jobs(JobRequest::GetResult {
                job_id: job.id.clone(),
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(result.job_id, job.id);
        assert_eq!(result.artifact_id, artifact.id);
        assert_eq!(result.result.analyzer, "inspect-header");

        let missing = service
            .handle_jobs(JobRequest::GetResult {
                job_id: JobId::new("job-missing").unwrap(),
            })
            .unwrap_err();
        assert_eq!(missing.code, ErrorCode::NotFound);
        fs::remove_file(fixture).unwrap();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn metadata_results_enforce_presence_ranges_and_signatures() {
        let digest = ContentDigest::new(format!("sha256:{}", "a".repeat(64))).unwrap();
        let artifact = Artifact::new(
            ArtifactId::new("artifact-validation").unwrap(),
            flence_model::ProjectId::new("project-validation").unwrap(),
            digest.clone(),
            64,
            "fixture",
            "fixture.bin",
            flence_model::Timestamp::from_unix_millis(1),
        )
        .unwrap();
        let job = AnalysisJob::new(
            JobId::new("job-validation").unwrap(),
            artifact.project_id.clone(),
            artifact.id.clone(),
            "metadata-dump",
            "1",
            digest.clone(),
            flence_model::JobPriority::Normal,
        )
        .unwrap();
        let mut result = WorkerAnalysisResult {
            input_digest: artifact.blob_digest.clone(),
            analyzer: job.analyzer.clone(),
            analyzer_version: job.analyzer_version.clone(),
            config_digest: job.config_digest.clone(),
            format: BinaryFormat::Raw,
            architecture: Architecture::Unknown,
            endianness: Endianness::Unknown,
            image_base: None,
            diagnostics: Vec::new(),
            metadata: Some(MetadataDump {
                scanned_bytes: 64,
                entry_point: None,
                sections: Vec::new(),
                strings: vec![StringInfo {
                    file_offset: 1,
                    virtual_address: None,
                    section: None,
                    encoding: StringEncoding::Ascii,
                    byte_length: 4,
                    value: "test".into(),
                }],
                symbols: vec![SymbolInfo {
                    name: "function".into(),
                    kind: SymbolKind::Function,
                    exported: false,
                    file_offset: Some(8),
                    virtual_address: None,
                    size: Some(4),
                    section: None,
                    signature: Some(ByteSignature {
                        byte_length: 2,
                        pattern: "48 ??".into(),
                    }),
                }],
                truncation: DumpTruncation::default(),
            }),
            runtime: None,
        };
        validate_worker_result(&job, &artifact, &result).unwrap();

        result.metadata.as_mut().unwrap().strings[0].file_offset = u64::MAX;
        assert!(validate_worker_result(&job, &artifact, &result).is_err());
        result.metadata.as_mut().unwrap().strings[0].file_offset = 1;
        result.metadata.as_mut().unwrap().symbols[0]
            .signature
            .as_mut()
            .unwrap()
            .pattern = "GG ??".into();
        assert!(validate_worker_result(&job, &artifact, &result).is_err());
        result.metadata = None;
        assert!(validate_worker_result(&job, &artifact, &result).is_err());
    }

    #[test]
    fn runtime_results_enforce_the_fixed_isolation_policy() {
        let digest = ContentDigest::from_sha256_bytes([9; 32]);
        let artifact = Artifact::new(
            ArtifactId::new("artifact-runtime").unwrap(),
            ProjectId::new("project-runtime").unwrap(),
            digest.clone(),
            64,
            "runtime.bin",
            "runtime.bin",
            Timestamp::from_unix_millis(1),
        )
        .unwrap();
        let config_digest = flence_engine::digest_bytes(
            format!(
                "{}\0{}\0{}",
                flence_engine::RUNTIME_TRACE_ANALYZER,
                flence_engine::RUNTIME_TRACE_VERSION,
                flence_engine::RUNTIME_TRACE_CONFIG_V1
            )
            .as_bytes(),
        );
        let job = AnalysisJob::new(
            JobId::new("job-runtime").unwrap(),
            ProjectId::new("project-runtime").unwrap(),
            artifact.id.clone(),
            flence_engine::RUNTIME_TRACE_ANALYZER,
            flence_engine::RUNTIME_TRACE_VERSION,
            config_digest.clone(),
            flence_model::JobPriority::Interactive,
        )
        .unwrap();
        let mut result = WorkerAnalysisResult {
            input_digest: digest,
            analyzer: job.analyzer.clone(),
            analyzer_version: job.analyzer_version.clone(),
            config_digest,
            format: BinaryFormat::Pe,
            architecture: Architecture::X86_64,
            endianness: Endianness::Little,
            image_base: None,
            diagnostics: Vec::new(),
            metadata: None,
            runtime: Some(Box::new(RuntimeReport {
                backend: "docker".into(),
                backend_version: "29.1.3".into(),
                image: format!("sha256:{}", "a".repeat(64)),
                guest_os: "linux".into(),
                policy: RuntimePolicy {
                    network_enabled: false,
                    read_only_root: true,
                    memory_mib: flence_sandbox::DEFAULT_MEMORY_MIB,
                    cpu_millis: flence_sandbox::DEFAULT_CPU_MILLIS,
                    pids_limit: flence_sandbox::DEFAULT_PIDS_LIMIT,
                    timeout_ms: flence_sandbox::DEFAULT_TIMEOUT.as_millis() as u64,
                    output_limit_bytes: flence_sandbox::DEFAULT_OUTPUT_LIMIT as u64,
                },
                arguments: Vec::new(),
                exit_code: Some(0),
                timed_out: false,
                duration_ms: 50,
                stdout: "ok".into(),
                stderr: "trace".into(),
                stdout_truncated: false,
                stderr_truncated: false,
            })),
        };
        validate_worker_result(&job, &artifact, &result).unwrap();
        result.runtime.as_mut().unwrap().policy.network_enabled = true;
        assert!(validate_worker_result(&job, &artifact, &result).is_err());
        result.runtime.as_mut().unwrap().policy.network_enabled = false;
        result.metadata = Some(MetadataDump {
            scanned_bytes: 0,
            entry_point: None,
            sections: Vec::new(),
            strings: Vec::new(),
            symbols: Vec::new(),
            truncation: DumpTruncation::default(),
        });
        assert!(validate_worker_result(&job, &artifact, &result).is_err());
    }

    #[test]
    fn runtime_artifacts_must_match_the_guest_formats_and_architectures() {
        let mut artifact = Artifact::new(
            ArtifactId::new("artifact-runtime-compatibility").unwrap(),
            ProjectId::new("project-runtime-compatibility").unwrap(),
            ContentDigest::from_sha256_bytes([7; 32]),
            64,
            "runtime.bin",
            "runtime.bin",
            Timestamp::from_unix_millis(1),
        )
        .unwrap();
        artifact.format = BinaryFormat::Pe;
        artifact.architecture = Architecture::X86_64;
        assert!(validate_runtime_artifact(&artifact).is_ok());
        artifact.format = BinaryFormat::Elf;
        artifact.architecture = Architecture::X86;
        assert!(validate_runtime_artifact(&artifact).is_ok());
        artifact.architecture = Architecture::Arm64;
        assert!(validate_runtime_artifact(&artifact).is_err());
        artifact.architecture = Architecture::X86_64;
        artifact.format = BinaryFormat::MachO;
        assert!(validate_runtime_artifact(&artifact).is_err());

        artifact.format = BinaryFormat::Pe;
        assert!(validate_windows_runtime_artifact(&artifact).is_ok());
        artifact.format = BinaryFormat::Elf;
        assert!(validate_windows_runtime_artifact(&artifact).is_err());
        artifact.format = BinaryFormat::Pe;
        artifact.architecture = Architecture::Arm64;
        assert!(validate_windows_runtime_artifact(&artifact).is_err());
    }

    #[test]
    fn windows_runtime_results_enforce_the_hyperv_policy() {
        let mut report = RuntimeReport {
            backend: "hyper-v".into(),
            backend_version: "2.0.0.0".into(),
            image: format!("sha256:{}", "d".repeat(64)),
            guest_os: "windows".into(),
            policy: RuntimePolicy {
                network_enabled: false,
                read_only_root: false,
                memory_mib: HYPERV_MEMORY_MIB,
                cpu_millis: HYPERV_CPU_MILLIS,
                pids_limit: 64,
                timeout_ms: HYPERV_TARGET_TIMEOUT.as_millis() as u64,
                output_limit_bytes: HYPERV_OUTPUT_LIMIT as u64,
            },
            arguments: Vec::new(),
            exit_code: Some(0),
            timed_out: false,
            duration_ms: 100,
            stdout: "ok".into(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        validate_windows_runtime_report(&report).unwrap();
        report.policy.network_enabled = true;
        assert!(validate_windows_runtime_report(&report).is_err());
        report.policy.network_enabled = false;
        report.backend = "docker".into();
        assert!(validate_windows_runtime_report(&report).is_err());
        report.backend = "hyper-v".into();
        report.timed_out = true;
        assert!(validate_windows_runtime_report(&report).is_err());
    }

    #[test]
    fn invalid_utf8_runtime_output_stays_within_the_result_limit() {
        let output = flence_sandbox::CapturedOutput {
            bytes: vec![0xff; flence_sandbox::DEFAULT_OUTPUT_LIMIT],
            tail: Vec::new(),
            truncated: false,
        };
        let (text, truncated) = bounded_runtime_text(&output);
        assert!(text.len() <= flence_sandbox::DEFAULT_OUTPUT_LIMIT);
        assert!(truncated);
    }

    #[test]
    fn runtime_completion_record_must_match_the_container_exit_status() {
        let mut output = LaunchOutput {
            exit_code: Some(7),
            stdout: flence_sandbox::CapturedOutput::default(),
            stderr: flence_sandbox::CapturedOutput {
                bytes: b"trace\nFLENCE_RUNTIME_RESULT:v1:7\n".to_vec(),
                tail: b"trace\nFLENCE_RUNTIME_RESULT:v1:7\n".to_vec(),
                truncated: false,
            },
            elapsed: Duration::from_millis(10),
            timed_out: false,
        };
        assert_eq!(runtime_target_exit_code(&output).unwrap(), Some(7));
        output.exit_code = Some(8);
        assert!(runtime_target_exit_code(&output).is_err());
        output.exit_code = Some(7);
        output.stderr.tail = b"artifact output only".to_vec();
        assert!(runtime_target_exit_code(&output).is_err());
    }

    #[test]
    fn trusted_runtime_marker_is_not_exposed_as_guest_stderr() {
        let mut text = "trace\nFLENCE_RUNTIME_RESULT:v1:0\n".to_owned();
        strip_runtime_result_marker(&mut text);
        assert_eq!(text, "trace");
    }
}
