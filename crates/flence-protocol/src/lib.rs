//! Versioned messages shared by Flence clients, the service, and workers.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub use flence_model::{
    AddressRange, AnalysisJob, Architecture, Artifact, ArtifactId, ArtifactKind, BinaryFormat,
    ContentDigest, Endianness, JobId, JobPriority, JobState, Progress, ProjectId, Timestamp,
};

pub const CURRENT_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::new(1, 2);
pub const MAX_FRAME_SIZE: usize = 1024 * 1024;
pub const MAX_RESULT_BYTES: usize = 896 * 1024;
pub const MAX_DUMP_SECTIONS: usize = 256;
pub const MAX_DUMP_STRINGS: usize = 1_024;
pub const MAX_DUMP_SYMBOLS: usize = 1_024;
pub const MAX_DUMP_TEXT_BYTES: usize = 256;
pub const MAX_DUMP_STRING_BYTES: usize = 192 * 1024;
pub const MAX_DUMP_SYMBOL_NAME_BYTES: usize = 96 * 1024;
pub const MAX_SIGNATURE_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }
    pub const fn negotiate(self, peer: Self) -> Option<Self> {
        if self.major != peer.major {
            None
        } else {
            Some(Self::new(
                self.major,
                if self.minor < peer.minor {
                    self.minor
                } else {
                    peer.minor
                },
            ))
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct RequestId(pub u64);

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct BlobRef {
    pub digest: ContentDigest,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub request_id: RequestId,
    pub message: T,
}

impl<T> Envelope<T> {
    pub const fn new(request_id: RequestId, message: T) -> Self {
        Self {
            request_id,
            message,
        }
    }
    pub fn map<U>(self, map: impl FnOnce(T) -> U) -> Envelope<U> {
        Envelope::new(self.request_id, map(self.message))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelope<T> {
    pub sequence: u64,
    pub event: T,
}

pub type WorkerCommandEnvelope = Envelope<WorkerCommand>;
pub type WorkerReplyEnvelope = Envelope<Result<WorkerReply, ProtocolError>>;
pub type WorkerEventEnvelope = EventEnvelope<WorkerEvent>;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientKind {
    Cli,
    Tui,
    Desktop,
    Automation,
    Other(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClientInfo {
    pub kind: ClientKind,
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NegotiateRequest {
    pub protocol: ProtocolVersion,
    pub client: ClientInfo,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Negotiated {
    pub protocol: ProtocolVersion,
    pub service_version: String,
    pub capabilities: Vec<ServiceCapability>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceCapability {
    AnalysisWorkers,
    DynamicRuntime,
    EventReplay,
    ReadOnlyProjects,
    Custom(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ClientRequest {
    Negotiate(NegotiateRequest),
    Project(ProjectRequest),
    Artifact(ArtifactRequest),
    Analysis(AnalysisRequest),
    Jobs(JobRequest),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProjectRequest {
    Create { path: PathBuf, name: String },
    Open { path: PathBuf, read_only: bool },
    Discover { root: PathBuf },
    GetCurrent,
    Close,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ArtifactRequest {
    Import {
        source: PathBuf,
        display_name: Option<String>,
    },
    List {
        page: PageRequest,
    },
    Get {
        artifact_id: ArtifactId,
    },
    PatchBytes {
        artifact_id: ArtifactId,
        offset: u64,
        expected: Vec<u8>,
        replacement: Vec<u8>,
        display_name: Option<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AnalysisRequest {
    Start {
        artifact_id: ArtifactId,
        analyzers: Vec<String>,
        priority: JobPriority,
    },
    RuntimeBackends,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum JobRequest {
    Get {
        job_id: JobId,
    },
    List {
        include_finished: bool,
        page: PageRequest,
    },
    Cancel {
        job_id: JobId,
    },
    GetResult {
        job_id: JobId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ClientResponse {
    Negotiated(Negotiated),
    Project(ProjectResponse),
    Artifact(ArtifactResponse),
    Analysis(AnalysisResponse),
    Jobs(JobResponse),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PageRequest {
    pub offset: u64,
    pub limit: u32,
}

impl PageRequest {
    pub const DEFAULT_LIMIT: u32 = 100;
    pub const MAX_LIMIT: u32 = 1_000;
    pub const fn new(offset: u64, limit: u32) -> Self {
        Self {
            offset,
            limit: if limit == 0 {
                Self::DEFAULT_LIMIT
            } else if limit > Self::MAX_LIMIT {
                Self::MAX_LIMIT
            } else {
                limit
            },
        }
    }
}

impl Default for PageRequest {
    fn default() -> Self {
        Self::new(0, Self::DEFAULT_LIMIT)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub next_offset: Option<u64>,
}

impl<T> Page<T> {
    pub fn new(items: Vec<T>, total: u64, offset: u64, limit: u32) -> Self {
        let consumed = offset.saturating_add(items.len() as u64);
        let has_more = consumed < total && !items.is_empty();
        Self {
            items,
            total,
            next_offset: has_more.then_some(offset.saturating_add(limit as u64)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProjectResponse {
    Opened(ProjectSummary),
    Discovered(Vec<ProjectSummary>),
    Current(Option<ProjectSummary>),
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProjectSummary {
    pub id: ProjectId,
    pub name: String,
    pub path: PathBuf,
    pub read_only: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ArtifactResponse {
    Imported(Artifact),
    Patched(Artifact),
    Listed(Page<Artifact>),
    Found(Option<Artifact>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AnalysisResponse {
    Queued { job_ids: Vec<JobId> },
    RuntimeBackends(Vec<RuntimeBackendInfo>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum JobResponse {
    Found(Option<AnalysisJob>),
    Listed(Page<AnalysisJob>),
    CancellationRequested(AnalysisJob),
    Result(JobResult),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JobResult {
    pub job_id: JobId,
    pub artifact_id: ArtifactId,
    pub result_digest: ContentDigest,
    pub created_at: Timestamp,
    pub result: WorkerAnalysisResult,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ServiceEvent {
    ProjectOpened(ProjectSummary),
    ProjectClosed { project_id: ProjectId },
    ArtifactImported(Artifact),
    JobChanged(AnalysisJob),
    Diagnostic(Diagnostic),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub source: String,
    pub message: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Trace,
    Info,
    Warning,
    Error,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: String,
    pub details: BTreeMap<String, String>,
    pub retryable: bool,
}

impl ProtocolError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: BTreeMap::new(),
            retryable: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    IncompatibleProtocol,
    InvalidRequest,
    NotFound,
    Conflict,
    PermissionDenied,
    NoOpenProject,
    ReadOnlyProject,
    InvalidStateTransition,
    MissingBlob,
    UnknownAnalyzer,
    BackendUnavailable,
    Busy,
    Cancelled,
    AnalyzerFailed,
    Internal,
    Custom(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WorkerCommand {
    Negotiate {
        protocol: ProtocolVersion,
        service_version: String,
    },
    Execute(AnalysisTask),
    Cancel {
        job_id: JobId,
    },
    Ping {
        nonce: u64,
    },
    Shutdown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnalysisTask {
    pub job_id: JobId,
    pub artifact_id: ArtifactId,
    pub input: BlobRef,
    /// A service-staged, read-only copy. It is never a project database path.
    pub staged_input: PathBuf,
    pub analyzer: AnalyzerSpec,
    pub config_digest: ContentDigest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnalyzerSpec {
    pub name: String,
    pub version: String,
    pub options: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WorkerReply {
    Ready(WorkerInfo),
    Accepted { job_id: JobId },
    CancellationRequested { job_id: JobId },
    Pong { nonce: u64 },
    ShuttingDown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkerInfo {
    pub worker_version: String,
    pub protocol: ProtocolVersion,
    pub analyzers: Vec<AnalyzerDescriptor>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnalyzerDescriptor {
    pub name: String,
    pub version: String,
    pub output_kinds: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeBackendStatus {
    Available,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeBackendInfo {
    pub id: String,
    pub kind: String,
    pub status: RuntimeBackendStatus,
    pub version: Option<String>,
    pub reason: Option<String>,
    pub guest_os: String,
    pub guest_architecture: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimePolicy {
    pub network_enabled: bool,
    pub read_only_root: bool,
    pub memory_mib: u64,
    pub cpu_millis: u64,
    pub pids_limit: u32,
    pub timeout_ms: u64,
    pub output_limit_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeReport {
    pub backend: String,
    pub backend_version: String,
    pub image: String,
    pub guest_os: String,
    pub policy: RuntimePolicy,
    pub arguments: Vec<String>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WorkerEvent {
    TaskStarted {
        job_id: JobId,
    },
    TaskProgress {
        job_id: JobId,
        progress: Progress,
    },
    TaskDiagnostic {
        job_id: JobId,
        diagnostic: Diagnostic,
    },
    TaskFinished {
        job_id: JobId,
        result: WorkerAnalysisResult,
    },
    TaskFailed {
        job_id: JobId,
        error: ProtocolError,
    },
    TaskCancelled {
        job_id: JobId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkerAnalysisResult {
    pub input_digest: ContentDigest,
    pub analyzer: String,
    pub analyzer_version: String,
    pub config_digest: ContentDigest,
    pub format: BinaryFormat,
    pub architecture: Architecture,
    pub endianness: Endianness,
    pub image_base: Option<u64>,
    pub diagnostics: Vec<String>,
    #[serde(default)]
    pub metadata: Option<MetadataDump>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<Box<RuntimeReport>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MetadataDump {
    pub scanned_bytes: u64,
    pub entry_point: Option<u64>,
    pub sections: Vec<SectionInfo>,
    pub strings: Vec<StringInfo>,
    pub symbols: Vec<SymbolInfo>,
    pub truncation: DumpTruncation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub file_offset: Option<u64>,
    pub file_size: u64,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub kind: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StringEncoding {
    Ascii,
    Utf8,
    Utf16Le,
    Utf16Be,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StringInfo {
    pub file_offset: u64,
    pub virtual_address: Option<u64>,
    pub section: Option<String>,
    pub encoding: StringEncoding,
    pub byte_length: u32,
    pub value: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SymbolKind {
    Function,
    ImportedFunction,
    Data,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ByteSignature {
    pub byte_length: u8,
    pub pattern: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SymbolInfo {
    pub name: String,
    pub kind: SymbolKind,
    pub exported: bool,
    pub file_offset: Option<u64>,
    pub virtual_address: Option<u64>,
    pub size: Option<u64>,
    pub section: Option<String>,
    pub signature: Option<ByteSignature>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DumpTruncation {
    pub sections: bool,
    pub strings: bool,
    pub symbols: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WorkerFrame {
    Reply(WorkerReplyEnvelope),
    Event(WorkerEventEnvelope),
}

/// Writes one little-endian length-delimited JSON frame.
pub fn write_json_frame<T: Serialize>(mut writer: impl Write, value: &T) -> io::Result<()> {
    let encoded = serde_json::to_vec(value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if encoded.len() > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "JSON frame exceeds size limit",
        ));
    }
    writer.write_all(&(encoded.len() as u32).to_le_bytes())?;
    writer.write_all(&encoded)?;
    writer.flush()
}

/// Reads one bounded little-endian length-delimited JSON frame.
pub fn read_json_frame<T: DeserializeOwned>(mut reader: impl Read) -> io::Result<Option<T>> {
    let mut length = [0_u8; 4];
    match reader.read(&mut length[..1])? {
        0 => return Ok(None),
        1 => reader.read_exact(&mut length[1..])?,
        _ => unreachable!("a one-byte buffer cannot read more than one byte"),
    }
    let length = u32::from_le_bytes(length) as usize;
    if length > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "JSON frame exceeds size limit",
        ));
    }
    let mut encoded = vec![0_u8; length];
    reader.read_exact(&mut encoded)?;
    serde_json::from_slice(&encoded)
        .map(Some)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_v1_negotiation_remains_backward_compatible() {
        assert_eq!(
            ProtocolVersion::new(1, 4).negotiate(ProtocolVersion::new(1, 0)),
            Some(ProtocolVersion::new(1, 0))
        );
        assert_eq!(
            ProtocolVersion::new(1, 0).negotiate(ProtocolVersion::new(2, 0)),
            None
        );
    }

    #[test]
    fn pagination_is_bounded() {
        assert_eq!(
            PageRequest::new(9, 0),
            PageRequest {
                offset: 9,
                limit: 100
            }
        );
        assert_eq!(PageRequest::new(0, u32::MAX).limit, PageRequest::MAX_LIMIT);
    }

    #[test]
    fn json_frames_round_trip_and_reject_oversized_lengths() {
        let value = Envelope::new(RequestId(7), WorkerCommand::Ping { nonce: 42 });
        let mut bytes = Vec::new();
        write_json_frame(&mut bytes, &value).unwrap();
        assert_eq!(
            read_json_frame::<WorkerCommandEnvelope>(&bytes[..]).unwrap(),
            Some(value)
        );

        let oversized = ((MAX_FRAME_SIZE + 1) as u32).to_le_bytes();
        assert!(read_json_frame::<WorkerCommandEnvelope>(&oversized[..]).is_err());
        assert!(read_json_frame::<WorkerCommandEnvelope>(&[1_u8, 0][..]).is_err());
    }

    #[test]
    fn byte_patch_request_round_trips() {
        let request = ArtifactRequest::PatchBytes {
            artifact_id: ArtifactId::new("artifact-one").unwrap(),
            offset: 0x1234,
            expected: b"secret".to_vec(),
            replacement: b"public".to_vec(),
            display_name: Some("patched.exe".into()),
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        assert_eq!(
            serde_json::from_slice::<ArtifactRequest>(&encoded).unwrap(),
            request
        );
    }

    #[test]
    fn runtime_backend_request_and_response_round_trip() {
        let request = AnalysisRequest::RuntimeBackends;
        let encoded = serde_json::to_vec(&request).unwrap();
        assert_eq!(
            serde_json::from_slice::<AnalysisRequest>(&encoded).unwrap(),
            request
        );

        let response = AnalysisResponse::RuntimeBackends(vec![RuntimeBackendInfo {
            id: "docker".into(),
            kind: "container".into(),
            status: RuntimeBackendStatus::Available,
            version: Some("28.0.0".into()),
            reason: None,
            guest_os: "linux".into(),
            guest_architecture: "x86_64".into(),
        }]);
        let encoded = serde_json::to_vec(&response).unwrap();
        assert_eq!(
            serde_json::from_slice::<AnalysisResponse>(&encoded).unwrap(),
            response
        );
    }

    #[test]
    fn runtime_report_round_trips() {
        let report = RuntimeReport {
            backend: "docker".into(),
            backend_version: "28.0.0".into(),
            image: "flence/runtime:1".into(),
            guest_os: "linux".into(),
            policy: RuntimePolicy {
                network_enabled: false,
                read_only_root: true,
                memory_mib: 512,
                cpu_millis: 1_000,
                pids_limit: 64,
                timeout_ms: 30_000,
                output_limit_bytes: 65_536,
            },
            arguments: vec!["--check".into()],
            exit_code: Some(0),
            timed_out: false,
            duration_ms: 42,
            stdout: "accepted\n".into(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        let encoded = serde_json::to_vec(&report).unwrap();
        assert_eq!(
            serde_json::from_slice::<RuntimeReport>(&encoded).unwrap(),
            report
        );
    }

    #[test]
    fn metadata_job_result_round_trips_and_metadata_defaults_when_absent() {
        let digest = ContentDigest::new(format!("sha256:{}", "a".repeat(64))).unwrap();
        let worker_result = WorkerAnalysisResult {
            input_digest: digest.clone(),
            analyzer: "metadata-dump".into(),
            analyzer_version: "1".into(),
            config_digest: digest.clone(),
            format: BinaryFormat::Pe,
            architecture: Architecture::X86_64,
            endianness: Endianness::Little,
            image_base: Some(0x1_4000_0000),
            diagnostics: Vec::new(),
            metadata: Some(MetadataDump {
                scanned_bytes: 2,
                entry_point: Some(0x1_4000_1000),
                sections: Vec::new(),
                strings: vec![StringInfo {
                    file_offset: 0,
                    virtual_address: Some(0x1_4000_1000),
                    section: Some(".text".into()),
                    encoding: StringEncoding::Ascii,
                    byte_length: 2,
                    value: "MZ".into(),
                }],
                symbols: Vec::new(),
                truncation: DumpTruncation::default(),
            }),
            runtime: None,
        };
        let value = JobResponse::Result(JobResult {
            job_id: JobId::new("job-result").unwrap(),
            artifact_id: ArtifactId::new("artifact-result").unwrap(),
            result_digest: digest,
            created_at: Timestamp::from_unix_millis(42),
            result: worker_result.clone(),
        });
        let encoded = serde_json::to_vec(&value).unwrap();
        assert_eq!(
            serde_json::from_slice::<JobResponse>(&encoded).unwrap(),
            value
        );

        let mut json = serde_json::to_value(worker_result).unwrap();
        json.as_object_mut().unwrap().remove("metadata");
        assert_eq!(
            serde_json::from_value::<WorkerAnalysisResult>(json)
                .unwrap()
                .metadata,
            None
        );
    }

    #[test]
    fn worker_result_without_runtime_decodes_for_backwards_compatibility() {
        let digest = ContentDigest::new(format!("sha256:{}", "b".repeat(64))).unwrap();
        let json = serde_json::json!({
            "input_digest": digest,
            "analyzer": "inspect-header",
            "analyzer_version": "1",
            "config_digest": ContentDigest::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
            "format": "raw",
            "architecture": "unknown",
            "endianness": "unknown",
            "image_base": null,
            "diagnostics": [],
            "metadata": null
        });
        let decoded = serde_json::from_value::<WorkerAnalysisResult>(json).unwrap();
        assert_eq!(decoded.runtime, None);
    }
}
