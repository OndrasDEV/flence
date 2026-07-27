//! Presentation-independent project, artifact, and job workflows.

use std::fs;
use std::path::{Path, PathBuf};

use flence_model::{
    AnalysisJob, Artifact, ArtifactId, ContentDigest, JobId, JobPriority, ProjectId,
};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

pub use flence_store::{
    ArtifactInspection, ImportOptions, JobEvent, ProjectMetadata, ProjectStore, StoreError,
};

pub const INSPECT_HEADER_ANALYZER: &str = "inspect-header";
pub const INSPECT_HEADER_VERSION: &str = "1";
pub const METADATA_DUMP_ANALYZER: &str = "metadata-dump";
pub const METADATA_DUMP_VERSION: &str = "1";
pub const RUNTIME_TRACE_ANALYZER: &str = "runtime-trace";
pub const RUNTIME_TRACE_VERSION: &str = "1";
pub const RUNTIME_TRACE_CONFIG_V1: &str = r#"{"backend":"oci","cpu_millis":1000,"image":"flence-runtime:1","memory_mib":256,"network_enabled":false,"output_limit_bytes":65536,"pids_limit":64,"read_only_root":true,"timeout_ms":15000}"#;
pub const RUNTIME_WINDOWS_ANALYZER: &str = "runtime-windows";
pub const RUNTIME_WINDOWS_VERSION: &str = "1";
pub const RUNTIME_WINDOWS_CONFIG_V1: &str = r#"{"backend":"hyper-v","cpu_millis":2000,"image":"flence-windows-runtime:1","memory_mib":4096,"network_enabled":false,"output_limit_bytes":65536,"pids_limit":64,"read_only_root":false,"timeout_ms":60000}"#;

pub fn create_project(path: &Path, name: &str) -> Result<ProjectMetadata, StoreError> {
    flence_store::create_project(
        path,
        name,
        ProjectId::new(format!("project-{}", Uuid::new_v4().simple()))?,
    )
}

pub fn project_info(path: &Path) -> Result<ProjectMetadata, StoreError> {
    flence_store::open_project(path)
}

pub fn open_store(path: &Path) -> Result<ProjectStore, StoreError> {
    ProjectStore::open(path)
}

pub fn list_projects(root: &Path) -> Result<Vec<(PathBuf, ProjectMetadata)>, StoreError> {
    flence_store::discover_projects(root)?
        .into_iter()
        .map(|path| flence_store::open_project(&path).map(|metadata| (path, metadata)))
        .collect()
}

pub fn enqueue_analysis(
    store: &ProjectStore,
    artifact_id: ArtifactId,
    analyzer: &str,
    priority: JobPriority,
) -> Result<AnalysisJob, EngineError> {
    let (analyzer_version, config) =
        analyzer_contract(analyzer).ok_or_else(|| EngineError::UnknownAnalyzer(analyzer.into()))?;
    if store.get_artifact(&artifact_id)?.is_none() {
        return Err(EngineError::ArtifactNotFound(artifact_id));
    }
    let config_digest =
        digest_bytes(format!("{analyzer}\0{analyzer_version}\0{config}").as_bytes());
    let job = AnalysisJob::new(
        JobId::new(format!("job-{}", Uuid::new_v4().simple()))?,
        store.metadata().id.clone(),
        artifact_id,
        analyzer,
        analyzer_version,
        config_digest,
        priority,
    )?;
    store.enqueue_job(&job)?;
    Ok(job)
}

fn analyzer_contract(analyzer: &str) -> Option<(&'static str, &'static str)> {
    match analyzer {
        INSPECT_HEADER_ANALYZER => Some((INSPECT_HEADER_VERSION, "{}")),
        METADATA_DUMP_ANALYZER => Some((METADATA_DUMP_VERSION, "{}")),
        RUNTIME_TRACE_ANALYZER => Some((RUNTIME_TRACE_VERSION, RUNTIME_TRACE_CONFIG_V1)),
        RUNTIME_WINDOWS_ANALYZER => Some((RUNTIME_WINDOWS_VERSION, RUNTIME_WINDOWS_CONFIG_V1)),
        _ => None,
    }
}

pub fn digest_bytes(bytes: &[u8]) -> ContentDigest {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    ContentDigest::from_sha256_bytes(hasher.finalize().into())
}

/// A job-scoped, read-only copy deleted when supervision finishes.
#[derive(Debug)]
pub struct StagedInput {
    directory: PathBuf,
    path: PathBuf,
}

impl StagedInput {
    pub fn create(
        store: &ProjectStore,
        artifact: &Artifact,
        job_id: &JobId,
    ) -> Result<Self, StoreError> {
        let source = store.verify_blob(artifact)?;
        let directory =
            std::env::temp_dir().join(format!("flence-job-{}-{}", job_id, Uuid::new_v4().simple()));
        fs::create_dir(&directory)?;
        let path = directory.join("input.blob");
        if let Err(error) = fs::copy(source, &path) {
            let _ = fs::remove_dir_all(&directory);
            return Err(error.into());
        }
        let mut permissions = fs::metadata(&path)?.permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&path, permissions)?;
        Ok(Self { directory, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagedInput {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::metadata(&self.path) {
            let _ = make_writable(&self.path, metadata.permissions());
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn make_writable(path: &Path, mut permissions: fs::Permissions) -> std::io::Result<()> {
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
}

#[cfg(unix)]
fn make_writable(path: &Path, mut permissions: fs::Permissions) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    permissions.set_mode(permissions.mode() | 0o200);
    fs::set_permissions(path, permissions)
}

#[derive(Debug)]
pub enum EngineError {
    Store(StoreError),
    InvalidModel(flence_model::ValidationError),
    ArtifactNotFound(ArtifactId),
    UnknownAnalyzer(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::InvalidModel(error) => error.fmt(f),
            Self::ArtifactNotFound(id) => write!(f, "artifact not found: {id}"),
            Self::UnknownAnalyzer(name) => write!(f, "unknown analyzer: {name}"),
        }
    }
}

impl std::error::Error for EngineError {}
impl From<StoreError> for EngineError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}
impl From<flence_model::ValidationError> for EngineError {
    fn from(value: flence_model::ValidationError) -> Self {
        Self::InvalidModel(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_windows_has_a_fixed_versioned_hyper_v_contract() {
        assert_eq!(
            analyzer_contract(RUNTIME_WINDOWS_ANALYZER),
            Some((RUNTIME_WINDOWS_VERSION, RUNTIME_WINDOWS_CONFIG_V1))
        );
        assert!(RUNTIME_WINDOWS_CONFIG_V1.contains(r#""backend":"hyper-v""#));
        assert!(RUNTIME_WINDOWS_CONFIG_V1.contains(r#""network_enabled":false"#));
        assert!(RUNTIME_WINDOWS_CONFIG_V1.contains(r#""read_only_root":false"#));
    }
}
