//! The single place the TUI talks to the service contract.

use std::path::{Path, PathBuf};

use flence_protocol::{
    AnalysisJob, AnalysisRequest, AnalysisResponse, Artifact, ArtifactId, ArtifactRequest,
    ArtifactResponse, JobId, JobPriority, JobRequest, JobResponse, JobResult, PageRequest,
    ProjectRequest, ProjectResponse, ProjectSummary, RuntimeBackendInfo, StringEncoding,
    StringInfo,
};
use flence_service::LocalService;

pub struct ServiceClient {
    inner: LocalService,
}

impl ServiceClient {
    pub fn new() -> Self {
        Self {
            inner: LocalService::new(),
        }
    }

    pub fn create_project(&mut self, path: &Path) -> Result<ProjectSummary, String> {
        let name = project_name(path)?;
        match self
            .inner
            .handle_project(ProjectRequest::Create {
                path: path.to_path_buf(),
                name,
            })
            .map_err(|error| error.message)?
        {
            ProjectResponse::Opened(project) => Ok(project),
            _ => Err("unexpected response while creating the project".into()),
        }
    }

    pub fn open_project(&mut self, path: &Path, read_only: bool) -> Result<ProjectSummary, String> {
        match self
            .inner
            .handle_project(ProjectRequest::Open {
                path: path.to_path_buf(),
                read_only,
            })
            .map_err(|error| error.message)?
        {
            ProjectResponse::Opened(project) => Ok(project),
            _ => Err("unexpected response while opening the project".into()),
        }
    }

    pub fn discover(&mut self, root: &Path) -> Result<Vec<ProjectSummary>, String> {
        match self
            .inner
            .handle_project(ProjectRequest::Discover {
                root: root.to_path_buf(),
            })
            .map_err(|error| error.message)?
        {
            ProjectResponse::Discovered(projects) => Ok(projects),
            _ => Err("unexpected response while discovering projects".into()),
        }
    }

    pub fn list_artifacts(&mut self) -> Result<Vec<Artifact>, String> {
        match self
            .inner
            .handle_artifact(ArtifactRequest::List {
                page: PageRequest::new(0, PageRequest::MAX_LIMIT),
            })
            .map_err(|error| error.message)?
        {
            ArtifactResponse::Listed(page) => Ok(page.items),
            _ => Err("unexpected artifact response".into()),
        }
    }

    pub fn list_jobs(&mut self) -> Result<Vec<AnalysisJob>, String> {
        match self
            .inner
            .handle_jobs(JobRequest::List {
                include_finished: true,
                page: PageRequest::new(0, PageRequest::MAX_LIMIT),
            })
            .map_err(|error| error.message)?
        {
            JobResponse::Listed(page) => Ok(page.items),
            _ => Err("unexpected job response".into()),
        }
    }

    pub fn import(&mut self, source: &Path) -> Result<Artifact, String> {
        match self
            .inner
            .handle_artifact(ArtifactRequest::Import {
                source: source.to_path_buf(),
                display_name: None,
            })
            .map_err(|error| error.message)?
        {
            ArtifactResponse::Imported(artifact) => Ok(artifact),
            _ => Err("unexpected response while importing".into()),
        }
    }

    pub fn patch_string(
        &mut self,
        artifact_id: ArtifactId,
        string: &StringInfo,
        replacement: &str,
    ) -> Result<Artifact, String> {
        let expected = encode_string_value(&string.value, string.encoding)?;
        let analyzed_length = usize::try_from(string.byte_length)
            .map_err(|_| "analyzed string length does not fit this platform".to_owned())?;
        if expected.len() != analyzed_length {
            return Err(format!(
                "the displayed string does not contain all {} analyzed bytes and cannot be patched safely",
                string.byte_length
            ));
        }
        let replacement = encode_string_value(replacement, string.encoding)?;
        if replacement.len() != analyzed_length {
            return Err(format!(
                "replacement must be exactly {} encoded bytes (got {})",
                string.byte_length,
                replacement.len()
            ));
        }
        match self
            .inner
            .handle_artifact(ArtifactRequest::PatchBytes {
                artifact_id,
                offset: string.file_offset,
                expected,
                replacement,
                display_name: None,
            })
            .map_err(|error| error.message)?
        {
            ArtifactResponse::Patched(artifact) => Ok(artifact),
            _ => Err("unexpected response while patching the artifact".into()),
        }
    }

    pub fn analyze(
        &mut self,
        artifact_id: ArtifactId,
        analyzer: &str,
        priority: JobPriority,
    ) -> Result<Vec<JobId>, String> {
        match self
            .inner
            .handle_analysis(AnalysisRequest::Start {
                artifact_id,
                analyzers: vec![analyzer.to_owned()],
                priority,
            })
            .map_err(|error| error.message)?
        {
            AnalysisResponse::Queued { job_ids } => Ok(job_ids),
            AnalysisResponse::RuntimeBackends(_) => {
                Err("unexpected backend response while queuing analysis".into())
            }
        }
    }

    pub fn runtime_backends(&mut self) -> Result<Vec<RuntimeBackendInfo>, String> {
        match self
            .inner
            .handle_analysis(AnalysisRequest::RuntimeBackends)
            .map_err(|error| error.message)?
        {
            AnalysisResponse::RuntimeBackends(backends) => Ok(backends),
            AnalysisResponse::Queued { .. } => {
                Err("unexpected queue response while probing runtime backends".into())
            }
        }
    }

    pub fn cancel(&mut self, job_id: JobId) -> Result<AnalysisJob, String> {
        match self
            .inner
            .handle_jobs(JobRequest::Cancel { job_id })
            .map_err(|error| error.message)?
        {
            JobResponse::CancellationRequested(job) => Ok(job),
            _ => Err("unexpected response while cancelling".into()),
        }
    }

    pub fn load_result(&mut self, job_id: JobId) -> Result<JobResult, String> {
        match self
            .inner
            .handle_jobs(JobRequest::GetResult { job_id })
            .map_err(|error| error.message)?
        {
            JobResponse::Result(result) => Ok(result),
            _ => Err("unexpected job-result response".into()),
        }
    }
}

pub fn encode_string_value(value: &str, encoding: StringEncoding) -> Result<Vec<u8>, String> {
    match encoding {
        StringEncoding::Ascii => {
            if !value.is_ascii() {
                return Err("ASCII replacement may only contain ASCII characters".into());
            }
            Ok(value.as_bytes().to_vec())
        }
        StringEncoding::Utf8 => Ok(value.as_bytes().to_vec()),
        StringEncoding::Utf16Le => Ok(value.encode_utf16().flat_map(u16::to_le_bytes).collect()),
        StringEncoding::Utf16Be => Ok(value.encode_utf16().flat_map(u16::to_be_bytes).collect()),
    }
}

/// Trims whitespace and strips one pair of matching quotes.
pub fn normalized_input_path(value: &str) -> PathBuf {
    let value = value.trim();
    let value = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('\'')
                .and_then(|value| value.strip_suffix('\''))
        })
        .unwrap_or(value);
    PathBuf::from(value)
}

pub fn project_name(path: &Path) -> Result<String, String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| "project path must end with a valid folder name".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_root(tag: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("flence-svc-{tag}-{unique}"))
    }

    #[test]
    fn paths_are_normalized_and_named() {
        assert_eq!(
            normalized_input_path("  \"C:\\work\\sample-project\"  "),
            PathBuf::from("C:\\work\\sample-project")
        );
        assert_eq!(normalized_input_path("'/tmp/x'"), PathBuf::from("/tmp/x"));

        // Quote trimming above is textual, but project_name splits on the
        // platform's separators: "C:\work\x" is a single filename on Unix.
        let nested = PathBuf::from("work").join("sample-project");
        assert_eq!(project_name(&nested).unwrap(), "sample-project");
        #[cfg(windows)]
        assert_eq!(
            project_name(&PathBuf::from("C:\\work\\sample-project")).unwrap(),
            "sample-project"
        );
        assert!(project_name(&PathBuf::from("/")).is_err());
    }

    #[test]
    fn string_values_encode_to_their_analysis_encoding() {
        use flence_protocol::StringEncoding;

        assert_eq!(
            encode_string_value("hello", StringEncoding::Ascii).unwrap(),
            b"hello"
        );
        assert!(encode_string_value("héllo", StringEncoding::Ascii).is_err());
        assert_eq!(
            encode_string_value("hé", StringEncoding::Utf8).unwrap(),
            "hé".as_bytes()
        );
        assert_eq!(
            encode_string_value("Aé", StringEncoding::Utf16Le).unwrap(),
            vec![0x41, 0x00, 0xe9, 0x00]
        );
        assert_eq!(
            encode_string_value("Aé", StringEncoding::Utf16Be).unwrap(),
            vec![0x00, 0x41, 0x00, 0xe9]
        );
    }

    #[test]
    fn patch_string_requires_the_same_encoded_length() {
        use flence_protocol::{StringEncoding, StringInfo};

        let string = StringInfo {
            file_offset: 0,
            virtual_address: None,
            section: None,
            encoding: StringEncoding::Ascii,
            byte_length: 6,
            value: "secret".into(),
        };
        let mut client = ServiceClient::new();
        let error = client
            .patch_string(ArtifactId::new("artifact-test").unwrap(), &string, "short")
            .unwrap_err();
        assert!(error.contains("exactly 6 encoded bytes"));
    }

    #[test]
    fn create_import_analyze_and_list_round_trip() {
        let root = temp_root("roundtrip");
        let project_dir = root.join("proj");
        fs::create_dir_all(&root).unwrap();
        let sample = root.join("sample.bin");
        fs::write(&sample, b"MZ\x90\x00sample-bytes").unwrap();

        let mut client = ServiceClient::new();
        let project = client.create_project(&project_dir).unwrap();
        assert_eq!(project.name, "proj");

        let artifact = client.import(&sample).unwrap();
        assert_eq!(client.list_artifacts().unwrap().len(), 1);

        let job_ids = client
            .analyze(
                artifact.id.clone(),
                "metadata-dump",
                flence_protocol::JobPriority::Interactive,
            )
            .unwrap();
        assert_eq!(job_ids.len(), 1);
        let jobs = client.list_jobs().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].analyzer, "metadata-dump");

        // metadata-dump on a few bytes can finish before the cancel lands, so a
        // completed job is a legitimate outcome here. What must not happen is
        // the job staying queued or running, which would mean cancel did
        // nothing.
        let cancelled = client.cancel(job_ids[0].clone()).unwrap();
        assert!(
            matches!(
                cancelled.state,
                flence_protocol::JobState::Cancelling
                    | flence_protocol::JobState::Cancelled
                    | flence_protocol::JobState::Completed
            ),
            "unexpected state after cancel: {:?}",
            cancelled.state
        );

        drop(client);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn discover_finds_projects_under_a_root() {
        let root = temp_root("discover");
        fs::create_dir_all(&root).unwrap();
        let mut client = ServiceClient::new();
        client.create_project(&root.join("one")).unwrap();
        let mut second = ServiceClient::new();
        second.create_project(&root.join("two")).unwrap();
        let found = client.discover(&root).unwrap();
        assert_eq!(found.len(), 2);
        drop(client);
        drop(second);
        fs::remove_dir_all(root).unwrap();
    }
}
