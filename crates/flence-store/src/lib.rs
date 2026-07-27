//! Durable project metadata and immutable content-addressed artifact storage.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use flence_model::{
    AnalysisJob, Architecture, Artifact, ArtifactId, ArtifactKind, BinaryFormat, ContentDigest,
    Endianness, JobId, JobPriority, JobState, Progress, ProjectId, Timestamp, ValidationError,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

const CONTROL_DIR: &str = ".flence";
const MANIFEST_FILE: &str = "project.meta";
const DATABASE_FILE: &str = "project.db";
const FORMAT_VERSION: u32 = 1;
const SCHEMA_VERSION: i64 = 1;
const MAX_RESULT_BYTES: usize = 896 * 1024;
const MAX_PATCH_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectMetadata {
    pub format_version: u32,
    pub id: ProjectId,
    pub name: String,
}

#[derive(Clone, Copy, Debug)]
pub struct ImportOptions {
    pub max_size: u64,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            max_size: 4 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArtifactInspection {
    pub format: BinaryFormat,
    pub architecture: Architecture,
    pub endianness: Endianness,
    pub image_base: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobEvent {
    pub sequence: u64,
    pub job_id: JobId,
    pub event_type: String,
    pub state: JobState,
    pub progress: Progress,
    pub message: Option<String>,
    pub created_at: Timestamp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredAnalysisResult {
    pub job_id: JobId,
    pub artifact_id: ArtifactId,
    pub result_digest: ContentDigest,
    pub result_json: String,
    pub created_at: Timestamp,
}

#[derive(Debug)]
pub enum StoreError {
    AlreadyExists(PathBuf),
    InvalidName(String),
    InvalidManifest(String),
    InvalidModel(ValidationError),
    Io(io::Error),
    Database(rusqlite::Error),
    NotAProject(PathBuf),
    NotFound(String),
    MissingBlob(ContentDigest),
    CorruptBlob {
        digest: ContentDigest,
        reason: String,
    },
    NotRegularFile(PathBuf),
    ImportTooLarge {
        size: u64,
        max: u64,
    },
    InvalidPatch(String),
    PatchMismatch {
        offset: u64,
    },
    ResultTooLarge {
        size: usize,
        max: usize,
    },
    ResultDigestMismatch {
        expected: ContentDigest,
        actual: ContentDigest,
    },
    InvalidStateTransition {
        from: JobState,
        to: JobState,
    },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists(path) => {
                write!(f, "a Flence project already exists at {}", path.display())
            }
            Self::InvalidName(name) => write!(f, "invalid project name: {name:?}"),
            Self::InvalidManifest(reason) => write!(f, "invalid Flence project manifest: {reason}"),
            Self::InvalidModel(error) => write!(f, "invalid Flence project data: {error}"),
            Self::Io(error) => write!(f, "project storage error: {error}"),
            Self::Database(error) => write!(f, "project database error: {error}"),
            Self::NotAProject(path) => write!(f, "{} is not a Flence project", path.display()),
            Self::NotFound(value) => write!(f, "project record not found: {value}"),
            Self::MissingBlob(digest) => write!(f, "artifact blob is missing: {digest}"),
            Self::CorruptBlob { digest, reason } => {
                write!(f, "artifact blob {digest} is corrupt: {reason}")
            }
            Self::NotRegularFile(path) => write!(
                f,
                "artifact source is not a regular file: {}",
                path.display()
            ),
            Self::ImportTooLarge { size, max } => {
                write!(f, "artifact is too large: {size} bytes exceeds limit {max}")
            }
            Self::InvalidPatch(reason) => write!(f, "invalid artifact patch: {reason}"),
            Self::PatchMismatch { offset } => write!(
                f,
                "artifact bytes at file offset {offset:#x} no longer match the expected value"
            ),
            Self::ResultTooLarge { size, max } => {
                write!(
                    f,
                    "analysis result is too large: {size} bytes exceeds limit {max}"
                )
            }
            Self::ResultDigestMismatch { expected, actual } => write!(
                f,
                "analysis result digest mismatch: expected {expected}, computed {actual}"
            ),
            Self::InvalidStateTransition { from, to } => {
                write!(f, "job cannot transition from {from} to {to}")
            }
        }
    }
}

impl std::error::Error for StoreError {}
impl From<io::Error> for StoreError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<rusqlite::Error> for StoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Database(value)
    }
}
impl From<ValidationError> for StoreError {
    fn from(value: ValidationError) -> Self {
        Self::InvalidModel(value)
    }
}

#[derive(Clone, Debug)]
pub struct ProjectStore {
    root: PathBuf,
    metadata: ProjectMetadata,
}

impl ProjectStore {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let metadata = open_project(path)?;
        let store = Self {
            root: path.to_path_buf(),
            metadata,
        };
        store.initialize_database()?;
        Ok(store)
    }

    pub fn metadata(&self) -> &ProjectMetadata {
        &self.metadata
    }
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn import_artifact(
        &self,
        source: &Path,
        display_name: Option<&str>,
        options: ImportOptions,
    ) -> Result<Artifact, StoreError> {
        let metadata = fs::symlink_metadata(source)?;
        if !metadata.is_file() {
            return Err(StoreError::NotRegularFile(source.to_path_buf()));
        }
        if metadata.len() > options.max_size {
            return Err(StoreError::ImportTooLarge {
                size: metadata.len(),
                max: options.max_size,
            });
        }

        let source_name = source
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| StoreError::InvalidName(source.display().to_string()))?
            .to_owned();
        let display_name = display_name.unwrap_or(&source_name).to_owned();

        let temp_dir = self.control_path().join("tmp");
        fs::create_dir_all(&temp_dir)?;
        let temp_path = temp_dir.join(format!("import-{}.tmp", Uuid::new_v4().simple()));
        let import_result = self.copy_and_hash(source, &temp_path, options.max_size);
        let (digest, size) = match import_result {
            Ok(value) => value,
            Err(error) => {
                let _ = fs::remove_file(&temp_path);
                return Err(error);
            }
        };

        let artifact = Artifact::new(
            ArtifactId::new(format!("artifact-{}", Uuid::new_v4().simple()))?,
            self.metadata.id.clone(),
            digest.clone(),
            size,
            display_name,
            source_name,
            Timestamp::now(),
        );
        let artifact = match artifact {
            Ok(artifact) => artifact,
            Err(error) => {
                let _ = fs::remove_file(&temp_path);
                return Err(error.into());
            }
        };

        let durable_result = self.commit_blob(&temp_path, &digest, size);
        if let Err(error) = durable_result {
            let _ = fs::remove_file(&temp_path);
            return Err(error);
        }

        let mut connection = self.connection()?;
        let transaction = begin_write(&mut connection)?;
        insert_artifact(&transaction, &artifact)?;
        transaction.commit()?;
        Ok(artifact)
    }

    pub fn get_artifact(&self, id: &ArtifactId) -> Result<Option<Artifact>, StoreError> {
        let connection = self.connection()?;
        connection.query_row(
            "SELECT id, project_id, blob_digest, size, display_name, source_name, kind, format, architecture, endianness, image_base, imported_at FROM artifacts WHERE id = ?1",
            [id.as_str()], artifact_from_row,
        ).optional().map_err(Into::into)
    }

    /// Creates a new immutable artifact by replacing an exact byte range in an
    /// existing artifact. The original artifact and its blob are never changed.
    pub fn patch_artifact(
        &self,
        artifact_id: &ArtifactId,
        offset: u64,
        expected: &[u8],
        replacement: &[u8],
        display_name: Option<&str>,
    ) -> Result<Artifact, StoreError> {
        if expected.is_empty() {
            return Err(StoreError::InvalidPatch(
                "the byte range must not be empty".into(),
            ));
        }
        if expected.len() != replacement.len() {
            return Err(StoreError::InvalidPatch(format!(
                "replacement length {} must equal original length {}",
                replacement.len(),
                expected.len()
            )));
        }
        if expected.len() > MAX_PATCH_BYTES {
            return Err(StoreError::InvalidPatch(format!(
                "patch length {} exceeds limit {MAX_PATCH_BYTES}",
                expected.len()
            )));
        }

        let original = self
            .get_artifact(artifact_id)?
            .ok_or_else(|| StoreError::NotFound(artifact_id.to_string()))?;
        let patch_len = u64::try_from(expected.len())
            .map_err(|_| StoreError::InvalidPatch("patch length does not fit in u64".into()))?;
        let patch_end = offset
            .checked_add(patch_len)
            .ok_or_else(|| StoreError::InvalidPatch("patch range overflows u64".into()))?;
        if patch_end > original.size {
            return Err(StoreError::InvalidPatch(format!(
                "range {offset:#x}..{patch_end:#x} exceeds artifact size {:#x}",
                original.size
            )));
        }

        let original_path = self.verify_blob(&original)?;
        let mut original_file = File::open(&original_path)?;
        original_file.seek(SeekFrom::Start(offset))?;
        let mut found = vec![0_u8; expected.len()];
        original_file.read_exact(&mut found)?;
        if found != expected {
            return Err(StoreError::PatchMismatch { offset });
        }

        let temp_dir = self.control_path().join("tmp");
        fs::create_dir_all(&temp_dir)?;
        let temp_path = temp_dir.join(format!("patch-{}.tmp", Uuid::new_v4().simple()));
        let patch_result = (|| {
            fs::copy(&original_path, &temp_path)?;
            let mut output = OpenOptions::new().write(true).open(&temp_path)?;
            output.seek(SeekFrom::Start(offset))?;
            output.write_all(replacement)?;
            output.sync_all()?;
            hash_file(&temp_path)
        })();
        let (digest, size) = match patch_result {
            Ok(value) => value,
            Err(error) => {
                let _ = fs::remove_file(&temp_path);
                return Err(error);
            }
        };

        let display_name = display_name
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| patched_display_name(&original.display_name));
        let mut artifact = match Artifact::new(
            ArtifactId::new(format!("artifact-{}", Uuid::new_v4().simple()))?,
            self.metadata.id.clone(),
            digest.clone(),
            size,
            display_name,
            original.source_name.clone(),
            Timestamp::now(),
        ) {
            Ok(artifact) => artifact,
            Err(error) => {
                let _ = fs::remove_file(&temp_path);
                return Err(error.into());
            }
        };
        artifact.kind = original.kind;
        artifact.format = original.format;
        artifact.architecture = original.architecture;
        artifact.endianness = original.endianness;
        artifact.image_base = original.image_base;

        if let Err(error) = self.commit_blob(&temp_path, &digest, size) {
            let _ = fs::remove_file(&temp_path);
            return Err(error);
        }
        let mut connection = self.connection()?;
        let transaction = begin_write(&mut connection)?;
        insert_artifact(&transaction, &artifact)?;
        transaction.commit()?;
        Ok(artifact)
    }

    pub fn list_artifacts(
        &self,
        offset: u64,
        limit: u32,
    ) -> Result<(Vec<Artifact>, u64), StoreError> {
        let connection = self.connection()?;
        let total = connection.query_row("SELECT COUNT(*) FROM artifacts", [], |row| {
            row.get::<_, u64>(0)
        })?;
        let mut statement = connection.prepare(
            "SELECT id, project_id, blob_digest, size, display_name, source_name, kind, format, architecture, endianness, image_base, imported_at FROM artifacts ORDER BY imported_at, id LIMIT ?1 OFFSET ?2"
        )?;
        let rows = statement.query_map(params![limit, offset], artifact_from_row)?;
        Ok((rows.collect::<Result<Vec<_>, _>>()?, total))
    }

    pub fn blob_path(&self, digest: &ContentDigest) -> PathBuf {
        self.control_path()
            .join("blobs")
            .join("sha256")
            .join(&digest.hex()[..2])
            .join(digest.hex())
    }

    pub fn verify_blob(&self, artifact: &Artifact) -> Result<PathBuf, StoreError> {
        let path = self.blob_path(&artifact.blob_digest);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(StoreError::MissingBlob(artifact.blob_digest.clone()));
            }
            Err(error) => return Err(error.into()),
        };
        let metadata = file.metadata()?;
        if metadata.len() != artifact.size {
            return Err(StoreError::CorruptBlob {
                digest: artifact.blob_digest.clone(),
                reason: format!("expected {} bytes, found {}", artifact.size, metadata.len()),
            });
        }
        let mut reader = BufReader::new(file);
        let mut hasher = Sha256::new();
        io::copy(&mut reader, &mut HashWriter(&mut hasher))?;
        let actual = ContentDigest::from_sha256_bytes(hasher.finalize().into());
        if actual != artifact.blob_digest {
            return Err(StoreError::CorruptBlob {
                digest: artifact.blob_digest.clone(),
                reason: format!("content hashes as {actual}"),
            });
        }
        Ok(path)
    }

    pub fn enqueue_job(&self, job: &AnalysisJob) -> Result<(), StoreError> {
        if self.get_artifact(&job.artifact_id)?.is_none() {
            return Err(StoreError::NotFound(job.artifact_id.to_string()));
        }
        let mut connection = self.connection()?;
        let transaction = begin_write(&mut connection)?;
        transaction.execute(
            "INSERT INTO jobs (id, project_id, artifact_id, analyzer, analyzer_version, config_digest, priority, state, progress, attempt, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, ?9)",
            params![job.id.as_str(), job.project_id.as_str(), job.artifact_id.as_str(), job.analyzer,
                job.analyzer_version, job.config_digest.as_str(), job.priority.rank(), job.state.label(), job.created_at.unix_millis],
        )?;
        append_event(
            &transaction,
            &job.id,
            "queued",
            JobState::Queued,
            Progress::default(),
            None,
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn get_job(&self, id: &JobId) -> Result<Option<AnalysisJob>, StoreError> {
        let connection = self.connection()?;
        connection.query_row(
            "SELECT id, project_id, artifact_id, analyzer, analyzer_version, config_digest, priority, state, progress, attempt, created_at, started_at, finished_at, error_code, error_message, result_digest FROM jobs WHERE id = ?1",
            [id.as_str()], job_from_row,
        ).optional().map_err(Into::into)
    }

    pub fn list_jobs(
        &self,
        include_finished: bool,
        offset: u64,
        limit: u32,
    ) -> Result<(Vec<AnalysisJob>, u64), StoreError> {
        let connection = self.connection()?;
        let filter = if include_finished {
            ""
        } else {
            " WHERE state NOT IN ('completed', 'failed', 'cancelled')"
        };
        let total_sql = format!("SELECT COUNT(*) FROM jobs{filter}");
        let total = connection.query_row(&total_sql, [], |row| row.get::<_, u64>(0))?;
        let sql = format!(
            "SELECT id, project_id, artifact_id, analyzer, analyzer_version, config_digest, priority, state, progress, attempt, created_at, started_at, finished_at, error_code, error_message, result_digest FROM jobs{filter} ORDER BY created_at DESC, id DESC LIMIT ?1 OFFSET ?2"
        );
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(params![limit, offset], job_from_row)?;
        Ok((rows.collect::<Result<Vec<_>, _>>()?, total))
    }

    pub fn claim_next_job(&self) -> Result<Option<AnalysisJob>, StoreError> {
        let mut connection = self.connection()?;
        let transaction = begin_write(&mut connection)?;
        let id = transaction.query_row(
            "SELECT id FROM jobs WHERE state = 'queued' ORDER BY priority DESC, rowid ASC LIMIT 1",
            [], |row| row.get::<_, String>(0),
        ).optional()?;
        let Some(id) = id else {
            transaction.commit()?;
            return Ok(None);
        };
        let job_id = JobId::new(id)?;
        let now = Timestamp::now();
        transaction.execute(
            "UPDATE jobs SET state = 'running', started_at = ?2, attempt = attempt + 1 WHERE id = ?1 AND state = 'queued'",
            params![job_id.as_str(), now.unix_millis],
        )?;
        append_event(
            &transaction,
            &job_id,
            "started",
            JobState::Running,
            Progress::default(),
            None,
        )?;
        transaction.commit()?;
        self.get_job(&job_id)
    }

    pub fn update_progress(
        &self,
        id: &JobId,
        progress: Progress,
    ) -> Result<AnalysisJob, StoreError> {
        let mut connection = self.connection()?;
        let transaction = begin_write(&mut connection)?;
        let current = job_in_transaction(&transaction, id)?
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        if current.state != JobState::Running {
            return Err(StoreError::InvalidStateTransition {
                from: current.state,
                to: JobState::Running,
            });
        }
        if progress <= current.progress {
            transaction.commit()?;
            return Ok(current);
        }
        transaction.execute(
            "UPDATE jobs SET progress = ?2 WHERE id = ?1",
            params![id.as_str(), progress.basis_points()],
        )?;
        append_event(
            &transaction,
            id,
            "progress",
            JobState::Running,
            progress,
            None,
        )?;
        transaction.commit()?;
        Ok(self.get_job(id)?.expect("job exists after progress update"))
    }

    pub fn commit_analysis_result(
        &self,
        id: &JobId,
        result_digest: &ContentDigest,
        result_json: &str,
        inspection: ArtifactInspection,
    ) -> Result<AnalysisJob, StoreError> {
        if result_json.len() > MAX_RESULT_BYTES {
            return Err(StoreError::ResultTooLarge {
                size: result_json.len(),
                max: MAX_RESULT_BYTES,
            });
        }
        let actual_digest = digest_bytes(result_json.as_bytes());
        if &actual_digest != result_digest {
            return Err(StoreError::ResultDigestMismatch {
                expected: result_digest.clone(),
                actual: actual_digest,
            });
        }
        let mut connection = self.connection()?;
        let transaction = begin_write(&mut connection)?;
        let current = job_in_transaction(&transaction, id)?
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        if !current.state.can_transition_to(JobState::Completed) {
            return Err(StoreError::InvalidStateTransition {
                from: current.state,
                to: JobState::Completed,
            });
        }
        transaction.execute(
            "INSERT INTO analysis_results (job_id, artifact_id, result_digest, result_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id.as_str(), current.artifact_id.as_str(), result_digest.as_str(), result_json, Timestamp::now().unix_millis],
        )?;
        let kind = if inspection.format == BinaryFormat::Archive {
            ArtifactKind::Archive
        } else if matches!(inspection.format, BinaryFormat::Unknown | BinaryFormat::Raw) {
            ArtifactKind::RawData
        } else {
            ArtifactKind::Binary
        };
        transaction.execute(
            "UPDATE artifacts SET kind = ?2, format = ?3, architecture = ?4, endianness = ?5, image_base = ?6 WHERE id = ?1",
            params![current.artifact_id.as_str(), kind.to_string(), inspection.format.to_string(), inspection.architecture.to_string(), inspection.endianness.to_string(), inspection.image_base],
        )?;
        let now = Timestamp::now();
        transaction.execute(
            "UPDATE jobs SET state = 'completed', progress = 10000, finished_at = ?2, result_digest = ?3 WHERE id = ?1",
            params![id.as_str(), now.unix_millis, result_digest.as_str()],
        )?;
        append_event(
            &transaction,
            id,
            "completed",
            JobState::Completed,
            Progress::COMPLETE,
            None,
        )?;
        transaction.commit()?;
        Ok(self.get_job(id)?.expect("job exists after result commit"))
    }

    pub fn fail_job(
        &self,
        id: &JobId,
        code: &str,
        message: &str,
    ) -> Result<AnalysisJob, StoreError> {
        let mut connection = self.connection()?;
        let transaction = begin_write(&mut connection)?;
        let current = job_in_transaction(&transaction, id)?
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        if current.state.is_terminal() {
            transaction.commit()?;
            return Ok(current);
        }
        if !current.state.can_transition_to(JobState::Failed) {
            return Err(StoreError::InvalidStateTransition {
                from: current.state,
                to: JobState::Failed,
            });
        }
        transaction.execute(
            "UPDATE jobs SET state = 'failed', finished_at = ?2, error_code = ?3, error_message = ?4 WHERE id = ?1",
            params![id.as_str(), Timestamp::now().unix_millis, code, message],
        )?;
        append_event(
            &transaction,
            id,
            "failed",
            JobState::Failed,
            current.progress,
            Some(message),
        )?;
        transaction.commit()?;
        Ok(self.get_job(id)?.expect("job exists after failure"))
    }

    pub fn cancel_job(&self, id: &JobId) -> Result<AnalysisJob, StoreError> {
        let mut connection = self.connection()?;
        let transaction = begin_write(&mut connection)?;
        let current = job_in_transaction(&transaction, id)?
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        let next = match current.state {
            JobState::Queued => JobState::Cancelled,
            JobState::Running => JobState::Cancelling,
            JobState::Cancelling | JobState::Completed | JobState::Failed | JobState::Cancelled => {
                transaction.commit()?;
                return Ok(current);
            }
        };
        let finished_at = (next == JobState::Cancelled).then(|| Timestamp::now().unix_millis);
        transaction.execute(
            "UPDATE jobs SET state = ?2, finished_at = ?3 WHERE id = ?1",
            params![id.as_str(), next.label(), finished_at],
        )?;
        append_event(&transaction, id, next.label(), next, current.progress, None)?;
        transaction.commit()?;
        Ok(self.get_job(id)?.expect("job exists after cancellation"))
    }

    /// Completes cooperative cancellation after the scheduler has stopped the worker.
    pub fn finish_cancellation(&self, id: &JobId) -> Result<AnalysisJob, StoreError> {
        let mut connection = self.connection()?;
        let transaction = begin_write(&mut connection)?;
        let current = job_in_transaction(&transaction, id)?
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        if current.state == JobState::Cancelled {
            transaction.commit()?;
            return Ok(current);
        }
        if !current.state.can_transition_to(JobState::Cancelled) {
            return Err(StoreError::InvalidStateTransition {
                from: current.state,
                to: JobState::Cancelled,
            });
        }
        transaction.execute(
            "UPDATE jobs SET state = 'cancelled', finished_at = ?2 WHERE id = ?1",
            params![id.as_str(), Timestamp::now().unix_millis],
        )?;
        append_event(
            &transaction,
            id,
            "cancelled",
            JobState::Cancelled,
            current.progress,
            None,
        )?;
        transaction.commit()?;
        Ok(self.get_job(id)?.expect("job exists after cancellation"))
    }

    pub fn record_diagnostic(&self, id: &JobId, message: &str) -> Result<(), StoreError> {
        let mut connection = self.connection()?;
        let transaction = begin_write(&mut connection)?;
        let current = job_in_transaction(&transaction, id)?
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        append_event(
            &transaction,
            id,
            "diagnostic",
            current.state,
            current.progress,
            Some(message),
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn get_analysis_result(
        &self,
        id: &JobId,
    ) -> Result<Option<StoredAnalysisResult>, StoreError> {
        let connection = self.connection()?;
        connection
            .query_row(
                "SELECT job_id, artifact_id, result_digest, result_json, created_at FROM analysis_results WHERE job_id = ?1",
                [id.as_str()],
                |row| {
                    Ok(StoredAnalysisResult {
                        job_id: parse_model::<JobId>(row.get::<_, String>(0)?)?,
                        artifact_id: parse_model::<ArtifactId>(row.get::<_, String>(1)?)?,
                        result_digest: parse_model::<ContentDigest>(row.get::<_, String>(2)?)?,
                        result_json: row.get(3)?,
                        created_at: Timestamp::from_unix_millis(row.get(4)?),
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn recover_abandoned_jobs(&self) -> Result<usize, StoreError> {
        let jobs = self.list_jobs(false, 0, u32::MAX)?.0;
        let abandoned: Vec<_> = jobs
            .into_iter()
            .filter(|job| matches!(job.state, JobState::Running | JobState::Cancelling))
            .collect();
        for job in &abandoned {
            self.fail_job(
                &job.id,
                "interrupted",
                "worker attempt was interrupted by service restart",
            )?;
        }
        Ok(abandoned.len())
    }

    pub fn job_events(&self, id: &JobId) -> Result<Vec<JobEvent>, StoreError> {
        let connection = self.connection()?;
        let mut statement = connection.prepare("SELECT sequence, job_id, event_type, state, progress, message, created_at FROM job_events WHERE job_id = ?1 ORDER BY sequence")?;
        let rows = statement.query_map([id.as_str()], |row| {
            let job_id = parse_model::<JobId>(row.get::<_, String>(1)?)?;
            let state = parse_model::<JobState>(row.get::<_, String>(3)?)?;
            Ok(JobEvent {
                sequence: row.get(0)?,
                job_id,
                event_type: row.get(2)?,
                state,
                progress: Progress::from_basis_points(row.get(4)?),
                message: row.get(5)?,
                created_at: Timestamp::from_unix_millis(row.get(6)?),
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    fn copy_and_hash(
        &self,
        source: &Path,
        temporary: &Path,
        max_size: u64,
    ) -> Result<(ContentDigest, u64), StoreError> {
        let input = File::open(source)?;
        let output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(temporary)?;
        let mut reader = BufReader::new(input);
        let mut writer = BufWriter::new(output);
        let mut hasher = Sha256::new();
        let mut total = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            total = total
                .checked_add(count as u64)
                .ok_or(StoreError::ImportTooLarge {
                    size: u64::MAX,
                    max: max_size,
                })?;
            if total > max_size {
                return Err(StoreError::ImportTooLarge {
                    size: total,
                    max: max_size,
                });
            }
            hasher.update(&buffer[..count]);
            writer.write_all(&buffer[..count])?;
        }
        writer.flush()?;
        writer.get_ref().sync_all()?;
        Ok((
            ContentDigest::from_sha256_bytes(hasher.finalize().into()),
            total,
        ))
    }

    fn commit_blob(
        &self,
        temporary: &Path,
        digest: &ContentDigest,
        size: u64,
    ) -> Result<(), StoreError> {
        let destination = self.blob_path(digest);
        let parent = destination.parent().expect("blob path has parent");
        fs::create_dir_all(parent)?;
        if destination.exists() {
            let existing_size = fs::metadata(&destination)?.len();
            if existing_size != size {
                return Err(StoreError::CorruptBlob {
                    digest: digest.clone(),
                    reason: format!(
                        "existing blob has size {existing_size}, imported blob has size {size}"
                    ),
                });
            }
            fs::remove_file(temporary)?;
        } else {
            fs::rename(temporary, &destination)?;
        }
        Ok(())
    }

    fn control_path(&self) -> PathBuf {
        self.root.join(CONTROL_DIR)
    }
    fn database_path(&self) -> PathBuf {
        self.control_path().join(DATABASE_FILE)
    }
    fn connection(&self) -> Result<Connection, StoreError> {
        open_connection(&self.database_path())
    }
    fn initialize_database(&self) -> Result<(), StoreError> {
        migrate(&mut self.connection()?)
    }
}

pub fn create_project(
    path: &Path,
    name: &str,
    id: ProjectId,
) -> Result<ProjectMetadata, StoreError> {
    validate_project_name(name)?;
    let control_dir = path.join(CONTROL_DIR);
    let manifest_path = control_dir.join(MANIFEST_FILE);
    if manifest_path.exists() {
        return Err(StoreError::AlreadyExists(path.to_path_buf()));
    }
    fs::create_dir_all(control_dir.join("blobs").join("sha256"))?;
    fs::create_dir_all(control_dir.join("tmp"))?;
    let metadata = ProjectMetadata {
        format_version: FORMAT_VERSION,
        id,
        name: name.to_owned(),
    };
    write_atomically(
        &manifest_path,
        format!(
            "format_version={}\nid={}\nname={}\n",
            metadata.format_version, metadata.id, metadata.name
        )
        .as_bytes(),
    )?;
    migrate(&mut open_connection(&control_dir.join(DATABASE_FILE))?)?;
    Ok(metadata)
}

pub fn open_project(path: &Path) -> Result<ProjectMetadata, StoreError> {
    let manifest_path = path.join(CONTROL_DIR).join(MANIFEST_FILE);
    let contents = match fs::read_to_string(&manifest_path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(StoreError::NotAProject(path.to_path_buf()));
        }
        Err(error) => return Err(error.into()),
    };
    parse_manifest(&contents)
}

pub fn discover_projects(root: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let mut projects = Vec::new();
    if root.join(CONTROL_DIR).join(MANIFEST_FILE).is_file() {
        projects.push(root.to_path_buf());
    }
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && entry.path().join(CONTROL_DIR).join(MANIFEST_FILE).is_file()
        {
            projects.push(entry.path());
        }
    }
    projects.sort();
    projects.dedup();
    Ok(projects)
}

fn open_connection(path: &Path) -> Result<Connection, StoreError> {
    let connection = Connection::open(path)?;
    connection.execute_batch(
        "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;",
    )?;
    Ok(connection)
}

/// Begins a transaction that will write.
///
/// Every writing path here reads a row before updating it. A DEFERRED
/// transaction would take a read snapshot first, and SQLite fails the later
/// upgrade with SQLITE_BUSY_SNAPSHOT if another connection committed in the
/// meantime — a busy timeout cannot help, because waiting on a snapshot
/// conflict could deadlock. IMMEDIATE takes the write lock before the read, so
/// concurrent writers queue instead of failing. The service and the worker
/// processes it spawns share one database, so this is the normal case, not an
/// edge case.
fn begin_write(connection: &mut Connection) -> Result<Transaction<'_>, StoreError> {
    Ok(connection.transaction_with_behavior(TransactionBehavior::Immediate)?)
}

fn migrate(connection: &mut Connection) -> Result<(), StoreError> {
    let transaction = begin_write(connection)?;
    transaction.execute_batch("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);")?;
    let current = transaction.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get::<_, i64>(0),
    )?;
    if current > SCHEMA_VERSION {
        return Err(StoreError::InvalidManifest(format!(
            "database schema {current} is newer than supported schema {SCHEMA_VERSION}"
        )));
    }
    if current < 1 {
        transaction.execute_batch(
            "CREATE TABLE artifacts (
                id TEXT PRIMARY KEY, project_id TEXT NOT NULL, blob_digest TEXT NOT NULL, size INTEGER NOT NULL,
                display_name TEXT NOT NULL, source_name TEXT NOT NULL, kind TEXT NOT NULL, format TEXT NOT NULL,
                architecture TEXT NOT NULL, endianness TEXT NOT NULL, image_base INTEGER, imported_at INTEGER NOT NULL
            );
            CREATE INDEX artifacts_digest_idx ON artifacts(blob_digest);
            CREATE TABLE jobs (
                id TEXT PRIMARY KEY, project_id TEXT NOT NULL, artifact_id TEXT NOT NULL REFERENCES artifacts(id),
                analyzer TEXT NOT NULL, analyzer_version TEXT NOT NULL, config_digest TEXT NOT NULL,
                priority INTEGER NOT NULL, state TEXT NOT NULL, progress INTEGER NOT NULL,
                attempt INTEGER NOT NULL, created_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER,
                error_code TEXT, error_message TEXT, result_digest TEXT
            );
            CREATE INDEX jobs_schedule_idx ON jobs(state, priority DESC, created_at, id);
            CREATE TABLE job_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL REFERENCES jobs(id),
                event_type TEXT NOT NULL, state TEXT NOT NULL, progress INTEGER NOT NULL,
                message TEXT, created_at INTEGER NOT NULL
            );
            CREATE TABLE analysis_results (
                job_id TEXT PRIMARY KEY REFERENCES jobs(id), artifact_id TEXT NOT NULL REFERENCES artifacts(id),
                result_digest TEXT NOT NULL, result_json TEXT NOT NULL, created_at INTEGER NOT NULL
            );"
        )?;
        transaction.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
            [Timestamp::now().unix_millis],
        )?;
    }
    transaction.commit()?;
    Ok(())
}

fn insert_artifact(transaction: &Transaction<'_>, artifact: &Artifact) -> Result<(), StoreError> {
    transaction.execute(
        "INSERT INTO artifacts (id, project_id, blob_digest, size, display_name, source_name, kind, format, architecture, endianness, image_base, imported_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![artifact.id.as_str(), artifact.project_id.as_str(), artifact.blob_digest.as_str(), artifact.size,
            artifact.display_name, artifact.source_name, artifact.kind.to_string(), artifact.format.to_string(),
            artifact.architecture.to_string(), artifact.endianness.to_string(), artifact.image_base, artifact.imported_at.unix_millis],
    )?;
    Ok(())
}

fn digest_bytes(bytes: &[u8]) -> ContentDigest {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    ContentDigest::from_sha256_bytes(hasher.finalize().into())
}

fn artifact_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Artifact> {
    let mut artifact = Artifact::new(
        parse_model::<ArtifactId>(row.get::<_, String>(0)?)?,
        parse_model::<ProjectId>(row.get::<_, String>(1)?)?,
        parse_model::<ContentDigest>(row.get::<_, String>(2)?)?,
        row.get(3)?,
        row.get::<_, String>(4)?,
        row.get::<_, String>(5)?,
        Timestamp::from_unix_millis(row.get(11)?),
    )
    .map_err(model_sql_error)?;
    artifact.kind = parse_model(row.get::<_, String>(6)?)?;
    artifact.format = parse_model(row.get::<_, String>(7)?)?;
    artifact.architecture = parse_model(row.get::<_, String>(8)?)?;
    artifact.endianness = parse_model(row.get::<_, String>(9)?)?;
    artifact.image_base = row.get(10)?;
    Ok(artifact)
}

fn job_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AnalysisJob> {
    let priority = match row.get::<_, u8>(6)? {
        0 => JobPriority::Background,
        1 => JobPriority::Normal,
        2 => JobPriority::Interactive,
        value => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Integer,
                format!("invalid priority {value}").into(),
            ));
        }
    };
    Ok(AnalysisJob {
        id: parse_model::<JobId>(row.get::<_, String>(0)?)?,
        project_id: parse_model::<ProjectId>(row.get::<_, String>(1)?)?,
        artifact_id: parse_model::<ArtifactId>(row.get::<_, String>(2)?)?,
        analyzer: row.get(3)?,
        analyzer_version: row.get(4)?,
        config_digest: parse_model::<ContentDigest>(row.get::<_, String>(5)?)?,
        priority,
        state: parse_model::<JobState>(row.get::<_, String>(7)?)?,
        progress: Progress::from_basis_points(row.get(8)?),
        attempt: row.get(9)?,
        created_at: Timestamp::from_unix_millis(row.get(10)?),
        started_at: row
            .get::<_, Option<u64>>(11)?
            .map(Timestamp::from_unix_millis),
        finished_at: row
            .get::<_, Option<u64>>(12)?
            .map(Timestamp::from_unix_millis),
        error_code: row.get(13)?,
        error_message: row.get(14)?,
        result_digest: row
            .get::<_, Option<String>>(15)?
            .map(ContentDigest::new)
            .transpose()
            .map_err(model_sql_error)?,
    })
}

fn job_in_transaction(
    transaction: &Transaction<'_>,
    id: &JobId,
) -> Result<Option<AnalysisJob>, StoreError> {
    transaction.query_row(
        "SELECT id, project_id, artifact_id, analyzer, analyzer_version, config_digest, priority, state, progress, attempt, created_at, started_at, finished_at, error_code, error_message, result_digest FROM jobs WHERE id = ?1",
        [id.as_str()], job_from_row,
    ).optional().map_err(Into::into)
}

fn append_event(
    transaction: &Transaction<'_>,
    id: &JobId,
    event_type: &str,
    state: JobState,
    progress: Progress,
    message: Option<&str>,
) -> Result<(), StoreError> {
    transaction.execute(
        "INSERT INTO job_events (job_id, event_type, state, progress, message, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![id.as_str(), event_type, state.label(), progress.basis_points(), message, Timestamp::now().unix_millis],
    )?;
    Ok(())
}

fn parse_model<T: FromStr>(value: String) -> rusqlite::Result<T>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    value.parse().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })
}

fn model_sql_error(error: ValidationError) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
}

fn parse_manifest(contents: &str) -> Result<ProjectMetadata, StoreError> {
    let mut format_version = None;
    let mut id = None;
    let mut name = None;
    for line in contents.lines() {
        let (key, value) = line.split_once('=').ok_or_else(|| {
            StoreError::InvalidManifest(format!("expected key=value, found {line:?}"))
        })?;
        match key {
            "format_version" => {
                format_version = Some(value.parse::<u32>().map_err(|_| {
                    StoreError::InvalidManifest("format_version must be an integer".into())
                })?)
            }
            "id" => id = Some(value.to_owned()),
            "name" => name = Some(value.to_owned()),
            other => {
                return Err(StoreError::InvalidManifest(format!(
                    "unknown field {other:?}"
                )));
            }
        }
    }
    let format_version = format_version
        .ok_or_else(|| StoreError::InvalidManifest("missing format_version".into()))?;
    if format_version != FORMAT_VERSION {
        return Err(StoreError::InvalidManifest(format!(
            "unsupported format version {format_version}"
        )));
    }
    let id = ProjectId::new(id.ok_or_else(|| StoreError::InvalidManifest("missing id".into()))?)?;
    let name = name.ok_or_else(|| StoreError::InvalidManifest("missing name".into()))?;
    validate_project_name(&name)?;
    Ok(ProjectMetadata {
        format_version,
        id,
        name,
    })
}

fn validate_project_name(name: &str) -> Result<(), StoreError> {
    if name.trim().is_empty() || name.contains(['\r', '\n', '=']) {
        return Err(StoreError::InvalidName(name.to_owned()));
    }
    Ok(())
}

fn write_atomically(path: &Path, contents: &[u8]) -> Result<(), StoreError> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, contents)?;
    match fs::rename(&temporary, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(error.into())
        }
    }
}

fn hash_file(path: &Path) -> Result<(ContentDigest, u64), StoreError> {
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    io::copy(&mut reader, &mut HashWriter(&mut hasher))?;
    Ok((
        ContentDigest::from_sha256_bytes(hasher.finalize().into()),
        size,
    ))
}

fn patched_display_name(original: &str) -> String {
    const MAX_NAME_BYTES: usize = 255;
    const SUFFIX: &str = " (patched)";
    if original.len() + SUFFIX.len() <= MAX_NAME_BYTES {
        return format!("{original}{SUFFIX}");
    }
    let mut end = MAX_NAME_BYTES - SUFFIX.len();
    while !original.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{SUFFIX}", &original[..end])
}

struct HashWriter<'a>(&'a mut Sha256);
impl Write for HashWriter<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.update(buffer);
        Ok(buffer.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_directory(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("flence-{label}-{}", Uuid::new_v4()))
    }
    fn create_store(label: &str) -> (PathBuf, ProjectStore) {
        let root = temporary_directory(label);
        create_project(&root, "Test", ProjectId::new("project-test").unwrap()).unwrap();
        let store = ProjectStore::open(&root).unwrap();
        (root, store)
    }

    #[test]
    fn migrations_and_project_round_trip() {
        let (root, store) = create_store("migration");
        assert_eq!(store.metadata().name, "Test");
        let connection = store.connection().unwrap();
        assert_eq!(
            connection
                .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| row
                    .get::<_, i64>(
                    0
                ))
                .unwrap(),
            1
        );
        drop(connection);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn identical_imports_create_two_records_and_one_blob() {
        let (root, store) = create_store("dedup");
        let source = root.join("fixture.bin");
        fs::write(&source, b"immutable bytes").unwrap();
        let first = store
            .import_artifact(&source, None, ImportOptions::default())
            .unwrap();
        let second = store
            .import_artifact(&source, Some("Second"), ImportOptions::default())
            .unwrap();
        assert_ne!(first.id, second.id);
        assert_eq!(first.blob_digest, second.blob_digest);
        assert_eq!(store.list_artifacts(0, 100).unwrap().0.len(), 2);
        assert!(store.blob_path(&first.blob_digest).is_file());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn patch_creates_a_new_artifact_and_preserves_the_original_blob() {
        let (root, store) = create_store("patch");
        let source = root.join("fixture.bin");
        fs::write(&source, b"prefix-secret-suffix").unwrap();
        let original = store
            .import_artifact(&source, Some("Original"), ImportOptions::default())
            .unwrap();

        let patched = store
            .patch_artifact(
                &original.id,
                7,
                b"secret",
                b"public",
                Some("Original (patched)"),
            )
            .unwrap();

        assert_ne!(patched.id, original.id);
        assert_ne!(patched.blob_digest, original.blob_digest);
        assert_eq!(patched.size, original.size);
        assert_eq!(patched.display_name, "Original (patched)");
        assert_eq!(
            fs::read(store.verify_blob(&original).unwrap()).unwrap(),
            b"prefix-secret-suffix"
        );
        assert_eq!(
            fs::read(store.verify_blob(&patched).unwrap()).unwrap(),
            b"prefix-public-suffix"
        );
        assert_eq!(store.list_artifacts(0, 100).unwrap().1, 2);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn patch_rejects_length_and_expected_byte_mismatches_without_a_record() {
        let (root, store) = create_store("patch-reject");
        let source = root.join("fixture.bin");
        fs::write(&source, b"hello").unwrap();
        let original = store
            .import_artifact(&source, None, ImportOptions::default())
            .unwrap();

        assert!(matches!(
            store.patch_artifact(&original.id, 0, b"hello", b"hi", None),
            Err(StoreError::InvalidPatch(_))
        ));
        assert!(matches!(
            store.patch_artifact(&original.id, 0, b"jello", b"world", None),
            Err(StoreError::PatchMismatch { offset: 0 })
        ));
        assert_eq!(store.list_artifacts(0, 100).unwrap().1, 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejected_import_leaves_no_record() {
        let (root, store) = create_store("rollback");
        let source = root.join("large.bin");
        fs::write(&source, b"too large").unwrap();
        assert!(matches!(
            store.import_artifact(&source, None, ImportOptions { max_size: 2 }),
            Err(StoreError::ImportTooLarge { .. })
        ));
        assert_eq!(store.list_artifacts(0, 100).unwrap().1, 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_and_corrupt_blobs_are_detected() {
        let (root, store) = create_store("corrupt");
        let source = root.join("fixture.bin");
        fs::write(&source, b"bytes").unwrap();
        let artifact = store
            .import_artifact(&source, None, ImportOptions::default())
            .unwrap();
        fs::write(store.blob_path(&artifact.blob_digest), b"other").unwrap();
        assert!(matches!(
            store.verify_blob(&artifact),
            Err(StoreError::CorruptBlob { .. })
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scheduler_is_priority_then_fifo_and_progress_is_monotonic() {
        let (root, store) = create_store("queue");
        let source = root.join("fixture.bin");
        fs::write(&source, b"bytes").unwrap();
        let artifact = store
            .import_artifact(&source, None, ImportOptions::default())
            .unwrap();
        let digest = ContentDigest::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        for (id, priority) in [
            ("job-low", JobPriority::Background),
            ("job-low-2", JobPriority::Background),
            ("job-high", JobPriority::Interactive),
        ] {
            let job = AnalysisJob::new(
                JobId::new(id).unwrap(),
                store.metadata.id.clone(),
                artifact.id.clone(),
                "inspect-header",
                "1",
                digest.clone(),
                priority,
            )
            .unwrap();
            store.enqueue_job(&job).unwrap();
        }
        let claimed = store.claim_next_job().unwrap().unwrap();
        assert_eq!(claimed.id.as_str(), "job-high");
        store
            .update_progress(&claimed.id, Progress::from_basis_points(5000))
            .unwrap();
        let unchanged = store
            .update_progress(&claimed.id, Progress::from_basis_points(2000))
            .unwrap();
        assert_eq!(unchanged.progress.basis_points(), 5000);
        let cancelling = store.cancel_job(&claimed.id).unwrap();
        assert_eq!(cancelling.state, JobState::Cancelling);
        assert_eq!(
            store.cancel_job(&claimed.id).unwrap().state,
            JobState::Cancelling
        );
        store
            .record_diagnostic(&claimed.id, "stopping worker")
            .unwrap();
        let cancelled = store.finish_cancellation(&claimed.id).unwrap();
        assert_eq!(cancelled.state, JobState::Cancelled);
        let events = store.job_events(&claimed.id).unwrap();
        assert!(
            events
                .windows(2)
                .all(|pair| pair[0].sequence < pair[1].sequence)
        );
        assert!(events.iter().any(|event| event.event_type == "diagnostic"));
        assert_eq!(
            store.claim_next_job().unwrap().unwrap().id.as_str(),
            "job-low"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stored_results_are_typed_bounded_and_digest_checked() {
        let (root, store) = create_store("result");
        let source = root.join("fixture.bin");
        fs::write(&source, b"bytes").unwrap();
        let artifact = store
            .import_artifact(&source, None, ImportOptions::default())
            .unwrap();
        let config = ContentDigest::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        let enqueue = |id: &str| {
            let job = AnalysisJob::new(
                JobId::new(id).unwrap(),
                store.metadata.id.clone(),
                artifact.id.clone(),
                "inspect-header",
                "1",
                config.clone(),
                JobPriority::Normal,
            )
            .unwrap();
            store.enqueue_job(&job).unwrap();
            job
        };
        let inspection = ArtifactInspection {
            format: BinaryFormat::Raw,
            architecture: Architecture::Unknown,
            endianness: Endianness::Unknown,
            image_base: None,
        };

        let job = enqueue("job-result");
        assert_eq!(store.claim_next_job().unwrap().unwrap().id, job.id);
        let json = "{\"ok\":true}";
        let digest = digest_bytes(json.as_bytes());
        store
            .commit_analysis_result(&job.id, &digest, json, inspection)
            .unwrap();
        let stored = store.get_analysis_result(&job.id).unwrap().unwrap();
        assert_eq!(stored.job_id, job.id);
        assert_eq!(stored.artifact_id, artifact.id);
        assert_eq!(stored.result_digest, digest);
        assert_eq!(stored.result_json, json);
        assert!(stored.created_at.unix_millis > 0);

        let mismatch = enqueue("job-mismatch");
        assert_eq!(store.claim_next_job().unwrap().unwrap().id, mismatch.id);
        let wrong_digest = ContentDigest::new(format!("sha256:{}", "f".repeat(64))).unwrap();
        assert!(matches!(
            store.commit_analysis_result(&mismatch.id, &wrong_digest, json, inspection),
            Err(StoreError::ResultDigestMismatch { .. })
        ));
        assert!(store.get_analysis_result(&mismatch.id).unwrap().is_none());
        assert_eq!(
            store.get_job(&mismatch.id).unwrap().unwrap().state,
            JobState::Running
        );

        let oversized = enqueue("job-oversized");
        assert_eq!(store.claim_next_job().unwrap().unwrap().id, oversized.id);
        let oversized_json = "x".repeat(MAX_RESULT_BYTES + 1);
        let oversized_digest = digest_bytes(oversized_json.as_bytes());
        assert!(matches!(
            store.commit_analysis_result(
                &oversized.id,
                &oversized_digest,
                &oversized_json,
                inspection
            ),
            Err(StoreError::ResultTooLarge { .. })
        ));
        assert!(store.get_analysis_result(&oversized.id).unwrap().is_none());
        assert_eq!(
            store.get_job(&oversized.id).unwrap().unwrap().state,
            JobState::Running
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restart_recovery_fails_abandoned_running_attempts() {
        let (root, store) = create_store("recovery");
        let source = root.join("fixture.bin");
        fs::write(&source, b"bytes").unwrap();
        let artifact = store
            .import_artifact(&source, None, ImportOptions::default())
            .unwrap();
        let config = ContentDigest::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        let job = AnalysisJob::new(
            JobId::new("job-abandoned").unwrap(),
            store.metadata.id.clone(),
            artifact.id,
            "inspect-header",
            "1",
            config,
            JobPriority::Normal,
        )
        .unwrap();
        store.enqueue_job(&job).unwrap();
        assert_eq!(
            store.claim_next_job().unwrap().unwrap().state,
            JobState::Running
        );

        drop(store);
        let reopened = ProjectStore::open(&root).unwrap();
        assert_eq!(reopened.recover_abandoned_jobs().unwrap(), 1);
        let recovered = reopened.get_job(&job.id).unwrap().unwrap();
        assert_eq!(recovered.state, JobState::Failed);
        assert_eq!(recovered.error_code.as_deref(), Some("interrupted"));
        fs::remove_dir_all(root).unwrap();
    }

    fn seeded_job(store: &ProjectStore, root: &Path, id: &str) -> AnalysisJob {
        let source = root.join(format!("{id}.bin"));
        fs::write(&source, b"bytes").unwrap();
        let artifact = store
            .import_artifact(&source, None, ImportOptions::default())
            .unwrap();
        let digest = ContentDigest::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        let job = AnalysisJob::new(
            JobId::new(id).unwrap(),
            store.metadata.id.clone(),
            artifact.id.clone(),
            "inspect-header",
            "1",
            digest,
            JobPriority::Interactive,
        )
        .unwrap();
        store.enqueue_job(&job).unwrap();
        job
    }

    /// Writes must survive another connection committing concurrently.
    ///
    /// The service and the worker processes it spawns hold separate connections
    /// to one project database, and every writing path here reads a row before
    /// updating it. Under a DEFERRED transaction that sequence takes a read
    /// snapshot first, and SQLite fails the later upgrade with
    /// SQLITE_BUSY_SNAPSHOT ("database is locked") if anyone committed in
    /// between. A busy timeout does not help: SQLite will not wait on a
    /// snapshot conflict. `begin_write` therefore begins IMMEDIATE, which makes
    /// competing writers queue rather than fail.
    #[test]
    fn writes_survive_a_concurrent_writer_on_another_connection() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;

        let (root, store) = create_store("write-contention");
        let job = seeded_job(&store, &root, "job-contended");

        let other = ProjectStore::open(&root).unwrap();
        let other_job = job.id.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_signal = Arc::clone(&stop);
        // Stands in for the worker process writing progress and events.
        let competing = thread::spawn(move || {
            while !stop_signal.load(Ordering::Relaxed) {
                other.record_diagnostic(&other_job, "worker noise").unwrap();
            }
        });

        let mut result = Ok(());
        for _ in 0..100 {
            if let Err(error) = store.record_diagnostic(&job.id, "service noise") {
                result = Err(error);
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
        competing.join().unwrap();
        result.unwrap();

        // The read-modify-write path still reaches a correct final state.
        assert_eq!(
            store.cancel_job(&job.id).unwrap().state,
            JobState::Cancelled
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
}
