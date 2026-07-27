//! Shared, transport-neutral domain types for Flence.

use std::error::Error;
use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

const MAX_ID_LENGTH: usize = 128;
const MAX_NAME_LENGTH: usize = 255;
const SHA256_HEX_LENGTH: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ValidationError {
    Empty {
        field: &'static str,
    },
    TooLong {
        field: &'static str,
        max: usize,
        actual: usize,
    },
    InvalidCharacter {
        field: &'static str,
        index: usize,
        character: char,
    },
    InvalidRange {
        start: u64,
        end: u64,
    },
    InvalidValue {
        field: &'static str,
        reason: &'static str,
    },
    InvalidJobTransition {
        from: &'static str,
        to: &'static str,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty { field } => write!(f, "{field} must not be empty"),
            Self::TooLong { field, max, actual } => {
                write!(f, "{field} is too long: maximum is {max}, got {actual}")
            }
            Self::InvalidCharacter {
                field,
                index,
                character,
            } => write!(
                f,
                "{field} contains invalid character {character:?} at byte {index}"
            ),
            Self::InvalidRange { start, end } => write!(
                f,
                "address range must be non-empty and ordered: start {start:#x}, end {end:#x}"
            ),
            Self::InvalidValue { field, reason } => write!(f, "invalid {field}: {reason}"),
            Self::InvalidJobTransition { from, to } => {
                write!(f, "analysis job cannot transition from {from} to {to}")
            }
        }
    }
}

impl Error for ValidationError {}

fn validate_id(value: &str, field: &'static str) -> Result<(), ValidationError> {
    if value.is_empty() {
        return Err(ValidationError::Empty { field });
    }
    if value.len() > MAX_ID_LENGTH {
        return Err(ValidationError::TooLong {
            field,
            max: MAX_ID_LENGTH,
            actual: value.len(),
        });
    }
    for (index, character) in value.char_indices() {
        if !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')) {
            return Err(ValidationError::InvalidCharacter {
                field,
                index,
                character,
            });
        }
    }
    Ok(())
}

fn validate_name(value: &str, field: &'static str) -> Result<(), ValidationError> {
    if value.trim().is_empty() {
        return Err(ValidationError::Empty { field });
    }
    if value.len() > MAX_NAME_LENGTH {
        return Err(ValidationError::TooLong {
            field,
            max: MAX_NAME_LENGTH,
            actual: value.len(),
        });
    }
    if let Some((index, character)) = value
        .char_indices()
        .find(|(_, character)| character.is_control() && !matches!(character, '\t'))
    {
        return Err(ValidationError::InvalidCharacter {
            field,
            index,
            character,
        });
    }
    Ok(())
}

macro_rules! string_id {
    ($name:ident, $field:literal, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
                let value = value.into();
                validate_id(&value, $field)?;
                Ok(Self(value))
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = ValidationError;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::new(value)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                Self::new(value).map_err(serde::de::Error::custom)
            }
        }
    };
}

string_id!(
    ProjectId,
    "project_id",
    "Stable identifier for a Flence project."
);
string_id!(
    ArtifactId,
    "artifact_id",
    "Stable identifier for an imported artifact."
);
string_id!(JobId, "job_id", "Stable identifier for an analysis job.");

/// An algorithm-qualified SHA-256 digest (`sha256:<64 lowercase hex digits>`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ContentDigest(String);

impl ContentDigest {
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let value = value.into();
        let Some(hex) = value.strip_prefix("sha256:") else {
            return Err(ValidationError::InvalidValue {
                field: "content_digest",
                reason: "expected sha256:<hex>",
            });
        };
        if hex.len() != SHA256_HEX_LENGTH {
            return Err(ValidationError::InvalidValue {
                field: "content_digest",
                reason: "SHA-256 digest must contain 64 hexadecimal digits",
            });
        }
        if !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ValidationError::InvalidValue {
                field: "content_digest",
                reason: "digest must use lowercase hexadecimal",
            });
        }
        Ok(Self(value))
    }

    pub fn from_sha256_bytes(bytes: [u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(7 + SHA256_HEX_LENGTH);
        output.push_str("sha256:");
        for byte in bytes {
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }
        Self(output)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn hex(&self) -> &str {
        &self.0[7..]
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ContentDigest {
    type Err = ValidationError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl Serialize for ContentDigest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ContentDigest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Architecture {
    X86,
    X86_64,
    Arm,
    Arm64,
    Mips,
    Mips64,
    PowerPc,
    PowerPc64,
    RiscV32,
    RiscV64,
    Wasm32,
    Wasm64,
    #[default]
    Unknown,
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm => "arm",
            Self::Arm64 => "arm64",
            Self::Mips => "mips",
            Self::Mips64 => "mips64",
            Self::PowerPc => "powerpc",
            Self::PowerPc64 => "powerpc64",
            Self::RiscV32 => "riscv32",
            Self::RiscV64 => "riscv64",
            Self::Wasm32 => "wasm32",
            Self::Wasm64 => "wasm64",
            Self::Unknown => "unknown",
        })
    }
}

impl FromStr for Architecture {
    type Err = ValidationError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "x86" | "i386" | "i686" => Ok(Self::X86),
            "x86_64" | "amd64" => Ok(Self::X86_64),
            "arm" => Ok(Self::Arm),
            "arm64" | "aarch64" => Ok(Self::Arm64),
            "mips" => Ok(Self::Mips),
            "mips64" => Ok(Self::Mips64),
            "powerpc" | "ppc" => Ok(Self::PowerPc),
            "powerpc64" | "ppc64" => Ok(Self::PowerPc64),
            "riscv32" => Ok(Self::RiscV32),
            "riscv64" => Ok(Self::RiscV64),
            "wasm32" => Ok(Self::Wasm32),
            "wasm64" => Ok(Self::Wasm64),
            "unknown" => Ok(Self::Unknown),
            _ => Err(ValidationError::InvalidValue {
                field: "architecture",
                reason: "unsupported architecture",
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BinaryFormat {
    Pe,
    Elf,
    MachO,
    Archive,
    Wasm,
    Raw,
    #[default]
    Unknown,
}

impl fmt::Display for BinaryFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pe => "pe",
            Self::Elf => "elf",
            Self::MachO => "mach-o",
            Self::Archive => "archive",
            Self::Wasm => "wasm",
            Self::Raw => "raw",
            Self::Unknown => "unknown",
        })
    }
}

impl FromStr for BinaryFormat {
    type Err = ValidationError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "pe" => Ok(Self::Pe),
            "elf" => Ok(Self::Elf),
            "mach-o" | "macho" => Ok(Self::MachO),
            "archive" => Ok(Self::Archive),
            "wasm" => Ok(Self::Wasm),
            "raw" => Ok(Self::Raw),
            "unknown" => Ok(Self::Unknown),
            _ => Err(ValidationError::InvalidValue {
                field: "binary_format",
                reason: "unsupported format",
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Endianness {
    Little,
    Big,
    #[default]
    Unknown,
}

impl fmt::Display for Endianness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Little => "little",
            Self::Big => "big",
            Self::Unknown => "unknown",
        })
    }
}

impl FromStr for Endianness {
    type Err = ValidationError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "little" => Ok(Self::Little),
            "big" => Ok(Self::Big),
            "unknown" => Ok(Self::Unknown),
            _ => Err(ValidationError::InvalidValue {
                field: "endianness",
                reason: "unsupported endianness",
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    Binary,
    MemoryDump,
    DebugSymbols,
    Archive,
    #[default]
    RawData,
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Binary => "binary",
            Self::MemoryDump => "memory-dump",
            Self::DebugSymbols => "debug-symbols",
            Self::Archive => "archive",
            Self::RawData => "raw-data",
        })
    }
}

impl FromStr for ArtifactKind {
    type Err = ValidationError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "binary" => Ok(Self::Binary),
            "memory-dump" => Ok(Self::MemoryDump),
            "debug-symbols" => Ok(Self::DebugSymbols),
            "archive" => Ok(Self::Archive),
            "raw-data" => Ok(Self::RawData),
            _ => Err(ValidationError::InvalidValue {
                field: "artifact_kind",
                reason: "unsupported kind",
            }),
        }
    }
}

#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, PartialEq, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct Timestamp {
    pub unix_millis: u64,
}

impl Timestamp {
    pub fn now() -> Self {
        let unix_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX);
        Self { unix_millis }
    }
    pub const fn from_unix_millis(unix_millis: u64) -> Self {
        Self { unix_millis }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Artifact {
    pub id: ArtifactId,
    pub project_id: ProjectId,
    pub blob_digest: ContentDigest,
    pub size: u64,
    pub display_name: String,
    pub source_name: String,
    pub kind: ArtifactKind,
    pub format: BinaryFormat,
    pub architecture: Architecture,
    pub endianness: Endianness,
    pub image_base: Option<u64>,
    pub imported_at: Timestamp,
}

impl Artifact {
    pub fn new(
        id: ArtifactId,
        project_id: ProjectId,
        blob_digest: ContentDigest,
        size: u64,
        display_name: impl Into<String>,
        source_name: impl Into<String>,
        imported_at: Timestamp,
    ) -> Result<Self, ValidationError> {
        let display_name = display_name.into();
        let source_name = source_name.into();
        validate_name(&display_name, "display_name")?;
        validate_name(&source_name, "source_name")?;
        Ok(Self {
            id,
            project_id,
            blob_digest,
            size,
            display_name,
            source_name,
            kind: ArtifactKind::RawData,
            format: BinaryFormat::Unknown,
            architecture: Architecture::Unknown,
            endianness: Endianness::Unknown,
            image_base: None,
            imported_at,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct AddressRange {
    start: u64,
    end: u64,
}

impl AddressRange {
    pub fn new(start: u64, end: u64) -> Result<Self, ValidationError> {
        if start >= end {
            return Err(ValidationError::InvalidRange { start, end });
        }
        Ok(Self { start, end })
    }
    pub fn start(self) -> u64 {
        self.start
    }
    pub fn end(self) -> u64 {
        self.end
    }
    pub fn len(self) -> u64 {
        self.end - self.start
    }
    pub fn is_empty(self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobPriority {
    Background,
    #[default]
    Normal,
    Interactive,
}

impl JobPriority {
    pub const fn rank(self) -> u8 {
        match self {
            Self::Background => 0,
            Self::Normal => 1,
            Self::Interactive => 2,
        }
    }
}

impl fmt::Display for JobPriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Background => "background",
            Self::Normal => "normal",
            Self::Interactive => "interactive",
        })
    }
}

impl FromStr for JobPriority {
    type Err = ValidationError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "background" => Ok(Self::Background),
            "normal" => Ok(Self::Normal),
            "interactive" => Ok(Self::Interactive),
            _ => Err(ValidationError::InvalidValue {
                field: "job_priority",
                reason: "unsupported priority",
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobState {
    Queued,
    Running,
    Cancelling,
    Completed,
    Failed,
    Cancelled,
}

impl JobState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Cancelling => "cancelling",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Queued, Self::Running | Self::Cancelled)
                | (
                    Self::Running,
                    Self::Completed | Self::Failed | Self::Cancelling
                )
                | (Self::Cancelling, Self::Cancelled | Self::Failed)
        )
    }
}

impl fmt::Display for JobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for JobState {
    type Err = ValidationError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "cancelling" => Ok(Self::Cancelling),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(ValidationError::InvalidValue {
                field: "job_state",
                reason: "unsupported state",
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Progress(u16);

impl Progress {
    pub const COMPLETE: Self = Self(10_000);
    pub const fn from_basis_points(value: u16) -> Self {
        Self(if value > 10_000 { 10_000 } else { value })
    }
    pub const fn basis_points(self) -> u16 {
        self.0
    }
    pub const fn is_complete(self) -> bool {
        self.0 == 10_000
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnalysisJob {
    pub id: JobId,
    pub project_id: ProjectId,
    pub artifact_id: ArtifactId,
    pub analyzer: String,
    pub analyzer_version: String,
    pub config_digest: ContentDigest,
    pub priority: JobPriority,
    pub state: JobState,
    pub progress: Progress,
    pub attempt: u32,
    pub created_at: Timestamp,
    pub started_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub result_digest: Option<ContentDigest>,
}

impl AnalysisJob {
    pub fn new(
        id: JobId,
        project_id: ProjectId,
        artifact_id: ArtifactId,
        analyzer: impl Into<String>,
        analyzer_version: impl Into<String>,
        config_digest: ContentDigest,
        priority: JobPriority,
    ) -> Result<Self, ValidationError> {
        let analyzer = analyzer.into();
        let analyzer_version = analyzer_version.into();
        validate_name(&analyzer, "analyzer")?;
        validate_name(&analyzer_version, "analyzer_version")?;
        Ok(Self {
            id,
            project_id,
            artifact_id,
            analyzer,
            analyzer_version,
            config_digest,
            priority,
            state: JobState::Queued,
            progress: Progress::default(),
            attempt: 0,
            created_at: Timestamp::now(),
            started_at: None,
            finished_at: None,
            error_code: None,
            error_message: None,
            result_digest: None,
        })
    }

    pub fn transition_to(&mut self, next: JobState) -> Result<(), ValidationError> {
        if !self.state.can_transition_to(next) {
            return Err(ValidationError::InvalidJobTransition {
                from: self.state.label(),
                to: next.label(),
            });
        }
        self.state = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest() -> ContentDigest {
        ContentDigest::new(format!("sha256:{}", "a".repeat(64))).unwrap()
    }

    #[test]
    fn ids_validate_and_round_trip_through_json() {
        let id = ProjectId::new("sample.project_01").unwrap();
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<ProjectId>(&json).unwrap(), id);
        assert!(ArtifactId::new("artifact/path").is_err());
    }

    #[test]
    fn digest_requires_qualified_lowercase_sha256() {
        assert!(ContentDigest::new(format!("sha256:{}", "0f".repeat(32))).is_ok());
        assert!(ContentDigest::new("sha256:abc").is_err());
        assert!(ContentDigest::new(format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(ContentDigest::new(format!("md5:{}", "a".repeat(64))).is_err());
    }

    #[test]
    fn job_lifecycle_accepts_only_documented_transitions() {
        assert!(JobState::Queued.can_transition_to(JobState::Running));
        assert!(JobState::Queued.can_transition_to(JobState::Cancelled));
        assert!(JobState::Running.can_transition_to(JobState::Cancelling));
        assert!(JobState::Cancelling.can_transition_to(JobState::Cancelled));
        assert!(JobState::Running.can_transition_to(JobState::Completed));
        assert!(!JobState::Completed.can_transition_to(JobState::Running));

        let mut job = AnalysisJob::new(
            JobId::new("job-1").unwrap(),
            ProjectId::new("project-1").unwrap(),
            ArtifactId::new("artifact-1").unwrap(),
            "inspect-header",
            "1",
            digest(),
            JobPriority::Normal,
        )
        .unwrap();
        job.transition_to(JobState::Running).unwrap();
        job.transition_to(JobState::Completed).unwrap();
        assert!(job.transition_to(JobState::Running).is_err());
    }

    #[test]
    fn progress_is_clamped() {
        assert_eq!(Progress::from_basis_points(u16::MAX), Progress::COMPLETE);
    }
}
