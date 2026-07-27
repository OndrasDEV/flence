use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use flence_protocol::{
    AnalysisRequest, AnalysisResponse, Architecture, ArtifactRequest, ArtifactResponse,
    BinaryFormat, JobPriority, JobRequest, JobResponse, JobState, ProjectRequest,
};
use flence_service::LocalService;
use uuid::Uuid;

#[test]
fn import_analyze_reopen_preserves_validated_result() {
    let root = std::env::temp_dir().join(format!("flence-worker-e2e-{}", Uuid::new_v4()));
    let fixture = root.with_extension("exe");
    fs::write(&fixture, pe_fixture()).expect("write fixture");

    let worker = PathBuf::from(env!("CARGO_BIN_EXE_flence-worker"));
    let mut service = LocalService::new().with_worker_executable(worker.clone());
    service
        .handle_project(ProjectRequest::Create {
            path: root.clone(),
            name: "Worker integration".into(),
        })
        .expect("create project");
    let ArtifactResponse::Imported(imported) = service
        .handle_artifact(ArtifactRequest::Import {
            source: fixture.clone(),
            display_name: None,
        })
        .expect("import artifact")
    else {
        panic!("unexpected artifact response");
    };
    let AnalysisResponse::Queued { job_ids } = service
        .handle_analysis(AnalysisRequest::Start {
            artifact_id: imported.id.clone(),
            analyzers: vec!["metadata-dump".into()],
            priority: JobPriority::Interactive,
        })
        .expect("analyze artifact")
    else {
        panic!("expected queued analysis response")
    };
    let job_id = job_ids.into_iter().next().expect("one job");
    let deadline = Instant::now() + Duration::from_secs(10);
    let job = loop {
        let JobResponse::Found(Some(job)) = service
            .handle_jobs(JobRequest::Get {
                job_id: job_id.clone(),
            })
            .expect("get completed job")
        else {
            panic!("job missing");
        };
        if job.state.is_terminal() {
            break job;
        }
        assert!(Instant::now() < deadline, "analysis timed out");
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(job.state, JobState::Completed);
    assert!(job.result_digest.is_some());
    let JobResponse::Result(result) = service
        .handle_jobs(JobRequest::GetResult {
            job_id: job_id.clone(),
        })
        .expect("get metadata result")
    else {
        panic!("unexpected result response");
    };
    let dump = result.result.metadata.as_ref().expect("metadata dump");
    assert!(dump.sections.iter().any(|section| section.name == ".text"));
    assert!(
        dump.strings
            .iter()
            .any(|string| string.value == "binary text")
    );
    assert!(dump.symbols.iter().any(|symbol| {
        symbol.name == "fixture"
            && symbol.file_offset == Some(0x200)
            && symbol
                .signature
                .as_ref()
                .is_some_and(|signature| signature.pattern.starts_with("55 48 89 E5"))
    }));

    drop(service);
    let mut reopened = LocalService::new().with_worker_executable(worker);
    reopened
        .handle_project(ProjectRequest::Open {
            path: root.clone(),
            read_only: true,
        })
        .expect("reopen project");
    let ArtifactResponse::Found(Some(analyzed)) = reopened
        .handle_artifact(ArtifactRequest::Get {
            artifact_id: imported.id,
        })
        .expect("get analyzed artifact")
    else {
        panic!("artifact missing after reopen");
    };
    assert_eq!(analyzed.format, BinaryFormat::Pe);
    assert_eq!(analyzed.architecture, Architecture::X86_64);
    assert_eq!(analyzed.image_base, Some(0x1_4000_0000));
    let JobResponse::Found(Some(reopened_job)) = reopened
        .handle_jobs(JobRequest::Get {
            job_id: job_id.clone(),
        })
        .expect("get reopened job")
    else {
        panic!("job missing after reopen");
    };
    assert_eq!(reopened_job, job);
    let JobResponse::Result(reopened_result) = reopened
        .handle_jobs(JobRequest::GetResult { job_id })
        .expect("get reopened metadata result")
    else {
        panic!("result missing after reopen");
    };
    assert_eq!(reopened_result, result);

    drop(reopened);
    fs::remove_file(fixture).expect("remove fixture");
    fs::remove_dir_all(root).expect("remove project");
}

#[test]
fn queued_or_running_analysis_can_be_cancelled_idempotently() {
    let root = std::env::temp_dir().join(format!("flence-worker-cancel-{}", Uuid::new_v4()));
    let fixture = root.with_extension("bin");
    fs::write(&fixture, vec![0_u8; 16 * 1024 * 1024]).expect("write fixture");

    let worker = PathBuf::from(env!("CARGO_BIN_EXE_flence-worker"));
    let mut service = LocalService::new().with_worker_executable(worker);
    service
        .handle_project(ProjectRequest::Create {
            path: root.clone(),
            name: "Cancellation integration".into(),
        })
        .expect("create project");
    let ArtifactResponse::Imported(imported) = service
        .handle_artifact(ArtifactRequest::Import {
            source: fixture.clone(),
            display_name: None,
        })
        .expect("import artifact")
    else {
        panic!("unexpected artifact response");
    };
    let AnalysisResponse::Queued { job_ids } = service
        .handle_analysis(AnalysisRequest::Start {
            artifact_id: imported.id,
            analyzers: vec!["inspect-header".into()],
            priority: JobPriority::Interactive,
        })
        .expect("queue analysis")
    else {
        panic!("expected queued analysis response")
    };
    let job_id = job_ids.into_iter().next().expect("one job");
    service
        .handle_jobs(JobRequest::Cancel {
            job_id: job_id.clone(),
        })
        .expect("cancel analysis");
    service
        .handle_jobs(JobRequest::Cancel {
            job_id: job_id.clone(),
        })
        .expect("repeat cancellation");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let JobResponse::Found(Some(job)) = service
            .handle_jobs(JobRequest::Get {
                job_id: job_id.clone(),
            })
            .expect("get cancelled job")
        else {
            panic!("job missing");
        };
        if job.state.is_terminal() {
            assert_eq!(job.state, JobState::Cancelled);
            break;
        }
        assert!(Instant::now() < deadline, "cancellation timed out");
        thread::sleep(Duration::from_millis(10));
    }

    drop(service);
    fs::remove_file(fixture).expect("remove fixture");
    fs::remove_dir_all(root).expect("remove project");
}

fn pe_fixture() -> Vec<u8> {
    let mut bytes = vec![0_u8; 0x236];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
    bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    bytes[0x8c..0x90].copy_from_slice(&0x220_u32.to_le_bytes());
    bytes[0x90..0x94].copy_from_slice(&1_u32.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    bytes[0x96..0x98].copy_from_slice(&0x22_u16.to_le_bytes());

    let optional = 0x98;
    bytes[optional..optional + 2].copy_from_slice(&0x20b_u16.to_le_bytes());
    bytes[optional + 4..optional + 8].copy_from_slice(&0x20_u32.to_le_bytes());
    bytes[optional + 16..optional + 20].copy_from_slice(&0x1000_u32.to_le_bytes());
    bytes[optional + 20..optional + 24].copy_from_slice(&0x1000_u32.to_le_bytes());
    bytes[optional + 24..optional + 32].copy_from_slice(&0x1_4000_0000_u64.to_le_bytes());
    bytes[optional + 32..optional + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
    bytes[optional + 36..optional + 40].copy_from_slice(&0x200_u32.to_le_bytes());
    bytes[optional + 56..optional + 60].copy_from_slice(&0x2000_u32.to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    bytes[optional + 68..optional + 70].copy_from_slice(&3_u16.to_le_bytes());
    bytes[optional + 108..optional + 112].copy_from_slice(&16_u32.to_le_bytes());

    let section = 0x188;
    bytes[section..section + 8].copy_from_slice(b".text\0\0\0");
    bytes[section + 8..section + 12].copy_from_slice(&0x20_u32.to_le_bytes());
    bytes[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    bytes[section + 16..section + 20].copy_from_slice(&0x20_u32.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    bytes[section + 36..section + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
    bytes[0x200..0x210].copy_from_slice(&[
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x90, 0x90, 0x90, 0x90, 0xc9, 0xc3, 0x90,
        0x90,
    ]);
    bytes[0x210..0x21c].copy_from_slice(b"binary text\0");
    bytes[0x220..0x228].copy_from_slice(b"fixture\0");
    bytes[0x22c..0x22e].copy_from_slice(&1_i16.to_le_bytes());
    bytes[0x22e..0x230].copy_from_slice(&0x20_u16.to_le_bytes());
    bytes[0x230] = 2;
    bytes[0x232..0x236].copy_from_slice(&4_u32.to_le_bytes());
    bytes
}
