use std::env;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use flence_protocol::{
    AnalysisRequest, AnalysisResponse, ArtifactId, ArtifactRequest, ArtifactResponse, JobId,
    JobPriority, JobRequest, JobResponse, JobResult, MetadataDump, PageRequest, ProjectRequest,
    ProjectResponse, RuntimeBackendStatus, StringEncoding, SymbolInfo, SymbolKind,
};
use flence_python_agent::{MAX_CODE_BYTES, PythonAgentClient};
use flence_service::LocalService;

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(arguments: Vec<String>) -> Result<(), String> {
    let mut service = LocalService::new();
    match arguments.as_slice() {
        [command] if command == "--version" || command == "version" => {
            println!("flence {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        [area, command] if area == "runtime" && command == "backends" => {
            let AnalysisResponse::RuntimeBackends(backends) = service
                .handle_analysis(AnalysisRequest::RuntimeBackends)
                .map_err(protocol_error)?
            else {
                return Err("service returned an unexpected runtime response".into());
            };
            println!("ID\tKIND\tSTATUS\tVERSION\tGUEST\tDETAIL");
            for backend in backends {
                let status = match backend.status {
                    RuntimeBackendStatus::Available => "available",
                    RuntimeBackendStatus::Unavailable => "unavailable",
                };
                println!(
                    "{}\t{}\t{}\t{}\t{}/{}\t{}",
                    backend.id,
                    backend.kind,
                    status,
                    backend.version.as_deref().unwrap_or("-"),
                    backend.guest_os,
                    backend.guest_architecture,
                    backend.reason.as_deref().unwrap_or("-")
                );
            }
            Ok(())
        }
        [area, command] if area == "python" && command == "list" => list_python_processes(),
        [area, command, pid, flag, value]
            if area == "python" && command == "exec" && (flag == "--code" || flag == "--file") =>
        {
            execute_python(pid, flag, value)
        }
        [area, command, path] if area == "project" && command == "create" => {
            let path = PathBuf::from(path);
            let name = project_name(&path)?;
            let project = opened(service.handle_project(ProjectRequest::Create {
                path: path.clone(),
                name,
            }))?;
            println!(
                "created project {} ({}) at {}",
                project.name,
                project.id,
                path.display()
            );
            Ok(())
        }
        [area, command, path, flag, name]
            if area == "project" && command == "create" && flag == "--name" =>
        {
            let path = PathBuf::from(path);
            let project = opened(service.handle_project(ProjectRequest::Create {
                path: path.clone(),
                name: name.clone(),
            }))?;
            println!(
                "created project {} ({}) at {}",
                project.name,
                project.id,
                path.display()
            );
            Ok(())
        }
        [area, command, path] if area == "project" && command == "info" => {
            let project = open_project(&mut service, Path::new(path), true)?;
            println!(
                "name: {}\nid: {}\npath: {}",
                project.name,
                project.id,
                project.path.display()
            );
            Ok(())
        }
        [area, command, root] if area == "project" && command == "list" => {
            let ProjectResponse::Discovered(projects) = service
                .handle_project(ProjectRequest::Discover {
                    root: PathBuf::from(root),
                })
                .map_err(protocol_error)?
            else {
                return Err("service returned an unexpected response".into());
            };
            for project in projects {
                println!(
                    "{}\t{}\t{}",
                    project.id,
                    project.name,
                    project.path.display()
                );
            }
            Ok(())
        }
        [area, command, project, source] if area == "artifact" && command == "import" => {
            open_project(&mut service, Path::new(project), false)?;
            let ArtifactResponse::Imported(artifact) = service
                .handle_artifact(ArtifactRequest::Import {
                    source: PathBuf::from(source),
                    display_name: None,
                })
                .map_err(protocol_error)?
            else {
                return Err("service returned an unexpected response".into());
            };
            println!("imported {}", artifact.id);
            print_artifact(&artifact);
            Ok(())
        }
        [area, command, project] if area == "artifact" && command == "list" => {
            open_project(&mut service, Path::new(project), true)?;
            let ArtifactResponse::Listed(page) = service
                .handle_artifact(ArtifactRequest::List {
                    page: PageRequest::default(),
                })
                .map_err(protocol_error)?
            else {
                return Err("service returned an unexpected response".into());
            };
            for artifact in page.items {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    artifact.id,
                    artifact.display_name,
                    artifact.size,
                    artifact.blob_digest,
                    artifact.format,
                    artifact.architecture
                );
            }
            Ok(())
        }
        [area, command, project, artifact_id] if area == "artifact" && command == "info" => {
            open_project(&mut service, Path::new(project), true)?;
            let id = artifact_id
                .parse::<ArtifactId>()
                .map_err(|error| error.to_string())?;
            let ArtifactResponse::Found(artifact) = service
                .handle_artifact(ArtifactRequest::Get {
                    artifact_id: id.clone(),
                })
                .map_err(protocol_error)?
            else {
                return Err("service returned an unexpected response".into());
            };
            let artifact = artifact.ok_or_else(|| format!("artifact not found: {id}"))?;
            print_artifact(&artifact);
            Ok(())
        }
        [command, project, artifact_id] if command == "analyze" => {
            analyze(&mut service, project, artifact_id, "inspect-header")
        }
        [command, project, artifact_id, flag, analyzer]
            if command == "analyze" && flag == "--analyzer" =>
        {
            analyze(&mut service, project, artifact_id, analyzer)
        }
        [command, project, artifact_id] if command == "dump" => {
            dump_artifact(&mut service, project, artifact_id)
        }
        [area, command, project] if area == "jobs" && command == "list" => {
            open_project(&mut service, Path::new(project), true)?;
            let JobResponse::Listed(page) = service
                .handle_jobs(JobRequest::List {
                    include_finished: true,
                    page: PageRequest::default(),
                })
                .map_err(protocol_error)?
            else {
                return Err("service returned an unexpected response".into());
            };
            for job in page.items {
                print_job_row(&job);
            }
            Ok(())
        }
        [area, command, project, job_id] if area == "jobs" && command == "show" => {
            open_project(&mut service, Path::new(project), true)?;
            let id = job_id.parse::<JobId>().map_err(|error| error.to_string())?;
            let job = found_job(
                service.handle_jobs(JobRequest::Get { job_id: id.clone() }),
                &id,
            )?;
            print_job(&job);
            Ok(())
        }
        [area, command, project, job_id] if area == "jobs" && command == "cancel" => {
            open_project(&mut service, Path::new(project), false)?;
            let id = job_id.parse::<JobId>().map_err(|error| error.to_string())?;
            let JobResponse::CancellationRequested(job) = service
                .handle_jobs(JobRequest::Cancel { job_id: id })
                .map_err(protocol_error)?
            else {
                return Err("service returned an unexpected response".into());
            };
            println!("{}: {}", job.id, job.state);
            Ok(())
        }
        [area, command, project, job_id, options @ ..] if area == "jobs" && command == "result" => {
            show_job_result(&mut service, project, job_id, options)
        }
        [] | [_]
            if arguments
                .first()
                .is_some_and(|argument| argument == "--help" || argument == "help") =>
        {
            print_help();
            Ok(())
        }
        _ => Err("unknown command; run `flence --help`".into()),
    }
}

fn analyze(
    service: &mut LocalService,
    project: &str,
    artifact_id: &str,
    analyzer: &str,
) -> Result<(), String> {
    open_project(service, Path::new(project), false)?;
    let artifact_id = artifact_id
        .parse::<ArtifactId>()
        .map_err(|error| error.to_string())?;
    let response = service
        .handle_analysis(AnalysisRequest::Start {
            artifact_id,
            analyzers: vec![analyzer.to_owned()],
            priority: JobPriority::Interactive,
        })
        .map_err(protocol_error)?;
    let job_ids = queued_job_ids(response)?;
    for job_id in job_ids {
        let job = wait_for_job(service, &job_id)?;
        print_job(&job);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DumpKind {
    Summary,
    Sections,
    Strings,
    Functions,
    Symbols,
    Signatures,
    All,
}

impl DumpKind {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "summary" => Ok(Self::Summary),
            "sections" => Ok(Self::Sections),
            "strings" => Ok(Self::Strings),
            "functions" => Ok(Self::Functions),
            "symbols" => Ok(Self::Symbols),
            "signatures" => Ok(Self::Signatures),
            "all" => Ok(Self::All),
            _ => Err(format!(
                "unknown result kind `{value}`; expected summary, sections, strings, functions, symbols, signatures, or all"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ResultOptions {
    kind: DumpKind,
    offset: usize,
    limit: usize,
}

impl Default for ResultOptions {
    fn default() -> Self {
        Self {
            kind: DumpKind::Summary,
            offset: 0,
            limit: PageRequest::DEFAULT_LIMIT as usize,
        }
    }
}

fn parse_result_options(arguments: &[String]) -> Result<ResultOptions, String> {
    let mut options = ResultOptions::default();
    let mut index = 0;
    while index < arguments.len() {
        let value = arguments
            .get(index + 1)
            .ok_or_else(|| format!("{} requires a value", arguments[index]))?;
        match arguments[index].as_str() {
            "--kind" => options.kind = DumpKind::parse(value)?,
            "--offset" => {
                options.offset = value
                    .parse::<usize>()
                    .map_err(|_| "--offset must be a non-negative integer".to_owned())?;
            }
            "--limit" => {
                options.limit = value
                    .parse::<usize>()
                    .map_err(|_| "--limit must be an integer from 1 through 1000".to_owned())?;
                if !(1..=PageRequest::MAX_LIMIT as usize).contains(&options.limit) {
                    return Err("--limit must be an integer from 1 through 1000".into());
                }
            }
            flag => return Err(format!("unknown jobs result option: {flag}")),
        }
        index += 2;
    }
    Ok(options)
}

fn dump_artifact(
    service: &mut LocalService,
    project: &str,
    artifact_id: &str,
) -> Result<(), String> {
    open_project(service, Path::new(project), false)?;
    let artifact_id = artifact_id
        .parse::<ArtifactId>()
        .map_err(|error| error.to_string())?;
    let response = service
        .handle_analysis(AnalysisRequest::Start {
            artifact_id,
            analyzers: vec!["metadata-dump".into()],
            priority: JobPriority::Interactive,
        })
        .map_err(protocol_error)?;
    let job_ids = queued_job_ids(response)?;
    let job_id = job_ids
        .into_iter()
        .next()
        .ok_or_else(|| "metadata-dump did not create a job".to_owned())?;
    let job = wait_for_job(service, &job_id)?;
    if job.state != flence_protocol::JobState::Completed {
        print_job(&job);
        return Err(format!(
            "metadata-dump job {} ended in {}",
            job.id, job.state
        ));
    }
    let result = get_job_result(service, &job_id)?;
    print_result(
        &result,
        ResultOptions {
            kind: DumpKind::All,
            offset: 0,
            limit: usize::MAX,
        },
    )
}

fn queued_job_ids(response: AnalysisResponse) -> Result<Vec<JobId>, String> {
    match response {
        AnalysisResponse::Queued { job_ids } => Ok(job_ids),
        AnalysisResponse::RuntimeBackends(_) => {
            Err("service returned runtime backends while queuing analysis".into())
        }
    }
}

fn show_job_result(
    service: &mut LocalService,
    project: &str,
    job_id: &str,
    arguments: &[String],
) -> Result<(), String> {
    let options = parse_result_options(arguments)?;
    open_project(service, Path::new(project), true)?;
    let job_id = job_id.parse::<JobId>().map_err(|error| error.to_string())?;
    let result = get_job_result(service, &job_id)?;
    print_result(&result, options)
}

fn get_job_result(service: &mut LocalService, job_id: &JobId) -> Result<JobResult, String> {
    match service
        .handle_jobs(JobRequest::GetResult {
            job_id: job_id.clone(),
        })
        .map_err(protocol_error)?
    {
        JobResponse::Result(result) => Ok(result),
        _ => Err("service returned an unexpected job-result response".into()),
    }
}

fn print_result(result: &JobResult, options: ResultOptions) -> Result<(), String> {
    if let Some(runtime) = result.result.runtime.as_ref() {
        if !matches!(options.kind, DumpKind::All | DumpKind::Summary) {
            return Err(format!(
                "runtime job {} supports only the summary result view",
                result.job_id
            ));
        }
        print_runtime_result(result, runtime);
        return Ok(());
    }
    let metadata = result
        .result
        .metadata
        .as_ref()
        .ok_or_else(|| format!("job {} does not contain a metadata dump", result.job_id))?;
    if options.kind == DumpKind::All {
        for kind in [
            DumpKind::Summary,
            DumpKind::Sections,
            DumpKind::Strings,
            DumpKind::Functions,
            DumpKind::Symbols,
            DumpKind::Signatures,
        ] {
            println!("== {} ==", dump_kind_label(kind));
            print_result_kind(result, metadata, kind, options.offset, options.limit);
        }
    } else {
        print_result_kind(
            result,
            metadata,
            options.kind,
            options.offset,
            options.limit,
        );
    }
    Ok(())
}

fn print_runtime_result(result: &JobResult, runtime: &flence_protocol::RuntimeReport) {
    println!("job: {}", result.job_id);
    println!("artifact: {}", result.artifact_id);
    println!(
        "analyzer: {}@{}",
        result.result.analyzer, result.result.analyzer_version
    );
    println!("result: {}", result.result_digest);
    println!("backend: {} {}", runtime.backend, runtime.backend_version);
    println!("image: {}", runtime.image);
    println!("guest: {}", runtime.guest_os);
    println!(
        "network: {}",
        if runtime.policy.network_enabled {
            "enabled"
        } else {
            "denied"
        }
    );
    println!("read-only root: {}", runtime.policy.read_only_root);
    println!(
        "limits: {} MiB, {:.2} CPUs, {} PIDs, {} ms",
        runtime.policy.memory_mib,
        runtime.policy.cpu_millis as f64 / 1000.0,
        runtime.policy.pids_limit,
        runtime.policy.timeout_ms
    );
    println!("duration: {} ms", runtime.duration_ms);
    println!(
        "exit code: {}",
        runtime
            .exit_code
            .map_or_else(|| "-".into(), |code| code.to_string())
    );
    println!("timed out: {}", runtime.timed_out);
    println!("stdout truncated: {}", runtime.stdout_truncated);
    println!("stderr truncated: {}", runtime.stderr_truncated);
    println!("== stdout ==");
    println!("{}", terminal_safe_multiline(&runtime.stdout));
    println!("== stderr ==");
    println!("{}", terminal_safe_multiline(&runtime.stderr));
}

fn terminal_safe_multiline(value: &str) -> String {
    value
        .chars()
        .flat_map(|character| {
            if character == '\n' {
                "\n".chars().collect::<Vec<_>>()
            } else if character.is_control() {
                character.escape_default().collect()
            } else {
                vec![character]
            }
        })
        .collect()
}

fn terminal_safe_field(value: &str) -> String {
    terminal_safe_multiline(value).replace(['\n', '\r'], " ")
}

fn list_python_processes() -> Result<(), String> {
    let client = PythonAgentClient::new().map_err(safe_python_error)?;
    let processes = client.discover().map_err(safe_python_error)?;
    if processes.is_empty() {
        println!(
            "no cooperating Python processes found; a target must call flence_agent.install()"
        );
        return Ok(());
    }
    println!("PID\tPYTHON\tEXECUTABLE");
    for process in processes {
        println!(
            "{}\t{}\t{}",
            process.pid,
            terminal_safe_field(&process.python_version),
            terminal_safe_field(&process.executable)
        );
    }
    Ok(())
}

fn execute_python(pid: &str, flag: &str, value: &str) -> Result<(), String> {
    let pid = pid
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid != 0)
        .ok_or_else(|| "Python PID must be a positive 32-bit integer".to_owned())?;
    let code = match flag {
        "--code" => value.to_owned(),
        "--file" => read_python_code(Path::new(value))?,
        _ => return Err("Python execution requires --code or --file".into()),
    };
    let execution = PythonAgentClient::new()
        .map_err(safe_python_error)?
        .execute(pid, &code)
        .map_err(safe_python_error)?;
    if !execution.stdout.is_empty() {
        print!("{}", terminal_safe_multiline(&execution.stdout));
    }
    if !execution.stderr.is_empty() {
        eprint!("{}", terminal_safe_multiline(&execution.stderr));
    }
    if execution.stdout_truncated || execution.stderr_truncated {
        eprintln!(
            "Flence agent output was truncated (stdout: {}, stderr: {})",
            execution.stdout_truncated, execution.stderr_truncated
        );
    }
    Ok(())
}

fn read_python_code(path: &Path) -> Result<String, String> {
    let mut file = File::open(path)
        .map_err(|error| format!("could not open Python code {}: {error}", path.display()))?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take((MAX_CODE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("could not read Python code {}: {error}", path.display()))?;
    if bytes.len() > MAX_CODE_BYTES {
        return Err(format!(
            "Python code file is larger than the {MAX_CODE_BYTES} byte limit"
        ));
    }
    String::from_utf8(bytes).map_err(|_| "Python code file must be valid UTF-8".into())
}

fn safe_python_error(error: flence_python_agent::PythonAgentError) -> String {
    terminal_safe_multiline(&error.to_string())
}

fn print_result_kind(
    result: &JobResult,
    metadata: &MetadataDump,
    kind: DumpKind,
    offset: usize,
    limit: usize,
) {
    match kind {
        DumpKind::Summary => print_result_summary(result, metadata),
        DumpKind::Sections => {
            println!("NAME\tFILE_OFFSET\tFILE_SIZE\tVIRTUAL_ADDRESS\tVIRTUAL_SIZE\tKIND");
            for section in page(&metadata.sections, offset, limit) {
                println!(
                    "{}\t{}\t{}\t0x{:x}\t{}\t{}",
                    section.name,
                    hex_option(section.file_offset),
                    section.file_size,
                    section.virtual_address,
                    section.virtual_size,
                    section.kind
                );
            }
            print_page(offset, limit, metadata.sections.len());
        }
        DumpKind::Strings => {
            println!("FILE_OFFSET\tVIRTUAL_ADDRESS\tSECTION\tENCODING\tBYTE_LENGTH\tVALUE");
            for string in page(&metadata.strings, offset, limit) {
                println!(
                    "0x{:x}\t{}\t{}\t{}\t{}\t{}",
                    string.file_offset,
                    hex_option(string.virtual_address),
                    string.section.as_deref().unwrap_or("-"),
                    encoding_label(string.encoding),
                    string.byte_length,
                    quoted(&string.value)
                );
            }
            print_page(offset, limit, metadata.strings.len());
        }
        DumpKind::Functions => {
            let functions: Vec<_> = metadata
                .symbols
                .iter()
                .filter(|symbol| {
                    matches!(
                        symbol.kind,
                        SymbolKind::Function | SymbolKind::ImportedFunction
                    )
                })
                .collect();
            print_symbol_rows(&functions, offset, limit);
        }
        DumpKind::Symbols => {
            let symbols: Vec<_> = metadata.symbols.iter().collect();
            print_symbol_rows(&symbols, offset, limit);
        }
        DumpKind::Signatures => {
            let symbols: Vec<_> = metadata
                .symbols
                .iter()
                .filter(|symbol| symbol.signature.is_some())
                .collect();
            println!("NAME\tFILE_OFFSET\tVIRTUAL_ADDRESS\tBYTE_LENGTH\tPATTERN");
            for symbol in page(&symbols, offset, limit) {
                let signature = symbol.signature.as_ref().expect("filtered signature");
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    symbol.name,
                    hex_option(symbol.file_offset),
                    hex_option(symbol.virtual_address),
                    signature.byte_length,
                    signature.pattern
                );
            }
            print_page(offset, limit, symbols.len());
        }
        DumpKind::All => unreachable!("all is expanded before rendering"),
    }
}

fn print_result_summary(result: &JobResult, metadata: &MetadataDump) {
    let functions = metadata
        .symbols
        .iter()
        .filter(|symbol| {
            matches!(
                symbol.kind,
                SymbolKind::Function | SymbolKind::ImportedFunction
            )
        })
        .count();
    let signatures = metadata
        .symbols
        .iter()
        .filter(|symbol| symbol.signature.is_some())
        .count();
    println!("job: {}", result.job_id);
    println!("artifact: {}", result.artifact_id);
    println!(
        "analyzer: {}@{}",
        result.result.analyzer, result.result.analyzer_version
    );
    println!("result: {}", result.result_digest);
    println!("scanned bytes: {}", metadata.scanned_bytes);
    println!("entry point: {}", hex_option(metadata.entry_point));
    println!("sections: {}", metadata.sections.len());
    println!("strings: {}", metadata.strings.len());
    println!("functions: {functions}");
    println!("symbols: {}", metadata.symbols.len());
    println!("signatures: {signatures}");
    let mut truncated = Vec::new();
    if metadata.truncation.sections {
        truncated.push("sections");
    }
    if metadata.truncation.strings {
        truncated.push("strings");
    }
    if metadata.truncation.symbols {
        truncated.push("symbols");
    }
    println!(
        "truncated: {}",
        if truncated.is_empty() {
            "none".into()
        } else {
            truncated.join(", ")
        }
    );
}

fn print_symbol_rows(symbols: &[&SymbolInfo], offset: usize, limit: usize) {
    println!("NAME\tKIND\tEXPORTED\tFILE_OFFSET\tVIRTUAL_ADDRESS\tSIZE\tSECTION");
    for symbol in page(symbols, offset, limit) {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            symbol.name,
            symbol_kind_label(symbol.kind),
            if symbol.exported { "yes" } else { "no" },
            hex_option(symbol.file_offset),
            hex_option(symbol.virtual_address),
            symbol
                .size
                .map_or_else(|| "-".into(), |size| size.to_string()),
            symbol.section.as_deref().unwrap_or("-")
        );
    }
    print_page(offset, limit, symbols.len());
}

fn page<T>(items: &[T], offset: usize, limit: usize) -> &[T] {
    let start = offset.min(items.len());
    let end = start.saturating_add(limit).min(items.len());
    &items[start..end]
}

fn print_page(offset: usize, limit: usize, total: usize) {
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    eprintln!("showing {start}..{end} of {total}");
}

fn dump_kind_label(kind: DumpKind) -> &'static str {
    match kind {
        DumpKind::Summary => "Summary",
        DumpKind::Sections => "Sections",
        DumpKind::Strings => "Strings",
        DumpKind::Functions => "Functions",
        DumpKind::Symbols => "Symbols",
        DumpKind::Signatures => "Signatures",
        DumpKind::All => "All",
    }
}

fn symbol_kind_label(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Function => "function",
        SymbolKind::ImportedFunction => "imported-function",
        SymbolKind::Data => "data",
        SymbolKind::Unknown => "unknown",
    }
}

fn encoding_label(encoding: StringEncoding) -> &'static str {
    match encoding {
        StringEncoding::Ascii => "ascii",
        StringEncoding::Utf8 => "utf8",
        StringEncoding::Utf16Le => "utf16-le",
        StringEncoding::Utf16Be => "utf16-be",
    }
}

fn hex_option(value: Option<u64>) -> String {
    value.map_or_else(|| "-".into(), |value| format!("0x{value:x}"))
}

fn quoted(value: &str) -> String {
    let mut result = String::with_capacity(value.len() + 2);
    result.push('"');
    for character in value.chars() {
        for escaped in character.escape_default() {
            result.push(escaped);
        }
    }
    result.push('"');
    result
}

fn wait_for_job(
    service: &mut LocalService,
    job_id: &JobId,
) -> Result<flence_protocol::AnalysisJob, String> {
    let deadline = Instant::now() + Duration::from_secs(75);
    loop {
        let job = found_job(
            service.handle_jobs(JobRequest::Get {
                job_id: job_id.clone(),
            }),
            job_id,
        )?;
        if job.state.is_terminal() {
            return Ok(job);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for job {job_id}"));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn open_project(
    service: &mut LocalService,
    path: &Path,
    read_only: bool,
) -> Result<flence_protocol::ProjectSummary, String> {
    opened(service.handle_project(ProjectRequest::Open {
        path: path.to_path_buf(),
        read_only,
    }))
}

fn opened(
    response: Result<ProjectResponse, flence_protocol::ProtocolError>,
) -> Result<flence_protocol::ProjectSummary, String> {
    match response.map_err(protocol_error)? {
        ProjectResponse::Opened(project) => Ok(project),
        _ => Err("service returned an unexpected project response".into()),
    }
}

fn found_job(
    response: Result<JobResponse, flence_protocol::ProtocolError>,
    id: &JobId,
) -> Result<flence_protocol::AnalysisJob, String> {
    match response.map_err(protocol_error)? {
        JobResponse::Found(Some(job)) => Ok(job),
        JobResponse::Found(None) => Err(format!("job not found: {id}")),
        _ => Err("service returned an unexpected job response".into()),
    }
}

fn protocol_error(error: flence_protocol::ProtocolError) -> String {
    error.message
}

fn project_name(path: &Path) -> Result<String, String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| "project path must end with a valid directory name".into())
}

fn print_artifact(artifact: &flence_protocol::Artifact) {
    println!("id: {}", artifact.id);
    println!("name: {}", artifact.display_name);
    println!("source name: {}", artifact.source_name);
    println!("digest: {}", artifact.blob_digest);
    println!("size: {}", artifact.size);
    println!("kind: {}", artifact.kind);
    println!("format: {}", artifact.format);
    println!("architecture: {}", artifact.architecture);
    println!("endianness: {}", artifact.endianness);
    if let Some(image_base) = artifact.image_base {
        println!("image base: 0x{image_base:x}");
    }
    println!(
        "imported at: {} ms since epoch",
        artifact.imported_at.unix_millis
    );
}

fn print_job_row(job: &flence_protocol::AnalysisJob) {
    println!(
        "{}\t{}\t{}\t{}\t{:.2}%",
        job.id,
        job.artifact_id,
        job.analyzer,
        job.state,
        f64::from(job.progress.basis_points()) / 100.0
    );
}

fn print_job(job: &flence_protocol::AnalysisJob) {
    println!("id: {}", job.id);
    println!("artifact: {}", job.artifact_id);
    println!("analyzer: {}@{}", job.analyzer, job.analyzer_version);
    println!("configuration: {}", job.config_digest);
    println!("priority: {}", job.priority);
    println!("state: {}", job.state);
    println!(
        "progress: {:.2}%",
        f64::from(job.progress.basis_points()) / 100.0
    );
    println!("attempt: {}", job.attempt);
    if let Some(code) = &job.error_code {
        println!("error code: {code}");
    }
    if let Some(message) = &job.error_message {
        println!("error: {message}");
    }
    if let Some(digest) = &job.result_digest {
        println!("result: {digest}");
    }
}

fn print_help() {
    println!("Flence reverse-engineering suite\n");
    println!("USAGE:");
    println!("  flence project create <PATH> [--name <NAME>]");
    println!("  flence project info <PATH>");
    println!("  flence project list <ROOT>");
    println!("  flence artifact import <PROJECT> <FILE>");
    println!("  flence artifact list <PROJECT>");
    println!("  flence artifact info <PROJECT> <ARTIFACT_ID>");
    println!(
        "  flence analyze <PROJECT> <ARTIFACT_ID> [--analyzer inspect-header|metadata-dump|runtime-trace|runtime-windows]"
    );
    println!("  flence runtime backends");
    println!("  flence python list");
    println!("  flence python exec <PID> --code <CODE>");
    println!("  flence python exec <PID> --file <PYTHON_FILE>");
    println!("  flence dump <PROJECT> <ARTIFACT_ID>");
    println!("  flence jobs list <PROJECT>");
    println!("  flence jobs show <PROJECT> <JOB_ID>");
    println!("  flence jobs cancel <PROJECT> <JOB_ID>");
    println!(
        "  flence jobs result <PROJECT> <JOB_ID> [--kind <KIND>] [--offset <N>] [--limit <1..1000>]"
    );
    println!("  flence version");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn derives_name_from_project_path() {
        assert_eq!(project_name(Path::new("samples/demo")).unwrap(), "demo");
    }
    #[test]
    fn rejects_empty_arguments() {
        assert!(run(Vec::new()).is_err());
    }

    #[test]
    fn parses_result_options_in_any_pair_order() {
        let arguments = [
            "--limit".to_owned(),
            "25".to_owned(),
            "--kind".to_owned(),
            "strings".to_owned(),
            "--offset".to_owned(),
            "50".to_owned(),
        ];
        assert_eq!(
            parse_result_options(&arguments).unwrap(),
            ResultOptions {
                kind: DumpKind::Strings,
                offset: 50,
                limit: 25,
            }
        );
    }

    #[test]
    fn rejects_invalid_result_limit() {
        assert!(parse_result_options(&["--limit".into(), "0".into()]).is_err());
        assert!(parse_result_options(&["--limit".into(), "1001".into()]).is_err());
    }

    #[test]
    fn quotes_dump_strings_on_one_line() {
        assert_eq!(quoted("one\ntwo\t\""), "\"one\\ntwo\\t\\\"\"");
    }

    #[test]
    fn runtime_output_cannot_emit_terminal_control_sequences() {
        assert_eq!(
            terminal_safe_multiline("line\n\u{1b}]52;clipboard\u{7}\tend"),
            "line\n\\u{1b}]52;clipboard\\u{7}\\tend"
        );
    }

    #[test]
    fn python_code_files_are_bounded_and_utf8() {
        let directory =
            env::temp_dir().join(format!("flence-cli-python-code-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let valid = directory.join("valid.py");
        std::fs::write(&valid, b"print('ready')\n").unwrap();
        assert_eq!(read_python_code(&valid).unwrap(), "print('ready')\n");
        let invalid = directory.join("invalid.py");
        std::fs::write(&invalid, [0xff]).unwrap();
        assert!(read_python_code(&invalid).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
