use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::process::ExitCode;

use flence_model::{Architecture, BinaryFormat, ContentDigest, Endianness, Progress};
use flence_protocol::{
    AnalysisTask, AnalyzerDescriptor, ByteSignature, CURRENT_PROTOCOL_VERSION, DumpTruncation,
    ErrorCode, EventEnvelope, MAX_DUMP_SECTIONS, MAX_DUMP_STRING_BYTES, MAX_DUMP_STRINGS,
    MAX_DUMP_SYMBOL_NAME_BYTES, MAX_DUMP_SYMBOLS, MAX_DUMP_TEXT_BYTES, MAX_RESULT_BYTES,
    MAX_SIGNATURE_BYTES, MetadataDump, ProtocolError, SectionInfo, StringEncoding, StringInfo,
    SymbolInfo, SymbolKind, WorkerAnalysisResult, WorkerCommand, WorkerCommandEnvelope,
    WorkerEvent, WorkerFrame, WorkerInfo, WorkerReply, WorkerReplyEnvelope, read_json_frame,
    write_json_frame,
};
use object::{Object as _, ObjectSection as _};
use sha2::{Digest as _, Sha256};

const MAX_HEADER_BYTES: u64 = 1024 * 1024;
const MAX_METADATA_INPUT_BYTES: u64 = 256 * 1024 * 1024;
const MIN_STRING_CHARS: usize = 4;
const MAX_MAPPED_SECTIONS: usize = 4_096;

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("probe") => {
            let version = CURRENT_PROTOCOL_VERSION;
            println!(
                "flence-worker protocol={}.{} analyzers=inspect-header@1,metadata-dump@1",
                version.major, version.minor
            );
            ExitCode::SUCCESS
        }
        Some("serve") => match serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("worker error: {error}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!(
                "flence-worker is managed by the Flence service; use `probe` for diagnostics"
            );
            ExitCode::FAILURE
        }
    }
}

fn serve() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let mut negotiated = false;
    let mut sequence = 0_u64;
    while let Some(envelope) = read_json_frame::<WorkerCommandEnvelope>(&mut input)? {
        match envelope.message {
            WorkerCommand::Negotiate { protocol, .. } => {
                let response = if let Some(protocol) = CURRENT_PROTOCOL_VERSION.negotiate(protocol)
                {
                    negotiated = true;
                    Ok(WorkerReply::Ready(WorkerInfo {
                        worker_version: env!("CARGO_PKG_VERSION").into(),
                        protocol,
                        analyzers: vec![
                            AnalyzerDescriptor {
                                name: "inspect-header".into(),
                                version: "1".into(),
                                output_kinds: vec!["header-inspection".into()],
                            },
                            AnalyzerDescriptor {
                                name: "metadata-dump".into(),
                                version: "1".into(),
                                output_kinds: vec!["binary-metadata".into()],
                            },
                        ],
                    }))
                } else {
                    Err(ProtocolError::new(
                        ErrorCode::IncompatibleProtocol,
                        "worker and service protocol versions are incompatible",
                    ))
                };
                write_json_frame(
                    &mut output,
                    &WorkerFrame::Reply(WorkerReplyEnvelope::new(envelope.request_id, response)),
                )?;
            }
            WorkerCommand::Execute(task) => {
                if !negotiated {
                    write_json_frame(
                        &mut output,
                        &WorkerFrame::Reply(WorkerReplyEnvelope::new(
                            envelope.request_id,
                            Err(ProtocolError::new(
                                ErrorCode::IncompatibleProtocol,
                                "worker execution requested before negotiation",
                            )),
                        )),
                    )?;
                    continue;
                }
                write_json_frame(
                    &mut output,
                    &WorkerFrame::Reply(WorkerReplyEnvelope::new(
                        envelope.request_id,
                        Ok(WorkerReply::Accepted {
                            job_id: task.job_id.clone(),
                        }),
                    )),
                )?;
                sequence += 1;
                write_event(
                    &mut output,
                    sequence,
                    WorkerEvent::TaskStarted {
                        job_id: task.job_id.clone(),
                    },
                )?;
                sequence += 1;
                write_event(
                    &mut output,
                    sequence,
                    WorkerEvent::TaskProgress {
                        job_id: task.job_id.clone(),
                        progress: Progress::from_basis_points(1_000),
                    },
                )?;
                let job_id = task.job_id.clone();
                match run_analysis(task) {
                    Ok(result) => {
                        sequence += 1;
                        write_event(
                            &mut output,
                            sequence,
                            WorkerEvent::TaskProgress {
                                job_id: job_id.clone(),
                                progress: Progress::from_basis_points(9_000),
                            },
                        )?;
                        sequence += 1;
                        write_event(
                            &mut output,
                            sequence,
                            WorkerEvent::TaskFinished { job_id, result },
                        )?;
                    }
                    Err(error) => {
                        sequence += 1;
                        write_event(
                            &mut output,
                            sequence,
                            WorkerEvent::TaskFailed { job_id, error },
                        )?;
                    }
                }
            }
            WorkerCommand::Ping { nonce } => {
                write_json_frame(
                    &mut output,
                    &WorkerFrame::Reply(WorkerReplyEnvelope::new(
                        envelope.request_id,
                        Ok(WorkerReply::Pong { nonce }),
                    )),
                )?;
            }
            WorkerCommand::Cancel { job_id } => {
                write_json_frame(
                    &mut output,
                    &WorkerFrame::Reply(WorkerReplyEnvelope::new(
                        envelope.request_id,
                        Ok(WorkerReply::CancellationRequested { job_id }),
                    )),
                )?;
            }
            WorkerCommand::Shutdown => {
                write_json_frame(
                    &mut output,
                    &WorkerFrame::Reply(WorkerReplyEnvelope::new(
                        envelope.request_id,
                        Ok(WorkerReply::ShuttingDown),
                    )),
                )?;
                break;
            }
        }
    }
    Ok(())
}

fn write_event(output: &mut impl Write, sequence: u64, event: WorkerEvent) -> io::Result<()> {
    write_json_frame(
        output,
        &WorkerFrame::Event(EventEnvelope { sequence, event }),
    )
}

fn run_analysis(task: AnalysisTask) -> Result<WorkerAnalysisResult, ProtocolError> {
    match (task.analyzer.name.as_str(), task.analyzer.version.as_str()) {
        ("inspect-header", "1") => inspect_header(task),
        ("metadata-dump", "1") => metadata_dump(task),
        _ => Err(ProtocolError::new(
            ErrorCode::UnknownAnalyzer,
            format!(
                "unknown analyzer: {}@{}",
                task.analyzer.name, task.analyzer.version
            ),
        )),
    }
}

fn inspect_header(task: AnalysisTask) -> Result<WorkerAnalysisResult, ProtocolError> {
    if task.analyzer.name != "inspect-header" || task.analyzer.version != "1" {
        return Err(ProtocolError::new(
            ErrorCode::UnknownAnalyzer,
            format!(
                "unknown analyzer: {}@{}",
                task.analyzer.name, task.analyzer.version
            ),
        ));
    }
    if !task.analyzer.options.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "inspect-header does not accept options in protocol v1",
        ));
    }
    let file = File::open(&task.staged_input).map_err(|error| {
        ProtocolError::new(
            ErrorCode::MissingBlob,
            format!("could not open staged input: {error}"),
        )
    })?;
    let metadata = file.metadata().map_err(analyzer_io_error)?;
    if !metadata.is_file() || metadata.len() != task.input.size {
        return Err(ProtocolError::new(
            ErrorCode::AnalyzerFailed,
            "staged input size or file type does not match the task",
        ));
    }
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut header = Vec::with_capacity((task.input.size.min(MAX_HEADER_BYTES)) as usize);
    let mut total = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer).map_err(analyzer_io_error)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        if total < MAX_HEADER_BYTES {
            let remaining = (MAX_HEADER_BYTES - total) as usize;
            header.extend_from_slice(&buffer[..count.min(remaining)]);
        }
        total += count as u64;
    }
    let actual_digest = ContentDigest::from_sha256_bytes(hasher.finalize().into());
    if actual_digest != task.input.digest {
        return Err(ProtocolError::new(
            ErrorCode::AnalyzerFailed,
            "staged input digest does not match the task",
        ));
    }
    let inspection = parse_header(&header);
    Ok(WorkerAnalysisResult {
        input_digest: task.input.digest,
        analyzer: task.analyzer.name,
        analyzer_version: task.analyzer.version,
        config_digest: task.config_digest,
        format: inspection.format,
        architecture: inspection.architecture,
        endianness: inspection.endianness,
        image_base: inspection.image_base,
        diagnostics: inspection.diagnostics,
        metadata: None,
        runtime: None,
    })
}

fn metadata_dump(task: AnalysisTask) -> Result<WorkerAnalysisResult, ProtocolError> {
    if !task.analyzer.options.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "metadata-dump does not accept options in protocol v1",
        ));
    }
    if task.input.size > MAX_METADATA_INPUT_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::AnalyzerFailed,
            format!(
                "metadata-dump input exceeds the {} byte limit",
                MAX_METADATA_INPUT_BYTES
            ),
        ));
    }
    let mut file = File::open(&task.staged_input).map_err(|error| {
        ProtocolError::new(
            ErrorCode::MissingBlob,
            format!("could not open staged input: {error}"),
        )
    })?;
    let metadata = file.metadata().map_err(analyzer_io_error)?;
    if !metadata.is_file() || metadata.len() != task.input.size {
        return Err(ProtocolError::new(
            ErrorCode::AnalyzerFailed,
            "staged input size or file type does not match the task",
        ));
    }
    let capacity = usize::try_from(task.input.size).map_err(|_| {
        ProtocolError::new(
            ErrorCode::AnalyzerFailed,
            "metadata input size is unsupported",
        )
    })?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(capacity).map_err(|_| {
        ProtocolError::new(
            ErrorCode::AnalyzerFailed,
            "could not reserve bounded memory for metadata analysis",
        )
    })?;
    file.read_to_end(&mut bytes).map_err(analyzer_io_error)?;
    let actual_digest = ContentDigest::from_sha256_bytes(Sha256::digest(&bytes).into());
    if actual_digest != task.input.digest {
        return Err(ProtocolError::new(
            ErrorCode::AnalyzerFailed,
            "staged input digest does not match the task",
        ));
    }

    let header_len = bytes.len().min(MAX_HEADER_BYTES as usize);
    let inspection = parse_header(&bytes[..header_len]);
    let (dump, mut metadata_diagnostics) = extract_metadata(&bytes);
    let mut diagnostics = inspection.diagnostics;
    diagnostics.append(&mut metadata_diagnostics);
    let result = WorkerAnalysisResult {
        input_digest: task.input.digest,
        analyzer: task.analyzer.name,
        analyzer_version: task.analyzer.version,
        config_digest: task.config_digest,
        format: inspection.format,
        architecture: inspection.architecture,
        endianness: inspection.endianness,
        image_base: inspection.image_base,
        diagnostics,
        metadata: Some(dump),
        runtime: None,
    };
    let encoded_len = serde_json::to_vec(&result)
        .map_err(|error| {
            ProtocolError::new(
                ErrorCode::AnalyzerFailed,
                format!("could not encode metadata result: {error}"),
            )
        })?
        .len();
    if encoded_len > MAX_RESULT_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::AnalyzerFailed,
            "bounded metadata result exceeds the protocol result limit",
        ));
    }
    Ok(result)
}

#[derive(Clone, Debug)]
struct SectionMapping {
    index: object::SectionIndex,
    name: String,
    file_offset: u64,
    file_size: u64,
    virtual_address: u64,
    virtual_size: u64,
    kind: object::SectionKind,
}

fn extract_metadata(bytes: &[u8]) -> (MetadataDump, Vec<String>) {
    let mut dump = MetadataDump {
        scanned_bytes: bytes.len() as u64,
        entry_point: None,
        sections: Vec::new(),
        strings: Vec::new(),
        symbols: Vec::new(),
        truncation: DumpTruncation::default(),
    };
    let mut diagnostics = Vec::new();
    let mut mappings = Vec::new();

    match object::File::parse(bytes) {
        Ok(file) => {
            let entry = file.entry();
            dump.entry_point = (entry != 0).then_some(entry);
            for section in file.sections() {
                let name = section
                    .name()
                    .ok()
                    .filter(|name| !name.contains('\0'))
                    .unwrap_or("<unnamed>");
                let name = bounded_text(name);
                let name = if name.is_empty() {
                    "<unnamed>".to_owned()
                } else {
                    name
                };
                let (file_offset, file_size) = section.file_range().unwrap_or((0, 0));
                let file_range_valid = file_size == 0
                    || checked_file_range(file_offset, file_size, bytes.len() as u64);
                if mappings.len() < MAX_MAPPED_SECTIONS && file_range_valid {
                    mappings.push(SectionMapping {
                        index: section.index(),
                        name: name.clone(),
                        file_offset,
                        file_size,
                        virtual_address: section.address(),
                        virtual_size: section.size(),
                        kind: section.kind(),
                    });
                }
                if dump.sections.len() == MAX_DUMP_SECTIONS {
                    dump.truncation.sections = true;
                    continue;
                }
                dump.sections.push(SectionInfo {
                    name,
                    file_offset: (file_size != 0 && file_range_valid).then_some(file_offset),
                    file_size: if file_range_valid { file_size } else { 0 },
                    virtual_address: section.address(),
                    virtual_size: section.size(),
                    kind: format!("{:?}", section.kind()).to_ascii_lowercase(),
                });
            }
            if mappings.len() == MAX_MAPPED_SECTIONS {
                diagnostics.push(format!(
                    "section address mapping was limited to {MAX_MAPPED_SECTIONS} entries"
                ));
            }
            collect_symbols(&file, bytes, &mappings, &mut dump);
        }
        Err(error) => diagnostics.push(format!(
            "structured metadata is unavailable; extracted raw strings only: {error}"
        )),
    }

    collect_strings(bytes, &mappings, &mut dump);
    dump.strings.sort_by(|left, right| {
        left.file_offset
            .cmp(&right.file_offset)
            .then_with(|| encoding_rank(left.encoding).cmp(&encoding_rank(right.encoding)))
    });
    (dump, diagnostics)
}

fn collect_symbols<'data>(
    file: &object::File<'data>,
    bytes: &'data [u8],
    mappings: &[SectionMapping],
    dump: &mut MetadataDump,
) {
    let mut names_bytes = 0_usize;
    let mut seen = BTreeSet::new();
    for symbol in file.symbols() {
        append_symbol(symbol, bytes, mappings, dump, &mut names_bytes, &mut seen);
    }
    for symbol in file.dynamic_symbols() {
        append_symbol(symbol, bytes, mappings, dump, &mut names_bytes, &mut seen);
    }
    if let Ok(imports) = file.imports() {
        for import in imports {
            let name = String::from_utf8_lossy(import.name());
            let name = bounded_text(&name);
            if name.is_empty() || name.contains('\0') {
                continue;
            }
            let key = (name.clone(), 0, true);
            if !seen.insert(key) || !reserve_symbol(dump, &name, &mut names_bytes) {
                continue;
            }
            dump.symbols.push(SymbolInfo {
                name,
                kind: SymbolKind::ImportedFunction,
                exported: false,
                file_offset: None,
                virtual_address: None,
                size: None,
                section: None,
                signature: None,
            });
        }
    }
    if let Ok(exports) = file.exports() {
        for export in exports {
            let name = String::from_utf8_lossy(export.name());
            let name = bounded_text(&name);
            if name.is_empty() {
                continue;
            }
            let address = export.address();
            let key = (name.clone(), address, false);
            if seen.contains(&key) {
                if let Some(existing) = dump
                    .symbols
                    .iter_mut()
                    .find(|symbol| symbol.name == name && symbol.virtual_address == Some(address))
                {
                    existing.exported = true;
                }
                continue;
            }
            let mapping = mapping_for_address(mappings, address, None);
            let kind = match mapping.map(|item| item.kind) {
                Some(object::SectionKind::Text) => SymbolKind::Function,
                Some(object::SectionKind::Data | object::SectionKind::Tls) => SymbolKind::Data,
                _ => SymbolKind::Unknown,
            };
            let file_offset = mapping.and_then(|item| address_to_file_offset(item, address));
            let signature = (kind == SymbolKind::Function)
                .then(|| {
                    file_offset.and_then(|offset| make_signature(bytes, mapping, offset, None))
                })
                .flatten();
            if !reserve_symbol(dump, &name, &mut names_bytes) {
                continue;
            }
            seen.insert(key);
            dump.symbols.push(SymbolInfo {
                name,
                kind,
                exported: true,
                file_offset,
                virtual_address: Some(address),
                size: None,
                section: mapping.map(|item| item.name.clone()),
                signature,
            });
        }
    }
}

fn append_symbol<'data, S: object::ObjectSymbol<'data>>(
    symbol: S,
    bytes: &[u8],
    mappings: &[SectionMapping],
    dump: &mut MetadataDump,
    names_bytes: &mut usize,
    seen: &mut BTreeSet<(String, u64, bool)>,
) {
    let Ok(name) = symbol.name() else {
        return;
    };
    if name.is_empty() || name.contains('\0') {
        return;
    }
    let name = bounded_text(name);
    if name.is_empty() {
        return;
    }
    let undefined = symbol.is_undefined();
    let address = symbol.address();
    let key = (name.clone(), address, undefined);
    if !seen.insert(key) {
        return;
    }
    let mapping = mapping_for_address(mappings, address, symbol.section_index());
    let kind = if undefined {
        match symbol.kind() {
            object::SymbolKind::Text | object::SymbolKind::Unknown => SymbolKind::ImportedFunction,
            object::SymbolKind::Data | object::SymbolKind::Tls => SymbolKind::Data,
            _ => SymbolKind::Unknown,
        }
    } else {
        match symbol.kind() {
            object::SymbolKind::Text => SymbolKind::Function,
            object::SymbolKind::Data | object::SymbolKind::Tls => SymbolKind::Data,
            object::SymbolKind::Unknown
                if mapping.is_some_and(|item| item.kind == object::SectionKind::Text) =>
            {
                SymbolKind::Function
            }
            _ => SymbolKind::Unknown,
        }
    };
    let virtual_address = (!undefined).then_some(address);
    let file_offset = virtual_address
        .and_then(|value| mapping.and_then(|item| address_to_file_offset(item, value)));
    let size = (symbol.size() != 0).then_some(symbol.size());
    let signature = (kind == SymbolKind::Function)
        .then(|| file_offset.and_then(|offset| make_signature(bytes, mapping, offset, size)))
        .flatten();
    if !reserve_symbol(dump, &name, names_bytes) {
        return;
    }
    dump.symbols.push(SymbolInfo {
        name,
        kind,
        exported: symbol.scope() == object::SymbolScope::Dynamic && !undefined,
        file_offset,
        virtual_address,
        size,
        section: mapping.map(|item| item.name.clone()),
        signature,
    });
}

fn reserve_symbol(dump: &mut MetadataDump, name: &str, names_bytes: &mut usize) -> bool {
    if dump.symbols.len() == MAX_DUMP_SYMBOLS
        || names_bytes.saturating_add(name.len()) > MAX_DUMP_SYMBOL_NAME_BYTES
    {
        dump.truncation.symbols = true;
        return false;
    }
    *names_bytes += name.len();
    true
}

fn mapping_for_address(
    mappings: &[SectionMapping],
    address: u64,
    preferred: Option<object::SectionIndex>,
) -> Option<&SectionMapping> {
    preferred
        .and_then(|index| mappings.iter().find(|item| item.index == index))
        .or_else(|| {
            mappings.iter().find(|item| {
                address >= item.virtual_address
                    && address
                        .checked_sub(item.virtual_address)
                        .is_some_and(|delta| delta < item.virtual_size.max(item.file_size))
            })
        })
}

fn mapping_for_file_offset(mappings: &[SectionMapping], offset: u64) -> Option<&SectionMapping> {
    mappings.iter().find(|item| {
        offset >= item.file_offset
            && offset
                .checked_sub(item.file_offset)
                .is_some_and(|delta| delta < item.file_size)
    })
}

fn address_to_file_offset(mapping: &SectionMapping, address: u64) -> Option<u64> {
    let delta = address.checked_sub(mapping.virtual_address)?;
    if delta >= mapping.file_size {
        return None;
    }
    mapping.file_offset.checked_add(delta)
}

fn make_signature(
    bytes: &[u8],
    mapping: Option<&SectionMapping>,
    file_offset: u64,
    symbol_size: Option<u64>,
) -> Option<ByteSignature> {
    let start = usize::try_from(file_offset).ok()?;
    if start >= bytes.len() {
        return None;
    }
    let section_remaining = mapping
        .and_then(|item| {
            item.file_offset
                .checked_add(item.file_size)?
                .checked_sub(file_offset)
        })
        .unwrap_or((bytes.len() - start) as u64);
    let length = (bytes.len() - start)
        .min(MAX_SIGNATURE_BYTES)
        .min(usize::try_from(section_remaining).unwrap_or(usize::MAX))
        .min(
            symbol_size
                .and_then(|size| usize::try_from(size).ok())
                .unwrap_or(usize::MAX),
        );
    if length == 0 {
        return None;
    }
    let pattern = bytes[start..start + length]
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    Some(ByteSignature {
        byte_length: length as u8,
        pattern,
    })
}

fn collect_strings(bytes: &[u8], mappings: &[SectionMapping], dump: &mut MetadataDump) {
    let mut total_text_bytes = 0_usize;
    collect_utf8_strings(bytes, mappings, dump, &mut total_text_bytes);
    for little_endian in [true, false] {
        for alignment in 0..=1 {
            collect_utf16_strings(
                bytes,
                mappings,
                dump,
                &mut total_text_bytes,
                little_endian,
                alignment,
            );
        }
    }
}

fn collect_utf8_strings(
    bytes: &[u8],
    mappings: &[SectionMapping],
    dump: &mut MetadataDump,
    total_text_bytes: &mut usize,
) {
    let mut cursor = 0_usize;
    while cursor < bytes.len() {
        let start = cursor;
        let mut value = String::new();
        let mut char_count = 0_usize;
        let mut non_ascii = false;
        let mut value_truncated = false;
        while let Some((character, width)) = decode_utf8_character(bytes, cursor) {
            if !is_dump_character(character) {
                break;
            }
            if value.len() + width <= MAX_DUMP_TEXT_BYTES {
                value.push(character);
            } else {
                value_truncated = true;
            }
            non_ascii |= !character.is_ascii();
            char_count += 1;
            cursor += width;
        }
        if char_count >= MIN_STRING_CHARS {
            if value_truncated {
                dump.truncation.strings = true;
            }
            let encoding = if non_ascii {
                StringEncoding::Utf8
            } else {
                StringEncoding::Ascii
            };
            append_string(
                dump,
                mappings,
                total_text_bytes,
                start,
                cursor - start,
                encoding,
                value,
            );
        }
        if cursor == start {
            cursor += 1;
        }
    }
}

fn collect_utf16_strings(
    bytes: &[u8],
    mappings: &[SectionMapping],
    dump: &mut MetadataDump,
    total_text_bytes: &mut usize,
    little_endian: bool,
    alignment: usize,
) {
    let mut cursor = alignment;
    while cursor + 1 < bytes.len() {
        let start = cursor;
        let mut value = String::new();
        let mut char_count = 0_usize;
        let mut zero_lane_count = 0_usize;
        let mut value_truncated = false;
        while let Some((character, width, zero_lane)) =
            decode_utf16_character(bytes, cursor, little_endian)
        {
            if !is_dump_character(character) {
                break;
            }
            if value.len() + character.len_utf8() <= MAX_DUMP_TEXT_BYTES {
                value.push(character);
            } else {
                value_truncated = true;
            }
            zero_lane_count += usize::from(zero_lane);
            char_count += 1;
            cursor += width;
        }
        let terminated = bytes.get(cursor..cursor + 2) == Some(&[0, 0]);
        let encoding_evidence = zero_lane_count.saturating_mul(2) >= char_count || terminated;
        if char_count >= MIN_STRING_CHARS && encoding_evidence {
            if value_truncated {
                dump.truncation.strings = true;
            }
            append_string(
                dump,
                mappings,
                total_text_bytes,
                start,
                cursor - start,
                if little_endian {
                    StringEncoding::Utf16Le
                } else {
                    StringEncoding::Utf16Be
                },
                value,
            );
        }
        if cursor == start {
            cursor += 2;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn append_string(
    dump: &mut MetadataDump,
    mappings: &[SectionMapping],
    total_text_bytes: &mut usize,
    file_offset: usize,
    byte_length: usize,
    encoding: StringEncoding,
    value: String,
) {
    if dump.strings.len() == MAX_DUMP_STRINGS
        || total_text_bytes.saturating_add(value.len()) > MAX_DUMP_STRING_BYTES
    {
        dump.truncation.strings = true;
        return;
    }
    let Some(byte_length) = u32::try_from(byte_length).ok() else {
        dump.truncation.strings = true;
        return;
    };
    let offset = file_offset as u64;
    let mapping = mapping_for_file_offset(mappings, offset);
    *total_text_bytes += value.len();
    dump.strings.push(StringInfo {
        file_offset: offset,
        virtual_address: mapping.and_then(|item| {
            item.virtual_address
                .checked_add(offset.checked_sub(item.file_offset)?)
        }),
        section: mapping.map(|item| item.name.clone()),
        encoding,
        byte_length,
        value,
    });
}

fn decode_utf8_character(bytes: &[u8], offset: usize) -> Option<(char, usize)> {
    let first = *bytes.get(offset)?;
    let width = match first {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    let value = std::str::from_utf8(bytes.get(offset..offset.checked_add(width)?)?).ok()?;
    let mut characters = value.chars();
    let character = characters.next()?;
    (characters.next().is_none()).then_some((character, width))
}

fn decode_utf16_character(
    bytes: &[u8],
    offset: usize,
    little_endian: bool,
) -> Option<(char, usize, bool)> {
    let first_bytes: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    let first = if little_endian {
        u16::from_le_bytes(first_bytes)
    } else {
        u16::from_be_bytes(first_bytes)
    };
    let zero_lane = if little_endian {
        first_bytes[1] == 0
    } else {
        first_bytes[0] == 0
    };
    if (0xd800..=0xdbff).contains(&first) {
        let second_offset = offset.checked_add(2)?;
        let second_bytes: [u8; 2] = bytes
            .get(second_offset..second_offset.checked_add(2)?)?
            .try_into()
            .ok()?;
        let second = if little_endian {
            u16::from_le_bytes(second_bytes)
        } else {
            u16::from_be_bytes(second_bytes)
        };
        if !(0xdc00..=0xdfff).contains(&second) {
            return None;
        }
        let scalar = 0x1_0000 + (((first as u32 - 0xd800) << 10) | (second as u32 - 0xdc00));
        return char::from_u32(scalar).map(|character| (character, 4, zero_lane));
    }
    if (0xdc00..=0xdfff).contains(&first) {
        return None;
    }
    char::from_u32(first as u32).map(|character| (character, 2, zero_lane))
}

fn is_dump_character(character: char) -> bool {
    character != '\0' && !character.is_control()
}

fn bounded_text(value: &str) -> String {
    let mut bounded = String::with_capacity(value.len().min(MAX_DUMP_TEXT_BYTES));
    for character in value.chars().filter(|character| !character.is_control()) {
        if bounded.len() + character.len_utf8() > MAX_DUMP_TEXT_BYTES {
            break;
        }
        bounded.push(character);
    }
    bounded
}

fn checked_file_range(offset: u64, size: u64, file_size: u64) -> bool {
    offset.checked_add(size).is_some_and(|end| end <= file_size)
}

const fn encoding_rank(encoding: StringEncoding) -> u8 {
    match encoding {
        StringEncoding::Ascii => 0,
        StringEncoding::Utf8 => 1,
        StringEncoding::Utf16Le => 2,
        StringEncoding::Utf16Be => 3,
    }
}

struct Inspection {
    format: BinaryFormat,
    architecture: Architecture,
    endianness: Endianness,
    image_base: Option<u64>,
    diagnostics: Vec<String>,
}

fn parse_header(bytes: &[u8]) -> Inspection {
    if bytes.starts_with(b"MZ") {
        return parse_pe(bytes);
    }
    if bytes.starts_with(b"\x7fELF") {
        return parse_elf(bytes);
    }
    if bytes.starts_with(b"!<arch>\n") {
        return Inspection {
            format: BinaryFormat::Archive,
            architecture: Architecture::Unknown,
            endianness: Endianness::Unknown,
            image_base: None,
            diagnostics: vec!["recognized Unix archive signature".into()],
        };
    }
    if bytes.starts_with(b"\0asm") {
        return Inspection {
            format: BinaryFormat::Wasm,
            architecture: Architecture::Wasm32,
            endianness: Endianness::Little,
            image_base: None,
            diagnostics: vec!["recognized WebAssembly module signature".into()],
        };
    }
    if bytes.len() >= 4 {
        let magic: [u8; 4] = bytes[..4].try_into().expect("four-byte header");
        if matches!(
            magic,
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
        ) {
            return parse_macho(bytes, magic);
        }
    }
    Inspection {
        format: BinaryFormat::Raw,
        architecture: Architecture::Unknown,
        endianness: Endianness::Unknown,
        image_base: None,
        diagnostics: vec!["no supported executable header signature was found".into()],
    }
}

fn parse_pe(bytes: &[u8]) -> Inspection {
    let mut result = Inspection {
        format: BinaryFormat::Pe,
        architecture: Architecture::Unknown,
        endianness: Endianness::Little,
        image_base: None,
        diagnostics: Vec::new(),
    };
    let Some(pe_offset) = read_u32(bytes, 0x3c, Endianness::Little).map(|value| value as usize)
    else {
        result
            .diagnostics
            .push("truncated DOS header; PE offset is unavailable".into());
        return result;
    };
    if bytes.get(pe_offset..pe_offset.saturating_add(4)) != Some(b"PE\0\0") {
        result.diagnostics.push(
            "DOS signature is present but the PE signature is missing or out of bounds".into(),
        );
        return result;
    }
    if let Some(machine) = read_u16(bytes, pe_offset + 4, Endianness::Little) {
        result.architecture = match machine {
            0x014c => Architecture::X86,
            0x8664 => Architecture::X86_64,
            0x01c0 | 0x01c4 => Architecture::Arm,
            0xaa64 => Architecture::Arm64,
            _ => Architecture::Unknown,
        };
        if result.architecture == Architecture::Unknown {
            result
                .diagnostics
                .push(format!("unrecognized PE machine value 0x{machine:04x}"));
        }
    }
    let optional = pe_offset + 24;
    match read_u16(bytes, optional, Endianness::Little) {
        Some(0x10b) => {
            result.image_base = read_u32(bytes, optional + 28, Endianness::Little).map(u64::from)
        }
        Some(0x20b) => result.image_base = read_u64(bytes, optional + 24, Endianness::Little),
        Some(magic) => result.diagnostics.push(format!(
            "unrecognized PE optional-header magic 0x{magic:04x}"
        )),
        None => result
            .diagnostics
            .push("truncated PE optional header".into()),
    }
    result
}

fn parse_elf(bytes: &[u8]) -> Inspection {
    let mut result = Inspection {
        format: BinaryFormat::Elf,
        architecture: Architecture::Unknown,
        endianness: Endianness::Unknown,
        image_base: None,
        diagnostics: Vec::new(),
    };
    result.endianness = match bytes.get(5) {
        Some(1) => Endianness::Little,
        Some(2) => Endianness::Big,
        _ => Endianness::Unknown,
    };
    if result.endianness == Endianness::Unknown {
        result
            .diagnostics
            .push("ELF data encoding is missing or unknown".into());
        return result;
    }
    let machine = read_u16(bytes, 18, result.endianness).unwrap_or_default();
    result.architecture = match machine {
        3 => Architecture::X86,
        62 => Architecture::X86_64,
        40 => Architecture::Arm,
        183 => Architecture::Arm64,
        8 => Architecture::Mips,
        20 => Architecture::PowerPc,
        21 => Architecture::PowerPc64,
        243 => {
            if bytes.get(4) == Some(&1) {
                Architecture::RiscV32
            } else {
                Architecture::RiscV64
            }
        }
        _ => Architecture::Unknown,
    };
    if result.architecture == Architecture::Unknown {
        result
            .diagnostics
            .push(format!("unrecognized ELF machine value {machine}"));
    }
    match bytes.get(4) {
        Some(1) => result.diagnostics.push("ELF class is 32-bit".into()),
        Some(2) => result.diagnostics.push("ELF class is 64-bit".into()),
        _ => result
            .diagnostics
            .push("ELF class is missing or unknown".into()),
    }
    result
}

fn parse_macho(bytes: &[u8], magic: [u8; 4]) -> Inspection {
    let endianness = if matches!(magic, [0xce, 0xfa, 0xed, 0xfe] | [0xcf, 0xfa, 0xed, 0xfe]) {
        Endianness::Little
    } else {
        Endianness::Big
    };
    let cpu = read_u32(bytes, 4, endianness).unwrap_or_default();
    let architecture = match cpu {
        7 => Architecture::X86,
        0x0100_0007 => Architecture::X86_64,
        12 => Architecture::Arm,
        0x0100_000c => Architecture::Arm64,
        18 => Architecture::PowerPc,
        0x0100_0012 => Architecture::PowerPc64,
        _ => Architecture::Unknown,
    };
    let mut diagnostics = Vec::new();
    if architecture == Architecture::Unknown {
        diagnostics.push(format!("unrecognized Mach-O CPU type 0x{cpu:08x}"));
    }
    Inspection {
        format: BinaryFormat::MachO,
        architecture,
        endianness,
        image_base: None,
        diagnostics,
    }
}

fn read_u16(bytes: &[u8], offset: usize, endianness: Endianness) -> Option<u16> {
    let value: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if endianness == Endianness::Big {
        u16::from_be_bytes(value)
    } else {
        u16::from_le_bytes(value)
    })
}

fn read_u32(bytes: &[u8], offset: usize, endianness: Endianness) -> Option<u32> {
    let value: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if endianness == Endianness::Big {
        u32::from_be_bytes(value)
    } else {
        u32::from_le_bytes(value)
    })
}

fn read_u64(bytes: &[u8], offset: usize, endianness: Endianness) -> Option<u64> {
    let value: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if endianness == Endianness::Big {
        u64::from_be_bytes(value)
    } else {
        u64::from_le_bytes(value)
    })
}

fn analyzer_io_error(error: io::Error) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::AnalyzerFailed,
        format!("could not inspect staged input: {error}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_minimal_pe_header() {
        let mut bytes = vec![0_u8; 0x200];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[0xb0..0xb8].copy_from_slice(&0x140000000_u64.to_le_bytes());
        let result = parse_header(&bytes);
        assert_eq!(result.format, BinaryFormat::Pe);
        assert_eq!(result.architecture, Architecture::X86_64);
        assert_eq!(result.image_base, Some(0x140000000));
    }

    #[test]
    fn recognizes_elf_endianness_and_architecture() {
        let mut bytes = vec![0_u8; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        let result = parse_header(&bytes);
        assert_eq!(
            (result.format, result.architecture, result.endianness),
            (BinaryFormat::Elf, Architecture::X86_64, Endianness::Little)
        );
    }

    #[test]
    fn truncated_pe_is_diagnostic_not_a_panic() {
        let result = parse_header(b"MZ");
        assert_eq!(result.format, BinaryFormat::Pe);
        assert!(!result.diagnostics.is_empty());
    }

    #[test]
    fn extracts_ascii_utf8_and_utf16_strings_with_offsets() {
        let mut bytes = b"prefix\0Hello world\0Gr\xC3\xBC\xC3\x9Fe\0".to_vec();
        bytes.extend_from_slice(&[0, 0]);
        let wide_offset = bytes.len() as u64;
        for unit in "Wide text".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0]);

        let (dump, _) = extract_metadata(&bytes);
        assert!(dump.strings.iter().any(|item| {
            item.value == "Hello world"
                && item.encoding == StringEncoding::Ascii
                && item.file_offset == 7
        }));
        assert!(dump.strings.iter().any(|item| {
            item.value == "Gr\u{fc}\u{df}e" && item.encoding == StringEncoding::Utf8
        }));
        assert!(dump.strings.iter().any(|item| {
            item.value == "Wide text"
                && item.encoding == StringEncoding::Utf16Le
                && item.file_offset == wide_offset
                && item.byte_length == 18
        }));
    }

    #[test]
    fn metadata_limits_are_reported_instead_of_growing_output() {
        let bytes = b"word\0".repeat(MAX_DUMP_STRINGS + 20);
        let (dump, _) = extract_metadata(&bytes);
        assert_eq!(dump.strings.len(), MAX_DUMP_STRINGS);
        assert!(dump.truncation.strings);
    }

    #[test]
    fn extracts_pe_section_symbol_offset_and_exact_signature() {
        let bytes = metadata_pe_fixture();
        let (dump, diagnostics) = extract_metadata(&bytes);
        assert!(
            diagnostics.is_empty(),
            "unexpected diagnostics: {diagnostics:?}"
        );
        assert!(
            dump.sections
                .iter()
                .any(|section| { section.name == ".text" && section.file_offset == Some(0x200) })
        );
        let symbol = dump
            .symbols
            .iter()
            .find(|symbol| symbol.name == "fixture")
            .expect("COFF function symbol");
        assert_eq!(symbol.kind, SymbolKind::Function);
        assert_eq!(symbol.file_offset, Some(0x200));
        assert!(
            symbol
                .signature
                .as_ref()
                .is_some_and(|signature| signature.pattern.starts_with("55 48 89 E5"))
        );
    }

    fn metadata_pe_fixture() -> Vec<u8> {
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
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x90, 0x90, 0x90, 0x90, 0xc9, 0xc3,
            0x90, 0x90,
        ]);
        bytes[0x210..0x21c].copy_from_slice(b"binary text\0");

        bytes[0x220..0x228].copy_from_slice(b"fixture\0");
        bytes[0x22c..0x22e].copy_from_slice(&1_i16.to_le_bytes());
        bytes[0x22e..0x230].copy_from_slice(&0x20_u16.to_le_bytes());
        bytes[0x230] = 2;
        bytes[0x232..0x236].copy_from_slice(&4_u32.to_le_bytes());
        bytes
    }
}
