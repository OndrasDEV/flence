//! Results tab: six views over a loaded metadata dump.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Padding, Paragraph};

use flence_protocol::{JobResult, MetadataDump, SymbolInfo, SymbolKind};

use super::overview::field;
use super::{Modal, ResultView, Tab, Workspace};
use crate::format;
use crate::theme;
use crate::widgets::table::{CellKey, Column, DataTable, TableRow};

pub(crate) fn functions_of(metadata: &MetadataDump) -> Vec<&SymbolInfo> {
    metadata
        .symbols
        .iter()
        .filter(|symbol| {
            matches!(
                symbol.kind,
                SymbolKind::Function | SymbolKind::ImportedFunction
            )
        })
        .collect()
}

pub(crate) fn signatures_of(metadata: &MetadataDump) -> Vec<&SymbolInfo> {
    metadata
        .symbols
        .iter()
        .filter(|symbol| symbol.signature.is_some())
        .collect()
}

fn empty_metadata() -> MetadataDump {
    MetadataDump {
        scanned_bytes: 0,
        entry_point: None,
        sections: Vec::new(),
        strings: Vec::new(),
        symbols: Vec::new(),
        truncation: flence_protocol::DumpTruncation::default(),
    }
}

fn symbol_rows(symbols: &[&SymbolInfo]) -> Vec<TableRow> {
    symbols
        .iter()
        .enumerate()
        .map(|(index, symbol)| TableRow {
            id: index.to_string(),
            cells: vec![
                symbol.name.clone(),
                format::symbol_kind_label(symbol.kind).to_owned(),
                if symbol.exported { "yes" } else { "no" }.to_owned(),
                format::hex_option(symbol.file_offset),
                format::hex_option(symbol.virtual_address),
                symbol
                    .size
                    .map_or_else(|| "-".into(), |size| size.to_string()),
                symbol.section.clone().unwrap_or_else(|| "-".into()),
            ],
            keys: vec![
                CellKey::Text(symbol.name.clone()),
                CellKey::Text(format::symbol_kind_label(symbol.kind).to_owned()),
                CellKey::Text(if symbol.exported { "yes" } else { "no" }.to_owned()),
                CellKey::OptNumber(symbol.file_offset),
                CellKey::OptNumber(symbol.virtual_address),
                CellKey::OptNumber(symbol.size),
                CellKey::Text(symbol.section.clone().unwrap_or_default()),
            ],
        })
        .collect()
}

fn symbol_columns() -> Vec<Column> {
    vec![
        Column {
            title: "Name",
            width: Constraint::Min(20),
        },
        Column {
            title: "Kind",
            width: Constraint::Length(18),
        },
        Column {
            title: "Export",
            width: Constraint::Length(7),
        },
        Column {
            title: "File off",
            width: Constraint::Length(12),
        },
        Column {
            title: "Virtual",
            width: Constraint::Length(14),
        },
        Column {
            title: "Size",
            width: Constraint::Length(8),
        },
        Column {
            title: "Section",
            width: Constraint::Length(12),
        },
    ]
}

/// Builds the five tables. Table order matches `ResultView::table_index`.
fn build_tables(metadata: &MetadataDump) -> Vec<DataTable> {
    let mut sections = DataTable::new(
        vec![
            Column {
                title: "Name",
                width: Constraint::Min(12),
            },
            Column {
                title: "File off",
                width: Constraint::Length(12),
            },
            Column {
                title: "File size",
                width: Constraint::Length(10),
            },
            Column {
                title: "Virtual",
                width: Constraint::Length(14),
            },
            Column {
                title: "Virt size",
                width: Constraint::Length(10),
            },
            Column {
                title: "Kind",
                width: Constraint::Min(10),
            },
        ],
        vec![0, 1, 3],
    );
    sections.set_rows(
        metadata
            .sections
            .iter()
            .enumerate()
            .map(|(index, section)| TableRow {
                id: index.to_string(),
                cells: vec![
                    section.name.clone(),
                    format::hex_option(section.file_offset),
                    section.file_size.to_string(),
                    format!("0x{:x}", section.virtual_address),
                    section.virtual_size.to_string(),
                    section.kind.clone(),
                ],
                keys: vec![
                    CellKey::Text(section.name.clone()),
                    CellKey::OptNumber(section.file_offset),
                    CellKey::Number(section.file_size),
                    CellKey::Number(section.virtual_address),
                    CellKey::Number(section.virtual_size),
                    CellKey::Text(section.kind.clone()),
                ],
            })
            .collect(),
    );
    let mut strings = DataTable::new(
        vec![
            Column {
                title: "File off",
                width: Constraint::Length(12),
            },
            Column {
                title: "Virtual",
                width: Constraint::Length(14),
            },
            Column {
                title: "Section",
                width: Constraint::Length(10),
            },
            Column {
                title: "Enc",
                width: Constraint::Length(9),
            },
            Column {
                title: "Bytes",
                width: Constraint::Length(6),
            },
            Column {
                title: "Value",
                width: Constraint::Min(20),
            },
        ],
        vec![0, 4],
    );
    strings.set_rows(
        metadata
            .strings
            .iter()
            .enumerate()
            .map(|(index, string)| TableRow {
                id: index.to_string(),
                cells: vec![
                    format!("0x{:x}", string.file_offset),
                    format::hex_option(string.virtual_address),
                    string.section.clone().unwrap_or_else(|| "-".into()),
                    format::encoding_label(string.encoding).to_owned(),
                    string.byte_length.to_string(),
                    format::escaped(&string.value),
                ],
                keys: vec![
                    CellKey::Number(string.file_offset),
                    CellKey::OptNumber(string.virtual_address),
                    CellKey::Text(string.section.clone().unwrap_or_default()),
                    CellKey::Text(format::encoding_label(string.encoding).to_owned()),
                    CellKey::Number(u64::from(string.byte_length)),
                    CellKey::Text(string.value.clone()),
                ],
            })
            .collect(),
    );
    let mut functions = DataTable::new(symbol_columns(), vec![0, 4]);
    functions.set_rows(symbol_rows(&functions_of(metadata)));
    let mut symbols = DataTable::new(symbol_columns(), vec![0, 4]);
    let all: Vec<&SymbolInfo> = metadata.symbols.iter().collect();
    symbols.set_rows(symbol_rows(&all));
    let mut signatures = DataTable::new(
        vec![
            Column {
                title: "Name",
                width: Constraint::Min(20),
            },
            Column {
                title: "File off",
                width: Constraint::Length(12),
            },
            Column {
                title: "Virtual",
                width: Constraint::Length(14),
            },
            Column {
                title: "Bytes",
                width: Constraint::Length(6),
            },
            Column {
                title: "Pattern",
                width: Constraint::Min(20),
            },
        ],
        vec![0],
    );
    signatures.set_rows(
        signatures_of(metadata)
            .iter()
            .enumerate()
            .map(|(index, symbol)| {
                let signature = symbol
                    .signature
                    .as_ref()
                    .expect("filtered by signatures_of");
                TableRow {
                    id: index.to_string(),
                    cells: vec![
                        symbol.name.clone(),
                        format::hex_option(symbol.file_offset),
                        format::hex_option(symbol.virtual_address),
                        signature.byte_length.to_string(),
                        signature.pattern.clone(),
                    ],
                    keys: vec![
                        CellKey::Text(symbol.name.clone()),
                        CellKey::OptNumber(symbol.file_offset),
                        CellKey::OptNumber(symbol.virtual_address),
                        CellKey::Number(u64::from(signature.byte_length)),
                        CellKey::Text(signature.pattern.clone()),
                    ],
                }
            })
            .collect(),
    );
    vec![sections, strings, functions, symbols, signatures]
}

pub(crate) fn install_result(workspace: &mut Workspace, result: JobResult) {
    let metadata = result
        .result
        .metadata
        .clone()
        .unwrap_or_else(empty_metadata);
    workspace.result_tables = build_tables(&metadata);
    workspace.result = Some(result);
    workspace.result_view = ResultView::Summary;
    workspace.tab = Tab::Results;
}

pub(crate) fn open_row_detail(workspace: &mut Workspace, row: usize) {
    let Some(result) = &workspace.result else {
        return;
    };
    let Some(metadata) = result.result.metadata.as_ref() else {
        return;
    };
    let detail: Option<(String, Vec<(String, String)>)> = match workspace.result_view {
        ResultView::Summary => None,
        ResultView::Sections => metadata.sections.get(row).map(|section| {
            (
                format!("Section {}", section.name),
                vec![
                    ("Name".to_owned(), section.name.clone()),
                    (
                        "File offset".to_owned(),
                        format::hex_option(section.file_offset),
                    ),
                    ("File size".to_owned(), section.file_size.to_string()),
                    (
                        "Virtual".to_owned(),
                        format!("0x{:x}", section.virtual_address),
                    ),
                    ("Virtual size".to_owned(), section.virtual_size.to_string()),
                    ("Kind".to_owned(), section.kind.clone()),
                ],
            )
        }),
        ResultView::Strings => metadata.strings.get(row).map(|string| {
            (
                "String".to_owned(),
                vec![
                    (
                        "File offset".to_owned(),
                        format!("0x{:x}", string.file_offset),
                    ),
                    (
                        "Virtual".to_owned(),
                        format::hex_option(string.virtual_address),
                    ),
                    (
                        "Section".to_owned(),
                        string.section.clone().unwrap_or_else(|| "-".into()),
                    ),
                    (
                        "Encoding".to_owned(),
                        format::encoding_label(string.encoding).to_owned(),
                    ),
                    ("Bytes".to_owned(), string.byte_length.to_string()),
                    ("Value".to_owned(), format::escaped(&string.value)),
                ],
            )
        }),
        ResultView::Functions => functions_of(metadata)
            .get(row)
            .map(|symbol| symbol_detail(symbol)),
        ResultView::Symbols => metadata.symbols.get(row).map(symbol_detail),
        ResultView::Signatures => signatures_of(metadata)
            .get(row)
            .map(|symbol| symbol_detail(symbol)),
        ResultView::Runtime => None,
    };
    if let Some((title, fields)) = detail {
        workspace.modals.push(Modal::RowDetail { title, fields });
    }
}

fn symbol_detail(symbol: &SymbolInfo) -> (String, Vec<(String, String)>) {
    let mut fields = vec![
        ("Name".to_owned(), symbol.name.clone()),
        (
            "Kind".to_owned(),
            format::symbol_kind_label(symbol.kind).to_owned(),
        ),
        (
            "Exported".to_owned(),
            if symbol.exported { "yes" } else { "no" }.to_owned(),
        ),
        (
            "File offset".to_owned(),
            format::hex_option(symbol.file_offset),
        ),
        (
            "Virtual".to_owned(),
            format::hex_option(symbol.virtual_address),
        ),
        (
            "Size".to_owned(),
            symbol
                .size
                .map_or_else(|| "-".into(), |size| size.to_string()),
        ),
        (
            "Section".to_owned(),
            symbol.section.clone().unwrap_or_else(|| "-".into()),
        ),
    ];
    if let Some(signature) = &symbol.signature {
        fields.push(("Sig bytes".to_owned(), signature.byte_length.to_string()));
        fields.push(("Pattern".to_owned(), signature.pattern.clone()));
    }
    (format!("Symbol {}", symbol.name), fields)
}

fn truncation_notice(metadata: &MetadataDump, view: ResultView) -> Option<&'static str> {
    let truncated = match view {
        ResultView::Sections => metadata.truncation.sections,
        ResultView::Strings => metadata.truncation.strings,
        ResultView::Functions | ResultView::Symbols | ResultView::Signatures => {
            metadata.truncation.symbols
        }
        ResultView::Summary | ResultView::Runtime => false,
    };
    truncated.then_some("! Truncated by dump limits - the binary contains more than shown here")
}

pub(super) fn render(workspace: &mut Workspace, frame: &mut Frame<'_>, area: Rect) {
    let Some(result) = &workspace.result else {
        frame.render_widget(
            Paragraph::new(
                "Metadata appears here. In Jobs, select a completed job and press Enter.",
            )
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Results ")
                    .padding(Padding::uniform(1)),
            ),
            area,
        );
        return;
    };
    let [selector_area, content_area] =
        Layout::vertical([Constraint::Length(3), Constraint::Min(3)]).areas(area);
    let header = format!(
        " {}@{}  {}  {} ",
        result.result.analyzer, result.result.analyzer_version, result.job_id, result.artifact_id
    );
    // Clone the dump now so the `result` borrow ends before `view_areas` is
    // mutated below.
    let metadata = result
        .result
        .metadata
        .clone()
        .unwrap_or_else(empty_metadata);
    let block = Block::default().borders(Borders::ALL).title(header);
    let inner = block.inner(selector_area);
    frame.render_widget(block, selector_area);
    workspace.view_areas.clear();
    if inner.height > 0 {
        let mut x = inner.x;
        let mut spans = Vec::new();
        for (index, view) in ResultView::ALL.iter().enumerate() {
            let label = format!("{index}:{} ", view.label());
            let width = label.len() as u16;
            workspace.view_areas.push(Rect {
                x,
                y: inner.y,
                width: width.min(inner.width.saturating_sub(x.saturating_sub(inner.x))),
                height: 1,
            });
            let style = if *view == workspace.result_view {
                theme::title()
            } else {
                theme::hint()
            };
            spans.push(Span::styled(label, style));
            x = x.saturating_add(width);
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), inner);
    }
    let notice = truncation_notice(&metadata, workspace.result_view);
    let table_area = if let Some(notice) = notice {
        let [banner_area, rest] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(content_area);
        frame.render_widget(Paragraph::new(notice).style(theme::error()), banner_area);
        rest
    } else {
        content_area
    };
    match workspace.result_view {
        ResultView::Summary => render_summary(workspace, &metadata, frame, table_area),
        ResultView::Runtime => render_runtime(workspace, frame, table_area),
        view => {
            let index = view.table_index().expect("non-summary views have tables");
            if let Some(table) = workspace.result_tables.get_mut(index) {
                table.render(frame, table_area, view.label());
            }
        }
    }
}

fn render_summary(
    workspace: &Workspace,
    metadata: &MetadataDump,
    frame: &mut Frame<'_>,
    area: Rect,
) {
    let result = workspace
        .result
        .as_ref()
        .expect("summary is rendered only with a result");
    if let Some(runtime) = result.result.runtime.as_ref() {
        frame.render_widget(
            Paragraph::new(Text::from(vec![
                field("Artifact", result.artifact_id.to_string()),
                field("Result", result.result_digest.to_string()),
                field("Created", format::format_timestamp(result.created_at)),
                field(
                    "Backend",
                    format!("{} {}", runtime.backend, runtime.backend_version),
                ),
                field("Image", runtime.image.clone()),
                field("Guest", runtime.guest_os.clone()),
                field("Duration", format!("{} ms", runtime.duration_ms)),
                field(
                    "Exit code",
                    runtime
                        .exit_code
                        .map_or_else(|| "-".into(), |code| code.to_string()),
                ),
                field("Timed out", runtime.timed_out.to_string()),
                field(
                    "Isolation",
                    format!(
                        "network {}, root {}, {} MiB, {:.2} CPUs, {} PIDs",
                        if runtime.policy.network_enabled {
                            "enabled"
                        } else {
                            "denied"
                        },
                        if runtime.policy.read_only_root {
                            "read-only"
                        } else {
                            "writable"
                        },
                        runtime.policy.memory_mib,
                        runtime.policy.cpu_millis as f64 / 1000.0,
                        runtime.policy.pids_limit
                    ),
                ),
                field(
                    "Captured",
                    format!(
                        "stdout {} bytes{}, stderr {} bytes{}",
                        runtime.stdout.len(),
                        if runtime.stdout_truncated {
                            " (truncated)"
                        } else {
                            ""
                        },
                        runtime.stderr.len(),
                        if runtime.stderr_truncated {
                            " (truncated)"
                        } else {
                            ""
                        }
                    ),
                ),
            ]))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Runtime execution ")
                    .padding(Padding::horizontal(1)),
            ),
            area,
        );
        return;
    }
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
    frame.render_widget(
        Paragraph::new(Text::from(vec![
            field("Artifact", result.artifact_id.to_string()),
            field("Result", result.result_digest.to_string()),
            field("Created", format::format_timestamp(result.created_at)),
            field("Format", result.result.format.to_string()),
            field("Architecture", result.result.architecture.to_string()),
            field("Scanned bytes", metadata.scanned_bytes.to_string()),
            field("Entry point", format::hex_option(metadata.entry_point)),
            field("Sections", metadata.sections.len().to_string()),
            field("Strings", metadata.strings.len().to_string()),
            field("Functions", functions_of(metadata).len().to_string()),
            field("Symbols", metadata.symbols.len().to_string()),
            field("Signatures", signatures_of(metadata).len().to_string()),
            field(
                "Truncated",
                if truncated.is_empty() {
                    "none".to_owned()
                } else {
                    truncated.join(", ")
                },
            ),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Metadata dump ")
                .padding(Padding::horizontal(1)),
        ),
        area,
    );
}

fn render_runtime(workspace: &Workspace, frame: &mut Frame<'_>, area: Rect) {
    let runtime = workspace
        .result
        .as_ref()
        .and_then(|result| result.result.runtime.as_ref());
    let Some(runtime) = runtime else {
        frame.render_widget(
            Paragraph::new("This result has no runtime execution report.")
                .block(Block::default().borders(Borders::ALL).title(" Runtime ")),
            area,
        );
        return;
    };
    let stdout_note = if runtime.stdout_truncated {
        " [truncated]"
    } else {
        ""
    };
    let stderr_note = if runtime.stderr_truncated {
        " [truncated]"
    } else {
        ""
    };
    frame.render_widget(
        Paragraph::new(format!(
            "== stdout{stdout_note} ==\n{}\n\n== stderr{stderr_note} ==\n{}",
            format::terminal_safe_multiline(&runtime.stdout),
            format::terminal_safe_multiline(&runtime.stderr)
        ))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Captured runtime output ")
                .padding(Padding::horizontal(1)),
        )
        .wrap(ratatui::widgets::Wrap { trim: false }),
        area,
    );
}
