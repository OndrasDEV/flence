//! Artifacts tab: table projection, detail pane.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::Text;
use ratatui::widgets::{Block, Borders, Padding, Paragraph, Wrap};

use flence_protocol::Artifact;

use super::Workspace;
use super::overview::field;
use crate::format;
use crate::widgets::picker::{Picker, PickerItem};
use crate::widgets::table::{CellKey, Column, TableRow};

pub(crate) fn columns() -> Vec<Column> {
    vec![
        Column {
            title: "Name",
            width: Constraint::Min(20),
        },
        Column {
            title: "Size",
            width: Constraint::Length(10),
        },
        Column {
            title: "Format",
            width: Constraint::Length(10),
        },
        Column {
            title: "Arch",
            width: Constraint::Length(10),
        },
        Column {
            title: "Imported",
            width: Constraint::Length(19),
        },
    ]
}

pub(crate) fn rows(artifacts: &[Artifact]) -> Vec<TableRow> {
    artifacts
        .iter()
        .map(|artifact| TableRow {
            id: artifact.id.to_string(),
            cells: vec![
                artifact.display_name.clone(),
                format::format_size(artifact.size),
                artifact.format.to_string(),
                artifact.architecture.to_string(),
                format::format_timestamp(artifact.imported_at),
            ],
            keys: vec![
                CellKey::Text(artifact.display_name.clone()),
                CellKey::Number(artifact.size),
                CellKey::Text(artifact.format.to_string()),
                CellKey::Text(artifact.architecture.to_string()),
                CellKey::Number(artifact.imported_at.unix_millis),
            ],
        })
        .collect()
}

pub(super) fn render(workspace: &mut Workspace, frame: &mut Frame<'_>, area: Rect) {
    let [table_area, detail_area] =
        Layout::vertical([Constraint::Percentage(60), Constraint::Percentage(40)]).areas(area);
    workspace
        .artifacts_table
        .render(frame, table_area, "Artifacts");
    let details = if let Some(artifact) = workspace.selected_artifact() {
        let job_count = workspace
            .jobs
            .iter()
            .filter(|job| job.artifact_id == artifact.id)
            .count();
        Text::from(vec![
            field("ID", artifact.id.to_string()),
            field("Digest", artifact.blob_digest.to_string()),
            field("Source", artifact.source_name.clone()),
            field("Kind", artifact.kind.to_string()),
            field("Endianness", artifact.endianness.to_string()),
            field("Image base", format::hex_option(artifact.image_base)),
            field("Jobs", format!("{job_count} (Enter jumps to the latest)")),
        ])
    } else {
        Text::from("No binaries imported. Press i to add one.")
    };
    frame.render_widget(
        Paragraph::new(details)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Artifact details ")
                    .padding(Padding::horizontal(1)),
            )
            .wrap(Wrap { trim: false }),
        detail_area,
    );
}

/// Analyzer chooser; metadata-dump first and preselected.
pub(crate) fn begin_analyze_picker(
    artifact: &Artifact,
    oci_runtime_detail: &str,
    windows_runtime_detail: &str,
) -> Picker {
    Picker::new(
        &format!("Analyze {}", artifact.display_name),
        vec![
            PickerItem {
                label: "metadata-dump".into(),
                detail: "Sections, strings, symbols, signatures".into(),
            },
            PickerItem {
                label: "inspect-header".into(),
                detail: "Fast format probe".into(),
            },
            PickerItem {
                label: "runtime-trace".into(),
                detail: oci_runtime_detail.into(),
            },
            PickerItem {
                label: "runtime-windows".into(),
                detail: windows_runtime_detail.into(),
            },
        ],
    )
}

/// Priority chooser; interactive first and preselected.
pub(crate) fn priority_picker() -> Picker {
    Picker::new(
        "Job priority",
        vec![
            PickerItem {
                label: "interactive".into(),
                detail: "Run ahead of other work".into(),
            },
            PickerItem {
                label: "normal".into(),
                detail: "Default scheduling".into(),
            },
            PickerItem {
                label: "background".into(),
                detail: "Run when idle".into(),
            },
        ],
    )
}
