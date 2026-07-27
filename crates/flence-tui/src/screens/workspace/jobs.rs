//! Jobs tab: table projection, detail pane.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::Text;
use ratatui::widgets::{Block, Borders, Padding, Paragraph, Wrap};

use flence_protocol::AnalysisJob;

use super::Workspace;
use super::overview::field;
use crate::format;
use crate::theme;
use crate::widgets::table::{CellKey, Column, TableRow};

pub(crate) fn columns() -> Vec<Column> {
    vec![
        Column {
            title: "Job",
            width: Constraint::Min(20),
        },
        Column {
            title: "Analyzer",
            width: Constraint::Length(16),
        },
        Column {
            title: "State",
            width: Constraint::Length(12),
        },
        Column {
            title: "Progress",
            width: Constraint::Length(9),
        },
        Column {
            title: "Created",
            width: Constraint::Length(19),
        },
    ]
}

pub(crate) fn rows(jobs: &[&AnalysisJob]) -> Vec<TableRow> {
    jobs.iter()
        .map(|job| TableRow {
            id: job.id.to_string(),
            cells: vec![
                job.id.to_string(),
                job.analyzer.clone(),
                job.state.to_string(),
                format!("{:.1}%", f64::from(job.progress.basis_points()) / 100.0),
                format::format_timestamp(job.created_at),
            ],
            keys: vec![
                CellKey::Text(job.id.to_string()),
                CellKey::Text(job.analyzer.clone()),
                CellKey::Text(job.state.to_string()),
                CellKey::Number(u64::from(job.progress.basis_points())),
                CellKey::Number(job.created_at.unix_millis),
            ],
        })
        .collect()
}

pub(super) fn render(workspace: &mut Workspace, frame: &mut Frame<'_>, area: Rect) {
    let [table_area, detail_area] =
        Layout::vertical([Constraint::Percentage(60), Constraint::Percentage(40)]).areas(area);
    let title = format!("Jobs [{}]", workspace.job_filter.label());
    workspace.jobs_table.render(frame, table_area, &title);
    let details = if let Some(job) = workspace.selected_job() {
        let mut lines = vec![
            field("Artifact", job.artifact_id.to_string()),
            field(
                "Producer",
                format!("{}@{}", job.analyzer, job.analyzer_version),
            ),
            field("State", job.state.to_string())
                .style(Style::new().fg(theme::state_color(job.state))),
            field("Priority", job.priority.to_string()),
            field("Attempt", job.attempt.to_string()),
            field("Created", format::format_timestamp(job.created_at)),
        ];
        if let Some(message) = &job.error_message {
            lines.push(field("Error", message.clone()));
        }
        if let Some(digest) = &job.result_digest {
            lines.push(field("Result", digest.to_string()));
        }
        if job.state == flence_protocol::JobState::Completed {
            lines.push(field("Open", "Enter loads the result into Results"));
        }
        Text::from(lines)
    } else {
        Text::from("No jobs match the filter. Press f to change it, or analyze an artifact with a.")
    };
    frame.render_widget(
        Paragraph::new(details)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Job details ")
                    .padding(Padding::horizontal(1)),
            )
            .wrap(Wrap { trim: false }),
        detail_area,
    );
}
