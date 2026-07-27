//! Project dashboard tab.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Padding, Paragraph, Wrap};

use flence_protocol::JobState;

use super::Workspace;
use crate::theme;

pub(crate) fn field(label: &'static str, value: impl Into<String>) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label:<14}"), theme::title()),
        Span::raw(value.into()),
    ])
}

pub(super) fn render(workspace: &Workspace, frame: &mut Frame<'_>, area: Rect) {
    let project = &workspace.project;
    let protocol = flence_protocol::CURRENT_PROTOCOL_VERSION;
    let by_state = |state: JobState| {
        workspace
            .jobs
            .iter()
            .filter(|job| job.state == state)
            .count()
    };
    let job_breakdown = format!(
        "{} queued, {} running, {} completed, {} failed, {} cancelled",
        by_state(JobState::Queued) + by_state(JobState::Cancelling),
        by_state(JobState::Running),
        by_state(JobState::Completed),
        by_state(JobState::Failed),
        by_state(JobState::Cancelled),
    );
    let last_error = workspace
        .jobs
        .iter()
        .rev()
        .find_map(|job| job.error_message.clone())
        .unwrap_or_else(|| "none".into());
    let next_step = if workspace.artifacts.is_empty() {
        "Press i to add a binary"
    } else if workspace.jobs.is_empty() {
        "Open Artifacts, select a binary, and press a"
    } else if workspace
        .jobs
        .iter()
        .any(|job| job.state == JobState::Completed && job.result_digest.is_some())
    {
        "Open Jobs, select a completed job, and press Enter for metadata"
    } else {
        "Open Jobs to watch analysis progress"
    };
    let text = Text::from(vec![
        field("Name", project.name.clone()),
        field("Project ID", project.id.to_string()),
        field("Path", project.path.display().to_string()),
        field(
            "Access",
            if project.read_only {
                "read-only"
            } else {
                "read/write"
            },
        ),
        field("Protocol", format!("{}.{}", protocol.major, protocol.minor)),
        field("Artifacts", workspace.artifacts.len().to_string()),
        field("Jobs", job_breakdown),
        field("Last error", last_error),
        field("Next step", next_step),
    ]);
    frame.render_widget(
        Paragraph::new(text)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Overview ")
                    .padding(Padding::uniform(1)),
            )
            .wrap(Wrap { trim: false }),
        area,
    );
}
