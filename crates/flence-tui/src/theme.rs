//! One palette for the whole TUI.

use flence_protocol::JobState;
use ratatui::style::{Color, Modifier, Style};

pub const ACCENT: Color = Color::Cyan;
pub const MUTED: Color = Color::DarkGray;

pub fn title() -> Style {
    Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)
}

pub fn table_header() -> Style {
    title()
}

pub fn selected_row() -> Style {
    Style::new().bg(Color::DarkGray).fg(Color::White)
}

pub fn hint() -> Style {
    Style::new().fg(MUTED)
}

pub fn error() -> Style {
    Style::new().fg(Color::Red).add_modifier(Modifier::BOLD)
}

pub fn success() -> Style {
    Style::new().fg(Color::Green)
}

pub fn match_highlight() -> Style {
    Style::new().fg(Color::Black).bg(Color::Yellow)
}

pub const fn state_color(state: JobState) -> Color {
    match state {
        JobState::Completed => Color::Green,
        JobState::Failed => Color::Red,
        JobState::Cancelled | JobState::Cancelling => Color::Yellow,
        JobState::Running => Color::Cyan,
        JobState::Queued => Color::White,
    }
}
