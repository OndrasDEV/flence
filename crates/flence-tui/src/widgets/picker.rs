//! Centered modal list chooser (analyzers, priorities, discovered projects).

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Position, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Padding, Paragraph};

use crate::event::InputEvent;
use crate::theme;
use crate::widgets::centered_rect;

#[derive(Debug)]
pub struct PickerItem {
    pub label: String,
    pub detail: String,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PickerEvent {
    Pending,
    Chosen(usize),
    Cancelled,
}

#[derive(Debug)]
pub struct Picker {
    title: String,
    items: Vec<PickerItem>,
    selection: usize,
    pub(crate) viewport: Rect,
}

impl Picker {
    pub fn new(title: &str, items: Vec<PickerItem>) -> Self {
        Self {
            title: title.to_owned(),
            items,
            selection: 0,
            viewport: Rect::default(),
        }
    }

    pub fn select(&mut self, selection: usize) {
        self.selection = selection.min(self.items.len().saturating_sub(1));
    }

    pub const fn selection(&self) -> usize {
        self.selection
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> PickerEvent {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.selection = self.selection.saturating_sub(1);
                PickerEvent::Pending
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.select(self.selection + 1);
                PickerEvent::Pending
            }
            KeyCode::Enter => PickerEvent::Chosen(self.selection()),
            KeyCode::Esc => PickerEvent::Cancelled,
            _ => PickerEvent::Pending,
        }
    }

    pub fn handle_mouse(&mut self, event: &InputEvent) -> PickerEvent {
        match *event {
            InputEvent::Click { x, y } | InputEvent::DoubleClick { x, y } => {
                if !self.viewport.contains(Position { x, y }) {
                    return PickerEvent::Cancelled;
                }
                let first_item_y = self.viewport.y + 2;
                if y >= first_item_y {
                    let index = usize::from(y - first_item_y);
                    if index < self.items.len() {
                        self.selection = index;
                        if matches!(*event, InputEvent::DoubleClick { .. }) {
                            return PickerEvent::Chosen(index);
                        }
                    }
                }
                PickerEvent::Pending
            }
            _ => PickerEvent::Pending,
        }
    }

    pub fn render(&mut self, frame: &mut Frame<'_>) {
        let height_percent =
            ((self.items.len() as u16 + 6) * 100 / frame.area().height.max(1)).clamp(20, 80);
        let area = centered_rect(60, height_percent, frame.area());
        self.viewport = area;
        frame.render_widget(Clear, area);
        let mut lines = Vec::new();
        for (index, item) in self.items.iter().enumerate() {
            let marker = if index == self.selection { ">" } else { " " };
            let style = if index == self.selection {
                theme::selected_row()
            } else {
                Style::default()
            };
            lines.push(
                Line::from(vec![
                    Span::raw(format!(" {marker} ")),
                    Span::styled(format!("{:<18}", item.label), theme::title()),
                    Span::raw(item.detail.clone()),
                ])
                .style(style),
            );
        }
        lines.push(Line::from(""));
        lines.push(Line::from("Enter choose  Esc cancel").style(theme::hint()));
        frame.render_widget(
            Paragraph::new(lines).block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(theme::title())
                    .title(format!(" {} ", self.title))
                    .padding(Padding::new(1, 1, 1, 0)),
            ),
            area,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::InputEvent;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn picker() -> Picker {
        Picker::new(
            "Choose analyzer",
            vec![
                PickerItem {
                    label: "metadata-dump".into(),
                    detail: "Full metadata".into(),
                },
                PickerItem {
                    label: "inspect-header".into(),
                    detail: "Fast format probe".into(),
                },
            ],
        )
    }

    #[test]
    fn keys_move_choose_and_cancel() {
        let mut picker = picker();
        assert_eq!(picker.handle_key(key(KeyCode::Down)), PickerEvent::Pending);
        assert_eq!(picker.selection(), 1);
        assert_eq!(picker.handle_key(key(KeyCode::Down)), PickerEvent::Pending);
        assert_eq!(picker.selection(), 1); // clamped
        assert_eq!(
            picker.handle_key(key(KeyCode::Enter)),
            PickerEvent::Chosen(1)
        );
        assert_eq!(picker.handle_key(key(KeyCode::Esc)), PickerEvent::Cancelled);
    }

    #[test]
    fn mouse_selects_and_double_click_chooses() {
        let mut picker = picker();
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| picker.render(frame)).unwrap();
        let area = picker.viewport;
        // Items start one row below the top border plus one padding row.
        let first_item_y = area.y + 2;
        assert_eq!(
            picker.handle_mouse(&InputEvent::Click {
                x: area.x + 3,
                y: first_item_y + 1
            }),
            PickerEvent::Pending
        );
        assert_eq!(picker.selection(), 1);
        assert_eq!(
            picker.handle_mouse(&InputEvent::DoubleClick {
                x: area.x + 3,
                y: first_item_y
            }),
            PickerEvent::Chosen(0)
        );
        // Clicking outside cancels.
        assert_eq!(
            picker.handle_mouse(&InputEvent::Click { x: 0, y: 0 }),
            PickerEvent::Cancelled
        );
    }
}
