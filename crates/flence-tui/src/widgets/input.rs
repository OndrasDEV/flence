//! Single-line text editor with cursor handling, wrapping tui-input.

use ratatui::Frame;
use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::widgets::Paragraph;
use tui_input::Input;
use tui_input::backend::crossterm::EventHandler;

#[derive(Debug, Default)]
pub struct LineEditor {
    input: Input,
}

impl LineEditor {
    pub fn new() -> Self {
        let mut editor = Self::default();
        editor.clear();
        editor
    }

    pub fn with_value(value: &str) -> Self {
        Self {
            input: Input::new(value.to_owned()),
        }
    }

    pub fn value(&self) -> &str {
        self.input.value()
    }

    pub fn clear(&mut self) {
        self.input.reset();
    }

    /// Returns true when the key changed the value or the cursor.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        self.input.handle_event(&Event::Key(key)).is_some()
    }

    pub fn paste(&mut self, text: &str) {
        for character in text.chars().filter(|character| !character.is_control()) {
            let _ = self.input.handle_event(&Event::Key(KeyEvent::new(
                KeyCode::Char(character),
                KeyModifiers::NONE,
            )));
        }
    }

    pub fn render(&self, frame: &mut Frame<'_>, area: Rect, style: Style, focused: bool) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        let width = usize::from(area.width);
        let scroll = self.input.visual_scroll(width.saturating_sub(1));
        frame.render_widget(
            Paragraph::new(self.input.value())
                .style(style)
                .scroll((0, scroll as u16)),
            area,
        );
        if focused {
            let cursor = self.input.visual_cursor().saturating_sub(scroll) as u16;
            frame.set_cursor_position((
                area.x
                    .saturating_add(cursor.min(area.width.saturating_sub(1))),
                area.y,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn typing_and_backspace_edit_the_value() {
        let mut editor = LineEditor::new();
        for character in "abc".chars() {
            assert!(editor.handle_key(key(KeyCode::Char(character))));
        }
        assert_eq!(editor.value(), "abc");
        editor.handle_key(key(KeyCode::Backspace));
        assert_eq!(editor.value(), "ab");
    }

    #[test]
    fn cursor_movement_allows_mid_string_insertion() {
        let mut editor = LineEditor::with_value("ac");
        editor.handle_key(key(KeyCode::Left));
        editor.handle_key(key(KeyCode::Char('b')));
        assert_eq!(editor.value(), "abc");
        editor.handle_key(key(KeyCode::Home));
        editor.handle_key(key(KeyCode::Char('x')));
        assert_eq!(editor.value(), "xabc");
    }

    #[test]
    fn paste_filters_control_characters() {
        let mut editor = LineEditor::new();
        editor.paste("a\nb\tc");
        assert_eq!(editor.value(), "abc");
    }

    #[test]
    fn clear_resets_the_editor() {
        let mut editor = LineEditor::with_value("something");
        editor.clear();
        assert_eq!(editor.value(), "");
    }
}
