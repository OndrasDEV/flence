//! Modal filesystem picker for imports and project folders.

use std::fs;
use std::path::{Path, PathBuf};

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Position, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Padding, Paragraph};

use crate::event::InputEvent;
use crate::theme;
use crate::widgets::centered_rect;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserMode {
    PickFile,
    PickDirectory,
}

#[derive(Debug, Eq, PartialEq)]
pub enum BrowserEvent {
    Pending,
    Chosen(PathBuf),
    Cancelled,
    SwitchToPath,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryKind {
    PickHere,
    Parent,
    Directory,
    File,
}

#[derive(Clone, Debug)]
pub struct BrowserEntry {
    pub label: String,
    pub path: PathBuf,
    pub kind: EntryKind,
}

#[derive(Debug)]
pub struct FileBrowser {
    mode: BrowserMode,
    dir: PathBuf,
    entries: Vec<BrowserEntry>,
    selection: usize,
    offset: usize,
    show_hidden: bool,
    pub(crate) error: Option<String>,
    viewport: Rect,
    page: usize,
}

impl FileBrowser {
    pub fn new(dir: PathBuf, mode: BrowserMode) -> Self {
        let mut browser = Self {
            mode,
            dir,
            entries: Vec::new(),
            selection: 0,
            offset: 0,
            show_hidden: false,
            error: None,
            viewport: Rect::default(),
            page: 10,
        };
        browser.refresh();
        browser
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn entries(&self) -> &[BrowserEntry] {
        &self.entries
    }

    pub const fn selection(&self) -> usize {
        self.selection
    }

    pub fn set_error(&mut self, message: String) {
        self.error = Some(message);
    }

    fn refresh(&mut self) {
        self.entries.clear();
        self.selection = 0;
        self.offset = 0;
        self.error = None;
        if self.mode == BrowserMode::PickDirectory {
            self.entries.push(BrowserEntry {
                label: "[ select this folder ]".into(),
                path: self.dir.clone(),
                kind: EntryKind::PickHere,
            });
        }
        if let Some(parent) = self.dir.parent() {
            self.entries.push(BrowserEntry {
                label: "..".into(),
                path: parent.to_path_buf(),
                kind: EntryKind::Parent,
            });
        }
        let listing = match fs::read_dir(&self.dir) {
            Ok(listing) => listing,
            Err(error) => {
                self.error = Some(format!("cannot read {}: {error}", self.dir.display()));
                return;
            }
        };
        let mut directories = Vec::new();
        let mut files = Vec::new();
        for entry in listing.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !self.show_hidden && name.starts_with('.') {
                continue;
            }
            let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
            if is_dir {
                directories.push((name, entry.path()));
            } else if self.mode == BrowserMode::PickFile {
                files.push((name, entry.path()));
            }
        }
        directories.sort_by(|left, right| {
            left.0
                .to_ascii_lowercase()
                .cmp(&right.0.to_ascii_lowercase())
        });
        files.sort_by(|left, right| {
            left.0
                .to_ascii_lowercase()
                .cmp(&right.0.to_ascii_lowercase())
        });
        for (name, path) in directories {
            self.entries.push(BrowserEntry {
                label: format!("{name}/"),
                path,
                kind: EntryKind::Directory,
            });
        }
        for (name, path) in files {
            self.entries.push(BrowserEntry {
                label: name,
                path,
                kind: EntryKind::File,
            });
        }
    }

    fn enter_selected(&mut self) -> BrowserEvent {
        let Some(entry) = self.entries.get(self.selection).cloned() else {
            return BrowserEvent::Pending;
        };
        match entry.kind {
            EntryKind::PickHere | EntryKind::File => BrowserEvent::Chosen(entry.path),
            EntryKind::Parent | EntryKind::Directory => {
                self.dir = entry.path;
                self.refresh();
                BrowserEvent::Pending
            }
        }
    }

    fn go_up(&mut self) {
        if let Some(parent) = self.dir.parent() {
            self.dir = parent.to_path_buf();
            self.refresh();
        }
    }

    fn select_to(&mut self, selection: usize) {
        self.selection = selection.min(self.entries.len().saturating_sub(1));
        let page = self.page.max(1);
        if self.selection < self.offset {
            self.offset = self.selection;
        } else if self.selection >= self.offset + page {
            self.offset = self.selection + 1 - page;
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> BrowserEvent {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return match key.code {
                KeyCode::Char('h') => {
                    self.show_hidden = !self.show_hidden;
                    self.refresh();
                    BrowserEvent::Pending
                }
                KeyCode::Char('o') => BrowserEvent::SwitchToPath,
                _ => BrowserEvent::Pending,
            };
        }
        match key.code {
            KeyCode::Esc => BrowserEvent::Cancelled,
            KeyCode::Enter | KeyCode::Char('l') => self.enter_selected(),
            KeyCode::Backspace | KeyCode::Char('h') => {
                self.go_up();
                BrowserEvent::Pending
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.select_to(self.selection.saturating_sub(1));
                BrowserEvent::Pending
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.select_to(self.selection.saturating_add(1));
                BrowserEvent::Pending
            }
            KeyCode::PageUp => {
                self.select_to(self.selection.saturating_sub(self.page.max(1)));
                BrowserEvent::Pending
            }
            KeyCode::PageDown => {
                self.select_to(self.selection.saturating_add(self.page.max(1)));
                BrowserEvent::Pending
            }
            _ => BrowserEvent::Pending,
        }
    }

    pub fn handle_mouse(&mut self, event: &InputEvent) -> BrowserEvent {
        match *event {
            InputEvent::ScrollUp { x, y } if self.viewport.contains(Position { x, y }) => {
                self.offset = self.offset.saturating_sub(3);
                BrowserEvent::Pending
            }
            InputEvent::ScrollDown { x, y } if self.viewport.contains(Position { x, y }) => {
                let max_offset = self.entries.len().saturating_sub(self.page.max(1));
                self.offset = (self.offset + 3).min(max_offset);
                BrowserEvent::Pending
            }
            InputEvent::Click { x, y } | InputEvent::DoubleClick { x, y } => {
                if !self.viewport.contains(Position { x, y }) {
                    return BrowserEvent::Cancelled;
                }
                let first_entry_y = self.viewport.y + 2;
                if y >= first_entry_y {
                    let index = self.offset + usize::from(y - first_entry_y);
                    if index < self.entries.len() {
                        self.selection = index;
                        if matches!(*event, InputEvent::DoubleClick { .. }) {
                            return self.enter_selected();
                        }
                    }
                }
                BrowserEvent::Pending
            }
            _ => BrowserEvent::Pending,
        }
    }

    pub fn render(&mut self, frame: &mut Frame<'_>) {
        let area = centered_rect(76, 76, frame.area());
        self.viewport = area;
        self.page = usize::from(area.height.saturating_sub(5));
        let max_offset = self.entries.len().saturating_sub(self.page.max(1));
        self.offset = self.offset.min(max_offset);
        frame.render_widget(Clear, area);
        let mut lines = Vec::new();
        for (index, entry) in self
            .entries()
            .iter()
            .enumerate()
            .skip(self.offset)
            .take(self.page.max(1))
        {
            let style = if index == self.selection() {
                theme::selected_row()
            } else if entry.kind == EntryKind::File {
                Style::default()
            } else {
                theme::title()
            };
            lines.push(Line::from(entry.label.clone()).style(style));
        }
        if let Some(error) = &self.error {
            lines.push(Line::from(error.clone()).style(theme::error()));
        }
        lines.push(Line::from(vec![Span::styled(
            "Enter open/choose  Backspace up  Ctrl+H hidden  Ctrl+O type path  Esc cancel",
            theme::hint(),
        )]));
        let title = match self.mode {
            BrowserMode::PickFile => format!(" Choose file - {} ", self.dir.display()),
            BrowserMode::PickDirectory => format!(" Choose folder - {} ", self.dir.display()),
        };
        frame.render_widget(
            Paragraph::new(lines).block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(theme::title())
                    .title(title)
                    .padding(Padding::new(1, 1, 1, 0)),
            ),
            area,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::fs;
    use std::path::PathBuf;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(character: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(character), KeyModifiers::CONTROL)
    }

    fn fixture_dir() -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("flence-browser-{unique}"));
        fs::create_dir_all(root.join("beta_dir")).unwrap();
        fs::create_dir_all(root.join("Alpha_dir")).unwrap();
        fs::create_dir_all(root.join(".hidden_dir")).unwrap();
        fs::write(root.join("zeta.bin"), b"z").unwrap();
        fs::write(root.join("Afile.txt"), b"a").unwrap();
        fs::write(root.join(".hidden_file"), b"h").unwrap();
        root
    }

    #[test]
    fn lists_directories_first_alphabetically_and_hides_dotfiles() {
        let root = fixture_dir();
        let browser = FileBrowser::new(root.clone(), BrowserMode::PickFile);
        let labels: Vec<&str> = browser
            .entries()
            .iter()
            .map(|entry| entry.label.as_str())
            .collect();
        assert_eq!(
            labels,
            vec!["..", "Alpha_dir/", "beta_dir/", "Afile.txt", "zeta.bin"]
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ctrl_h_reveals_hidden_entries() {
        let root = fixture_dir();
        let mut browser = FileBrowser::new(root.clone(), BrowserMode::PickFile);
        browser.handle_key(ctrl('h'));
        let labels: Vec<&str> = browser
            .entries()
            .iter()
            .map(|entry| entry.label.as_str())
            .collect();
        assert!(labels.contains(&".hidden_dir/"));
        assert!(labels.contains(&".hidden_file"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn enter_descends_directories_and_chooses_files() {
        let root = fixture_dir();
        let mut browser = FileBrowser::new(root.clone(), BrowserMode::PickFile);
        // Select "Alpha_dir/" (index 1, after "..") and descend.
        browser.handle_key(key(KeyCode::Down));
        assert_eq!(
            browser.handle_key(key(KeyCode::Enter)),
            BrowserEvent::Pending
        );
        assert_eq!(browser.dir(), root.join("Alpha_dir"));
        // ".." back up.
        assert_eq!(
            browser.handle_key(key(KeyCode::Enter)),
            BrowserEvent::Pending
        );
        assert_eq!(browser.dir(), root);
        // Choose a file: "Afile.txt" is index 3.
        for _ in 0..3 {
            browser.handle_key(key(KeyCode::Down));
        }
        assert_eq!(
            browser.handle_key(key(KeyCode::Enter)),
            BrowserEvent::Chosen(root.join("Afile.txt"))
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn directory_mode_pins_select_here_and_hides_files() {
        let root = fixture_dir();
        let mut browser = FileBrowser::new(root.clone(), BrowserMode::PickDirectory);
        let labels: Vec<&str> = browser
            .entries()
            .iter()
            .map(|entry| entry.label.as_str())
            .collect();
        assert_eq!(labels[0], "[ select this folder ]");
        assert!(
            !labels
                .iter()
                .any(|label| label.ends_with(".txt") || label.ends_with(".bin"))
        );
        assert_eq!(
            browser.handle_key(key(KeyCode::Enter)),
            BrowserEvent::Chosen(root.clone())
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn escape_cancels_and_ctrl_o_switches_to_path_entry() {
        let root = fixture_dir();
        let mut browser = FileBrowser::new(root.clone(), BrowserMode::PickFile);
        assert_eq!(browser.handle_key(ctrl('o')), BrowserEvent::SwitchToPath);
        assert_eq!(
            browser.handle_key(key(KeyCode::Esc)),
            BrowserEvent::Cancelled
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unreadable_directory_reports_an_error_instead_of_panicking() {
        let missing = std::env::temp_dir().join("flence-browser-definitely-missing");
        let browser = FileBrowser::new(missing, BrowserMode::PickFile);
        assert!(browser.error.is_some());
    }
}
