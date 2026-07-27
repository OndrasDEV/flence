//! Reusable table view-state: scrolling, selection, filtering, sorting.
//! Rendering and mouse handling are added in the same file by the next task.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table};

use crate::event::InputEvent;
use crate::theme;
use crate::widgets::input::LineEditor;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CellKey {
    Text(String),
    Number(u64),
    OptNumber(Option<u64>),
}

impl CellKey {
    fn compare(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Text(left), Self::Text(right)) => {
                left.to_ascii_lowercase().cmp(&right.to_ascii_lowercase())
            }
            (Self::Number(left), Self::Number(right)) => left.cmp(right),
            (Self::OptNumber(left), Self::OptNumber(right)) => left.cmp(right),
            _ => std::cmp::Ordering::Equal,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TableRow {
    pub id: String,
    pub cells: Vec<String>,
    pub keys: Vec<CellKey>,
}

#[derive(Clone, Copy)]
pub struct Column {
    pub title: &'static str,
    pub width: Constraint,
}

#[derive(Debug, Eq, PartialEq)]
pub enum TableEvent {
    Ignored,
    Consumed,
    /// Carries the underlying index into the rows given to `set_rows`.
    Activated(usize),
}

enum Filter {
    Off,
    Editing(LineEditor),
    Kept(String),
}

pub struct DataTable {
    columns: Vec<Column>,
    sort_cycle: Vec<usize>,
    rows: Vec<TableRow>,
    visible: Vec<usize>,
    selection: usize,
    offset: usize,
    sort: Option<(usize, bool)>,
    filter: Filter,
    viewport: Rect,
    page: usize,
}

/// ASCII-case-insensitive substring search that never slices inside a UTF-8
/// character. Non-ASCII bytes only match exactly.
pub fn find_ci(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let haystack_bytes = haystack.as_bytes();
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty()
        || haystack_bytes.len() < needle_bytes.len()
        || from > haystack_bytes.len() - needle_bytes.len()
    {
        return None;
    }
    (from..=haystack_bytes.len() - needle_bytes.len()).find(|&index| {
        haystack.is_char_boundary(index)
            && haystack.is_char_boundary(index + needle_bytes.len())
            && haystack_bytes[index..index + needle_bytes.len()].eq_ignore_ascii_case(needle_bytes)
    })
}

impl DataTable {
    pub fn new(columns: Vec<Column>, sort_cycle: Vec<usize>) -> Self {
        Self {
            columns,
            sort_cycle,
            rows: Vec::new(),
            visible: Vec::new(),
            selection: 0,
            offset: 0,
            sort: None,
            filter: Filter::Off,
            viewport: Rect::default(),
            page: 0,
        }
    }

    pub fn set_rows(&mut self, rows: Vec<TableRow>) {
        let keep = self.selected_id().map(ToOwned::to_owned);
        self.rows = rows;
        self.rebuild_preserving(keep);
    }

    pub fn filter_text(&self) -> &str {
        match &self.filter {
            Filter::Off => "",
            Filter::Editing(editor) => editor.value(),
            Filter::Kept(text) => text,
        }
    }

    pub fn is_filtering(&self) -> bool {
        !matches!(self.filter, Filter::Off)
    }

    pub fn is_filter_editing(&self) -> bool {
        matches!(self.filter, Filter::Editing(_))
    }

    pub fn selected_id(&self) -> Option<&str> {
        self.visible
            .get(self.selection)
            .map(|&index| self.rows[index].id.as_str())
    }

    pub fn selected_row(&self) -> Option<usize> {
        self.visible.get(self.selection).copied()
    }

    pub fn select_id(&mut self, id: &str) -> bool {
        match self
            .visible
            .iter()
            .position(|&index| self.rows[index].id == id)
        {
            Some(position) => {
                self.selection = position;
                true
            }
            None => false,
        }
    }

    pub fn visible_len(&self) -> usize {
        self.visible.len()
    }

    pub fn total_len(&self) -> usize {
        self.rows.len()
    }

    pub const fn selection(&self) -> usize {
        self.selection
    }

    pub const fn offset(&self) -> usize {
        self.offset
    }

    pub fn sort(&self) -> Option<(usize, bool)> {
        self.sort
    }

    /// Test hook; rendering sets the real page height every frame.
    pub fn set_page(&mut self, page: usize) {
        self.page = page;
    }

    fn rebuild(&mut self) {
        let keep = self.selected_id().map(ToOwned::to_owned);
        self.rebuild_preserving(keep);
    }

    fn rebuild_preserving(&mut self, keep: Option<String>) {
        let needle = self.filter_text().to_owned();
        self.visible = (0..self.rows.len())
            .filter(|&index| {
                needle.is_empty()
                    || self.rows[index]
                        .cells
                        .iter()
                        .any(|cell| find_ci(cell, &needle, 0).is_some())
            })
            .collect();
        if let Some((column, descending)) = self.sort {
            self.visible.sort_by(|&left, &right| {
                let ordering = self.rows[left].keys[column].compare(&self.rows[right].keys[column]);
                if descending {
                    ordering.reverse()
                } else {
                    ordering
                }
            });
        }
        self.selection = keep
            .and_then(|id| {
                self.visible
                    .iter()
                    .position(|&index| self.rows[index].id == id)
            })
            .unwrap_or(0)
            .min(self.visible.len().saturating_sub(1));
        self.scroll_to_selection();
    }

    fn cycle_sort(&mut self) {
        self.sort = match self.sort {
            None => self.sort_cycle.first().map(|&column| (column, false)),
            Some((column, false)) => Some((column, true)),
            Some((column, true)) => self
                .sort_cycle
                .iter()
                .position(|&candidate| candidate == column)
                .and_then(|position| self.sort_cycle.get(position + 1))
                .map(|&next| (next, false)),
        };
        self.rebuild();
    }

    fn sort_by_column(&mut self, column: usize) {
        self.sort = match self.sort {
            Some((current, false)) if current == column => Some((column, true)),
            _ => Some((column, false)),
        };
        self.rebuild();
    }

    fn select_to(&mut self, selection: usize) {
        self.selection = selection.min(self.visible.len().saturating_sub(1));
        self.scroll_to_selection();
    }

    fn scroll_to_selection(&mut self) {
        let page = self.page.max(1);
        if self.selection < self.offset {
            self.offset = self.selection;
        } else if self.selection >= self.offset + page {
            self.offset = self.selection + 1 - page;
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> TableEvent {
        if let Filter::Editing(editor) = &mut self.filter {
            match key.code {
                KeyCode::Esc => {
                    self.filter = Filter::Off;
                    self.rebuild();
                }
                KeyCode::Enter => {
                    let text = editor.value().trim().to_owned();
                    self.filter = if text.is_empty() {
                        Filter::Off
                    } else {
                        Filter::Kept(text)
                    };
                    self.rebuild();
                }
                _ => {
                    if editor.handle_key(key) {
                        self.rebuild();
                    }
                }
            }
            return TableEvent::Consumed;
        }
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.select_to(self.selection.saturating_sub(1));
                TableEvent::Consumed
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.select_to(self.selection.saturating_add(1));
                TableEvent::Consumed
            }
            KeyCode::PageUp => {
                self.select_to(self.selection.saturating_sub(self.page.max(1)));
                TableEvent::Consumed
            }
            KeyCode::PageDown => {
                self.select_to(self.selection.saturating_add(self.page.max(1)));
                TableEvent::Consumed
            }
            KeyCode::Home => {
                self.select_to(0);
                TableEvent::Consumed
            }
            KeyCode::End => {
                self.select_to(usize::MAX);
                TableEvent::Consumed
            }
            KeyCode::Char('/') => {
                self.filter = Filter::Editing(LineEditor::new());
                self.rebuild();
                TableEvent::Consumed
            }
            KeyCode::Char('s') => {
                self.cycle_sort();
                TableEvent::Consumed
            }
            KeyCode::Esc if self.is_filtering() => {
                self.filter = Filter::Off;
                self.rebuild();
                TableEvent::Consumed
            }
            KeyCode::Enter => self
                .selected_row()
                .map_or(TableEvent::Ignored, TableEvent::Activated),
            _ => TableEvent::Ignored,
        }
    }

    pub fn render(&mut self, frame: &mut Frame<'_>, area: Rect, title: &str) {
        self.viewport = area;
        self.set_page(usize::from(area.height.saturating_sub(3)));
        let max_offset = self.visible.len().saturating_sub(self.page.max(1));
        self.offset = self.offset.min(max_offset);
        self.scroll_to_selection();
        let needle = self.filter_text().to_owned();
        let sort_label = self
            .sort()
            .map_or_else(String::new, |(column, descending)| {
                format!(
                    " sort:{}{}",
                    self.columns[column].title,
                    if descending { "v" } else { "^" }
                )
            });
        let block_title = format!(
            " {title} ({}/{}){sort_label} ",
            self.visible_len(),
            self.total_len()
        );
        let header = Row::new(self.columns.iter().map(|column| Cell::from(column.title)))
            .style(theme::table_header());
        let selection = self.selection();
        let rows = self
            .visible
            .iter()
            .enumerate()
            .skip(self.offset())
            .take(self.page)
            .map(|(position, &index)| {
                let row = &self.rows[index];
                let style = if position == selection {
                    theme::selected_row()
                } else {
                    Style::default()
                };
                Row::new(
                    row.cells
                        .iter()
                        .map(|cell| Cell::from(highlighted(cell, &needle))),
                )
                .style(style)
            });
        let widths: Vec<Constraint> = self.columns.iter().map(|column| column.width).collect();
        frame.render_widget(
            Table::new(rows, widths)
                .header(header)
                .column_spacing(1)
                .block(Block::default().borders(Borders::ALL).title(block_title)),
            area,
        );
        if self.is_filtering() && area.width > 6 && area.height > 1 {
            let bar = Rect {
                x: area.x + 2,
                y: area.y + area.height - 1,
                width: area.width - 4,
                height: 1,
            };
            match &self.filter {
                Filter::Editing(editor) => {
                    frame.render_widget(
                        Paragraph::new("/").style(theme::title()),
                        Rect { width: 1, ..bar },
                    );
                    let editor_area = Rect {
                        x: bar.x + 1,
                        width: bar.width - 1,
                        ..bar
                    };
                    editor.render(frame, editor_area, theme::title(), true);
                }
                Filter::Kept(text) => {
                    frame.render_widget(
                        Paragraph::new(format!("/{text}  Esc clears")).style(theme::hint()),
                        bar,
                    );
                }
                Filter::Off => {}
            }
        }
    }

    pub fn handle_mouse(&mut self, event: &InputEvent) -> TableEvent {
        let area = self.viewport;
        match *event {
            InputEvent::ScrollUp { x, y } if area.contains(Position { x, y }) => {
                self.offset = self.offset.saturating_sub(3);
                self.clamp_selection_to_window();
                TableEvent::Consumed
            }
            InputEvent::ScrollDown { x, y } if area.contains(Position { x, y }) => {
                let max_offset = self.visible.len().saturating_sub(self.page.max(1));
                self.offset = (self.offset + 3).min(max_offset);
                self.clamp_selection_to_window();
                TableEvent::Consumed
            }
            InputEvent::Click { x, y } | InputEvent::DoubleClick { x, y }
                if area.contains(Position { x, y }) =>
            {
                let double = matches!(*event, InputEvent::DoubleClick { .. });
                if y == area.y + 1 {
                    if let Some(column) = self.column_at(x) {
                        self.sort_by_column(column);
                    }
                    return TableEvent::Consumed;
                }
                if y >= area.y + 2 {
                    let position = self.offset + usize::from(y - area.y - 2);
                    if position < self.visible.len() {
                        self.selection = position;
                        if double {
                            return TableEvent::Activated(self.visible[position]);
                        }
                    }
                }
                TableEvent::Consumed
            }
            _ => TableEvent::Ignored,
        }
    }

    fn clamp_selection_to_window(&mut self) {
        let page = self.page.max(1);
        let last = self.visible.len().saturating_sub(1);
        let upper = (self.offset + page - 1).min(last);
        self.selection = self.selection.max(self.offset).min(upper);
    }

    fn column_at(&self, x: u16) -> Option<usize> {
        let inner = Rect {
            x: self.viewport.x + 1,
            y: self.viewport.y + 1,
            width: self.viewport.width.saturating_sub(2),
            height: 1,
        };
        let widths: Vec<Constraint> = self.columns.iter().map(|column| column.width).collect();
        let areas = Layout::horizontal(widths).spacing(1).split(inner);
        areas
            .iter()
            .position(|column_area| x >= column_area.x && x < column_area.x + column_area.width)
    }
}

/// Splits `text` into plain and highlighted spans around ASCII-case-insensitive
/// occurrences of `needle`.
pub fn highlighted(text: &str, needle: &str) -> Line<'static> {
    if needle.is_empty() {
        return Line::from(text.to_owned());
    }
    let mut spans = Vec::new();
    let mut cursor = 0;
    while let Some(start) = find_ci(text, needle, cursor) {
        if start > cursor {
            spans.push(Span::raw(text[cursor..start].to_owned()));
        }
        let end = start + needle.len();
        spans.push(Span::styled(
            text[start..end].to_owned(),
            theme::match_highlight(),
        ));
        cursor = end;
    }
    if spans.is_empty() {
        return Line::from(text.to_owned());
    }
    if cursor < text.len() {
        spans.push(Span::raw(text[cursor..].to_owned()));
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::InputEvent;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::layout::Constraint;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn table_with(names_and_sizes: &[(&str, u64)]) -> DataTable {
        let columns = vec![
            Column {
                title: "Name",
                width: Constraint::Min(10),
            },
            Column {
                title: "Size",
                width: Constraint::Length(10),
            },
        ];
        let mut table = DataTable::new(columns, vec![0, 1]);
        table.set_rows(
            names_and_sizes
                .iter()
                .enumerate()
                .map(|(index, (name, size))| TableRow {
                    id: index.to_string(),
                    cells: vec![(*name).to_owned(), size.to_string()],
                    keys: vec![CellKey::Text((*name).to_owned()), CellKey::Number(*size)],
                })
                .collect(),
        );
        table
    }

    fn rendered(table: &mut DataTable, width: u16, height: u16) {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|frame| table.render(frame, frame.area(), "Test"))
            .unwrap();
    }

    #[test]
    fn find_ci_is_ascii_case_insensitive_and_boundary_safe() {
        assert_eq!(find_ci("Hello World", "world", 0), Some(6));
        assert_eq!(find_ci("Hello", "hello", 0), Some(0));
        assert_eq!(find_ci("Hello", "xyz", 0), None);
        assert_eq!(find_ci("héllo", "h", 0), Some(0));
        // Non-ASCII only matches exactly; no panic on multibyte boundaries.
        assert_eq!(find_ci("héllo", "É", 0), None);
        assert_eq!(find_ci("aaa", "a", 1), Some(1));
    }

    #[test]
    fn typing_a_filter_hides_non_matching_rows() {
        let mut table = table_with(&[("kernel32.dll", 10), ("ntdll.dll", 20), ("app.exe", 30)]);
        table.handle_key(key(KeyCode::Char('/')));
        for character in "DLL".chars() {
            table.handle_key(key(KeyCode::Char(character)));
        }
        assert_eq!(table.visible_len(), 2);
        // Enter keeps the filter.
        assert_eq!(table.handle_key(key(KeyCode::Enter)), TableEvent::Consumed);
        assert!(table.is_filtering());
        assert_eq!(table.filter_text(), "DLL");
        // Esc clears the kept filter.
        table.handle_key(key(KeyCode::Esc));
        assert_eq!(table.visible_len(), 3);
        assert!(!table.is_filtering());
    }

    #[test]
    fn filter_preserves_selection_when_the_selected_row_still_matches() {
        let mut table = table_with(&[("alpha", 1), ("beta", 2), ("beta2", 3)]);
        table.handle_key(key(KeyCode::Down));
        assert_eq!(table.selected_id(), Some("1"));
        table.handle_key(key(KeyCode::Char('/')));
        for character in "beta".chars() {
            table.handle_key(key(KeyCode::Char(character)));
        }
        assert_eq!(table.selected_id(), Some("1"));
    }

    #[test]
    fn numeric_sort_uses_keys_not_cell_text() {
        let mut table = table_with(&[("a", 10), ("b", 2)]);
        // Cycle: none -> Name asc -> Name desc -> Size asc.
        table.handle_key(key(KeyCode::Char('s')));
        table.handle_key(key(KeyCode::Char('s')));
        table.handle_key(key(KeyCode::Char('s')));
        assert_eq!(table.sort(), Some((1, false)));
        table.handle_key(key(KeyCode::Home));
        assert_eq!(table.selected_id(), Some("1")); // 2 < 10 numerically
        // Size desc, then off the end of the cycle back to natural order.
        table.handle_key(key(KeyCode::Char('s')));
        assert_eq!(table.sort(), Some((1, true)));
        table.handle_key(key(KeyCode::Char('s')));
        assert_eq!(table.sort(), None);
    }

    #[test]
    fn enter_activates_the_underlying_row_index() {
        let mut table = table_with(&[("zeta", 1), ("alpha", 2)]);
        table.handle_key(key(KeyCode::Char('s'))); // Name asc: alpha first
        table.handle_key(key(KeyCode::Home));
        assert_eq!(
            table.handle_key(key(KeyCode::Enter)),
            TableEvent::Activated(1)
        );
    }

    #[test]
    fn selection_scrolls_the_window_and_pages() {
        let rows: Vec<(String, u64)> = (0..50)
            .map(|index| (format!("row{index:02}"), index))
            .collect();
        let borrowed: Vec<(&str, u64)> = rows
            .iter()
            .map(|(name, size)| (name.as_str(), *size))
            .collect();
        let mut table = table_with(&borrowed);
        table.set_page(10);
        table.handle_key(key(KeyCode::End));
        assert_eq!(table.selection(), 49);
        assert_eq!(table.offset(), 40);
        table.handle_key(key(KeyCode::PageUp));
        assert_eq!(table.selection(), 39);
        table.handle_key(key(KeyCode::Home));
        assert_eq!(table.offset(), 0);
    }

    #[test]
    fn set_rows_preserves_selection_by_id() {
        let mut table = table_with(&[("a", 1), ("b", 2), ("c", 3)]);
        table.handle_key(key(KeyCode::Down));
        table.handle_key(key(KeyCode::Down));
        assert_eq!(table.selected_id(), Some("2"));
        // New data arrives with row "2" now in front.
        table.set_rows(vec![
            TableRow {
                id: "2".into(),
                cells: vec!["c".into(), "3".into()],
                keys: vec![CellKey::Text("c".into()), CellKey::Number(3)],
            },
            TableRow {
                id: "0".into(),
                cells: vec!["a".into(), "1".into()],
                keys: vec![CellKey::Text("a".into()), CellKey::Number(1)],
            },
        ]);
        assert_eq!(table.selected_id(), Some("2"));
        assert!(table.select_id("0"));
        assert_eq!(table.selected_id(), Some("0"));
        assert!(!table.select_id("missing"));
    }

    #[test]
    fn highlighted_splits_matches_into_styled_spans() {
        let line = highlighted("kernel32.DLL loaded", "dll");
        assert_eq!(line.spans.len(), 3);
        assert_eq!(line.spans[0].content, "kernel32.");
        assert_eq!(line.spans[1].content, "DLL");
        assert_eq!(line.spans[2].content, " loaded");
        let plain = highlighted("no match", "zzz");
        assert_eq!(plain.spans.len(), 1);
    }

    #[test]
    fn rendering_is_safe_at_tiny_sizes_and_sets_the_page() {
        let mut table = table_with(&[("a", 1), ("b", 2)]);
        for (width, height) in [(1, 1), (5, 2), (12, 3), (80, 24)] {
            rendered(&mut table, width, height);
        }
        // 24 rows - 2 borders - 1 header = 21.
        assert_eq!(table.page, 21);
    }

    #[test]
    fn clicking_a_data_row_selects_it_and_double_click_activates() {
        let mut table = table_with(&[("a", 1), ("b", 2), ("c", 3)]);
        rendered(&mut table, 80, 24);
        // First data row is at y = 2; click the second row.
        assert_eq!(
            table.handle_mouse(&InputEvent::Click { x: 4, y: 3 }),
            TableEvent::Consumed
        );
        assert_eq!(table.selected_id(), Some("1"));
        assert_eq!(
            table.handle_mouse(&InputEvent::DoubleClick { x: 4, y: 4 }),
            TableEvent::Activated(2)
        );
        // Clicks outside the viewport are ignored.
        assert_eq!(
            table.handle_mouse(&InputEvent::Click { x: 90, y: 3 }),
            TableEvent::Ignored
        );
    }

    #[test]
    fn clicking_the_header_sorts_by_that_column_and_toggles() {
        let mut table = table_with(&[("b", 2), ("a", 1)]);
        rendered(&mut table, 80, 24);
        // Header row is at y = 1; x = 2 is inside the first column.
        table.handle_mouse(&InputEvent::Click { x: 2, y: 1 });
        assert_eq!(table.sort(), Some((0, false)));
        table.handle_mouse(&InputEvent::Click { x: 2, y: 1 });
        assert_eq!(table.sort(), Some((0, true)));
    }

    #[test]
    fn wheel_scrolls_and_keeps_selection_on_screen() {
        let rows: Vec<(String, u64)> = (0..50)
            .map(|index| (format!("row{index:02}"), index))
            .collect();
        let borrowed: Vec<(&str, u64)> = rows
            .iter()
            .map(|(name, size)| (name.as_str(), *size))
            .collect();
        let mut table = table_with(&borrowed);
        rendered(&mut table, 80, 13); // page = 10
        assert_eq!(table.offset(), 0);
        table.handle_mouse(&InputEvent::ScrollDown { x: 4, y: 4 });
        assert_eq!(table.offset(), 3);
        assert!(table.selection() >= table.offset());
        table.handle_mouse(&InputEvent::ScrollUp { x: 4, y: 4 });
        assert_eq!(table.offset(), 0);
    }
}
