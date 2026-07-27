//! Project launcher: create, open, or discover projects before the workspace.

use std::path::PathBuf;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Padding, Paragraph, Wrap};

use flence_protocol::ProjectSummary;

use crate::event::InputEvent;
use crate::service::{ServiceClient, normalized_input_path};
use crate::theme;
use crate::widgets::centered_rect;
use crate::widgets::file_browser::{BrowserEvent, BrowserMode, FileBrowser};
use crate::widgets::input::LineEditor;
use crate::widgets::picker::{Picker, PickerEvent, PickerItem};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LauncherAction {
    Create,
    Open,
    Discover,
}

impl LauncherAction {
    pub const ALL: [Self; 3] = [Self::Create, Self::Open, Self::Discover];

    const fn title(self) -> &'static str {
        match self {
            Self::Create => "Create project",
            Self::Open => "Open project",
            Self::Discover => "Discover projects",
        }
    }

    const fn description(self) -> &'static str {
        match self {
            Self::Create => "Initialize a new project folder",
            Self::Open => "Open an existing project folder",
            Self::Discover => "List projects under a root folder",
        }
    }
}

#[derive(Debug)]
pub enum LauncherModal {
    PathPrompt {
        action: LauncherAction,
        editor: LineEditor,
        error: Option<String>,
    },
    Browser {
        action: LauncherAction,
        browser: FileBrowser,
    },
    ProjectPicker {
        picker: Picker,
        projects: Vec<ProjectSummary>,
    },
}

#[derive(Debug)]
pub enum LauncherOutcome {
    Continue,
    Quit,
    Opened(ProjectSummary),
}

pub struct LauncherScreen {
    selection: usize,
    pub(crate) modal: Option<LauncherModal>,
    status: String,
    read_only: bool,
    option_rects: Vec<Rect>,
}

impl LauncherScreen {
    pub fn new(read_only: bool) -> Self {
        Self {
            selection: usize::from(read_only),
            modal: None,
            status: "Choose an action. A project name is derived from its folder.".into(),
            read_only,
            option_rects: Vec::new(),
        }
    }

    fn begin(&mut self, action: LauncherAction) {
        if self.read_only && action == LauncherAction::Create {
            self.status = "Create project is disabled by --read-only".into();
            return;
        }
        self.modal = Some(LauncherModal::PathPrompt {
            action,
            editor: LineEditor::new(),
            error: None,
        });
    }

    fn submit_path(
        &mut self,
        action: LauncherAction,
        path: PathBuf,
        service: &mut ServiceClient,
    ) -> LauncherOutcome {
        if path.as_os_str().is_empty() {
            self.set_prompt_error(action, "path must not be empty".into());
            return LauncherOutcome::Continue;
        }
        match action {
            LauncherAction::Create => match service.create_project(&path) {
                Ok(project) => LauncherOutcome::Opened(project),
                Err(error) => {
                    self.set_prompt_error(action, error);
                    LauncherOutcome::Continue
                }
            },
            LauncherAction::Open => match service.open_project(&path, self.read_only) {
                Ok(project) => LauncherOutcome::Opened(project),
                Err(error) => {
                    self.set_prompt_error(action, error);
                    LauncherOutcome::Continue
                }
            },
            LauncherAction::Discover => match service.discover(&path) {
                Ok(projects) if projects.is_empty() => {
                    self.set_prompt_error(
                        action,
                        format!("no projects found under {}", path.display()),
                    );
                    LauncherOutcome::Continue
                }
                Ok(projects) => {
                    let items = projects
                        .iter()
                        .map(|project| PickerItem {
                            label: project.name.clone(),
                            detail: project.path.display().to_string(),
                        })
                        .collect();
                    self.modal = Some(LauncherModal::ProjectPicker {
                        picker: Picker::new("Open discovered project", items),
                        projects,
                    });
                    LauncherOutcome::Continue
                }
                Err(error) => {
                    self.set_prompt_error(action, error);
                    LauncherOutcome::Continue
                }
            },
        }
    }

    /// Puts the error into the still-open prompt, restoring it if the browser
    /// submitted the path.
    fn set_prompt_error(&mut self, action: LauncherAction, error: String) {
        match &mut self.modal {
            Some(LauncherModal::PathPrompt { error: slot, .. }) => *slot = Some(error),
            _ => {
                self.modal = Some(LauncherModal::PathPrompt {
                    action,
                    editor: LineEditor::new(),
                    error: Some(error),
                });
            }
        }
    }

    pub fn handle(&mut self, event: InputEvent, service: &mut ServiceClient) -> LauncherOutcome {
        if let InputEvent::Key(key) = &event
            && key.modifiers.contains(KeyModifiers::CONTROL)
            && key.code == KeyCode::Char('c')
        {
            return LauncherOutcome::Quit;
        }
        if self.modal.is_some() {
            return self.handle_modal(event, service);
        }
        match event {
            InputEvent::Key(key) => self.handle_top_key(key),
            InputEvent::Click { x, y } => {
                if let Some(index) = self
                    .option_rects
                    .iter()
                    .position(|rect| rect.contains(Position { x, y }))
                {
                    self.selection = index;
                }
                LauncherOutcome::Continue
            }
            InputEvent::DoubleClick { x, y } => {
                if let Some(index) = self
                    .option_rects
                    .iter()
                    .position(|rect| rect.contains(Position { x, y }))
                {
                    self.selection = index;
                    self.begin(LauncherAction::ALL[index]);
                }
                LauncherOutcome::Continue
            }
            _ => LauncherOutcome::Continue,
        }
    }

    fn handle_top_key(&mut self, key: KeyEvent) -> LauncherOutcome {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return LauncherOutcome::Quit,
            KeyCode::Up | KeyCode::Char('k') => self.selection = self.selection.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => {
                self.selection = (self.selection + 1).min(LauncherAction::ALL.len() - 1);
            }
            KeyCode::Char('c') | KeyCode::Char('n') => self.begin(LauncherAction::Create),
            KeyCode::Char('o') => self.begin(LauncherAction::Open),
            KeyCode::Char('d') => self.begin(LauncherAction::Discover),
            KeyCode::Enter => self.begin(LauncherAction::ALL[self.selection]),
            _ => {}
        }
        LauncherOutcome::Continue
    }

    fn handle_modal(&mut self, event: InputEvent, service: &mut ServiceClient) -> LauncherOutcome {
        let modal = self.modal.take().expect("modal checked by caller");
        match modal {
            LauncherModal::PathPrompt {
                action,
                mut editor,
                error,
            } => match event {
                InputEvent::Key(key) if key.code == KeyCode::Esc => {
                    self.status = "Action cancelled".into();
                    LauncherOutcome::Continue
                }
                InputEvent::Key(key)
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.code == KeyCode::Char('o') =>
                {
                    let start = normalized_input_path(editor.value());
                    let start = if start.is_dir() {
                        start
                    } else {
                        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
                    };
                    self.modal = Some(LauncherModal::Browser {
                        action,
                        browser: FileBrowser::new(start, BrowserMode::PickDirectory),
                    });
                    LauncherOutcome::Continue
                }
                InputEvent::Key(key) if key.code == KeyCode::Enter => {
                    let path = normalized_input_path(editor.value());
                    self.modal = Some(LauncherModal::PathPrompt {
                        action,
                        editor,
                        error,
                    });
                    self.submit_path(action, path, service)
                }
                InputEvent::Key(key) => {
                    editor.handle_key(key);
                    self.modal = Some(LauncherModal::PathPrompt {
                        action,
                        editor,
                        error: None,
                    });
                    LauncherOutcome::Continue
                }
                InputEvent::Paste(text) => {
                    editor.paste(&text);
                    self.modal = Some(LauncherModal::PathPrompt {
                        action,
                        editor,
                        error: None,
                    });
                    LauncherOutcome::Continue
                }
                other => {
                    self.modal = Some(LauncherModal::PathPrompt {
                        action,
                        editor,
                        error,
                    });
                    drop(other);
                    LauncherOutcome::Continue
                }
            },
            LauncherModal::Browser {
                action,
                mut browser,
            } => {
                let browser_event = match event {
                    InputEvent::Key(key) => browser.handle_key(key),
                    ref mouse => browser.handle_mouse(mouse),
                };
                match browser_event {
                    BrowserEvent::Chosen(path) => {
                        self.modal = Some(LauncherModal::Browser { action, browser });
                        self.submit_path(action, path, service)
                    }
                    BrowserEvent::Cancelled => {
                        self.status = "Action cancelled".into();
                        LauncherOutcome::Continue
                    }
                    BrowserEvent::SwitchToPath => {
                        self.modal = Some(LauncherModal::PathPrompt {
                            action,
                            editor: LineEditor::with_value(&browser.dir().display().to_string()),
                            error: None,
                        });
                        LauncherOutcome::Continue
                    }
                    BrowserEvent::Pending => {
                        self.modal = Some(LauncherModal::Browser { action, browser });
                        LauncherOutcome::Continue
                    }
                }
            }
            LauncherModal::ProjectPicker {
                mut picker,
                projects,
            } => {
                let picker_event = match event {
                    InputEvent::Key(key) => picker.handle_key(key),
                    ref mouse => picker.handle_mouse(mouse),
                };
                match picker_event {
                    PickerEvent::Chosen(index) => {
                        let path = projects[index].path.clone();
                        match service.open_project(&path, self.read_only) {
                            Ok(project) => LauncherOutcome::Opened(project),
                            Err(error) => {
                                self.status = format!("Error: {error}");
                                LauncherOutcome::Continue
                            }
                        }
                    }
                    PickerEvent::Cancelled => {
                        self.status = "Discover cancelled".into();
                        LauncherOutcome::Continue
                    }
                    PickerEvent::Pending => {
                        self.modal = Some(LauncherModal::ProjectPicker { picker, projects });
                        LauncherOutcome::Continue
                    }
                }
            }
        }
    }

    pub fn render(&mut self, frame: &mut Frame<'_>) {
        let [header, content, footer] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        frame.render_widget(
            Paragraph::new("Create, open, or discover reverse-engineering projects")
                .style(theme::title())
                .block(Block::default().borders(Borders::ALL).title(" Flence ")),
            header,
        );
        let block = Block::default()
            .borders(Borders::ALL)
            .title(" Project launcher ")
            .padding(Padding::new(2, 2, 1, 0));
        let inner = block.inner(content);
        frame.render_widget(block, content);
        self.option_rects.clear();
        for (index, action) in LauncherAction::ALL.iter().enumerate() {
            let y = inner.y.saturating_add(index as u16 * 2);
            if y >= inner.bottom() {
                break;
            }
            let rect = Rect {
                x: inner.x,
                y,
                width: inner.width,
                height: 1,
            };
            self.option_rects.push(rect);
            let marker = if index == self.selection { ">" } else { " " };
            let style = if index == self.selection {
                theme::selected_row()
            } else {
                Style::default()
            };
            let description = if self.read_only && *action == LauncherAction::Create {
                "Disabled by --read-only"
            } else {
                action.description()
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::raw(format!(" {marker} ")),
                    Span::styled(format!("{:<20}", action.title()), theme::title()),
                    Span::raw(description),
                ]))
                .style(style),
                rect,
            );
        }
        let hint_y = inner.y.saturating_add(LauncherAction::ALL.len() as u16 * 2);
        if hint_y < inner.bottom() {
            frame.render_widget(
                Paragraph::new("c create  o open  d discover  q quit").style(theme::hint()),
                Rect {
                    x: inner.x,
                    y: hint_y,
                    width: inner.width,
                    height: 1,
                },
            );
        }
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(" Status: ", theme::title()),
                Span::raw(self.status.clone()),
            ])),
            footer,
        );
        match &mut self.modal {
            Some(LauncherModal::PathPrompt {
                action,
                editor,
                error,
            }) => {
                let area = centered_rect(74, 30, frame.area());
                frame.render_widget(Clear, area);
                let block = Block::default()
                    .borders(Borders::ALL)
                    .border_style(theme::title())
                    .title(format!(" {} ", action.title()))
                    .padding(Padding::uniform(1));
                let inner = block.inner(area);
                frame.render_widget(block, area);
                if inner.height >= 3 {
                    let [label_area, editor_area, hint_area] = Layout::vertical([
                        Constraint::Length(1),
                        Constraint::Length(1),
                        Constraint::Length(1),
                    ])
                    .areas(inner);
                    frame.render_widget(Paragraph::new("Project folder path:"), label_area);
                    editor.render(frame, editor_area, theme::title(), true);
                    let hint = error.clone().map_or_else(
                        || "Enter continue  Ctrl+O browse  Esc cancel".to_owned(),
                        |error| format!("Error: {error}"),
                    );
                    let hint_style = if error.is_some() {
                        theme::error()
                    } else {
                        theme::hint()
                    };
                    frame.render_widget(
                        Paragraph::new(hint)
                            .style(hint_style)
                            .wrap(Wrap { trim: false }),
                        hint_area,
                    );
                }
            }
            Some(LauncherModal::Browser { browser, .. }) => browser.render(frame),
            Some(LauncherModal::ProjectPicker { picker, .. }) => picker.render(frame),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::InputEvent;
    use crate::service::ServiceClient;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::fs;
    use std::path::PathBuf;

    fn key(code: KeyCode) -> InputEvent {
        InputEvent::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn type_path(
        launcher: &mut LauncherScreen,
        service: &mut ServiceClient,
        path: &str,
    ) -> LauncherOutcome {
        for character in path.chars() {
            launcher.handle(key(KeyCode::Char(character)), service);
        }
        launcher.handle(key(KeyCode::Enter), service)
    }

    fn temp_root(tag: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("flence-launcher-{tag}-{unique}"))
    }

    #[test]
    fn create_flow_types_a_path_and_opens_the_project() {
        let root = temp_root("create");
        fs::create_dir_all(&root).unwrap();
        let project_dir = root.join("newproj");
        let mut service = ServiceClient::new();
        let mut launcher = LauncherScreen::new(false);
        launcher.handle(key(KeyCode::Char('c')), &mut service);
        let outcome = type_path(
            &mut launcher,
            &mut service,
            &project_dir.display().to_string(),
        );
        match outcome {
            LauncherOutcome::Opened(project) => assert_eq!(project.name, "newproj"),
            other => panic!("expected Opened, got {other:?}"),
        }
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn quoted_paths_are_normalized_before_submission() {
        let root = temp_root("quoted");
        fs::create_dir_all(&root).unwrap();
        let project_dir = root.join("quotedproj");
        let mut service = ServiceClient::new();
        let mut launcher = LauncherScreen::new(false);
        launcher.handle(key(KeyCode::Char('c')), &mut service);
        let quoted = format!("\"{}\"", project_dir.display());
        let outcome = type_path(&mut launcher, &mut service, &quoted);
        assert!(matches!(outcome, LauncherOutcome::Opened(_)));
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn read_only_blocks_create_but_allows_open() {
        let root = temp_root("readonly");
        fs::create_dir_all(&root).unwrap();
        let project_dir = root.join("existing");
        let mut setup = ServiceClient::new();
        setup.create_project(&project_dir).unwrap();
        drop(setup);

        let mut service = ServiceClient::new();
        let mut launcher = LauncherScreen::new(true);
        launcher.handle(key(KeyCode::Char('c')), &mut service);
        assert!(
            launcher.modal.is_none(),
            "create must be disabled read-only"
        );
        launcher.handle(key(KeyCode::Char('o')), &mut service);
        let outcome = type_path(
            &mut launcher,
            &mut service,
            &project_dir.display().to_string(),
        );
        match outcome {
            LauncherOutcome::Opened(project) => assert!(project.read_only),
            other => panic!("expected Opened, got {other:?}"),
        }
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn discover_lists_projects_and_picking_one_opens_it() {
        let root = temp_root("disc");
        fs::create_dir_all(&root).unwrap();
        let mut setup = ServiceClient::new();
        setup.create_project(&root.join("projA")).unwrap();
        drop(setup);
        let mut setup2 = ServiceClient::new();
        setup2.create_project(&root.join("projB")).unwrap();
        drop(setup2);

        let mut service = ServiceClient::new();
        let mut launcher = LauncherScreen::new(false);
        launcher.handle(key(KeyCode::Char('d')), &mut service);
        let outcome = type_path(&mut launcher, &mut service, &root.display().to_string());
        assert!(matches!(outcome, LauncherOutcome::Continue));
        assert!(matches!(
            launcher.modal,
            Some(LauncherModal::ProjectPicker { .. })
        ));
        let outcome = launcher.handle(key(KeyCode::Enter), &mut service);
        assert!(matches!(outcome, LauncherOutcome::Opened(_)));
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bad_paths_report_inline_and_keep_the_modal_open() {
        let mut service = ServiceClient::new();
        let mut launcher = LauncherScreen::new(false);
        launcher.handle(key(KeyCode::Char('o')), &mut service);
        let outcome = type_path(
            &mut launcher,
            &mut service,
            "Z:\\does\\not\\exist\\anywhere",
        );
        assert!(matches!(outcome, LauncherOutcome::Continue));
        match &launcher.modal {
            Some(LauncherModal::PathPrompt { error, .. }) => assert!(error.is_some()),
            other => panic!("expected the prompt to stay open, got {other:?}"),
        }
    }

    #[test]
    fn escape_and_q_quit_and_render_is_safe_when_narrow() {
        let mut service = ServiceClient::new();
        let mut launcher = LauncherScreen::new(false);
        assert!(matches!(
            launcher.handle(key(KeyCode::Char('q')), &mut service),
            LauncherOutcome::Quit
        ));
        for (width, height) in [(1, 1), (20, 5), (80, 24)] {
            let backend = TestBackend::new(width, height);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|frame| launcher.render(frame)).unwrap();
        }
    }
}
