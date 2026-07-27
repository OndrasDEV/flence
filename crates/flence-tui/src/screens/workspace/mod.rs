//! Workspace shell: tab state, keymaps, modal stack, dispatch, status bar.

use std::path::PathBuf;

pub mod artifacts;
pub mod jobs;
pub mod overview;
pub mod results;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Padding, Paragraph, Wrap};

use flence_protocol::{
    AnalysisJob, Artifact, ArtifactId, JobId, JobPriority, JobResult, JobState, ProjectSummary,
    RuntimeBackendInfo, RuntimeBackendStatus, StringInfo,
};

use crate::event::InputEvent;
use crate::service::{ServiceClient, normalized_input_path};
use crate::theme;
use crate::widgets::centered_rect;
use crate::widgets::file_browser::{BrowserEvent, BrowserMode, FileBrowser};
use crate::widgets::input::LineEditor;
use crate::widgets::picker::{Picker, PickerEvent};
use crate::widgets::table::{DataTable, TableEvent};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tab {
    Overview,
    Artifacts,
    Jobs,
    Results,
}

impl Tab {
    pub const ALL: [Self; 4] = [Self::Overview, Self::Artifacts, Self::Jobs, Self::Results];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Artifacts => "Artifacts",
            Self::Jobs => "Jobs",
            Self::Results => "Results",
        }
    }

    const fn next(self) -> Self {
        match self {
            Self::Overview => Self::Artifacts,
            Self::Artifacts => Self::Jobs,
            Self::Jobs => Self::Results,
            Self::Results => Self::Overview,
        }
    }

    const fn previous(self) -> Self {
        match self {
            Self::Overview => Self::Results,
            Self::Artifacts => Self::Overview,
            Self::Jobs => Self::Artifacts,
            Self::Results => Self::Jobs,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ResultView {
    #[default]
    Summary,
    Sections,
    Strings,
    Functions,
    Symbols,
    Signatures,
    Runtime,
}

impl ResultView {
    pub const ALL: [Self; 7] = [
        Self::Summary,
        Self::Sections,
        Self::Strings,
        Self::Functions,
        Self::Symbols,
        Self::Signatures,
        Self::Runtime,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Summary => "Summary",
            Self::Sections => "Sections",
            Self::Strings => "Strings",
            Self::Functions => "Functions",
            Self::Symbols => "Symbols",
            Self::Signatures => "Signatures",
            Self::Runtime => "Runtime",
        }
    }

    /// Index into `Workspace::result_tables`; `None` for the summary.
    pub const fn table_index(self) -> Option<usize> {
        match self {
            Self::Summary => None,
            Self::Sections => Some(0),
            Self::Strings => Some(1),
            Self::Functions => Some(2),
            Self::Symbols => Some(3),
            Self::Signatures => Some(4),
            Self::Runtime => None,
        }
    }
}

fn analyzer_for_picker_index(index: usize) -> Option<&'static str> {
    match index {
        0 => Some("metadata-dump"),
        1 => Some("inspect-header"),
        2 => Some("runtime-trace"),
        3 => Some("runtime-windows"),
        _ => None,
    }
}

fn runtime_backend_detail(
    backends: &[RuntimeBackendInfo],
    backend_id: &str,
    label: &str,
) -> String {
    let Some(backend) = backends.iter().find(|backend| backend.id == backend_id) else {
        return format!("Unavailable: {label} backend was not reported");
    };
    match backend.status {
        RuntimeBackendStatus::Available => format!(
            "Isolated {} {} ({}, network denied)",
            backend.kind,
            backend.version.as_deref().unwrap_or("unknown"),
            backend.guest_os
        ),
        RuntimeBackendStatus::Unavailable => format!(
            "Unavailable: {}",
            backend.reason.as_deref().unwrap_or("backend probe failed")
        ),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobFilter {
    All,
    Active,
    Finished,
}

impl JobFilter {
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Active => "active",
            Self::Finished => "finished",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Active,
            Self::Active => Self::Finished,
            Self::Finished => Self::All,
        }
    }

    pub fn matches(self, state: JobState) -> bool {
        match self {
            Self::All => true,
            Self::Active => !state.is_terminal(),
            Self::Finished => state.is_terminal(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatusKind {
    Info,
    Success,
    Error,
}

#[derive(Clone, Debug)]
pub struct Status {
    pub kind: StatusKind,
    pub message: String,
}

impl Status {
    pub fn info(message: impl Into<String>) -> Self {
        Self {
            kind: StatusKind::Info,
            message: message.into(),
        }
    }

    pub fn success(message: impl Into<String>) -> Self {
        Self {
            kind: StatusKind::Success,
            message: message.into(),
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            kind: StatusKind::Error,
            message: format!("Error: {}", message.into()),
        }
    }
}

// Tasks 11-13 add variants here (anchor: MODAL-VARIANTS).
pub enum Modal {
    Help,
    ImportBrowser(FileBrowser),
    ImportPath {
        editor: LineEditor,
        error: Option<String>,
    },
    AnalyzerPicker {
        artifact_id: ArtifactId,
        picker: Picker,
    },
    PriorityPicker {
        artifact_id: ArtifactId,
        analyzer: String,
        picker: Picker,
    },
    RowDetail {
        title: String,
        fields: Vec<(String, String)>,
    },
    ConfirmCancel {
        job_id: JobId,
    },
    PatchString {
        artifact_id: ArtifactId,
        string: StringInfo,
        editor: LineEditor,
        error: Option<String>,
    },
}

// Tasks 11-13 add variants here (anchor: ACTION-VARIANTS).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceAction {
    Quit,
    NextTab,
    PreviousTab,
    ToggleHelp,
    Refresh,
    CycleJobFilter,
    BeginImport,
    BeginAnalyze,
    BeginCancelJob,
    BeginPatchString,
    ShowResultView(ResultView),
}

pub struct KeyBinding {
    pub keys: &'static [KeyCode],
    pub keys_label: &'static str,
    pub description: &'static str,
    pub hint: &'static str,
    pub action: WorkspaceAction,
    pub mutating: bool,
}

// Task 11 adds the import binding here (anchor: GLOBAL-BINDINGS).
pub const GLOBAL_BINDINGS: &[KeyBinding] = &[
    KeyBinding {
        keys: &[KeyCode::Left, KeyCode::Char('h')],
        keys_label: "h / Left",
        description: "Previous tab",
        hint: "h/l tabs",
        action: WorkspaceAction::PreviousTab,
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Right, KeyCode::Char('l')],
        keys_label: "l / Right",
        description: "Next tab",
        hint: "",
        action: WorkspaceAction::NextTab,
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Char('r')],
        keys_label: "r",
        description: "Refresh artifacts and jobs",
        hint: "r refresh",
        action: WorkspaceAction::Refresh,
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Char('?')],
        keys_label: "?",
        description: "Toggle help",
        hint: "? help",
        action: WorkspaceAction::ToggleHelp,
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Char('i'), KeyCode::Char('b')],
        keys_label: "i / b",
        description: "Import a binary or other artifact",
        hint: "i import",
        action: WorkspaceAction::BeginImport,
        mutating: true,
    },
    KeyBinding {
        keys: &[KeyCode::Char('q'), KeyCode::Esc],
        keys_label: "q / Esc",
        description: "Quit",
        hint: "q quit",
        action: WorkspaceAction::Quit,
        mutating: false,
    },
];

const RESULT_VIEW_BINDINGS: &[KeyBinding] = &[
    KeyBinding {
        keys: &[KeyCode::Char('0')],
        keys_label: "0..6",
        description: "Choose summary/sections/strings/functions/symbols/signatures/runtime",
        hint: "0-6 views",
        action: WorkspaceAction::ShowResultView(ResultView::Summary),
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Char('1')],
        keys_label: "",
        description: "",
        hint: "",
        action: WorkspaceAction::ShowResultView(ResultView::Sections),
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Char('2')],
        keys_label: "",
        description: "",
        hint: "",
        action: WorkspaceAction::ShowResultView(ResultView::Strings),
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Char('3')],
        keys_label: "",
        description: "",
        hint: "",
        action: WorkspaceAction::ShowResultView(ResultView::Functions),
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Char('4')],
        keys_label: "",
        description: "",
        hint: "",
        action: WorkspaceAction::ShowResultView(ResultView::Symbols),
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Char('5')],
        keys_label: "",
        description: "",
        hint: "",
        action: WorkspaceAction::ShowResultView(ResultView::Signatures),
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Char('6')],
        keys_label: "6",
        description: "Show runtime execution report and captured output",
        hint: "",
        action: WorkspaceAction::ShowResultView(ResultView::Runtime),
        mutating: false,
    },
    KeyBinding {
        keys: &[KeyCode::Char('e')],
        keys_label: "e",
        description: "Edit the selected string and create a patched artifact",
        hint: "e edit string",
        action: WorkspaceAction::BeginPatchString,
        mutating: true,
    },
];

// Tasks 11 and 13 add per-tab bindings here (anchor: TAB-BINDINGS).
pub fn tab_bindings(tab: Tab) -> &'static [KeyBinding] {
    match tab {
        Tab::Overview => &[],
        Tab::Artifacts => &[KeyBinding {
            keys: &[KeyCode::Char('a')],
            keys_label: "a",
            description: "Analyze the selected artifact (choose analyzer + priority)",
            hint: "a analyze",
            action: WorkspaceAction::BeginAnalyze,
            mutating: true,
        }],
        Tab::Jobs => &[
            KeyBinding {
                keys: &[KeyCode::Char('f')],
                keys_label: "f",
                description: "Cycle job state filter (all/active/finished)",
                hint: "f state",
                action: WorkspaceAction::CycleJobFilter,
                mutating: false,
            },
            KeyBinding {
                keys: &[KeyCode::Char('c')],
                keys_label: "c",
                description: "Cancel the selected job (asks to confirm)",
                hint: "c cancel",
                action: WorkspaceAction::BeginCancelJob,
                mutating: true,
            },
        ],
        Tab::Results => RESULT_VIEW_BINDINGS,
    }
}

pub struct Workspace {
    pub(crate) project: ProjectSummary,
    pub(crate) tab: Tab,
    pub(crate) artifacts: Vec<Artifact>,
    pub(crate) jobs: Vec<AnalysisJob>,
    pub(crate) artifacts_table: DataTable,
    pub(crate) jobs_table: DataTable,
    pub(crate) job_filter: JobFilter,
    pub(crate) result: Option<JobResult>,
    pub(crate) result_view: ResultView,
    pub(crate) result_tables: Vec<DataTable>,
    pub(crate) modals: Vec<Modal>,
    pub(crate) status: Status,
    pub(crate) tab_areas: [Rect; 4],
    pub(crate) view_areas: Vec<Rect>,
    should_quit: bool,
}

impl Workspace {
    pub fn new(project: ProjectSummary) -> Self {
        let status = Status::info(format!("Opened {}", project.path.display()));
        Self {
            project,
            tab: Tab::Overview,
            artifacts: Vec::new(),
            jobs: Vec::new(),
            artifacts_table: DataTable::new(artifacts::columns(), vec![0, 1, 4]),
            jobs_table: DataTable::new(jobs::columns(), vec![0, 2, 4]),
            job_filter: JobFilter::All,
            result: None,
            result_view: ResultView::Summary,
            result_tables: Vec::new(),
            modals: Vec::new(),
            status,
            tab_areas: [Rect::default(); 4],
            view_areas: Vec::new(),
            should_quit: false,
        }
    }

    pub const fn should_quit(&self) -> bool {
        self.should_quit
    }

    pub fn has_active_jobs(&self) -> bool {
        self.jobs.iter().any(|job| !job.state.is_terminal())
    }

    pub fn refresh(&mut self, service: &mut ServiceClient, announce: bool) {
        match (service.list_artifacts(), service.list_jobs()) {
            (Ok(artifacts), Ok(jobs)) => {
                self.replace_data(artifacts, jobs);
                if announce {
                    self.status = Status::success(format!(
                        "{} artifacts, {} jobs",
                        self.artifacts.len(),
                        self.jobs.len()
                    ));
                }
            }
            (Err(error), _) | (_, Err(error)) => {
                if announce {
                    self.status = Status::error(error);
                }
            }
        }
    }

    /// Rebuilds both tables from new data. Never touches the status line.
    pub fn replace_data(&mut self, artifacts: Vec<Artifact>, jobs: Vec<AnalysisJob>) {
        self.artifacts = artifacts;
        self.jobs = jobs;
        self.artifacts_table
            .set_rows(artifacts::rows(&self.artifacts));
        self.rebuild_jobs_table();
    }

    pub(crate) fn rebuild_jobs_table(&mut self) {
        let filter = self.job_filter;
        let filtered: Vec<&AnalysisJob> = self
            .jobs
            .iter()
            .filter(|job| filter.matches(job.state))
            .collect();
        self.jobs_table.set_rows(jobs::rows(&filtered));
    }

    pub(crate) fn selected_artifact(&self) -> Option<&Artifact> {
        let id = self.artifacts_table.selected_id()?;
        self.artifacts
            .iter()
            .find(|artifact| artifact.id.to_string() == id)
    }

    pub(crate) fn selected_job(&self) -> Option<&AnalysisJob> {
        let id = self.jobs_table.selected_id()?;
        self.jobs.iter().find(|job| job.id.to_string() == id)
    }

    fn selected_result_string(&self) -> Option<(ArtifactId, StringInfo)> {
        if self.result_view != ResultView::Strings {
            return None;
        }
        let table = self.result_tables.get(ResultView::Strings.table_index()?)?;
        let index = table.selected_id()?.parse::<usize>().ok()?;
        let result = self.result.as_ref()?;
        let string = result.result.metadata.as_ref()?.strings.get(index)?.clone();
        Some((result.artifact_id.clone(), string))
    }

    fn focused_table_mut(&mut self) -> Option<&mut DataTable> {
        match self.tab {
            Tab::Overview => None,
            Tab::Artifacts => Some(&mut self.artifacts_table),
            Tab::Jobs => Some(&mut self.jobs_table),
            Tab::Results => self
                .result_view
                .table_index()
                .and_then(|index| self.result_tables.get_mut(index)),
        }
    }

    fn action_for(&self, code: KeyCode) -> Option<WorkspaceAction> {
        tab_bindings(self.tab)
            .iter()
            .chain(GLOBAL_BINDINGS)
            .filter(|binding| !(self.project.read_only && binding.mutating))
            .find(|binding| binding.keys.contains(&code))
            .map(|binding| binding.action)
    }

    pub fn handle(&mut self, event: InputEvent, service: &mut ServiceClient) {
        if let InputEvent::Key(key) = &event
            && key.modifiers.contains(KeyModifiers::CONTROL)
            && key.code == KeyCode::Char('c')
        {
            self.should_quit = true;
            return;
        }
        if !self.modals.is_empty() {
            self.handle_modal(event, service);
            return;
        }
        match event {
            InputEvent::Key(key) => self.handle_key(key, service),
            InputEvent::Paste(text) => {
                if let Some(table) = self.focused_table_mut()
                    && table.is_filter_editing()
                {
                    for character in text.chars().filter(|character| !character.is_control()) {
                        table.handle_key(KeyEvent::new(
                            KeyCode::Char(character),
                            KeyModifiers::NONE,
                        ));
                    }
                }
            }
            InputEvent::Resize => {}
            ref mouse => self.handle_mouse_event(mouse, service),
        }
    }

    fn handle_key(&mut self, key: KeyEvent, service: &mut ServiceClient) {
        if let Some(table) = self.focused_table_mut() {
            match table.handle_key(key) {
                TableEvent::Consumed => return,
                TableEvent::Activated(row) => {
                    self.open_selection(row, service);
                    return;
                }
                TableEvent::Ignored => {}
            }
        }
        if let Some(action) = self.action_for(key.code) {
            self.apply(action, service);
        }
    }

    fn handle_mouse_event(&mut self, event: &InputEvent, service: &mut ServiceClient) {
        if let InputEvent::Click { x, y } | InputEvent::DoubleClick { x, y } = event
            && let Some(index) = self
                .tab_areas
                .iter()
                .position(|area| area.contains(Position { x: *x, y: *y }))
        {
            self.tab = Tab::ALL[index];
            return;
        }
        if self.tab == Tab::Results
            && let InputEvent::Click { x, y } | InputEvent::DoubleClick { x, y } = event
            && let Some(index) = self
                .view_areas
                .iter()
                .position(|area| area.contains(Position { x: *x, y: *y }))
        {
            self.result_view = ResultView::ALL[index];
            return;
        }
        if let Some(table) = self.focused_table_mut() {
            match table.handle_mouse(event) {
                TableEvent::Activated(row) => self.open_selection(row, service),
                TableEvent::Consumed | TableEvent::Ignored => {}
            }
        }
    }

    // Task 12 handles Tab::Results; Task 13 handles Tab::Jobs.
    fn open_selection(&mut self, row: usize, service: &mut ServiceClient) {
        match self.tab {
            Tab::Artifacts => {
                let Some(artifact_id) = self.artifacts.get(row).map(|artifact| artifact.id.clone())
                else {
                    return;
                };
                let latest = self
                    .jobs
                    .iter()
                    .filter(|job| job.artifact_id == artifact_id)
                    .max_by_key(|job| job.created_at.unix_millis)
                    .map(|job| job.id.to_string());
                match latest {
                    Some(job_id) => {
                        self.tab = Tab::Jobs;
                        if !self.jobs_table.select_id(&job_id) {
                            self.job_filter = JobFilter::All;
                            self.rebuild_jobs_table();
                            self.jobs_table.select_id(&job_id);
                        }
                    }
                    None => {
                        self.status =
                            Status::info("No jobs for this artifact yet. Press a to analyze it.");
                    }
                }
            }
            Tab::Results => results::open_row_detail(self, row),
            Tab::Jobs => {
                // `row` indexes the FILTERED job list the table was built from.
                let filter = self.job_filter;
                let Some(job) = self
                    .jobs
                    .iter()
                    .filter(|job| filter.matches(job.state))
                    .nth(row)
                else {
                    return;
                };
                if job.state != JobState::Completed {
                    self.status = Status::info(format!("{} has no completed result yet", job.id));
                    return;
                }
                let job_id = job.id.clone();
                match service.load_result(job_id.clone()) {
                    Ok(result) => {
                        results::install_result(self, result);
                        self.status = Status::success(format!("Loaded result for {job_id}"));
                    }
                    Err(error) => self.status = Status::error(error),
                }
            }
            Tab::Overview => {}
        }
    }

    // Tasks 11-13 add dispatch arms here (anchor: APPLY-ARMS).
    fn apply(&mut self, action: WorkspaceAction, service: &mut ServiceClient) {
        match action {
            WorkspaceAction::Quit => self.should_quit = true,
            WorkspaceAction::NextTab => self.tab = self.tab.next(),
            WorkspaceAction::PreviousTab => self.tab = self.tab.previous(),
            WorkspaceAction::ToggleHelp => self.modals.push(Modal::Help),
            WorkspaceAction::Refresh => self.refresh(service, true),
            WorkspaceAction::CycleJobFilter => {
                self.job_filter = self.job_filter.next();
                self.rebuild_jobs_table();
                self.status = Status::info(format!("Job filter: {}", self.job_filter.label()));
            }
            WorkspaceAction::BeginImport => {
                let start = std::env::current_dir().unwrap_or_else(|_| self.project.path.clone());
                self.modals.push(Modal::ImportBrowser(FileBrowser::new(
                    start,
                    BrowserMode::PickFile,
                )));
            }
            WorkspaceAction::BeginAnalyze => {
                self.tab = Tab::Artifacts;
                if let Some(artifact) = self.selected_artifact() {
                    let (oci_runtime_detail, windows_runtime_detail) =
                        match service.runtime_backends() {
                            Ok(backends) => (
                                runtime_backend_detail(&backends, "docker", "Docker"),
                                runtime_backend_detail(&backends, "hyper-v", "Hyper-V"),
                            ),
                            Err(error) => {
                                let detail = format!("Unavailable: {error}");
                                (detail.clone(), detail)
                            }
                        };
                    let picker = artifacts::begin_analyze_picker(
                        artifact,
                        &oci_runtime_detail,
                        &windows_runtime_detail,
                    );
                    let artifact_id = artifact.id.clone();
                    self.modals.push(Modal::AnalyzerPicker {
                        artifact_id,
                        picker,
                    });
                } else {
                    self.status = Status::info("No artifact selected. Import one with i first.");
                }
            }
            WorkspaceAction::BeginCancelJob => match self.selected_job() {
                Some(job) if !job.state.is_terminal() => {
                    let job_id = job.id.clone();
                    self.modals.push(Modal::ConfirmCancel { job_id });
                }
                Some(job) => {
                    self.status = Status::info(format!(
                        "{} is already {} and cannot be cancelled",
                        job.id, job.state
                    ));
                }
                None => self.status = Status::info("No job selected"),
            },
            WorkspaceAction::BeginPatchString => {
                if self.result_view != ResultView::Strings {
                    self.status = Status::info("Switch to the Strings view with 2 before editing");
                } else if let Some((artifact_id, string)) = self.selected_result_string() {
                    let editor = LineEditor::with_value(&string.value);
                    self.modals.push(Modal::PatchString {
                        artifact_id,
                        string,
                        editor,
                        error: None,
                    });
                } else {
                    self.status = Status::info("No string selected");
                }
            }
            WorkspaceAction::ShowResultView(view) => self.result_view = view,
        }
    }

    fn handle_modal(&mut self, event: InputEvent, service: &mut ServiceClient) {
        let modal = self.modals.pop().expect("modal checked by caller");
        match modal {
            Modal::Help => match event {
                InputEvent::Key(_) | InputEvent::Click { .. } | InputEvent::DoubleClick { .. } => {}
                _ => self.modals.push(Modal::Help),
            },
            Modal::ImportBrowser(mut browser) => {
                let browser_event = match event {
                    InputEvent::Key(key) => browser.handle_key(key),
                    ref mouse => browser.handle_mouse(mouse),
                };
                match browser_event {
                    BrowserEvent::Chosen(path) => {
                        self.modals.push(Modal::ImportBrowser(browser));
                        self.finish_import(path, service);
                    }
                    BrowserEvent::Cancelled => {
                        self.status = Status::info("Import cancelled");
                    }
                    BrowserEvent::SwitchToPath => {
                        self.modals.push(Modal::ImportPath {
                            editor: LineEditor::new(),
                            error: None,
                        });
                    }
                    BrowserEvent::Pending => self.modals.push(Modal::ImportBrowser(browser)),
                }
            }
            Modal::ImportPath { mut editor, error } => match event {
                InputEvent::Key(key) if key.code == KeyCode::Esc => {
                    self.status = Status::info("Import cancelled");
                }
                InputEvent::Key(key)
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.code == KeyCode::Char('o') =>
                {
                    let start =
                        std::env::current_dir().unwrap_or_else(|_| self.project.path.clone());
                    self.modals.push(Modal::ImportBrowser(FileBrowser::new(
                        start,
                        BrowserMode::PickFile,
                    )));
                }
                InputEvent::Key(key) if key.code == KeyCode::Enter => {
                    let path = normalized_input_path(editor.value());
                    self.modals.push(Modal::ImportPath { editor, error });
                    if path.as_os_str().is_empty() {
                        self.set_import_error("import path must not be empty".into());
                    } else {
                        self.finish_import(path, service);
                    }
                }
                InputEvent::Key(key) => {
                    editor.handle_key(key);
                    self.modals.push(Modal::ImportPath {
                        editor,
                        error: None,
                    });
                }
                InputEvent::Paste(text) => {
                    editor.paste(&text);
                    self.modals.push(Modal::ImportPath {
                        editor,
                        error: None,
                    });
                }
                _ => self.modals.push(Modal::ImportPath { editor, error }),
            },
            Modal::AnalyzerPicker {
                artifact_id,
                mut picker,
            } => {
                let picker_event = match event {
                    InputEvent::Key(key) => picker.handle_key(key),
                    ref mouse => picker.handle_mouse(mouse),
                };
                match picker_event {
                    PickerEvent::Chosen(index) => {
                        if let Some(analyzer) = analyzer_for_picker_index(index) {
                            self.modals.push(Modal::PriorityPicker {
                                artifact_id,
                                analyzer: analyzer.to_owned(),
                                picker: artifacts::priority_picker(),
                            });
                        } else {
                            self.status = Status::error("Unknown analyzer selection");
                        }
                    }
                    PickerEvent::Cancelled => {
                        self.status = Status::info("Analysis cancelled");
                    }
                    PickerEvent::Pending => {
                        self.modals.push(Modal::AnalyzerPicker {
                            artifact_id,
                            picker,
                        });
                    }
                }
            }
            Modal::PriorityPicker {
                artifact_id,
                analyzer,
                mut picker,
            } => {
                let picker_event = match event {
                    InputEvent::Key(key) => picker.handle_key(key),
                    ref mouse => picker.handle_mouse(mouse),
                };
                match picker_event {
                    PickerEvent::Chosen(index) => {
                        let priority = match index {
                            0 => JobPriority::Interactive,
                            1 => JobPriority::Normal,
                            _ => JobPriority::Background,
                        };
                        match service.analyze(artifact_id, &analyzer, priority) {
                            Ok(job_ids) => {
                                self.refresh(service, false);
                                self.tab = Tab::Jobs;
                                if let Some(job_id) = job_ids.first() {
                                    let id = job_id.to_string();
                                    if !self.jobs_table.select_id(&id) {
                                        self.job_filter = JobFilter::All;
                                        self.rebuild_jobs_table();
                                        self.jobs_table.select_id(&id);
                                    }
                                }
                                self.status = Status::success(format!(
                                    "{analyzer} queued; press Enter on the completed job for results"
                                ));
                            }
                            Err(error) => self.status = Status::error(error),
                        }
                    }
                    PickerEvent::Cancelled => {
                        self.status = Status::info("Analysis cancelled");
                    }
                    PickerEvent::Pending => {
                        self.modals.push(Modal::PriorityPicker {
                            artifact_id,
                            analyzer,
                            picker,
                        });
                    }
                }
            }
            Modal::RowDetail { title, fields } => match event {
                InputEvent::Key(_) | InputEvent::Click { .. } | InputEvent::DoubleClick { .. } => {}
                _ => self.modals.push(Modal::RowDetail { title, fields }),
            },
            Modal::ConfirmCancel { job_id } => match event {
                InputEvent::Key(key)
                    if key.code == KeyCode::Char('y') || key.code == KeyCode::Enter =>
                {
                    match service.cancel(job_id) {
                        Ok(job) => {
                            self.refresh(service, false);
                            self.status = Status::success(format!("{} is {}", job.id, job.state));
                        }
                        Err(error) => self.status = Status::error(error),
                    }
                }
                InputEvent::Key(key)
                    if key.code == KeyCode::Char('n') || key.code == KeyCode::Esc =>
                {
                    self.status = Status::info("Job kept");
                }
                _ => self.modals.push(Modal::ConfirmCancel { job_id }),
            },
            Modal::PatchString {
                artifact_id,
                string,
                mut editor,
                error,
            } => match event {
                InputEvent::Key(key) if key.code == KeyCode::Esc => {
                    self.status = Status::info("String patch cancelled");
                }
                InputEvent::Key(key) if key.code == KeyCode::Enter => {
                    let replacement = editor.value().to_owned();
                    match service.patch_string(artifact_id.clone(), &string, &replacement) {
                        Ok(artifact) => {
                            self.refresh(service, false);
                            self.tab = Tab::Artifacts;
                            self.artifacts_table.select_id(artifact.id.as_ref());
                            self.status = Status::success(format!(
                                "Created {}; press a to analyze the patched artifact",
                                artifact.display_name
                            ));
                        }
                        Err(error) => self.modals.push(Modal::PatchString {
                            artifact_id,
                            string,
                            editor,
                            error: Some(error),
                        }),
                    }
                }
                InputEvent::Key(key) => {
                    editor.handle_key(key);
                    self.modals.push(Modal::PatchString {
                        artifact_id,
                        string,
                        editor,
                        error: None,
                    });
                }
                InputEvent::Paste(text) => {
                    editor.paste(&text);
                    self.modals.push(Modal::PatchString {
                        artifact_id,
                        string,
                        editor,
                        error: None,
                    });
                }
                _ => self.modals.push(Modal::PatchString {
                    artifact_id,
                    string,
                    editor,
                    error,
                }),
            },
        }
    }

    /// Imports and, on success, closes the import modal, focuses the new
    /// artifact, and announces. On failure the modal stays with inline error.
    fn finish_import(&mut self, path: PathBuf, service: &mut ServiceClient) {
        match service.import(&path) {
            Ok(artifact) => {
                self.modals.pop();
                self.refresh(service, false);
                self.tab = Tab::Artifacts;
                self.artifacts_table.select_id(artifact.id.as_ref());
                self.status = Status::success(format!(
                    "Imported {}; press a to analyze it",
                    artifact.display_name
                ));
            }
            Err(error) => self.set_import_error(error),
        }
    }

    fn set_import_error(&mut self, error: String) {
        match self.modals.last_mut() {
            Some(Modal::ImportPath { error: slot, .. }) => *slot = Some(error),
            Some(Modal::ImportBrowser(browser)) => browser.set_error(error),
            _ => self.status = Status::error(error),
        }
    }

    pub fn render(&mut self, frame: &mut Frame<'_>) {
        let [header, content, status_area] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        self.render_tab_bar(frame, header);
        match self.tab {
            Tab::Overview => overview::render(self, frame, content),
            Tab::Artifacts => artifacts::render(self, frame, content),
            Tab::Jobs => jobs::render(self, frame, content),
            Tab::Results => results::render(self, frame, content),
        }
        self.render_status(frame, status_area);
        // Task 12 adds `Modal::RowDetail` rendering; Task 11 adds pickers/browser.
        if let Some(modal) = self.modals.last_mut() {
            match modal {
                Modal::Help => render_help(frame, self.tab),
                Modal::ImportBrowser(browser) => browser.render(frame),
                Modal::ImportPath { editor, error } => {
                    render_import_path(frame, editor, error.as_deref());
                }
                Modal::AnalyzerPicker { picker, .. } | Modal::PriorityPicker { picker, .. } => {
                    picker.render(frame);
                }
                Modal::RowDetail { title, fields } => render_row_detail(frame, title, fields),
                Modal::ConfirmCancel { job_id } => render_confirm_cancel(frame, job_id),
                Modal::PatchString {
                    string,
                    editor,
                    error,
                    ..
                } => render_patch_string(frame, string, editor, error.as_deref()),
            }
        }
    }

    fn render_tab_bar(&mut self, frame: &mut Frame<'_>, area: Rect) {
        let title = format!(" Flence - {} ", self.project.name);
        let block = Block::default().borders(Borders::ALL).title(title);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if inner.height == 0 {
            return;
        }
        let mut x = inner.x.saturating_add(1);
        let mut spans = vec![Span::raw(" ")];
        for (index, tab) in Tab::ALL.iter().enumerate() {
            let label = format!(" {} ", tab.label());
            let width = label.len() as u16;
            self.tab_areas[index] = Rect {
                x,
                y: inner.y,
                width: width.min(inner.width.saturating_sub(x.saturating_sub(inner.x))),
                height: 1,
            };
            let style = if *tab == self.tab {
                theme::title()
            } else {
                theme::hint()
            };
            spans.push(Span::styled(label, style));
            spans.push(Span::raw("  "));
            x = x.saturating_add(width + 2);
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), inner);
    }

    fn render_status(&self, frame: &mut Frame<'_>, area: Rect) {
        let access = if self.project.read_only { "RO" } else { "RW" };
        let status_style = match self.status.kind {
            StatusKind::Info => theme::hint(),
            StatusKind::Success => theme::success(),
            StatusKind::Error => theme::error(),
        };
        let hints = self.footer_hints();
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(format!(" [{access}] "), theme::success()),
                Span::styled(self.status.message.clone(), status_style),
                Span::styled(format!("   {hints}"), theme::hint()),
            ])),
            area,
        );
    }

    fn footer_hints(&self) -> String {
        let mut hints: Vec<&str> = Vec::new();
        if self.focused_table_mut_hint() {
            hints.push("/ filter");
            hints.push("s sort");
        }
        for binding in tab_bindings(self.tab).iter().chain(GLOBAL_BINDINGS) {
            if binding.hint.is_empty() || (self.project.read_only && binding.mutating) {
                continue;
            }
            hints.push(binding.hint);
        }
        hints.join("  ")
    }

    /// True when the active tab has a table (used only for hints; avoids a
    /// mutable borrow in render).
    fn focused_table_mut_hint(&self) -> bool {
        match self.tab {
            Tab::Overview => false,
            Tab::Artifacts | Tab::Jobs => true,
            Tab::Results => self.result_view.table_index().is_some(),
        }
    }
}

fn render_confirm_cancel(frame: &mut Frame<'_>, job_id: &JobId) {
    let area = centered_rect(60, 24, frame.area());
    frame.render_widget(Clear, area);
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(format!("Cancel {job_id}?")),
            Line::from(""),
            Line::from("y / Enter confirm    n / Esc keep").style(theme::hint()),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(theme::error())
                .title(" Confirm cancellation ")
                .padding(Padding::uniform(1)),
        )
        .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_row_detail(frame: &mut Frame<'_>, title: &str, fields: &[(String, String)]) {
    let area = centered_rect(76, 70, frame.area());
    frame.render_widget(Clear, area);
    let mut lines = Vec::new();
    for (name, value) in fields {
        lines.push(Line::from(vec![
            Span::styled(format!("{name:<14}"), theme::title()),
            Span::raw(value.clone()),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from("Any key closes").style(theme::hint()));
    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(theme::title())
                    .title(format!(" {title} "))
                    .padding(Padding::uniform(1)),
            )
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_patch_string(
    frame: &mut Frame<'_>,
    string: &StringInfo,
    editor: &LineEditor,
    error: Option<&str>,
) {
    let area = centered_rect(78, 45, frame.area());
    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::title())
        .title(" Edit string (creates a new artifact) ")
        .padding(Padding::uniform(1));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let [
        details_area,
        original_area,
        label_area,
        editor_area,
        hint_area,
    ] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .areas(inner);
    frame.render_widget(
        Paragraph::new(format!(
            "Offset 0x{:x}  {}  exactly {} bytes",
            string.file_offset,
            crate::format::encoding_label(string.encoding),
            string.byte_length
        ))
        .style(theme::hint()),
        details_area,
    );
    frame.render_widget(
        Paragraph::new(format!(
            "Original: {}",
            crate::format::escaped(&string.value)
        )),
        original_area,
    );
    frame.render_widget(Paragraph::new("Replacement:"), label_area);
    editor.render(frame, editor_area, theme::title(), true);
    let (text, style) = match error {
        Some(error) => (format!("Error: {error}"), theme::error()),
        None => (
            "Enter create patched artifact  Esc cancel".to_owned(),
            theme::hint(),
        ),
    };
    frame.render_widget(
        Paragraph::new(text).style(style).wrap(Wrap { trim: false }),
        hint_area,
    );
}

fn render_import_path(
    frame: &mut Frame<'_>,
    editor: &crate::widgets::input::LineEditor,
    error: Option<&str>,
) {
    let area = centered_rect(74, 30, frame.area());
    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::title())
        .title(" Import binary ")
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
        frame.render_widget(Paragraph::new("Path to binary or artifact:"), label_area);
        editor.render(frame, editor_area, theme::title(), true);
        let (text, style) = match error {
            Some(error) => (format!("Error: {error}"), theme::error()),
            None => (
                "Enter import  Ctrl+O browse  Esc cancel".to_owned(),
                theme::hint(),
            ),
        };
        frame.render_widget(
            Paragraph::new(text).style(style).wrap(Wrap { trim: false }),
            hint_area,
        );
    }
}

fn render_help(frame: &mut Frame<'_>, tab: Tab) {
    let area = centered_rect(70, 80, frame.area());
    frame.render_widget(Clear, area);
    let mut lines = vec![Line::from("Global").style(theme::title()), Line::from("")];
    for binding in GLOBAL_BINDINGS {
        if !binding.keys_label.is_empty() {
            lines.push(help_line(binding.keys_label, binding.description));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(format!("Tab: {}", tab.label())).style(theme::title()));
    lines.push(Line::from(""));
    for binding in tab_bindings(tab) {
        if !binding.keys_label.is_empty() {
            lines.push(help_line(binding.keys_label, binding.description));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from("Tables").style(theme::title()));
    lines.push(Line::from(""));
    lines.push(help_line("j/k Up/Down", "Move selection"));
    lines.push(help_line("PgUp/PgDn", "Page"));
    lines.push(help_line("Home/End", "Jump to first/last row"));
    lines.push(help_line("/", "Filter rows (Enter keeps, Esc clears)"));
    lines.push(help_line("s", "Cycle sort orders; click a header to sort"));
    lines.push(help_line("Enter", "Open the selected row"));
    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(theme::title())
                    .title(" Help ")
                    .padding(Padding::uniform(1)),
            )
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn help_line(keys: &str, description: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{keys:<15}"), theme::title()),
        Span::raw(description.to_owned()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::InputEvent;
    use crate::service::ServiceClient;
    use flence_protocol::{
        AnalysisJob, ArtifactId, ContentDigest, JobId, JobPriority, JobState, ProjectId,
        ProjectSummary, RuntimeBackendInfo, RuntimeBackendStatus,
    };
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::fs;
    use std::path::PathBuf;

    fn key(code: KeyCode) -> InputEvent {
        InputEvent::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn analyzer_picker_maps_windows_runtime_explicitly() {
        assert_eq!(analyzer_for_picker_index(0), Some("metadata-dump"));
        assert_eq!(analyzer_for_picker_index(1), Some("inspect-header"));
        assert_eq!(analyzer_for_picker_index(2), Some("runtime-trace"));
        assert_eq!(analyzer_for_picker_index(3), Some("runtime-windows"));
        assert_eq!(analyzer_for_picker_index(4), None);
    }

    #[test]
    fn runtime_backend_details_are_selected_by_backend_id() {
        let backends = vec![
            RuntimeBackendInfo {
                id: "docker".into(),
                kind: "oci-container".into(),
                status: RuntimeBackendStatus::Unavailable,
                version: None,
                reason: Some("Docker stopped".into()),
                guest_os: "linux".into(),
                guest_architecture: "x86_64".into(),
            },
            RuntimeBackendInfo {
                id: "hyper-v".into(),
                kind: "virtual-machine".into(),
                status: RuntimeBackendStatus::Available,
                version: Some("10.0".into()),
                reason: None,
                guest_os: "windows".into(),
                guest_architecture: "x86_64".into(),
            },
        ];
        assert_eq!(
            runtime_backend_detail(&backends, "docker", "Docker"),
            "Unavailable: Docker stopped"
        );
        assert_eq!(
            runtime_backend_detail(&backends, "hyper-v", "Hyper-V"),
            "Isolated virtual-machine 10.0 (windows, network denied)"
        );
        assert_eq!(
            runtime_backend_detail(&backends, "missing", "Missing"),
            "Unavailable: Missing backend was not reported"
        );
    }

    fn project(read_only: bool) -> ProjectSummary {
        ProjectSummary {
            id: ProjectId::new("project-test").unwrap(),
            name: "Test".into(),
            path: PathBuf::from("test"),
            read_only,
        }
    }

    fn job(id: &str, state: JobState) -> AnalysisJob {
        let mut job = AnalysisJob::new(
            JobId::new(id).unwrap(),
            ProjectId::new("project-test").unwrap(),
            ArtifactId::new("artifact-test").unwrap(),
            "metadata-dump",
            "1",
            ContentDigest::from_sha256_bytes([0; 32]),
            JobPriority::Interactive,
        )
        .unwrap();
        job.state = state;
        job
    }

    #[test]
    fn tabs_wrap_in_both_directions() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        workspace.handle(key(KeyCode::Char('l')), &mut service);
        assert_eq!(workspace.tab, Tab::Artifacts);
        workspace.handle(key(KeyCode::Char('l')), &mut service);
        workspace.handle(key(KeyCode::Char('l')), &mut service);
        assert_eq!(workspace.tab, Tab::Results);
        workspace.handle(key(KeyCode::Char('l')), &mut service);
        assert_eq!(workspace.tab, Tab::Overview);
        workspace.handle(key(KeyCode::Char('h')), &mut service);
        assert_eq!(workspace.tab, Tab::Results);
    }

    #[test]
    fn control_c_and_q_quit() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        workspace.handle(
            InputEvent::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            &mut service,
        );
        assert!(workspace.should_quit());
        let mut workspace = Workspace::new(project(false));
        workspace.handle(key(KeyCode::Char('q')), &mut service);
        assert!(workspace.should_quit());
    }

    #[test]
    fn job_filter_cycles_and_filters_the_table() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        workspace.replace_data(
            Vec::new(),
            vec![
                job("job-queued", JobState::Queued),
                job("job-done", JobState::Completed),
            ],
        );
        workspace.tab = Tab::Jobs;
        assert_eq!(workspace.jobs_table.visible_len(), 2);
        workspace.handle(key(KeyCode::Char('f')), &mut service);
        assert_eq!(workspace.job_filter, JobFilter::Active);
        assert_eq!(workspace.jobs_table.visible_len(), 1);
        assert_eq!(workspace.jobs_table.selected_id(), Some("job-queued"));
        workspace.handle(key(KeyCode::Char('f')), &mut service);
        assert_eq!(workspace.job_filter, JobFilter::Finished);
        assert_eq!(workspace.jobs_table.selected_id(), Some("job-done"));
        workspace.handle(key(KeyCode::Char('f')), &mut service);
        assert_eq!(workspace.job_filter, JobFilter::All);
    }

    #[test]
    fn table_keys_take_precedence_over_the_quit_binding_while_filtering() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        workspace.replace_data(
            Vec::new(),
            vec![
                job("job-one", JobState::Queued),
                job("job-two", JobState::Queued),
            ],
        );
        workspace.tab = Tab::Jobs;
        workspace.handle(key(KeyCode::Char('/')), &mut service);
        // While the filter line is editing, plain letters go into the filter,
        // and Esc clears the filter instead of quitting.
        workspace.handle(key(KeyCode::Char('q')), &mut service);
        assert!(!workspace.should_quit());
        assert_eq!(workspace.jobs_table.filter_text(), "q");
        workspace.handle(key(KeyCode::Esc), &mut service);
        assert!(!workspace.should_quit());
        assert!(!workspace.jobs_table.is_filtering());
    }

    #[test]
    fn help_overlay_toggles_and_lists_bindings() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        workspace.handle(key(KeyCode::Char('?')), &mut service);
        assert!(matches!(workspace.modals.last(), Some(Modal::Help)));
        workspace.handle(key(KeyCode::Esc), &mut service);
        assert!(workspace.modals.is_empty());
        assert!(
            GLOBAL_BINDINGS
                .iter()
                .any(|binding| binding.action == WorkspaceAction::Refresh)
        );
        assert!(
            tab_bindings(Tab::Jobs)
                .iter()
                .any(|binding| binding.action == WorkspaceAction::CycleJobFilter)
        );
    }

    #[test]
    fn silent_refresh_never_overwrites_the_status_line() {
        let mut workspace = Workspace::new(project(false));
        workspace.status = Status {
            kind: StatusKind::Error,
            message: "something failed".into(),
        };
        workspace.replace_data(Vec::new(), Vec::new());
        assert_eq!(workspace.status.message, "something failed");
    }

    #[test]
    fn rendering_is_safe_on_every_tab_at_narrow_sizes() {
        let mut workspace = Workspace::new(project(true));
        workspace.replace_data(Vec::new(), vec![job("job-render", JobState::Running)]);
        for tab in Tab::ALL {
            workspace.tab = tab;
            for (width, height) in [(1, 1), (12, 3), (20, 5), (80, 24)] {
                let backend = TestBackend::new(width, height);
                let mut terminal = Terminal::new(backend).unwrap();
                terminal.draw(|frame| workspace.render(frame)).unwrap();
            }
        }
        workspace.modals.push(Modal::Help);
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| workspace.render(frame)).unwrap();
    }

    #[test]
    fn clicking_the_tab_bar_switches_tabs() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| workspace.render(frame)).unwrap();
        let jobs_rect = workspace.tab_areas[2];
        workspace.handle(
            InputEvent::Click {
                x: jobs_rect.x + 1,
                y: jobs_rect.y,
            },
            &mut service,
        );
        assert_eq!(workspace.tab, Tab::Jobs);
    }

    fn temp_root(tag: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("flence-ws-{tag}-{unique}"))
    }

    /// A workspace wired to a real service with an open temp project.
    fn live_workspace(tag: &str) -> (Workspace, ServiceClient, PathBuf) {
        let root = temp_root(tag);
        fs::create_dir_all(&root).unwrap();
        let mut service = ServiceClient::new();
        let opened = service.create_project(&root.join("proj")).unwrap();
        let workspace = Workspace::new(opened);
        (workspace, service, root)
    }

    #[test]
    fn read_only_hides_the_import_binding() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(true));
        workspace.handle(key(KeyCode::Char('i')), &mut service);
        assert!(workspace.modals.is_empty());
        let mut workspace = Workspace::new(project(false));
        workspace.handle(key(KeyCode::Char('i')), &mut service);
        assert!(matches!(
            workspace.modals.last(),
            Some(Modal::ImportBrowser(_))
        ));
    }

    #[test]
    fn typed_path_import_adds_and_focuses_the_artifact() {
        let (mut workspace, mut service, root) = live_workspace("import");
        let sample = root.join("sample.bin");
        fs::write(&sample, b"MZ\x90\x00import-me").unwrap();
        workspace.handle(key(KeyCode::Char('i')), &mut service);
        // Switch from browser to typed entry.
        workspace.handle(
            InputEvent::Key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL)),
            &mut service,
        );
        assert!(matches!(
            workspace.modals.last(),
            Some(Modal::ImportPath { .. })
        ));
        for character in sample.display().to_string().chars() {
            workspace.handle(key(KeyCode::Char(character)), &mut service);
        }
        workspace.handle(key(KeyCode::Enter), &mut service);
        assert!(workspace.modals.is_empty());
        assert_eq!(workspace.tab, Tab::Artifacts);
        assert_eq!(workspace.artifacts.len(), 1);
        assert!(workspace.artifacts_table.selected_id().is_some());
        assert_eq!(workspace.status.kind, StatusKind::Success);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bad_import_path_reports_inline_and_keeps_the_modal() {
        let (mut workspace, mut service, root) = live_workspace("badimport");
        workspace.handle(key(KeyCode::Char('i')), &mut service);
        workspace.handle(
            InputEvent::Key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL)),
            &mut service,
        );
        for character in "Z:\\missing\\file.bin".chars() {
            workspace.handle(key(KeyCode::Char(character)), &mut service);
        }
        workspace.handle(key(KeyCode::Enter), &mut service);
        match workspace.modals.last() {
            Some(Modal::ImportPath { error, .. }) => assert!(error.is_some()),
            other => panic!(
                "expected the import prompt to stay open, got nothing: {:?}",
                other.is_some()
            ),
        }
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn analyze_walks_analyzer_then_priority_and_queues_the_job() {
        let (mut workspace, mut service, root) = live_workspace("analyze");
        let sample = root.join("sample.bin");
        fs::write(&sample, b"MZ\x90\x00analyze-me").unwrap();
        let artifact = service.import(&sample).unwrap();
        workspace.refresh(&mut service, false);
        workspace.tab = Tab::Artifacts;
        workspace.artifacts_table.select_id(artifact.id.as_ref());
        workspace.handle(key(KeyCode::Char('a')), &mut service);
        assert!(matches!(
            workspace.modals.last(),
            Some(Modal::AnalyzerPicker { .. })
        ));
        workspace.handle(key(KeyCode::Enter), &mut service); // metadata-dump (preselected)
        assert!(matches!(
            workspace.modals.last(),
            Some(Modal::PriorityPicker { .. })
        ));
        workspace.handle(key(KeyCode::Enter), &mut service); // interactive (preselected)
        assert!(workspace.modals.is_empty());
        assert_eq!(workspace.tab, Tab::Jobs);
        assert_eq!(workspace.jobs.len(), 1);
        assert_eq!(workspace.jobs[0].analyzer, "metadata-dump");
        assert!(workspace.jobs_table.selected_id().is_some());
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn enter_on_an_artifact_jumps_to_its_latest_job() {
        let (mut workspace, mut service, root) = live_workspace("jump");
        let sample = root.join("sample.bin");
        fs::write(&sample, b"MZ\x90\x00jump-me").unwrap();
        let artifact = service.import(&sample).unwrap();
        let job_ids = service
            .analyze(
                artifact.id.clone(),
                "metadata-dump",
                flence_protocol::JobPriority::Interactive,
            )
            .unwrap();
        workspace.refresh(&mut service, false);
        workspace.tab = Tab::Artifacts;
        workspace.artifacts_table.select_id(artifact.id.as_ref());
        workspace.handle(key(KeyCode::Enter), &mut service);
        assert_eq!(workspace.tab, Tab::Jobs);
        assert_eq!(
            workspace.jobs_table.selected_id(),
            Some(job_ids[0].to_string().as_str())
        );
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    fn sample_result() -> flence_protocol::JobResult {
        use flence_protocol::*;
        let digest = ContentDigest::from_sha256_bytes([7; 32]);
        JobResult {
            job_id: JobId::new("job-sample").unwrap(),
            artifact_id: ArtifactId::new("artifact-sample").unwrap(),
            result_digest: digest.clone(),
            created_at: Timestamp::from_unix_millis(1_704_067_200_000),
            result: WorkerAnalysisResult {
                input_digest: digest.clone(),
                analyzer: "metadata-dump".into(),
                analyzer_version: "1".into(),
                config_digest: digest,
                format: BinaryFormat::Pe,
                architecture: Architecture::X86_64,
                endianness: Endianness::Little,
                image_base: Some(0x1_4000_0000),
                diagnostics: Vec::new(),
                metadata: Some(MetadataDump {
                    scanned_bytes: 4096,
                    entry_point: Some(0x1_4000_1000),
                    sections: vec![SectionInfo {
                        name: ".text".into(),
                        file_offset: Some(0x400),
                        file_size: 512,
                        virtual_address: 0x1000,
                        virtual_size: 512,
                        kind: "code".into(),
                    }],
                    strings: vec![
                        StringInfo {
                            file_offset: 0x10,
                            virtual_address: Some(0x1_4000_1010),
                            section: Some(".text".into()),
                            encoding: StringEncoding::Ascii,
                            byte_length: 12,
                            value: "hello world!".into(),
                        },
                        StringInfo {
                            file_offset: 0x40,
                            virtual_address: None,
                            section: None,
                            encoding: StringEncoding::Utf16Le,
                            byte_length: 8,
                            value: "wide".into(),
                        },
                    ],
                    symbols: vec![
                        SymbolInfo {
                            name: "main".into(),
                            kind: SymbolKind::Function,
                            exported: true,
                            file_offset: Some(0x400),
                            virtual_address: Some(0x1_4000_1000),
                            size: Some(64),
                            section: Some(".text".into()),
                            signature: Some(ByteSignature {
                                byte_length: 4,
                                pattern: "55 8b ec 83".into(),
                            }),
                        },
                        SymbolInfo {
                            name: "global_data".into(),
                            kind: SymbolKind::Data,
                            exported: false,
                            file_offset: None,
                            virtual_address: Some(0x1_4000_2000),
                            size: None,
                            section: Some(".data".into()),
                            signature: None,
                        },
                    ],
                    truncation: DumpTruncation {
                        sections: false,
                        strings: true,
                        symbols: false,
                    },
                }),
                runtime: None,
            },
        }
    }

    fn sample_runtime_result() -> flence_protocol::JobResult {
        use flence_protocol::*;
        let mut result = sample_result();
        result.result.analyzer = "runtime-trace".into();
        result.result.metadata = None;
        result.result.runtime = Some(Box::new(RuntimeReport {
            backend: "docker".into(),
            backend_version: "29.1.3".into(),
            image: format!("sha256:{}", "a".repeat(64)),
            guest_os: "linux".into(),
            policy: RuntimePolicy {
                network_enabled: false,
                read_only_root: true,
                memory_mib: 256,
                cpu_millis: 1_000,
                pids_limit: 64,
                timeout_ms: 15_000,
                output_limit_bytes: 65_536,
            },
            arguments: Vec::new(),
            exit_code: Some(0),
            timed_out: false,
            duration_ms: 42,
            stdout: "runtime output".into(),
            stderr: "trace output".into(),
            stdout_truncated: false,
            stderr_truncated: false,
        }));
        result
    }

    #[test]
    fn runtime_results_have_summary_and_captured_output_views() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        results::install_result(&mut workspace, sample_runtime_result());
        workspace.handle(key(KeyCode::Char('6')), &mut service);
        assert_eq!(workspace.result_view, ResultView::Runtime);
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| workspace.render(frame)).unwrap();
    }

    #[test]
    fn installing_a_result_builds_all_view_tables() {
        let mut workspace = Workspace::new(project(false));
        results::install_result(&mut workspace, sample_result());
        assert_eq!(workspace.tab, Tab::Results);
        assert_eq!(workspace.result_view, ResultView::Summary);
        assert_eq!(workspace.result_tables.len(), 5);
        let table_len =
            |view: ResultView| workspace.result_tables[view.table_index().unwrap()].visible_len();
        assert_eq!(table_len(ResultView::Sections), 1);
        assert_eq!(table_len(ResultView::Strings), 2);
        assert_eq!(table_len(ResultView::Functions), 1);
        assert_eq!(table_len(ResultView::Symbols), 2);
        assert_eq!(table_len(ResultView::Signatures), 1);
    }

    #[test]
    fn digit_keys_switch_result_views_and_filtering_works() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        results::install_result(&mut workspace, sample_result());
        workspace.handle(key(KeyCode::Char('2')), &mut service);
        assert_eq!(workspace.result_view, ResultView::Strings);
        workspace.handle(key(KeyCode::Char('/')), &mut service);
        for character in "wide".chars() {
            workspace.handle(key(KeyCode::Char(character)), &mut service);
        }
        let strings_table = &workspace.result_tables[ResultView::Strings.table_index().unwrap()];
        assert_eq!(strings_table.visible_len(), 1);
    }

    #[test]
    fn enter_on_a_result_row_opens_an_untruncated_detail_popup() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        results::install_result(&mut workspace, sample_result());
        workspace.handle(key(KeyCode::Char('5')), &mut service); // Signatures
        workspace.handle(key(KeyCode::Enter), &mut service);
        match workspace.modals.last() {
            Some(Modal::RowDetail { title, fields }) => {
                assert!(title.contains("main"));
                assert!(
                    fields
                        .iter()
                        .any(|(name, value)| { name == "Pattern" && value == "55 8b ec 83" })
                );
            }
            _ => panic!("expected a row-detail popup"),
        }
        // Any key closes it.
        workspace.handle(key(KeyCode::Enter), &mut service);
        assert!(workspace.modals.is_empty());
    }

    #[test]
    fn edit_on_a_string_opens_a_prefilled_patch_modal() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        results::install_result(&mut workspace, sample_result());
        workspace.handle(key(KeyCode::Char('2')), &mut service);
        workspace.handle(key(KeyCode::Char('e')), &mut service);
        match workspace.modals.last() {
            Some(Modal::PatchString {
                string,
                editor,
                error,
                ..
            }) => {
                assert_eq!(string.file_offset, 0x10);
                assert_eq!(editor.value(), "hello world!");
                assert!(error.is_none());
            }
            _ => panic!("expected the string patch modal"),
        }

        for _ in 0..1 {
            workspace.handle(key(KeyCode::Backspace), &mut service);
        }
        workspace.handle(key(KeyCode::Enter), &mut service);
        match workspace.modals.last() {
            Some(Modal::PatchString { error, .. }) => {
                assert!(
                    error
                        .as_deref()
                        .is_some_and(|value| value.contains("exactly 12"))
                );
            }
            _ => panic!("invalid replacement should keep the patch modal open"),
        }
    }

    #[test]
    fn patching_a_string_creates_and_focuses_a_new_artifact() {
        let (mut workspace, mut service, root) = live_workspace("patch-string");
        let sample = root.join("sample.bin");
        let mut bytes = vec![0_u8; 0x10];
        bytes.extend_from_slice(b"hello world!");
        fs::write(&sample, bytes).unwrap();
        let artifact = service.import(&sample).unwrap();
        let mut result = sample_result();
        result.artifact_id = artifact.id;
        results::install_result(&mut workspace, result);
        workspace.handle(key(KeyCode::Char('2')), &mut service);
        workspace.handle(key(KeyCode::Char('e')), &mut service);
        for _ in 0..12 {
            workspace.handle(key(KeyCode::Backspace), &mut service);
        }
        for character in "access okay!".chars() {
            workspace.handle(key(KeyCode::Char(character)), &mut service);
        }
        workspace.handle(key(KeyCode::Enter), &mut service);

        assert!(workspace.modals.is_empty());
        assert_eq!(workspace.tab, Tab::Artifacts);
        assert_eq!(workspace.artifacts.len(), 2);
        assert!(workspace.artifacts_table.selected_id().is_some());
        assert_eq!(workspace.status.kind, StatusKind::Success);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn read_only_results_hide_the_patch_binding() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(true));
        results::install_result(&mut workspace, sample_result());
        workspace.handle(key(KeyCode::Char('2')), &mut service);
        workspace.handle(key(KeyCode::Char('e')), &mut service);
        assert!(workspace.modals.is_empty());
    }

    #[test]
    fn results_render_with_truncation_banner_at_narrow_sizes() {
        let mut workspace = Workspace::new(project(false));
        results::install_result(&mut workspace, sample_result());
        for view in ResultView::ALL {
            workspace.result_view = view;
            for (width, height) in [(1, 1), (20, 5), (80, 24)] {
                let backend = TestBackend::new(width, height);
                let mut terminal = Terminal::new(backend).unwrap();
                terminal.draw(|frame| workspace.render(frame)).unwrap();
            }
        }
    }

    #[test]
    fn clicking_a_view_name_switches_the_view() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        results::install_result(&mut workspace, sample_result());
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| workspace.render(frame)).unwrap();
        let strings_rect = workspace.view_areas[2];
        workspace.handle(
            InputEvent::Click {
                x: strings_rect.x,
                y: strings_rect.y,
            },
            &mut service,
        );
        assert_eq!(workspace.result_view, ResultView::Strings);
    }

    #[test]
    fn cancelling_a_job_requires_confirmation() {
        let (mut workspace, mut service, root) = live_workspace("cancel");
        let sample = root.join("sample.bin");
        fs::write(&sample, b"MZ\x90\x00cancel-me").unwrap();
        let artifact = service.import(&sample).unwrap();
        service
            .analyze(
                artifact.id,
                "metadata-dump",
                flence_protocol::JobPriority::Interactive,
            )
            .unwrap();
        workspace.refresh(&mut service, false);
        workspace.tab = Tab::Jobs;
        workspace.handle(key(KeyCode::Char('c')), &mut service);
        assert!(matches!(
            workspace.modals.last(),
            Some(Modal::ConfirmCancel { .. })
        ));
        // 'n' keeps the job.
        workspace.handle(key(KeyCode::Char('n')), &mut service);
        assert!(workspace.modals.is_empty());
        assert!(!workspace.jobs[0].state.is_terminal());
        // Confirm with 'y'.
        workspace.handle(key(KeyCode::Char('c')), &mut service);
        workspace.handle(key(KeyCode::Char('y')), &mut service);
        assert!(workspace.modals.is_empty());
        // The analyzer can finish before the confirmed cancel reaches it, so a
        // completed job is legitimate. Staying queued or running would not be:
        // that would mean confirming the modal did nothing.
        assert!(
            matches!(
                workspace.jobs[0].state,
                JobState::Cancelling | JobState::Cancelled | JobState::Completed
            ),
            "unexpected state after confirming cancel: {:?}",
            workspace.jobs[0].state
        );
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cancel_is_hidden_in_read_only_and_on_finished_jobs() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(true));
        workspace.replace_data(Vec::new(), vec![job("job-ro", JobState::Queued)]);
        workspace.tab = Tab::Jobs;
        workspace.handle(key(KeyCode::Char('c')), &mut service);
        assert!(workspace.modals.is_empty(), "read-only must hide cancel");

        let mut workspace = Workspace::new(project(false));
        workspace.replace_data(Vec::new(), vec![job("job-done", JobState::Completed)]);
        workspace.tab = Tab::Jobs;
        workspace.handle(key(KeyCode::Char('c')), &mut service);
        assert!(
            workspace.modals.is_empty(),
            "terminal jobs cannot be cancelled"
        );
        assert_eq!(workspace.status.kind, StatusKind::Info);
    }

    #[test]
    fn enter_on_a_non_completed_job_explains_instead_of_loading() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        workspace.replace_data(Vec::new(), vec![job("job-running", JobState::Running)]);
        workspace.tab = Tab::Jobs;
        workspace.handle(key(KeyCode::Enter), &mut service);
        assert_eq!(workspace.tab, Tab::Jobs);
        assert!(workspace.status.message.contains("no completed result"));
    }

    #[test]
    fn enter_maps_through_the_job_state_filter() {
        let mut service = ServiceClient::new();
        let mut workspace = Workspace::new(project(false));
        workspace.replace_data(
            Vec::new(),
            vec![
                job("job-a-queued", JobState::Queued),
                job("job-b-running", JobState::Running),
            ],
        );
        workspace.tab = Tab::Jobs;
        workspace.job_filter = JobFilter::Active;
        workspace.rebuild_jobs_table();
        workspace.jobs_table.select_id("job-b-running");
        workspace.handle(key(KeyCode::Enter), &mut service);
        // The status must name the job the user actually selected.
        assert!(workspace.status.message.contains("job-b-running"));
    }
}
