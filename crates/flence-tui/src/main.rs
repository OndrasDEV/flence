mod event;
mod format;
mod screens;
mod service;
mod theme;
mod widgets;

use std::env;
use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{
    self as crossterm_event, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste,
    EnableMouseCapture,
};
use ratatui::crossterm::execute;

use event::EventReader;
use flence_protocol::ProjectSummary;
use screens::launcher::{LauncherOutcome, LauncherScreen};
use screens::workspace::Workspace;
use service::ServiceClient;

const HELP: &str = "Flence terminal interface\n\nUSAGE:\n    flence-tui [--read-only] [PROJECT_PATH]\n\nStart without a path to create, open, or discover a project inside the TUI.\n\nOPTIONS:\n    --read-only       Open projects without mutation controls\n    -h, --help        Print help";
const ACTIVE_POLL: Duration = Duration::from_millis(500);
const IDLE_POLL: Duration = Duration::from_secs(2);
const INPUT_POLL: Duration = Duration::from_millis(100);

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let Some(startup) = parse_args()? else {
        println!("{HELP}");
        return Ok(());
    };
    let mut service = ServiceClient::new();
    let project = startup
        .project_path
        .as_deref()
        .map(|path| service.open_project(path, startup.read_only))
        .transpose()?;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("the TUI requires an interactive terminal on stdin and stdout".into());
    }
    let mut terminal = TerminalSession::try_new()
        .map_err(|error| format!("could not initialize terminal: {error}"))?;
    let project = match project {
        Some(project) => project,
        None => {
            match launcher_loop(terminal.terminal_mut(), &mut service, startup.read_only)
                .map_err(|error| format!("terminal error: {error}"))?
            {
                Some(project) => project,
                None => return Ok(()),
            }
        }
    };
    workspace_loop(terminal.terminal_mut(), &mut service, project)
        .map_err(|error| format!("terminal error: {error}"))
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StartupOptions {
    project_path: Option<PathBuf>,
    read_only: bool,
}

struct TerminalSession {
    terminal: DefaultTerminal,
}

impl TerminalSession {
    fn try_new() -> io::Result<Self> {
        match ratatui::try_init() {
            Ok(terminal) => {
                if let Err(error) = execute!(io::stdout(), EnableMouseCapture, EnableBracketedPaste)
                {
                    ratatui::restore();
                    return Err(error);
                }
                Ok(Self { terminal })
            }
            Err(error) => {
                ratatui::restore();
                Err(error)
            }
        }
    }

    fn terminal_mut(&mut self) -> &mut DefaultTerminal {
        &mut self.terminal
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableMouseCapture, DisableBracketedPaste);
        ratatui::restore();
    }
}

fn parse_args() -> Result<Option<StartupOptions>, String> {
    parse_arguments(env::args_os().skip(1))
}

fn parse_arguments(
    arguments: impl IntoIterator<Item = OsString>,
) -> Result<Option<StartupOptions>, String> {
    let mut read_only = false;
    let mut path = None;
    for argument in arguments {
        if argument == "--help" || argument == "-h" {
            if path.is_some() {
                return Err("--help does not accept a project path".into());
            }
            return Ok(None);
        } else if argument == "--read-only" {
            if read_only {
                return Err("--read-only was specified more than once".into());
            }
            read_only = true;
        } else if path.replace(PathBuf::from(argument)).is_some() {
            return Err("expected one project path; run `flence-tui --help` for usage".into());
        }
    }
    Ok(Some(StartupOptions {
        project_path: path,
        read_only,
    }))
}

fn launcher_loop(
    terminal: &mut DefaultTerminal,
    service: &mut ServiceClient,
    read_only: bool,
) -> io::Result<Option<ProjectSummary>> {
    let mut launcher = LauncherScreen::new(read_only);
    let mut reader = EventReader::new();
    loop {
        terminal.draw(|frame| launcher.render(frame))?;
        if !crossterm_event::poll(INPUT_POLL)? {
            continue;
        }
        let Some(input) = reader.translate(crossterm_event::read()?, Instant::now()) else {
            continue;
        };
        match launcher.handle(input, service) {
            LauncherOutcome::Continue => {}
            LauncherOutcome::Quit => return Ok(None),
            LauncherOutcome::Opened(project) => return Ok(Some(project)),
        }
    }
}

fn workspace_loop(
    terminal: &mut DefaultTerminal,
    service: &mut ServiceClient,
    project: ProjectSummary,
) -> io::Result<()> {
    let mut workspace = Workspace::new(project);
    workspace.refresh(service, true);
    let mut reader = EventReader::new();
    let mut last_refresh = Instant::now();
    while !workspace.should_quit() {
        terminal.draw(|frame| workspace.render(frame))?;
        if crossterm_event::poll(INPUT_POLL)?
            && let Some(input) = reader.translate(crossterm_event::read()?, Instant::now())
        {
            workspace.handle(input, service);
            last_refresh = Instant::now();
        }
        let interval = if workspace.has_active_jobs() {
            ACTIVE_POLL
        } else {
            IDLE_POLL
        };
        if last_refresh.elapsed() >= interval {
            workspace.refresh(service, false);
            last_refresh = Instant::now();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_path_opens_the_project_launcher() {
        assert_eq!(
            parse_arguments(Vec::<OsString>::new()).unwrap(),
            Some(StartupOptions {
                project_path: None,
                read_only: false,
            })
        );
        assert_eq!(
            parse_arguments([OsString::from("--read-only")]).unwrap(),
            Some(StartupOptions {
                project_path: None,
                read_only: true,
            })
        );
    }

    #[test]
    fn help_and_duplicate_flags_are_validated() {
        assert_eq!(parse_arguments([OsString::from("--help")]).unwrap(), None);
        assert!(
            parse_arguments([OsString::from("--read-only"), OsString::from("--read-only")])
                .is_err()
        );
        assert!(parse_arguments([OsString::from("a"), OsString::from("b")]).is_err());
    }
}
