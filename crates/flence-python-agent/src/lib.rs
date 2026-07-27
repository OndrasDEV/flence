//! Client for Python processes that explicitly install the Flence agent.
//!
//! This crate intentionally does not use `OpenProcess`, `ptrace`, debugger
//! attachment, DLL injection, or remote threads. A target is discoverable only
//! after it starts the companion Python agent and publishes a short-lived,
//! authenticated loopback endpoint in the per-user registry directory.

use std::env;
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const MAX_CODE_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const AGENT_DIRECTORY_ENV: &str = "FLENCE_PYTHON_AGENT_DIR";

const REGISTRATION_SCHEMA: &str = "flence.python-agent.registration.v1";
const REQUEST_SCHEMA: &str = "flence.python-agent.request.v1";
const RESPONSE_SCHEMA: &str = "flence.python-agent.response.v1";
const MAX_REGISTRATION_BYTES: u64 = 16 * 1024;
const MAX_REGISTRATIONS: usize = 256;
const PROBE_TIMEOUT: Duration = Duration::from_millis(350);
const EXECUTION_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PythonProcess {
    pub pid: u32,
    pub executable: String,
    pub python_version: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PythonExecution {
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug)]
pub enum PythonAgentError {
    InvalidRegistry(String),
    Io {
        context: String,
        source: io::Error,
    },
    NoAgent(u32),
    MultipleAgents(u32),
    CodeTooLarge {
        actual: usize,
        maximum: usize,
    },
    Protocol(String),
    ExecutionFailed {
        pid: u32,
        message: String,
        stderr: String,
    },
}

impl fmt::Display for PythonAgentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRegistry(message) => {
                write!(formatter, "invalid Python agent registry: {message}")
            }
            Self::Io { context, source } => write!(formatter, "{context}: {source}"),
            Self::NoAgent(pid) => write!(
                formatter,
                "Python process {pid} has no live Flence agent; the process must explicitly call flence_agent.install()"
            ),
            Self::MultipleAgents(pid) => write!(
                formatter,
                "Python process {pid} published more than one live Flence agent"
            ),
            Self::CodeTooLarge { actual, maximum } => write!(
                formatter,
                "Python code is {actual} bytes; the maximum is {maximum} bytes"
            ),
            Self::Protocol(message) => write!(formatter, "Python agent protocol error: {message}"),
            Self::ExecutionFailed {
                pid,
                message,
                stderr,
            } => {
                write!(
                    formatter,
                    "Python execution in process {pid} failed: {message}"
                )?;
                if !stderr.is_empty() {
                    write!(formatter, "\n{stderr}")?;
                }
                Ok(())
            }
        }
    }
}

impl Error for PythonAgentError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PythonAgentClient {
    registry_directory: PathBuf,
}

impl PythonAgentClient {
    pub fn new() -> Result<Self, PythonAgentError> {
        Self::with_registry_directory(default_registry_directory()?)
    }

    pub fn with_registry_directory(
        registry_directory: impl Into<PathBuf>,
    ) -> Result<Self, PythonAgentError> {
        let registry_directory = registry_directory.into();
        if !registry_directory.is_absolute() {
            return Err(PythonAgentError::InvalidRegistry(
                "the registry directory must be an absolute path".into(),
            ));
        }
        Ok(Self { registry_directory })
    }

    #[must_use]
    pub fn registry_directory(&self) -> &Path {
        &self.registry_directory
    }

    pub fn discover(&self) -> Result<Vec<PythonProcess>, PythonAgentError> {
        let mut processes = Vec::new();
        for agent in self.live_agents(None)? {
            processes.push(PythonProcess {
                pid: agent.registration.pid,
                executable: agent.registration.executable,
                python_version: agent.registration.python_version,
            });
        }
        processes.sort_by_key(|process| process.pid);
        Ok(processes)
    }

    pub fn execute(&self, pid: u32, code: &str) -> Result<PythonExecution, PythonAgentError> {
        let code_bytes = code.len();
        if code_bytes > MAX_CODE_BYTES {
            return Err(PythonAgentError::CodeTooLarge {
                actual: code_bytes,
                maximum: MAX_CODE_BYTES,
            });
        }
        if pid == 0 {
            return Err(PythonAgentError::NoAgent(pid));
        }

        let mut agents = self.live_agents(Some(pid))?;
        match agents.len() {
            0 => Err(PythonAgentError::NoAgent(pid)),
            1 => {
                let agent = agents.pop().expect("one live agent was checked above");
                let response = request(
                    &agent.registration,
                    AgentAction::Execute,
                    Some(code),
                    EXECUTION_RESPONSE_TIMEOUT,
                )?;
                if !response.ok {
                    return Err(PythonAgentError::ExecutionFailed {
                        pid,
                        message: response
                            .error
                            .unwrap_or_else(|| "the agent returned no error detail".into()),
                        stderr: response.stderr,
                    });
                }
                Ok(PythonExecution {
                    stdout: response.stdout,
                    stderr: response.stderr,
                    stdout_truncated: response.stdout_truncated,
                    stderr_truncated: response.stderr_truncated,
                })
            }
            _ => Err(PythonAgentError::MultipleAgents(pid)),
        }
    }

    fn live_agents(&self, pid: Option<u32>) -> Result<Vec<LiveAgent>, PythonAgentError> {
        let mut live = Vec::new();
        for registration in self.registrations()? {
            if pid.is_some_and(|pid| pid != registration.pid) {
                continue;
            }
            let Ok(response) = request(&registration, AgentAction::Ping, None, PROBE_TIMEOUT)
            else {
                continue;
            };
            if response.ok && response.pid == registration.pid {
                live.push(LiveAgent { registration });
            }
        }
        Ok(live)
    }

    fn registrations(&self) -> Result<Vec<Registration>, PythonAgentError> {
        let entries = match fs::read_dir(&self.registry_directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(PythonAgentError::Io {
                    context: format!(
                        "could not read Python agent registry {}",
                        self.registry_directory.display()
                    ),
                    source,
                });
            }
        };

        let mut registrations = Vec::new();
        let mut inspected = 0_usize;
        for entry in entries {
            let entry = entry.map_err(|source| PythonAgentError::Io {
                context: "could not enumerate a Python agent registration".into(),
                source,
            })?;
            if entry.path().extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            inspected += 1;
            if inspected > MAX_REGISTRATIONS {
                return Err(PythonAgentError::InvalidRegistry(format!(
                    "more than {MAX_REGISTRATIONS} registration files were present"
                )));
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_file() || file_type.is_symlink() {
                continue;
            }
            let Ok(registration) = read_registration(&entry.path()) else {
                continue;
            };
            registrations.push(registration);
        }
        Ok(registrations)
    }
}

pub fn discover_python_processes() -> Result<Vec<PythonProcess>, PythonAgentError> {
    PythonAgentClient::new()?.discover()
}

pub fn execute_in_python_process(
    pid: u32,
    code: &str,
) -> Result<PythonExecution, PythonAgentError> {
    PythonAgentClient::new()?.execute(pid, code)
}

pub fn default_registry_directory() -> Result<PathBuf, PythonAgentError> {
    if let Some(path) = env::var_os(AGENT_DIRECTORY_ENV).filter(|value| !value.is_empty()) {
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err(PythonAgentError::InvalidRegistry(format!(
                "{AGENT_DIRECTORY_ENV} must contain an absolute path"
            )));
        }
        return Ok(path);
    }

    #[cfg(windows)]
    {
        let base = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir);
        Ok(base.join("Flence").join("python-agents"))
    }

    #[cfg(not(windows))]
    {
        if let Some(base) = env::var_os("XDG_RUNTIME_DIR").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(base).join("flence").join("python-agents"));
        }
        Ok(env::temp_dir().join("flence-python-agents"))
    }
}

#[derive(Clone, Debug, Deserialize)]
struct Registration {
    schema: String,
    pid: u32,
    port: u16,
    token: String,
    executable: String,
    python_version: String,
}

impl Registration {
    fn validate(&self) -> Result<(), PythonAgentError> {
        if self.schema != REGISTRATION_SCHEMA {
            return Err(PythonAgentError::Protocol(
                "registration has the wrong schema".into(),
            ));
        }
        if self.pid == 0 || self.port == 0 {
            return Err(PythonAgentError::Protocol(
                "registration has an invalid PID or port".into(),
            ));
        }
        if self.token.len() != 64
            || !self
                .token
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(PythonAgentError::Protocol(
                "registration token must be 32 lowercase hexadecimal bytes".into(),
            ));
        }
        if self.executable.len() > 4_096 || self.python_version.len() > 128 {
            return Err(PythonAgentError::Protocol(
                "registration identity fields are too large".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
struct LiveAgent {
    registration: Registration,
}

#[derive(Clone, Copy, Debug)]
enum AgentAction {
    Ping,
    Execute,
}

impl AgentAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::Execute => "exec",
        }
    }
}

#[derive(Debug, Serialize)]
struct AgentRequest<'a> {
    schema: &'static str,
    token: &'a str,
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct AgentResponse {
    schema: String,
    pid: u32,
    ok: bool,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    stdout_truncated: bool,
    #[serde(default)]
    stderr_truncated: bool,
    error: Option<String>,
}

fn read_registration(path: &Path) -> Result<Registration, PythonAgentError> {
    let file = File::open(path).map_err(|source| PythonAgentError::Io {
        context: format!(
            "could not open Python agent registration {}",
            path.display()
        ),
        source,
    })?;
    let metadata = file.metadata().map_err(|source| PythonAgentError::Io {
        context: format!(
            "could not inspect Python agent registration {}",
            path.display()
        ),
        source,
    })?;
    if metadata.len() > MAX_REGISTRATION_BYTES {
        return Err(PythonAgentError::Protocol(format!(
            "registration {} is too large",
            path.display()
        )));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_REGISTRATION_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| PythonAgentError::Io {
            context: format!(
                "could not read Python agent registration {}",
                path.display()
            ),
            source,
        })?;
    if bytes.len() as u64 > MAX_REGISTRATION_BYTES {
        return Err(PythonAgentError::Protocol(format!(
            "registration {} grew beyond its size limit",
            path.display()
        )));
    }
    let registration: Registration = serde_json::from_slice(&bytes).map_err(|error| {
        PythonAgentError::Protocol(format!(
            "registration {} is invalid JSON: {error}",
            path.display()
        ))
    })?;
    registration.validate()?;
    Ok(registration)
}

fn request(
    registration: &Registration,
    action: AgentAction,
    code: Option<&str>,
    timeout: Duration,
) -> Result<AgentResponse, PythonAgentError> {
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, registration.port);
    let mut stream = TcpStream::connect_timeout(&address.into(), timeout).map_err(|source| {
        PythonAgentError::Io {
            context: format!(
                "could not connect to Python process {} on its loopback agent",
                registration.pid
            ),
            source,
        }
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|source| PythonAgentError::Io {
            context: "could not set the Python agent read timeout".into(),
            source,
        })?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|source| PythonAgentError::Io {
            context: "could not set the Python agent write timeout".into(),
            source,
        })?;

    let payload = serde_json::to_vec(&AgentRequest {
        schema: REQUEST_SCHEMA,
        token: &registration.token,
        action: action.as_str(),
        code,
    })
    .map_err(|error| PythonAgentError::Protocol(format!("could not encode request: {error}")))?;
    let payload_length = u32::try_from(payload.len())
        .map_err(|_| PythonAgentError::Protocol("request is too large".into()))?;
    stream
        .write_all(&payload_length.to_be_bytes())
        .and_then(|()| stream.write_all(&payload))
        .map_err(|source| PythonAgentError::Io {
            context: format!(
                "could not send request to Python process {}",
                registration.pid
            ),
            source,
        })?;

    let mut length = [0_u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|source| PythonAgentError::Io {
            context: format!(
                "could not read response header from Python process {}",
                registration.pid
            ),
            source,
        })?;
    let response_length = u32::from_be_bytes(length) as usize;
    if response_length > MAX_RESPONSE_BYTES {
        return Err(PythonAgentError::Protocol(format!(
            "response from Python process {} is {response_length} bytes; the maximum is {MAX_RESPONSE_BYTES}",
            registration.pid
        )));
    }
    let mut bytes = vec![0_u8; response_length];
    stream
        .read_exact(&mut bytes)
        .map_err(|source| PythonAgentError::Io {
            context: format!(
                "could not read response from Python process {}",
                registration.pid
            ),
            source,
        })?;
    let response: AgentResponse = serde_json::from_slice(&bytes).map_err(|error| {
        PythonAgentError::Protocol(format!(
            "response from Python process {} is invalid JSON: {error}",
            registration.pid
        ))
    })?;
    if response.schema != RESPONSE_SCHEMA || response.pid != registration.pid {
        return Err(PythonAgentError::Protocol(format!(
            "response identity did not match Python process {}",
            registration.pid
        )));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(1);
    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn test_directory(label: &str) -> PathBuf {
        env::temp_dir().join(format!(
            "flence-python-agent-{label}-{}-{}",
            std::process::id(),
            NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn write_registration(directory: &Path, pid: u32, port: u16) {
        fs::create_dir_all(directory).unwrap();
        let registration = serde_json::json!({
            "schema": REGISTRATION_SCHEMA,
            "pid": pid,
            "port": port,
            "token": TOKEN,
            "executable": "C:\\Python\\python.exe",
            "python_version": "3.14.0"
        });
        fs::write(
            directory.join(format!("{pid}-test.json")),
            serde_json::to_vec(&registration).unwrap(),
        )
        .unwrap();
    }

    fn receive_request(stream: &mut TcpStream) -> serde_json::Value {
        let mut length = [0_u8; 4];
        stream.read_exact(&mut length).unwrap();
        let mut bytes = vec![0_u8; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut bytes).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn send_response(stream: &mut TcpStream, pid: u32, stdout: &str) {
        let response = serde_json::json!({
            "schema": RESPONSE_SCHEMA,
            "pid": pid,
            "ok": true,
            "stdout": stdout,
            "stderr": "",
            "stdout_truncated": false,
            "stderr_truncated": false,
            "error": null
        });
        let payload = serde_json::to_vec(&response).unwrap();
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&payload).unwrap();
    }

    #[test]
    fn discovers_only_a_live_registered_process() {
        let directory = test_directory("discover");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stale_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stale_port = stale_listener.local_addr().unwrap().port();
        write_registration(&directory, 4_242, port);
        write_registration(&directory, 4_243, stale_port);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = receive_request(&mut stream);
            assert_eq!(request["action"], "ping");
            assert_eq!(request["token"], TOKEN);
            send_response(&mut stream, 4_242, "");
        });

        let client = PythonAgentClient::with_registry_directory(&directory).unwrap();
        assert_eq!(
            client.discover().unwrap(),
            vec![PythonProcess {
                pid: 4_242,
                executable: "C:\\Python\\python.exe".into(),
                python_version: "3.14.0".into(),
            }]
        );
        server.join().unwrap();
        drop(stale_listener);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn executes_code_only_after_a_live_probe() {
        let directory = test_directory("execute");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        write_registration(&directory, 5_252, port);
        let server = thread::spawn(move || {
            for expected_action in ["ping", "exec"] {
                let (mut stream, _) = listener.accept().unwrap();
                let request = receive_request(&mut stream);
                assert_eq!(request["action"], expected_action);
                assert_eq!(request["token"], TOKEN);
                if expected_action == "exec" {
                    assert_eq!(request["code"], "print(target_value)");
                    send_response(&mut stream, 5_252, "ready\n");
                } else {
                    send_response(&mut stream, 5_252, "");
                }
            }
        });

        let client = PythonAgentClient::with_registry_directory(&directory).unwrap();
        let execution = client.execute(5_252, "print(target_value)").unwrap();
        assert_eq!(execution.stdout, "ready\n");
        assert!(!execution.stdout_truncated);
        server.join().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_oversized_code_before_contacting_a_process() {
        let directory = test_directory("oversized");
        let client = PythonAgentClient::with_registry_directory(directory).unwrap();
        let code = "x".repeat(MAX_CODE_BYTES + 1);
        assert!(matches!(
            client.execute(1, &code),
            Err(PythonAgentError::CodeTooLarge { .. })
        ));
    }
}
