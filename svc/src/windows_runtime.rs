//! Windows adapters. Policy and state decisions stay in the parent module so they can be tested
//! on every CI host; this module only owns handles, services, and process execution.
#![cfg(windows)]

use crate::{backoff, parse_config, parse_request, validate_script, PipeResponse, UpdateState, MAX_OUTPUT};
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_ACCESS_DUPLEX, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT};
use windows::Win32::System::IO::{ReadFile, WriteFile};
use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_dispatcher;

const AGENT_SERVICE: &str = "MNSCloudAgent";
const HELPER_SERVICE: &str = "MNSCloudAgentHelper";
const CONFIG: &str = r"C:\ProgramData\MNSCloud\Agent\agent.conf";

pub fn run() {
    match std::env::args().nth(1).as_deref() {
        Some("version") => println!("{}", env!("MNSCLOUD_VERSION")),
        Some("agent") => service_dispatcher::start(AGENT_SERVICE, service_main).expect("start agent service"),
        Some("helper") => service_dispatcher::start(HELPER_SERVICE, service_main).expect("start helper service"),
        _ => { eprintln!("usage: mnscloud-agent-svc.exe <agent|helper|version>"); std::process::exit(2); }
    }
}

fn service_main(_args: Vec<OsString>) {
    let helper = std::env::args().nth(1).as_deref() == Some("helper");
    let name = if helper { HELPER_SERVICE } else { AGENT_SERVICE };
    let stopped = Arc::new(Mutex::new(false));
    let signal = Arc::clone(&stopped);
    let status_handle = service_control_handler::register(name, move |control| {
        match control { ServiceControl::Stop | ServiceControl::Shutdown => { *signal.lock().unwrap() = true; ServiceControlHandlerResult::NoError }, _ => ServiceControlHandlerResult::NotImplemented }
    }).expect("register service control handler");
    report(&status_handle, ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN);
    if helper { recover_pending_update(); helper_loop(&stopped); } else { agent_loop(&stopped); }
    report(&status_handle, ServiceState::Stopped, ServiceControlAccept::empty());
}

fn report(handle: &ServiceStatusHandle, state: ServiceState, controls: ServiceControlAccept) {
    handle.set_service_status(ServiceStatus { service_type: ServiceType::OWN_PROCESS, current_state: state, controls_accepted: controls, exit_code: ServiceExitCode::Win32(0), checkpoint: 0, wait_hint: Duration::from_secs(15), process_id: None }).expect("report service status");
}

fn agent_loop(stopped: &Mutex<bool>) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from(r"C:\Program Files\MNSCloud\Agent\mnscloud-agent-svc.exe"));
    let child_path = exe.parent().unwrap_or(Path::new(".")).join("mnscloud-agent.exe");
    let config = fs::read_to_string(CONFIG).unwrap_or_default();
    let cfg = parse_config(&config);
    let mut delay = 0;
    loop {
        if *stopped.lock().unwrap() { break; }
        let mut command = Command::new(&child_path);
        command.env("MNSCLOUD_AGENT_CONFIG", CONFIG).env("DENO_TLS_CA_STORE", "system").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        if let Some(proxy) = cfg.proxy.as_deref() { command.env("HTTPS_PROXY", proxy).env("HTTP_PROXY", proxy); }
        if let Some(no_proxy) = cfg.no_proxy.as_deref() { command.env("NO_PROXY", no_proxy); }
        let Ok(mut child) = command.spawn() else { std::thread::sleep(backoff(delay)); delay = (delay + 1).min(8); continue };
        let started = std::time::Instant::now();
        loop { if *stopped.lock().unwrap() { let _ = child.kill(); return; } match child.try_wait() { Ok(Some(_)) => break, Ok(None) => std::thread::sleep(Duration::from_secs(1)), Err(_) => break } }
        if started.elapsed() >= Duration::from_secs(600) { delay = 0; } else { delay = (delay + 1).min(8); }
        std::thread::sleep(backoff(delay));
    }
}

fn helper_loop(stopped: &Mutex<bool>) {
    loop {
        if *stopped.lock().unwrap() { return; }
        let name = wide(r"\\.\pipe\mnscloud-agent-helper");
        let handle = unsafe { CreateNamedPipeW(PCWSTR(name.as_ptr()), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES, 1024 * 1024, 64 * 1024, 1000, None) };
        if handle == INVALID_HANDLE_VALUE { return; }
        let connected = unsafe { ConnectNamedPipe(handle, None).is_ok() };
        if connected { handle_request(handle); unsafe { DisconnectNamedPipe(handle).ok(); CloseHandle(handle).ok(); } }
        else { unsafe { CloseHandle(handle).ok(); } }
    }
}

fn handle_request(handle: HANDLE) {
    let mut input = vec![0; 64 * 1024]; let mut read = 0;
    let ok = unsafe { ReadFile(handle, Some(&mut input), Some(&mut read), None).is_ok() };
    if !ok { return; }
    input.truncate(read as usize); let request = match parse_request(&input) { Ok(r) => r, Err(_) => return };
    let response = if request.id == "agent.update.apply" {
        apply_update(&request.params, &request.request_id)
    } else { match validate_script(&request.id, &request.params) {
        Err(error) => PipeResponse { v: 1, request_id: request.request_id, code: 2, stdout: String::new(), stderr: error.into() },
        Ok(script) => execute_script(script.source, &request.params, &request.request_id),
    }};
    if let Ok(mut output) = serde_json::to_vec(&response) { output.push(b'\n'); let _ = unsafe { WriteFile(handle, Some(&output), None, None) }; }
}

fn execute_script(source: &str, params: &serde_json::Value, request_id: &str) -> PipeResponse {
    let dir = PathBuf::from(r"C:\ProgramData\MNSCloud\Agent\tmp"); let _ = fs::create_dir_all(&dir);
    let stem = format!("mnscloud-{}", request_id.chars().filter(|c| c.is_ascii_alphanumeric()).take(32).collect::<String>());
    let ps = dir.join(format!("{stem}.ps1")); let json = dir.join(format!("{stem}.json"));
    let result = (|| -> std::io::Result<PipeResponse> { fs::write(&ps, source)?; fs::write(&json, serde_json::to_vec(params)?)?; let output = Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]).arg(&ps).env("MNSCLOUD_PS_PARAMS", &json).output()?; Ok(PipeResponse { v: 1, request_id: request_id.to_owned(), code: if output.status.success() { 0 } else { 1 }, stdout: bounded(output.stdout), stderr: bounded(output.stderr) }) })();
    let _ = fs::remove_file(ps); let _ = fs::remove_file(json);
    result.unwrap_or_else(|e| PipeResponse { v: 1, request_id: request_id.to_owned(), code: 1, stdout: String::new(), stderr: e.to_string() })
}

fn bounded(bytes: Vec<u8>) -> String { String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_OUTPUT)]).into_owned() }
fn wide(value: &str) -> Vec<u16> { std::ffi::OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect() }

fn apply_update(params: &serde_json::Value, request_id: &str) -> PipeResponse {
    let fail = |message: &str| PipeResponse { v: 1, request_id: request_id.to_owned(), code: 2, stdout: String::new(), stderr: message.to_owned() };
    let Some(object) = params.as_object() else { return fail("params must be object") };
    let (Some(path), Some(expected), Some(version)) = (object.get("msiPath").and_then(|v| v.as_str()), object.get("sha256").and_then(|v| v.as_str()), object.get("version").and_then(|v| v.as_str())) else { return fail("missing update parameter") };
    let candidate = PathBuf::from(path);
    let root = Path::new(r"C:\ProgramData\MNSCloud\Agent\updates");
    if !candidate.starts_with(root) || candidate.file_name().is_none() || candidate.file_name() == Some(std::ffi::OsStr::new("current.msi")) || candidate.file_name() == Some(std::ffi::OsStr::new("previous.msi")) { return fail("msiPath is outside the update directory") }
    match crate::sha256_file(&candidate) {
        Ok(actual) if actual.eq_ignore_ascii_case(expected) => {}
        Ok(_) => return fail("MSI SHA-256 mismatch"),
        Err(_) => return fail("cannot read MSI"),
    }
    let updates = root.to_path_buf(); let previous = updates.join("previous.msi"); let current = updates.join("current.msi");
    if current.exists() && fs::copy(&current, &previous).is_err() { return fail("cannot preserve current MSI") }
    if fs::copy(&candidate, &current).is_err() { return fail("cannot stage MSI") }
    let state = UpdateState { pending: true, version: version.to_owned(), started_at: now_string(), rollback: false };
    if fs::write(updates.join("update.json"), serde_json::to_vec(&state).unwrap_or_default()).is_err() { return fail("cannot write update state") }
    let launched = Command::new("msiexec.exe").args(["/i", path, "/qn", "/norestart", "REINSTALL=ALL", "REINSTALLMODE=vomus"]).spawn().is_ok();
    PipeResponse { v: 1, request_id: request_id.to_owned(), code: if launched { 0 } else { 1 }, stdout: String::new(), stderr: if launched { String::new() } else { "cannot launch msiexec".into() } }
}

fn now_string() -> String { format!("{:?}", std::time::SystemTime::now()) }

fn recover_pending_update() {
    let Some(state) = load_update_state() else { return };
    if !state.pending { return; }
    let health_path = Path::new(r"C:\ProgramData\MNSCloud\Agent\health.json");
    let health = fs::read(health_path).ok().and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    let healthy = health.as_ref().and_then(|v| v.get("ok")).and_then(|v| v.as_bool()).unwrap_or(false);
    let version = health.as_ref().and_then(|v| v.get("version")).and_then(|v| v.as_str());
    let action = crate::update_action(&state, version, healthy, Duration::from_secs(600));
    match action {
        crate::UpdateAction::Commit => { let mut done = state; done.pending = false; let _ = fs::write(update_state_path(), serde_json::to_vec(&done).unwrap_or_default()); }
        crate::UpdateAction::Rollback => { let previous = Path::new(r"C:\ProgramData\MNSCloud\Agent\updates\previous.msi"); let previous_string = previous.to_string_lossy().into_owned(); let _ = Command::new("msiexec.exe").args(["/i", previous_string.as_str(), "/qn", "/norestart", "REINSTALL=ALL", "REINSTALLMODE=vomus"]).spawn(); let mut rolled = state; rolled.pending = false; rolled.rollback = true; let _ = fs::write(update_state_path(), serde_json::to_vec(&rolled).unwrap_or_default()); }
        crate::UpdateAction::Wait => {}
    }
}

#[allow(dead_code)]
fn update_state_path() -> PathBuf { PathBuf::from(r"C:\ProgramData\MNSCloud\Agent\updates\update.json") }
#[allow(dead_code)]
fn load_update_state() -> Option<UpdateState> { fs::read(update_state_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()) }
