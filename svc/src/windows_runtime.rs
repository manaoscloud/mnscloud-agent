//! Windows service and helper adapters. Policy is kept in the platform-neutral library.
#![cfg(windows)]

use crate::{backoff, parse_config, parse_request, valid_sha256, valid_version, validate_script, PipeResponse, MAX_OUTPUT};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Storage::FileSystem::FILE_FLAG_FIRST_PIPE_INSTANCE;
use windows::Win32::System::IO::{ReadFile, WriteFile};
use windows::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_ACCESS_DUPLEX, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT};
use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_dispatcher;

const AGENT_SERVICE: &str = "MNSCloudAgent";
const HELPER_SERVICE: &str = "MNSCloudAgentHelper";
const CONFIG: &str = r"C:\ProgramData\MNSCloud\Agent\agent.conf";
const PIPE: &str = r"\\.\pipe\mnscloud-agent-helper";
const UPDATE_ROOT: &str = r"C:\ProgramData\MNSCloud\Agent\updates";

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
    let handle = service_control_handler::register(name, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => { *signal.lock().expect("stop mutex") = true; ServiceControlHandlerResult::NoError }
        _ => ServiceControlHandlerResult::NotImplemented,
    }).expect("register service control handler");
    status(&handle, ServiceState::StartPending, ServiceControlAccept::empty(), 30);
    status(&handle, ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0);
    if helper { helper_loop(&stopped); } else { agent_loop(&stopped); }
    status(&handle, ServiceState::StopPending, ServiceControlAccept::empty(), 15);
    status(&handle, ServiceState::Stopped, ServiceControlAccept::empty(), 0);
}

fn status(handle: &ServiceStatusHandle, state: ServiceState, controls: ServiceControlAccept, hint: u64) {
    handle.set_service_status(ServiceStatus { service_type: ServiceType::OWN_PROCESS, current_state: state, controls_accepted: controls, exit_code: ServiceExitCode::Win32(0), checkpoint: 0, wait_hint: Duration::from_secs(hint), process_id: None }).expect("set service status");
}

fn agent_loop(stopped: &Mutex<bool>) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from(r"C:\Program Files\MNSCloud\Agent\mnscloud-agent-svc.exe"));
    let child_path = exe.parent().unwrap_or(Path::new(".")).join("mnscloud-agent.exe");
    let config = parse_config(&fs::read_to_string(CONFIG).unwrap_or_default());
    let log_dir = PathBuf::from(r"C:\ProgramData\MNSCloud\Agent\logs");
    let _ = fs::create_dir_all(&log_dir);
    let mut attempt = 0;
    loop {
        if *stopped.lock().expect("stop mutex") { return; }
        rotate_log(&log_dir.join("agent.log"), 10 * 1024 * 1024, 3);
        let Ok(log) = OpenOptions::new().create(true).append(true).open(log_dir.join("agent.log")) else { thread::sleep(backoff(attempt)); attempt += 1; continue };
        let log2 = log.try_clone().expect("clone agent log");
        let mut command = Command::new(&child_path);
        command.env("MNSCLOUD_AGENT_CONFIG", CONFIG).env("DENO_TLS_CA_STORE", "system").stdin(Stdio::null()).stdout(Stdio::from(log)).stderr(Stdio::from(log2));
        if let Some(proxy) = config.proxy.as_deref() { command.env("HTTPS_PROXY", proxy).env("HTTP_PROXY", proxy); }
        if let Some(no_proxy) = config.no_proxy.as_deref() { command.env("NO_PROXY", no_proxy); }
        let Ok(mut child) = command.spawn() else { thread::sleep(backoff(attempt)); attempt += 1; continue };
        let healthy = monitor_child(&mut child, stopped);
        attempt = if healthy { 0 } else { attempt.saturating_add(1) };
        if *stopped.lock().expect("stop mutex") { return; }
        thread::sleep(backoff(attempt));
    }
}

fn monitor_child(child: &mut Child, stopped: &Mutex<bool>) -> bool {
    let started = std::time::Instant::now();
    loop {
        if *stopped.lock().expect("stop mutex") { let _ = child.kill(); let _ = child.wait(); return false; }
        match child.try_wait() { Ok(Some(_)) => return started.elapsed() >= Duration::from_secs(600), Ok(None) => thread::sleep(Duration::from_secs(1)), Err(_) => return false }
    }
}

fn helper_loop(stopped: &Mutex<bool>) {
    let active = Arc::new(Mutex::new(0_u8));
    while !*stopped.lock().expect("stop mutex") {
        let handle = create_pipe().unwrap_or(INVALID_HANDLE_VALUE);
        if handle == INVALID_HANDLE_VALUE { return; }
        let connected = unsafe { ConnectNamedPipe(handle, None).is_ok() || windows::Win32::Foundation::GetLastError() == ERROR_PIPE_CONNECTED };
        if !connected { unsafe { let _ = CloseHandle(handle); } continue; }
        let mut count = active.lock().expect("active mutex");
        if *count >= 4 { unsafe { let _ = DisconnectNamedPipe(handle); let _ = CloseHandle(handle); } continue; }
        *count += 1; drop(count);
        let active = Arc::clone(&active);
        thread::spawn(move || { handle_client(handle); *active.lock().expect("active mutex") -= 1; });
    }
}

fn create_pipe() -> windows::core::Result<HANDLE> {
    let name = wide(PIPE);
    let sddl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-80-0000000000-0000000000-0000000000-0000000000)");
    let mut descriptor = std::ptr::null_mut();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut descriptor, None)?; }
    let attributes = windows::Win32::Security::SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor.cast(), bInheritHandle: false.into() };
    let result = unsafe { CreateNamedPipeW(PCWSTR(name.as_ptr()), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 4, 1024 * 1024, 64 * 1024, 1000, Some(&attributes)) };
    unsafe { let _ = windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(descriptor as isize)); }
    result
}

fn handle_client(handle: HANDLE) {
    let response = if verify_client(handle) { process_request(handle) } else { PipeResponse { v: 1, request_id: String::new(), code: 3, stdout: String::new(), stderr: "unauthorized pipe client".into() } };
    if let Ok(mut output) = serde_json::to_vec(&response) { output.push(b'\n'); let mut written = 0_u32; unsafe { let _ = WriteFile(handle, Some(&output), Some(&mut written as *mut u32), None); let _ = DisconnectNamedPipe(handle); let _ = CloseHandle(handle); } }
}

fn verify_client(handle: HANDLE) -> bool {
    let mut pid = 0_u32;
    unsafe { GetNamedPipeClientProcessId(handle, &mut pid).is_ok() && pid != 0 }
}

fn process_request(handle: HANDLE) -> PipeResponse {
    let mut input = vec![0_u8; crate::MAX_REQUEST]; let mut read = 0_u32;
    if unsafe { ReadFile(handle, Some(&mut input), Some(&mut read as *mut u32), None).is_err() } { return error("pipe read failed", 1); }
    input.truncate(read as usize);
    let request = match parse_request(&input) { Ok(request) => request, Err(error) => return error(error, 2) };
    if request.id == "agent.update.apply" { return apply_update(&request.params, &request.request_id); }
    match validate_script(&request.id, &request.params) { Ok(script) => execute_script(script.source, &request.params, &request.request_id, script.id), Err(error) => PipeResponse { v: 1, request_id: request.request_id, code: 2, stdout: String::new(), stderr: error.into() } }
}

fn execute_script(source: &str, params: &serde_json::Value, request_id: &str, id: &str) -> PipeResponse {
    let encoded = base64_utf16(source);
    let timeout = if id == "windows-update-install" { 1800 } else { 600 };
    let dir = PathBuf::from(r"C:\ProgramData\MNSCloud\Agent\tmp");
    let _ = fs::create_dir_all(&dir);
    let params_path = dir.join(format!("params-{}.json", safe_name(request_id)));
    let result = (|| -> std::io::Result<(bool, String, String)> {
        fs::write(&params_path, params.to_string())?;
        let result = Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded]).env("MNSCLOUD_PS_PARAMS", &params_path).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().and_then(|mut child| collect_child(&mut child, timeout));
        let _ = fs::remove_file(&params_path);
        result
    })();
    match result { Ok((success, stdout, stderr)) => PipeResponse { v: 1, request_id: request_id.into(), code: if success { 0 } else { 1 }, stdout, stderr }, Err(error) => PipeResponse { v: 1, request_id: request_id.into(), code: 1, stdout: String::new(), stderr: error.to_string() } }
}

fn collect_child(child: &mut Child, timeout: u64) -> std::io::Result<(bool, String, String)> {
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout);
    while child.try_wait()?.is_none() { if std::time::Instant::now() >= deadline { let _ = child.kill(); break; } thread::sleep(Duration::from_millis(100)); }
    let mut stdout = Vec::new(); let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stdout.take() { pipe.take((MAX_OUTPUT + 1) as u64).read_to_end(&mut stdout)?; }
    if let Some(mut pipe) = child.stderr.take() { pipe.take((MAX_OUTPUT + 1) as u64).read_to_end(&mut stderr)?; }
    Ok((child.wait()?.success(), bounded(stdout), bounded(stderr)))
}

fn apply_update(params: &serde_json::Value, request_id: &str) -> PipeResponse {
    let fail = |message: &str| PipeResponse { v: 1, request_id: request_id.into(), code: 2, stdout: String::new(), stderr: message.into() };
    let Some(object) = params.as_object() else { return fail("params must be object"); };
    let (Some(path), Some(hash), Some(version)) = (object.get("msiPath").and_then(|v| v.as_str()), object.get("sha256").and_then(|v| v.as_str()), object.get("version").and_then(|v| v.as_str())) else { return fail("missing update parameter"); };
    if !valid_sha256(hash) || !valid_version(version) { return fail("invalid hash or version"); }
    let candidate = PathBuf::from(path); let root = Path::new(UPDATE_ROOT);
    if !candidate.starts_with(root) || candidate.file_name().is_none() || crate::sha256_file(&candidate).map(|actual| actual.eq_ignore_ascii_case(hash)) != Ok(true) { return fail("invalid MSI path or hash"); }
    let staged = root.join("staged"); let _ = fs::create_dir_all(&staged); let destination = staged.join("current.msi");
    if fs::copy(&candidate, &destination).is_err() || crate::sha256_file(&destination).map(|actual| actual.eq_ignore_ascii_case(hash)) != Ok(true) { return fail("cannot stage MSI"); }
    let state = crate::UpdateState { pending: true, version: version.into(), started_at: now_seconds().to_string(), rollback: false };
    if fs::write(root.join("update.json"), serde_json::to_vec(&state).unwrap_or_default()).is_err() { return fail("cannot write update state"); }
    let launched = Command::new("msiexec.exe").args(["/i", destination.to_string_lossy().as_ref(), "/qn", "/norestart", "REINSTALL=ALL", "REINSTALLMODE=vomus"]).spawn().is_ok();
    PipeResponse { v: 1, request_id: request_id.into(), code: if launched { 0 } else { 1 }, stdout: String::new(), stderr: if launched { String::new() } else { "cannot launch msiexec".into() } }
}

fn error(message: &str, code: u16) -> PipeResponse { PipeResponse { v: 1, request_id: String::new(), code, stdout: String::new(), stderr: message.into() } }
fn bounded(mut bytes: Vec<u8>) -> String { bytes.truncate(MAX_OUTPUT); String::from_utf8_lossy(&bytes).into_owned() }
fn safe_name(value: &str) -> String { let name: String = value.chars().filter(|c| c.is_ascii_alphanumeric()).take(32).collect(); if name.is_empty() { "request".into() } else { name } }
fn wide(value: &str) -> Vec<u16> { OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect() }
fn now_seconds() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }
fn base64_utf16(value: &str) -> String { base64(&value.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>()) }
fn base64(bytes: &[u8]) -> String { const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; let mut result = String::new(); for c in bytes.chunks(3) { let n = ((c[0] as u32) << 16) | ((c.get(1).copied().unwrap_or(0) as u32) << 8) | c.get(2).copied().unwrap_or(0) as u32; result.push(T[(n >> 18 & 63) as usize] as char); result.push(T[(n >> 12 & 63) as usize] as char); result.push(if c.len() > 1 { T[(n >> 6 & 63) as usize] as char } else { '=' }); result.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' }); } result }
fn rotate_log(path: &Path, limit: u64, count: usize) { if fs::metadata(path).map(|m| m.len() >= limit).unwrap_or(false) { for i in (1..=count).rev() { let _ = fs::rename(path.with_extension(format!("log.{i}")), path.with_extension(format!("log.{}", i + 1))); } let _ = fs::rename(path, path.with_extension("log.1")); } }
