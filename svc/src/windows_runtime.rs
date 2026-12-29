//! Windows service and helper adapters. Policy is kept in the platform-neutral library.
#![cfg(windows)]

use crate::{
    accepts_signature, authorized_token_sid, backoff, decode_pipe_frame, decode_response_frame,
    encode_pipe_frame, encode_response_frame, expected_agent_path, parse_config, parse_request,
    valid_package_install, validate_script, virtual_service_sid, AuthenticodeResult, InstallValues,
    PipeResponse, MAX_OUTPUT, MAX_RESPONSE_FRAME,
};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::ffi::{c_void, OsStr};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows::core::PCWSTR;
use windows::core::PWSTR;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_SUCCESS,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetTokenInformation, LookupAccountNameW, SetKernelObjectSecurity, TokenUser,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    SID_NAME_USE, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, DeleteFileW, FlushFileBuffers, GetFileInformationByHandle,
    GetFinalPathNameByHandleW, MoveFileExW, ReadFile, WriteFile, BY_HANDLE_FILE_INFORMATION,
    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GETFINALPATHNAMEBYHANDLE_FLAGS, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Threading::{
    OpenMutexW, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, SYNCHRONIZE,
    PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_dispatcher;

const AGENT_SERVICE: &str = "MNSCloudAgent";
const HELPER_SERVICE: &str = "MNSCloudAgentHelper";
const CONFIG: &str = r"C:\ProgramData\MNSCloud\Agent\agent.conf";
/// Windows fetches missing roots on demand only for SChannel callers; rustls reads the store as
/// it is, so a fresh server may lack the root of a public download host. Mozilla roots fill that gap.
const DENO_TLS_CA_STORE: &str = "system,mozilla";
const PIPE: &str = r"\\.\pipe\mnscloud-agent-helper";
const UPDATE_ROOT: &str = r"C:\ProgramData\MNSCloud\Agent\updates";
const INSTALL_KEY: &str = r"SOFTWARE\MNSCloud\Agent\Install";
const POLICY_KEY: &str = r"SOFTWARE\MNSCloud\Agent\Policy";
const INSTALL_JSON: &str = r"C:\ProgramData\MNSCloud\Agent\install.json";
const PACKAGE_STAGING: &str = r"C:\ProgramData\MNSCloud\Agent\package-staging";

const CROWDSEC_SHA256: &str = "decc7a065720934de3c27ae795b52cfe055ba37a637892d8f07a799284c5e374";
const BOUNCER_SHA256: &str = "7e5696a6d6d1ec1e33ed953b809792f5d46ea0785a8ea8cb04afccc36fbcb3cd";
const DOTNET_SHA512: &str = "dd733763df4cbcf638d7ab5abc36f401823b0e7d00d29eebaab2317955b3e1c80eec85cf8cad40924212c104908dfaaa2b7c714615985180aaca6d6c791d7890";

pub fn run() {
    match std::env::args().nth(1).as_deref() {
        Some("version") => println!("{}", env!("MNSCLOUD_VERSION")),
        Some("helper-call") => {
            if let Err(error) = helper_call() {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        Some("agent") => service_dispatcher::start(AGENT_SERVICE, agent_service_main)
            .expect("start agent service"),
        Some("helper") => service_dispatcher::start(HELPER_SERVICE, helper_service_main)
            .expect("start helper service"),
        _ => {
            eprintln!("usage: mnscloud-agent-svc.exe <agent|helper|version>");
            std::process::exit(2);
        }
    }
}

fn helper_call() -> Result<(), String> {
    let mut request = Vec::new();
    std::io::stdin()
        .take(crate::MAX_REQUEST as u64 + 1)
        .read_to_end(&mut request)
        .map_err(|error| format!("helper-call stdin failed: {error}"))?;
    if request.len() > crate::MAX_REQUEST {
        return Err("helper-call request exceeds 64 KiB".into());
    }
    let request = request.strip_suffix(b"\n").unwrap_or(&request);
    let request = encode_pipe_frame(request).map_err(str::to_owned)?;
    let path = wide(PIPE);
    let deadline = Instant::now() + Duration::from_secs(10);
    let handle = loop {
        let result = unsafe {
            CreateFileW(
                PCWSTR(path.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        };
        match result {
            Ok(handle) => break handle,
            Err(error) => {
                let code = error.code();
                if code != ERROR_FILE_NOT_FOUND.to_hresult() && code != ERROR_PIPE_BUSY.to_hresult()
                {
                    let win32_code = code.0 as u32 & 0xffff;
                    return Err(format!("helper pipe open failed: os error {}", win32_code));
                }
            }
        }
        if Instant::now() >= deadline {
            return Err("helper pipe open timed out after transient errors".into());
        }
        if !unsafe { WaitNamedPipeW(PCWSTR(path.as_ptr()), 500).as_bool() }
            && Instant::now() >= deadline
        {
            let error = unsafe { windows::Win32::Foundation::GetLastError() };
            return Err(format!("helper pipe wait failed: os error {}", error.0));
        }
        thread::sleep(Duration::from_millis(50));
    };
    let mut pipe = unsafe { std::fs::File::from_raw_handle(handle.0) };
    pipe.write_all(&request)
        .map_err(|error| format!("helper pipe write failed: {error}"))?;
    pipe.flush()
        .map_err(|error| format!("helper pipe flush failed: {error}"))?;
    let mut response = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = pipe
            .read(&mut chunk)
            .map_err(|error| format!("helper pipe read failed: {error}"))?;
        if read == 0 {
            return Err("helper pipe closed before response frame".into());
        }
        response.extend_from_slice(&chunk[..read]);
        if response.len() > MAX_RESPONSE_FRAME {
            return Err("helper pipe response exceeds the response frame limit".into());
        }
        if response.contains(&b'\n') {
            break;
        }
    }
    let line = decode_response_frame(&response).map_err(str::to_owned)?;
    serde_json::from_slice::<crate::PipeResponse>(line)
        .map_err(|_| "helper pipe returned invalid JSON".to_string())?;
    std::io::stdout()
        .write_all(&response)
        .map_err(|error| format!("helper-call stdout failed: {error}"))?;
    Ok(())
}

extern "system" fn agent_service_main(_argc: u32, _argv: *mut *mut u16) {
    service_main(false);
}

extern "system" fn helper_service_main(_argc: u32, _argv: *mut *mut u16) {
    service_main(true);
}

fn service_main(helper: bool) {
    let name = if helper {
        HELPER_SERVICE
    } else {
        AGENT_SERVICE
    };
    let stopped = Arc::new(Mutex::new(false));
    let signal = Arc::clone(&stopped);
    let handle = service_control_handler::register(name, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            *signal.lock().expect("stop mutex") = true;
            if helper {
                // The helper blocks in ConnectNamedPipe: connect once (SYSTEM is allowed by the pipe
                // DACL) so the loop wakes up and sees the stop flag.
                thread::spawn(wake_helper_pipe);
            }
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .expect("register service control handler");
    status(
        &handle,
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        30,
    );
    status(
        &handle,
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    );
    if helper {
        materialize_install_json();
        let monitor_stop = Arc::clone(&stopped);
        thread::spawn(move || update_monitor(&monitor_stop));
        helper_loop(&stopped);
    } else {
        agent_loop(&stopped);
    }
    status(
        &handle,
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        15,
    );
    status(
        &handle,
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        0,
    );
}

fn materialize_install_json() {
    let key_name = wide(INSTALL_KEY);
    let mut key = HKEY::default();
    let result = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_name.as_ptr()),
            0,
            KEY_READ | KEY_SET_VALUE,
            &mut key,
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return;
    }
    if result != ERROR_SUCCESS {
        log_install_error("registry key open failed");
        return;
    }

    let api_base = match read_registry_string(key, "ApiBase") {
        Ok(value) if value.as_deref().is_some_and(|value| !value.is_empty()) => value,
        Ok(_) => {
            unsafe {
                let _ = RegCloseKey(key);
            }
            return;
        }
        Err(()) => {
            unsafe {
                let _ = RegCloseKey(key);
            }
            log_install_error("registry ApiBase read failed");
            return;
        }
    };
    let values = [
        ("EnrollmentToken", 1),
        ("InstallLabel", 2),
        ("Proxy", 3),
        ("NoProxy", 4),
        ("RequireSignature", 5),
    ];
    let mut strings: [Option<String>; 6] = Default::default();
    let mut failed = false;
    for (name, index) in values {
        match read_registry_string(key, name) {
            Ok(value) => strings[index] = value,
            Err(()) => failed = true,
        }
    }
    if failed {
        unsafe {
            let _ = RegCloseKey(key);
        }
        log_install_error("registry value read failed");
        return;
    }

    let install_values = InstallValues {
        api_base,
        enrollment_token: strings[1].clone(),
        install_label: strings[2].clone(),
        proxy: strings[3].clone(),
        no_proxy: strings[4].clone(),
        require_signature: strings[5].clone(),
    };
    let write_ok = write_install_json(&install_values);
    if !write_ok {
        unsafe {
            let _ = RegCloseKey(key);
        }
        log_install_error("install configuration write failed");
        return;
    }
    let delete_result = unsafe { RegDeleteValueW(key, PCWSTR(wide("EnrollmentToken").as_ptr())) };
    unsafe {
        let _ = RegCloseKey(key);
    }
    if delete_result != ERROR_SUCCESS && delete_result != ERROR_FILE_NOT_FOUND {
        log_install_error("enrollment token cleanup failed");
    }
}

fn read_registry_string(key: HKEY, name: &str) -> Result<Option<String>, ()> {
    let value_name = wide(name);
    let mut kind = REG_VALUE_TYPE(0);
    let mut size = 0_u32;
    let result = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(value_name.as_ptr()),
            None,
            Some(&mut kind),
            None,
            Some(&mut size),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result != ERROR_SUCCESS || (kind != REG_SZ && kind != REG_EXPAND_SZ) {
        return Err(());
    }
    let mut bytes = vec![0_u8; size as usize];
    let result = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(value_name.as_ptr()),
            None,
            Some(&mut kind),
            Some(bytes.as_mut_ptr()),
            Some(&mut size),
        )
    };
    if result != ERROR_SUCCESS || !size.is_multiple_of(2) {
        return Err(());
    }
    bytes.truncate(size as usize);
    let values = bytes
        .chunks(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|value| *value != 0)
        .collect::<Vec<_>>();
    String::from_utf16(&values).map(Some).map_err(|_| ())
}

fn signature_policy() -> crate::SignaturePolicy {
    let compiled_subject = option_env!("MNSCLOUD_SIGNER_SUBJECT")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let compiled_thumbprints =
        crate::parse_thumbprints(option_env!("MNSCLOUD_SIGNER_THUMBPRINTS").unwrap_or(""));
    let key_name = wide(POLICY_KEY);
    let mut key = HKEY::default();
    let result = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_name.as_ptr()),
            0,
            KEY_READ,
            &mut key,
        )
    };
    if result != ERROR_SUCCESS {
        return crate::SignaturePolicy {
            require: true,
            subject: compiled_subject,
            thumbprints: compiled_thumbprints,
        };
    }
    let require = read_registry_string(key, "RequireSignature")
        .ok()
        .flatten()
        .map(|value| !matches!(value.trim(), "0" | "false" | "no"))
        .unwrap_or(true);
    let registry_subject = read_registry_string(key, "SignerSubject")
        .ok()
        .flatten()
        .filter(|value| !value.trim().is_empty());
    let registry_thumbprints = read_registry_string(key, "SignerThumbprints")
        .ok()
        .flatten()
        .map(|value| crate::parse_thumbprints(&value))
        .unwrap_or_default();
    unsafe {
        let _ = RegCloseKey(key);
    }
    crate::SignaturePolicy {
        require,
        subject: registry_subject.or(compiled_subject),
        thumbprints: if registry_thumbprints.is_empty() {
            compiled_thumbprints
        } else {
            registry_thumbprints
        },
    }
}

fn write_install_json(values: &InstallValues) -> bool {
    let install_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\MNSCloud\Agent"));
    let staged = install_dir.join("staged");
    if !ensure_staged_dir(&staged) || !remove_plain_install_json() {
        return false;
    }
    let service_sid = virtual_service_sid(AGENT_SERVICE);
    let sddl = wide(&format!(
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFW;;;{service_sid})"
    ));
    let mut descriptor = windows::Win32::Security::PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    };
    if converted.is_err() {
        return false;
    }
    let attributes = windows::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let temporary = staged.join("install.json.tmp");
    let temp_name = wide(&temporary.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            PCWSTR(temp_name.as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_READ,
            Some(&attributes),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .unwrap_or(INVALID_HANDLE_VALUE);
    let result = if handle == INVALID_HANDLE_VALUE {
        false
    } else {
        let data = crate::install_json(values).into_bytes();
        let mut written = 0_u32;
        let ok = data.len() <= u32::MAX as usize
            && unsafe { WriteFile(handle, Some(&data), Some(&mut written), None).is_ok() }
            && written as usize == data.len();
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok {
            let destination = wide(INSTALL_JSON);
            unsafe {
                MoveFileExW(
                    PCWSTR(temp_name.as_ptr()),
                    PCWSTR(destination.as_ptr()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
                .is_ok()
            }
        } else {
            false
        }
    };
    unsafe {
        let _ =
            windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(descriptor.0));
    }
    result
}

fn remove_plain_install_json() -> bool {
    let destination = wide(INSTALL_JSON);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(destination.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    };
    let handle = match handle {
        Ok(handle) => handle,
        Err(error) => return error.code() == ERROR_FILE_NOT_FOUND.to_hresult(),
    };
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    let valid = unsafe { GetFileInformationByHandle(handle, &mut information).is_ok() }
        && information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
        && information.nNumberOfLinks == 1;
    unsafe {
        let _ = CloseHandle(handle);
    }
    if !valid {
        return false;
    }
    unsafe { DeleteFileW(PCWSTR(destination.as_ptr())).is_ok() }
}

fn log_install_error(message: &str) {
    let log_dir = Path::new(r"C:\ProgramData\MNSCloud\Agent\logs");
    let _ = fs::create_dir_all(log_dir);
    if let Ok(mut log) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_dir.join("agent.log"))
    {
        use std::io::Write;
        let _ = writeln!(log, "install bootstrap: {message}");
    }
}

fn status(
    handle: &ServiceStatusHandle,
    state: ServiceState,
    controls: ServiceControlAccept,
    hint: u64,
) {
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: controls,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(hint),
            process_id: None,
        })
        .expect("set service status");
}

fn agent_loop(stopped: &Mutex<bool>) {
    let exe = std::env::current_exe().unwrap_or_else(|_| {
        PathBuf::from(r"C:\Program Files\MNSCloud\Agent\mnscloud-agent-svc.exe")
    });
    let child_path = exe
        .parent()
        .unwrap_or(Path::new("."))
        .join("mnscloud-agent.exe");
    let config = parse_config(&fs::read_to_string(CONFIG).unwrap_or_default());
    let log_dir = PathBuf::from(r"C:\ProgramData\MNSCloud\Agent\logs");
    let _ = fs::create_dir_all(&log_dir);
    let mut attempt = 0;
    loop {
        if *stopped.lock().expect("stop mutex") {
            return;
        }
        rotate_log(&log_dir.join("agent.log"), 10 * 1024 * 1024, 3);
        let Ok(log) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_dir.join("agent.log"))
        else {
            thread::sleep(backoff(attempt));
            attempt += 1;
            continue;
        };
        let log2 = log.try_clone().expect("clone agent log");
        let mut command = Command::new(&child_path);
        command
            .env("MNSCLOUD_AGENT_CONFIG", CONFIG)
            .env("DENO_TLS_CA_STORE", DENO_TLS_CA_STORE)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log2));
        if let Some(proxy) = config.proxy.as_deref() {
            command.env("HTTPS_PROXY", proxy).env("HTTP_PROXY", proxy);
        }
        if let Some(no_proxy) = config.no_proxy.as_deref() {
            command.env("NO_PROXY", no_proxy);
        }
        let Ok(mut child) = command.spawn() else {
            thread::sleep(backoff(attempt));
            attempt += 1;
            continue;
        };
        let healthy = monitor_child(&mut child, stopped);
        attempt = if healthy {
            0
        } else {
            attempt.saturating_add(1)
        };
        if *stopped.lock().expect("stop mutex") {
            return;
        }
        thread::sleep(backoff(attempt));
    }
}

fn monitor_child(child: &mut Child, stopped: &Mutex<bool>) -> bool {
    let started = std::time::Instant::now();
    loop {
        if *stopped.lock().expect("stop mutex") {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        match child.try_wait() {
            Ok(Some(_)) => return started.elapsed() >= Duration::from_secs(600),
            Ok(None) => thread::sleep(Duration::from_secs(1)),
            Err(_) => return false,
        }
    }
}

fn wake_helper_pipe() {
    let _ = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(PIPE);
}

fn helper_loop(stopped: &Mutex<bool>) {
    let active = Arc::new(Mutex::new(0_u8));
    let mut handle = match create_pipe(true) {
        Ok(handle) => handle,
        Err(error) => {
            eprintln!("helper pipe listener creation failed: {error}");
            return;
        }
    };
    while !*stopped.lock().expect("stop mutex") {
        let connected = unsafe {
            ConnectNamedPipe(handle, None).is_ok()
                || windows::Win32::Foundation::GetLastError() == ERROR_PIPE_CONNECTED
        };
        if !connected {
            unsafe {
                let _ = CloseHandle(handle);
            }
            handle = match create_pipe(false) {
                Ok(handle) => handle,
                Err(error) => {
                    eprintln!("helper pipe listener creation failed: {error}");
                    break;
                }
            };
            continue;
        }
        let next_handle = match create_pipe(false) {
            Ok(next_handle) => Some(next_handle),
            Err(error) => {
                eprintln!("helper pipe listener creation failed: {error}");
                None
            }
        };
        if *stopped.lock().expect("stop mutex") {
            unsafe {
                let _ = DisconnectNamedPipe(handle);
                let _ = CloseHandle(handle);
            }
            if let Some(next_handle) = next_handle {
                unsafe {
                    let _ = CloseHandle(next_handle);
                }
            }
            break;
        }
        let mut count = active.lock().expect("active mutex");
        if *count >= 4 {
            unsafe {
                let _ = DisconnectNamedPipe(handle);
                let _ = CloseHandle(handle);
            }
            if let Some(next_handle) = next_handle {
                handle = next_handle;
                continue;
            }
            break;
        }
        *count += 1;
        drop(count);
        let active = Arc::clone(&active);
        let handle_value = handle.0 as isize;
        thread::spawn(move || {
            let handle = HANDLE(handle_value as *mut c_void);
            handle_client(handle);
            *active.lock().expect("active mutex") -= 1;
        });
        let Some(next_handle) = next_handle else {
            break;
        };
        handle = next_handle;
    }
}

fn create_pipe(first: bool) -> windows::core::Result<HANDLE> {
    let name = wide(PIPE);
    let service_sid = agent_service_sid().ok_or_else(windows::core::Error::from_win32)?;
    let sddl = wide(&format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{service_sid})"
    ));
    let mut descriptor = windows::Win32::Security::PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor as *mut _,
            None,
        )?;
    }
    let attributes = windows::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let result = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            if first {
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                PIPE_ACCESS_DUPLEX
            },
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            5,
            1024 * 1024,
            64 * 1024,
            1000,
            Some(&attributes),
        )
    };
    unsafe {
        let _ =
            windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(descriptor.0));
    }
    if result == INVALID_HANDLE_VALUE {
        Err(windows::core::Error::from_win32())
    } else {
        Ok(result)
    }
}

fn agent_service_sid() -> Option<String> {
    let account = wide(&format!("NT SERVICE\\{AGENT_SERVICE}"));
    let mut sid_size = 0_u32;
    let mut domain_size = 0_u32;
    let mut sid_type = SID_NAME_USE(0);
    unsafe {
        let _ = LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(account.as_ptr()),
            windows::Win32::Security::PSID::default(),
            &mut sid_size,
            PWSTR::null(),
            &mut domain_size,
            &mut sid_type,
        );
    }
    if sid_size == 0 {
        return None;
    }
    let mut sid = vec![0_u8; sid_size as usize];
    let mut domain = vec![0_u16; domain_size.max(1) as usize];
    let sid_ptr = windows::Win32::Security::PSID(sid.as_mut_ptr().cast());
    if unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(account.as_ptr()),
            sid_ptr,
            &mut sid_size,
            PWSTR(domain.as_mut_ptr()),
            &mut domain_size,
            &mut sid_type,
        )
    }
    .is_err()
    {
        return None;
    }
    let mut text = PWSTR::null();
    if unsafe { ConvertSidToStringSidW(sid_ptr, &mut text) }.is_err() || text.is_null() {
        return None;
    }
    let value = unsafe { text.to_string() }.ok();
    unsafe {
        let _ = windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(
            text.0.cast(),
        ));
    }
    value
}

fn handle_client(handle: HANDLE) {
    let authorized = verify_client(handle);
    if !authorized {
        log_rejected_client();
    }
    let response = if authorized {
        process_request(handle)
    } else {
        PipeResponse {
            v: 1,
            request_id: String::new(),
            code: 3,
            stdout: String::new(),
            stderr: "unauthorized pipe client".into(),
        }
    };
    let Ok(json) = serde_json::to_vec(&response) else {
        return;
    };
    if let Ok(output) = encode_response_frame(&json) {
        let mut written = 0_u32;
        unsafe {
            let _ = WriteFile(handle, Some(&output), Some(&mut written as *mut u32), None);
            // DisconnectNamedPipe discards unread data: wait until the client has read the response.
            let _ = FlushFileBuffers(handle);
            let _ = DisconnectNamedPipe(handle);
            let _ = CloseHandle(handle);
        }
    }
}

fn log_rejected_client() {
    let source = wide("MNSCloudAgentHelper");
    let message = wide("Rejected unauthorized named-pipe client.");
    unsafe {
        let Ok(event_source) = RegisterEventSourceW(PCWSTR::null(), PCWSTR(source.as_ptr())) else {
            return;
        };
        let strings = [PCWSTR(message.as_ptr())];
        let _ = ReportEventW(
            event_source,
            EVENTLOG_ERROR_TYPE,
            0,
            1,
            None,
            0,
            Some(&strings),
            None,
        );
        let _ = DeregisterEventSource(event_source);
    }
}

fn verify_client(handle: HANDLE) -> bool {
    let mut pid = 0_u32;
    if unsafe { GetNamedPipeClientProcessId(handle, &mut pid).is_err() } || pid == 0 {
        return false;
    }
    let process = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(process) => process,
        Err(_) => return false,
    };
    let mut path = vec![0_u16; 32768];
    let mut length = path.len() as u32;
    let path_ok = unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_FORMAT(0),
            PWSTR(path.as_mut_ptr()),
            &mut length,
        )
        .is_ok()
    };
    let path_ok = if path_ok {
        let actual = String::from_utf16_lossy(&path[..length as usize]);
        let install_dir = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf))
            .unwrap_or_default();
        expected_agent_path(&actual, &install_dir.to_string_lossy())
            || crate::expected_service_path(&actual, &install_dir.to_string_lossy())
    } else {
        false
    };
    let mut token = HANDLE::default();
    let sid_ok = if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token).is_ok() } {
        let mut size = 0_u32;
        unsafe {
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut size);
        }
        let mut data = vec![0_u8; size as usize];
        let token_ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(data.as_mut_ptr().cast()),
                size,
                &mut size,
            )
            .is_ok()
        };
        if token_ok {
            let user = unsafe { &*(data.as_ptr().cast::<windows::Win32::Security::TOKEN_USER>()) };
            let mut string_sid = PWSTR::null();
            let converted =
                unsafe { ConvertSidToStringSidW(user.User.Sid, &mut string_sid).is_ok() };
            let result = if converted {
                let sid = unsafe { string_sid.to_string() }.unwrap_or_default();
                let service_sid =
                    agent_service_sid().unwrap_or_else(|| virtual_service_sid(AGENT_SERVICE));
                authorized_token_sid(&sid, &service_sid)
            } else {
                false
            };
            if converted {
                unsafe {
                    let _ = windows::Win32::Foundation::LocalFree(
                        windows::Win32::Foundation::HLOCAL(string_sid.0.cast()),
                    );
                }
            }
            result
        } else {
            false
        }
    } else {
        false
    };
    unsafe {
        let _ = CloseHandle(token);
        let _ = CloseHandle(process);
    }
    path_ok && sid_ok
}

fn process_request(handle: HANDLE) -> PipeResponse {
    let mut input = Vec::with_capacity(crate::MAX_REQUEST);
    let mut chunk = [0_u8; 4096];
    let frame = loop {
        let mut read = 0_u32;
        if unsafe { ReadFile(handle, Some(&mut chunk), Some(&mut read as *mut u32), None).is_err() }
        {
            return error("pipe read failed", 1);
        }
        if read == 0 {
            return error("pipe closed before request frame", 1);
        }
        input.extend_from_slice(&chunk[..read as usize]);
        if input.len() > crate::MAX_REQUEST {
            return error("request too large", 1);
        }
        if input.contains(&b'\n') {
            break match decode_pipe_frame(&input) {
                Ok(frame) => frame,
                Err(message) => return error(message, 1),
            };
        }
    };
    let request = match parse_request(frame) {
        Ok(request) => request,
        Err(message) => return error(message, 2),
    };
    if request.id == "agent.update.apply" {
        return apply_update(&request.params, &request.request_id);
    }
    if request.id == "agent.update.state.read" {
        return read_update_state(&request.params, &request.request_id);
    }
    if matches!(
        request.id.as_str(),
        "package.install"
            | "firewall.snapshot"
            | "firewall.ensure-management-rules"
            | "firewall.restore"
            | "firewall.stop-bouncer"
    ) {
        return process_security_request(&request.id, &request.params, &request.request_id);
    }
    if request.id == "host.metrics.collect" {
        return match crate::host_metrics::collect(&request.params) {
            Ok(stdout) if stdout.len() <= MAX_OUTPUT => PipeResponse {
                v: 1,
                request_id: request.request_id,
                code: 0,
                stdout,
                stderr: String::new(),
            },
            Ok(_) => error("host metrics output exceeds 1 MiB", 1),
            Err(message) => PipeResponse {
                v: 1,
                request_id: request.request_id,
                code: 2,
                stdout: String::new(),
                stderr: message,
            },
        };
    }
    if request.id == "host.eventlog.collect" {
        return match crate::eventlog::collect(&request.params) {
            Ok(stdout) if stdout.len() <= MAX_OUTPUT => PipeResponse {
                v: 1,
                request_id: request.request_id,
                code: 0,
                stdout,
                stderr: String::new(),
            },
            Ok(_) => error("event log output exceeds 1 MiB", 1),
            Err(message) => PipeResponse {
                v: 1,
                request_id: request.request_id,
                code: 2,
                stdout: String::new(),
                stderr: message,
            },
        };
    }
    match validate_script(&request.id, &request.params) {
        Ok(script) => execute_script(
            script.source,
            &request.params,
            &request.request_id,
            script.id,
        ),
        Err(error) => PipeResponse {
            v: 1,
            request_id: request.request_id,
            code: 2,
            stdout: String::new(),
            stderr: error.into(),
        },
    }
}

fn read_update_state(params: &Value, request_id: &str) -> PipeResponse {
    if let Err(message) = crate::validate_windows_update_state_read_params(params) {
        return error(message, 2);
    }
    let install_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\MNSCloud\Agent"));
    let state_path = install_dir.join("staged").join("update.json");
    let state = match fs::File::open(state_path) {
        Ok(file) => {
            let mut bytes = Vec::new();
            if file
                .take((crate::MAX_UPDATE_STATE_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .is_err()
            {
                return error("cannot read update state", 2);
            }
            match crate::parse_update_state_bytes(&bytes) {
                Ok(state) => Some(state),
                Err(message) => return error(message, 2),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return error("cannot read update state", 2),
    };
    let stdout = match crate::sanitize_update_state(state.as_ref()) {
        Ok(value) => value.to_string(),
        Err(message) => return error(message, 2),
    };
    PipeResponse {
        v: 1,
        request_id: request_id.into(),
        code: 0,
        stdout,
        stderr: String::new(),
    }
}

fn process_security_request(id: &str, params: &Value, request_id: &str) -> PipeResponse {
    if id == "package.install" {
        return match install_package(params) {
            Ok((code, stdout, stderr)) => PipeResponse {
                v: 1,
                request_id: request_id.into(),
                code,
                stdout,
                stderr,
            },
            Err(message) => PipeResponse {
                v: 1,
                request_id: request_id.into(),
                code: 2,
                stdout: String::new(),
                stderr: message.into(),
            },
        };
    }
    let result = match id {
        "firewall.snapshot" => fixed_firewall_script(
            "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
            params,
        ),
        "firewall.ensure-management-rules" => fixed_firewall_script(
            "$ports = @(3389,5985,5986,22); $listening = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalPort -Unique; $rules = @(Get-NetFirewallRule -DisplayGroup 'MNSCloud management' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }); foreach ($port in $ports) { $covered = $false; foreach ($rule in $rules) { $filters = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue); if ($filters | Where-Object { \"$($_.LocalPort)\" -eq \"$port\" }) { $covered = $true; break } }; if ($listening -contains $port -and -not $covered) { New-NetFirewallRule -Group 'MNSCloud management' -DisplayName ('MNSCloud management ' + $port) -Direction Inbound -Action Allow -Protocol TCP -LocalPort $port -Profile Any | Out-Null } }; 'ok'",
            params,
        ),
        "firewall.restore" => fixed_firewall_script(
            "$state = ($env:MNSCLOUD_HELPER_PARAMS | ConvertFrom-Json).snapshot | ConvertFrom-Json; foreach ($profile in @($state)) { Set-NetFirewallProfile -Name $profile.Name -Enabled ([string]$profile.Enabled) }",
            params,
        ),
        "firewall.stop-bouncer" => fixed_firewall_script(
            "$services = @(Get-Service | Where-Object { $_.Name -in @('cs-windows-firewall-bouncer','crowdsec-windows-firewall-bouncer') -or $_.DisplayName -eq 'CrowdSec Windows Firewall Bouncer' }); foreach ($service in $services) { Stop-Service -InputObject $service -Force; $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) }; 'ok'",
            params,
        ),
        _ => Err("unknown security helper command".to_string()),
    };
    match result {
        Ok((stdout, stderr)) => PipeResponse {
            v: 1,
            request_id: request_id.into(),
            code: 0,
            stdout,
            stderr,
        },
        Err(message) => PipeResponse {
            v: 1,
            request_id: request_id.into(),
            code: 2,
            stdout: String::new(),
            stderr: message,
        },
    }
}

fn install_package(params: &Value) -> Result<(u16, String, String), &'static str> {
    let object = params.as_object().ok_or("params must be object")?;
    if object.len() != 2 {
        return Err("invalid package parameters");
    }
    let id = object
        .get("id")
        .and_then(Value::as_str)
        .ok_or("missing package id")?;
    let path = object
        .get("path")
        .and_then(Value::as_str)
        .ok_or("missing package path")?;
    if !valid_package_install(id, path) {
        return Err("invalid package id or path");
    }
    let (expected, size) = match id {
        "crowdsec" => (CROWDSEC_SHA256, 121_176_064),
        "crowdsec-firewall-bouncer" => (BOUNCER_SHA256, 2_179_072),
        "dotnet-runtime-10" => (DOTNET_SHA512, 0),
        _ => return Err("unsupported package id"),
    };
    let source = Path::new(path);
    let metadata = fs::metadata(source).map_err(|_| "package file is not readable")?;
    if size != 0 && metadata.len() != size {
        return Err("package size does not match the pinned artifact");
    }
    let actual = if id == "dotnet-runtime-10" {
        hash_file::<Sha512>(source)
    } else {
        hash_file::<Sha256>(source)
    }?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err("package hash does not match the pinned artifact");
    }
    fs::create_dir_all(PACKAGE_STAGING).map_err(|_| "cannot create package staging directory")?;
    let staged = Path::new(PACKAGE_STAGING).join(format!("{id}.package"));
    fs::copy(source, &staged).map_err(|_| "cannot stage package")?;
    let staged_metadata = fs::metadata(&staged).map_err(|_| "staged package is not readable")?;
    if size != 0 && staged_metadata.len() != size {
        let _ = fs::remove_file(&staged);
        return Err("staged package size does not match the pinned artifact");
    }
    let staged_actual = if id == "dotnet-runtime-10" {
        hash_file::<Sha512>(&staged)
    } else {
        hash_file::<Sha256>(&staged)
    }?;
    if !staged_actual.eq_ignore_ascii_case(expected) {
        let _ = fs::remove_file(&staged);
        return Err("staged package hash does not match the pinned artifact");
    }
    let staged_name = staged.to_string_lossy().into_owned();
    let result = if id == "dotnet-runtime-10" {
        Command::new(&staged)
            .args(["/install", "/quiet", "/norestart"])
            .status()
    } else {
        Command::new("msiexec.exe")
            .args(["/i", &staged_name, "/qn", "/norestart"])
            .status()
    };
    let code = result
        .map_err(|_| "package installer could not start")?
        .code()
        .unwrap_or(1)
        .try_into()
        .unwrap_or(1);
    let _ = fs::remove_file(staged);
    if code != 0 && code != 1638 && code != 3010 {
        return Err("package installer failed");
    }
    let output = serde_json::json!({
        "exitCode": code,
        "rebootRequired": code == 3010,
    });
    Ok((code, output.to_string(), String::new()))
}

fn hash_file<D: Digest + Default>(path: &Path) -> Result<String, &'static str> {
    let mut file = fs::File::open(path).map_err(|_| "package file is not readable")?;
    let mut hasher = D::default();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|_| "cannot hash package")?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest.iter() {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}

fn fixed_firewall_script(script: &str, params: &Value) -> Result<(String, String), String> {
    if !params.is_object() {
        return Err("params must be object".to_string());
    }
    // Non-terminating cmdlet errors must fail the command so callers never report a rollback
    // that did not happen.
    let script = format!("$ErrorActionPreference = 'Stop'; {script}");
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script.as_str()])
        .env("MNSCLOUD_HELPER_PARAMS", params.to_string())
        .output()
        .map_err(|_| "firewall command could not start".to_string())?;
    if !output.status.success() {
        return Err(firewall_failure(&output.stderr));
    }
    Ok((bounded(output.stdout), bounded(output.stderr)))
}

/// The PowerShell error tail, so a failed safeguard step says which cmdlet failed.
fn firewall_failure(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let text = text.trim();
    let tail: String = text
        .chars()
        .rev()
        .take(1000)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if tail.is_empty() {
        "firewall command failed".to_string()
    } else {
        format!("firewall command failed: {tail}")
    }
}

fn execute_script(
    source: &str,
    params: &serde_json::Value,
    request_id: &str,
    id: &str,
) -> PipeResponse {
    let source = source
        .replace(
            "Get-Content -Raw -LiteralPath $env:MNSCLOUD_PS_PARAMS | ConvertFrom-Json",
            "$env:MNSCLOUD_PS_PARAMS | ConvertFrom-Json",
        )
        .replace(
            "Get-Content -Raw $env:MNSCLOUD_PS_PARAMS|ConvertFrom-Json",
            "$env:MNSCLOUD_PS_PARAMS|ConvertFrom-Json",
        );
    let encoded = base64_utf16(&source);
    let timeout = if id == "windows-update-install" {
        1800
    } else {
        600
    };
    let result: std::io::Result<(bool, String, String)> = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .env("MNSCLOUD_PS_PARAMS", params.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| collect_child(&mut child, timeout));
    match result {
        Ok((success, stdout, stderr)) => PipeResponse {
            v: 1,
            request_id: request_id.into(),
            code: if success { 0 } else { 1 },
            stdout,
            stderr,
        },
        Err(error) => PipeResponse {
            v: 1,
            request_id: request_id.into(),
            code: 1,
            stdout: String::new(),
            stderr: error.to_string(),
        },
    }
}

fn collect_child(child: &mut Child, timeout: u64) -> std::io::Result<(bool, String, String)> {
    // Drain both pipes while the child runs: a child that writes more than the pipe buffer
    // (4 KiB, e.g. PowerShell progress records on stderr) blocks until the timeout kills it.
    let stdout = child.stdout.take().map(drain_pipe);
    let stderr = child.stderr.take().map(drain_pipe);
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout);
    while child.try_wait()?.is_none() {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let success = child.wait()?.success();
    Ok((
        success,
        bounded(pipe_output(stdout)),
        bounded(pipe_output(stderr)),
    ))
}

/// Reads a child pipe on its own thread, keeping at most MAX_OUTPUT + 1 bytes and discarding the
/// rest so the child never blocks on a full pipe.
fn drain_pipe<R: Read + Send + 'static>(mut pipe: R) -> mpsc::Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut output = Vec::new();
        let _ = pipe
            .by_ref()
            .take((MAX_OUTPUT + 1) as u64)
            .read_to_end(&mut output);
        let _ = std::io::copy(&mut pipe, &mut std::io::sink());
        let _ = sender.send(output);
    });
    receiver
}

/// The drained output once the child exited; a grandchild that keeps the pipe open does not
/// hold the response past a short grace period.
fn pipe_output(receiver: Option<mpsc::Receiver<Vec<u8>>>) -> Vec<u8> {
    receiver
        .and_then(|receiver| receiver.recv_timeout(Duration::from_secs(5)).ok())
        .unwrap_or_default()
}

fn apply_update(params: &serde_json::Value, request_id: &str) -> PipeResponse {
    let fail = |message: &str| {
        log_update_failure(message);
        PipeResponse {
            v: 1,
            request_id: request_id.into(),
            code: 2,
            stdout: String::new(),
            stderr: message.into(),
        }
    };
    let validated = match crate::validate_windows_update_apply_params(params) {
        Ok(value) => value,
        Err(message) => return fail(message),
    };
    let path = validated.msi_path.as_str();
    let hash = validated.sha256.as_str();
    let version = validated.version.as_str();
    let job_uuid = validated.job_uuid;
    let install_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\MNSCloud\Agent"));
    let installed_version = match fs::read_to_string(install_dir.join("VERSION")) {
        Ok(value) => value,
        Err(_) => return fail("cannot determine installed version"),
    };
    if let Err(message) = crate::validate_forward_update_version(installed_version.trim(), version)
    {
        return fail(message);
    }
    let candidate = match open_update_candidate(Path::new(path)) {
        Ok(file) => file,
        Err(message) => return fail(message),
    };
    let staged = install_dir.join("staged");
    if !ensure_staged_dir(&staged) {
        return fail("cannot create protected staging directory");
    }
    let previous = staged.join("previous.msi");
    let current = staged.join("current.msi");
    let recorded = fs::read_to_string(staged.join("update.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<crate::UpdateState>(&text).ok());
    if recorded.as_ref().is_some_and(|state| state.pending) {
        return fail("an update is already pending");
    }
    if current.exists() && !crate::staged_current_is_known_good(recorded.as_ref()) {
        // A failed or unverified candidate must never become the rollback package.
        if fs::remove_file(&current).is_err() {
            return fail("cannot discard unverified staged MSI");
        }
    }
    let _ = fs::remove_file(&previous);
    let previous_sha256 = if current.exists() {
        let hash = match hash_staged_file(&current) {
            Some(hash) => hash,
            None => return fail("cannot verify previous MSI"),
        };
        if fs::rename(&current, &previous).is_err() {
            return fail("cannot preserve previous MSI");
        }
        Some(hash)
    } else {
        None
    };
    let destination = staged.join("current.msi");
    // Undo staging when the candidate cannot be applied: drop it, restore the known-good package
    // and the last recorded state, so no failed candidate or stale pending state is left behind.
    let restore = || {
        let _ = fs::remove_file(&destination);
        if previous_sha256.is_some() {
            let _ = fs::rename(&previous, &current);
        }
        match recorded.as_ref() {
            Some(state) => {
                let _ = write_update_state(&staged, state);
            }
            None => {
                let _ = fs::remove_file(staged.join("update.json"));
            }
        }
    };
    if let Err(reason) = copy_candidate(candidate, &destination, hash) {
        restore();
        return fail(reason);
    }
    let policy = signature_policy();
    if let Err(reason) = verify_authenticode(&destination, &policy) {
        restore();
        return fail(reason);
    }
    let state = crate::UpdateState {
        pending: true,
        version: version.into(),
        started_at: now_seconds().to_string(),
        rollback_started_at: None,
        rollback: false,
        rollback_attempts: 0,
        previous_sha256: previous_sha256.clone(),
        previous_version: fs::read_to_string(r"C:\ProgramData\MNSCloud\Agent\health.json")
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|value| value["version"].as_str().map(str::to_owned)),
        failed: false,
        reason_code: None,
        failure_reasons: Vec::new(),
        reason_detail: None,
        job_uuid,
    };
    if !write_update_state(&staged, &state) {
        restore();
        return fail("cannot write update state");
    }
    if let Err(reason) = launch_update_msi(&destination, false) {
        restore();
        return fail(&reason);
    }
    PipeResponse {
        v: 1,
        request_id: request_id.into(),
        code: 0,
        stdout: String::new(),
        stderr: String::new(),
    }
}

fn code_integrity_blocked_since(started_at: &str, install_dir: &Path) -> bool {
    let Some(started) = crate::parse_started_at(started_at) else {
        return false;
    };
    let since = crate::eventlog::iso_seconds(started);
    let install_dir = install_dir.to_string_lossy();
    for event_id in [3033_u32, 3077, 3118] {
        let output = Command::new("wevtutil")
            .args(crate::code_integrity_query_args(event_id, &since))
            .output();
        if let Ok(output) = output {
            let text = String::from_utf8_lossy(&output.stdout);
            if output.status.success()
                && crate::code_integrity_event_matches(event_id, &text, &install_dir)
            {
                return true;
            }
        }
    }
    false
}

fn launch_update_msi(package: &Path, rollback: bool) -> Result<Child, String> {
    let log_dir = Path::new(r"C:\ProgramData\MNSCloud\Agent\logs");
    fs::create_dir_all(log_dir)
        .map_err(|error| format!("cannot create msiexec log directory: {error}"))?;
    let log_path = log_dir.join("update-msi.log");
    let package_text = package.to_string_lossy().into_owned();
    let log_text = log_path.to_string_lossy().into_owned();
    let arguments = crate::windows_update_msi_args(&package_text, &log_text, rollback);
    let command_line = format!("msiexec.exe {}", arguments.join(" "));
    let command_log = log_dir.join("update-msi-command.log");
    fs::write(&command_log, format!("{command_line}\n"))
        .map_err(|error| format!("cannot write msiexec command log: {error}"))?;
    Command::new("msiexec.exe")
        .args(&arguments)
        // The MSI upgrades both services, including this helper. Keep msiexec outside the
        // helper's service process/job lifetime so the install survives service replacement.
        .creation_flags(0x0000_0008 | 0x0000_0200 | 0x0100_0000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot launch msiexec: {error}"))
}

fn log_update_failure(message: &str) {
    let log_dir = Path::new(r"C:\ProgramData\MNSCloud\Agent\logs");
    let _ = fs::create_dir_all(log_dir);
    if let Ok(mut log) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_dir.join("agent.log"))
    {
        use std::io::Write;
        let _ = writeln!(log, "Windows update apply failed. reason={message}");
    }
}

fn ensure_staged_dir(path: &Path) -> bool {
    if path.exists() {
        return inspect_staged_dir(path);
    }
    let descriptor_text = wide("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let mut descriptor = windows::Win32::Security::PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(descriptor_text.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .is_err()
    {
        return false;
    }
    let attributes = windows::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let name = wide(&path.to_string_lossy());
    let created = unsafe { CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&attributes)).is_ok() };
    unsafe {
        let _ =
            windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(descriptor.0));
    }
    if !created && !path.exists() {
        return false;
    }
    inspect_staged_dir(path)
}

fn open_staged_directory(path: &Path, access: u32) -> Option<HANDLE> {
    let name = wide(&path.to_string_lossy());
    unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .ok()
}

fn inspect_staged_dir(path: &Path) -> bool {
    let Some(handle) = open_staged_directory(
        path,
        FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0 | WRITE_DAC.0 | WRITE_OWNER.0,
    ) else {
        log_install_error("staged directory open failed");
        return false;
    };
    let ok = staged_dir_secure(handle);
    unsafe {
        let _ = CloseHandle(handle);
    }
    ok
}

fn staged_dir_secure(handle: HANDLE) -> bool {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    let valid_directory = unsafe { GetFileInformationByHandle(handle, &mut information).is_ok() }
        && information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
        && information.dwFileAttributes
            & windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY.0
            != 0;
    if !valid_directory {
        log_install_error("staged path is not a plain directory");
        return false;
    }
    let mut descriptor = windows::Win32::Security::PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    let mut owner = windows::Win32::Security::PSID::default();
    let security_result = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    };
    if security_result != ERROR_SUCCESS {
        log_install_error("staged directory security read failed");
        return false;
    }
    let mut sddl = PWSTR::null();
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl,
            None,
        )
    };
    let dacl_ok = converted.is_ok()
        && !sddl.is_null()
        && unsafe { sddl.to_string() }
            .map(|text| !crate::staged_dacl_needs_fix(&text))
            .unwrap_or(false);
    let owner_ok = sid_is_system_or_admin(owner);
    unsafe {
        if !sddl.is_null() {
            let _ = windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(
                sddl.0 as *mut c_void,
            ));
        }
        let _ =
            windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(descriptor.0));
    }
    if dacl_ok && owner_ok {
        return true;
    }
    let repaired = repair_staged_security(handle);
    if !repaired {
        log_install_error("staged directory security repair failed");
    }
    repaired
}

fn sid_is_system_or_admin(sid: windows::Win32::Security::PSID) -> bool {
    if sid.0.is_null() {
        return false;
    }
    let mut text = PWSTR::null();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) }.is_err() || text.is_null() {
        return false;
    }
    let allowed = unsafe { text.to_string() }
        .map(|value| {
            value.eq_ignore_ascii_case("S-1-5-18") || value.eq_ignore_ascii_case("S-1-5-32-544")
        })
        .unwrap_or(false);
    unsafe {
        let _ = windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(
            text.0 as *mut c_void,
        ));
    }
    allowed
}

fn repair_staged_security(handle: HANDLE) -> bool {
    let descriptor_text = wide("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let mut descriptor = windows::Win32::Security::PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(descriptor_text.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .is_err()
    {
        return false;
    }
    let applied = unsafe {
        SetKernelObjectSecurity(
            handle,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        )
    }
    .is_ok();
    unsafe {
        let _ =
            windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(descriptor.0));
    }
    applied
}

fn open_update_candidate(path: &Path) -> Result<std::fs::File, &'static str> {
    let path_text = wide(&path.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path_text.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|_| "cannot open MSI")?;
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    let valid = unsafe { GetFileInformationByHandle(handle, &mut information).is_ok() }
        && information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
        && information.nNumberOfLinks == 1;
    if !valid || !handle_path_is_in_updates(handle) {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Err("MSI path is a reparse point or outside updates");
    }
    Ok(unsafe { std::fs::File::from_raw_handle(handle.0) })
}

fn handle_path_is_in_updates(handle: HANDLE) -> bool {
    let mut buffer = vec![0_u16; 32768];
    let length = unsafe {
        GetFinalPathNameByHandleW(handle, &mut buffer, GETFINALPATHNAMEBYHANDLE_FLAGS(0))
    };
    if length == 0 || length as usize >= buffer.len() {
        return false;
    }
    let actual = String::from_utf16_lossy(&buffer[..length as usize]);
    let root = fs::canonicalize(UPDATE_ROOT)
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|_| UPDATE_ROOT.into());
    let actual = crate::canonical_windows_path(actual.trim_start_matches("\\\\?\\"));
    let root = crate::canonical_windows_path(root.trim_start_matches("\\\\?\\"));
    actual == root || actual.starts_with(&(root + "\\"))
}

fn copy_candidate(
    mut source: std::fs::File,
    destination: &Path,
    expected_hash: &str,
) -> Result<(), &'static str> {
    let Ok(mut output) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
    else {
        return Err("cannot create protected staged MSI");
    };
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => return Err("cannot read downloaded MSI"),
        };
        if output.write_all(&buffer[..read]).is_err() {
            return Err("cannot write protected staged MSI");
        }
        hasher.update(&buffer[..read]);
    }
    if output.flush().is_err() {
        return Err("cannot flush protected staged MSI");
    }
    if !format!("{:x}", hasher.finalize()).eq_ignore_ascii_case(expected_hash) {
        return Err("staged MSI SHA-256 does not match the update job");
    }
    Ok(())
}

fn hash_staged_file(path: &Path) -> Option<String> {
    let name = wide(&path.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .ok()?;
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    let valid = unsafe { GetFileInformationByHandle(handle, &mut information).is_ok() }
        && information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0;
    if !valid {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }
    let mut file = unsafe { std::fs::File::from_raw_handle(handle.0) };
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => hasher.update(&buffer[..read]),
            Err(_) => return None,
        }
    }
    Some(format!("{:x}", hasher.finalize()))
}

fn write_update_state(staged: &Path, state: &crate::UpdateState) -> bool {
    let temporary = staged.join("update.json.tmp");
    if fs::write(&temporary, serde_json::to_vec(state).unwrap_or_default()).is_err() {
        return false;
    }
    let source = wide(&temporary.to_string_lossy());
    let destination = wide(&staged.join("update.json").to_string_lossy());
    unsafe {
        MoveFileExW(
            PCWSTR(source.as_ptr()),
            PCWSTR(destination.as_ptr()),
            MOVEFILE_REPLACE_EXISTING,
        )
        .is_ok()
    }
}

fn health_is_fresh(path: &Path, after_seconds: u64) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
        .is_some_and(|modified| {
            crate::timestamp_is_strictly_after(modified.as_secs(), after_seconds)
        })
}

fn windows_installer_in_progress() -> bool {
    let name = wide(r"Global\_MSIExecute");
    let Ok(handle) = (unsafe { OpenMutexW(SYNCHRONIZE, false, PCWSTR(name.as_ptr())) }) else {
        return false;
    };
    if handle.is_invalid() {
        return false;
    }
    unsafe {
        let _ = CloseHandle(handle);
    }
    true
}

fn update_monitor(stopped: &Mutex<bool>) {
    let install_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\MNSCloud\Agent"));
    let staged = install_dir.join("staged");
    let state_path = staged.join("update.json");
    let health_path = Path::new(r"C:\ProgramData\MNSCloud\Agent\health.json");
    while !*stopped.lock().expect("stop mutex") {
        if let Ok(state_text) = fs::read_to_string(&state_path) {
            if let Ok(state) = serde_json::from_str::<crate::UpdateState>(&state_text) {
                let health = fs::read_to_string(health_path)
                    .ok()
                    .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
                let health_ok = health
                    .as_ref()
                    .and_then(|value| value["ok"].as_bool())
                    .unwrap_or(false);
                let health_version = health.as_ref().and_then(|value| value["version"].as_str());
                let installed_version = fs::read_to_string(install_dir.join("VERSION"))
                    .ok()
                    .map(|value| value.trim().to_owned());
                let now = now_seconds();
                let elapsed = crate::elapsed_since(&state.started_at, now)
                    .unwrap_or_else(|| Duration::from_secs(0));
                let health_fresh = crate::parse_started_at(&state.started_at)
                    .map(|started| health_is_fresh(health_path, started))
                    .unwrap_or(false);
                let rollback_started_at = state
                    .rollback_started_at
                    .as_deref()
                    .unwrap_or(&state.started_at);
                let rollback_elapsed = crate::elapsed_since(rollback_started_at, now)
                    .unwrap_or_else(|| Duration::from_secs(0));
                let rollback_health_fresh = crate::parse_started_at(rollback_started_at)
                    .map(|started| health_is_fresh(health_path, started))
                    .unwrap_or(false);
                let previous = staged.join("previous.msi");
                let current = staged.join("current.msi");
                let previous_version = state.previous_version.as_deref();
                let installed_previous = installed_version.as_deref() == previous_version;
                let expected_hash = state.previous_sha256.as_deref();
                let mut current_hash_matches = expected_hash.is_some_and(|expected| {
                    hash_staged_file(&current)
                        .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
                });
                let previous_hash_matches = expected_hash.is_some_and(|expected| {
                    hash_staged_file(&previous)
                        .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
                });
                let previous_verified = expected_hash.is_some_and(|expected| {
                    previous_hash_matches
                        && verify_authenticode(&previous, &signature_policy()).is_ok()
                        && !expected.is_empty()
                });
                let mut remove_outcome = crate::RollbackFileOperation::NotAttempted;
                let mut rename_outcome = crate::RollbackFileOperation::NotAttempted;
                if state.pending && state.rollback && installed_previous && !current_hash_matches
                    && previous_hash_matches
                {
                    remove_outcome = match fs::remove_file(&current) {
                        Ok(()) => crate::RollbackFileOperation::Succeeded,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            crate::RollbackFileOperation::NotFound
                        }
                        Err(_) => crate::RollbackFileOperation::Failed,
                    };
                    rename_outcome = if matches!(
                        remove_outcome,
                        crate::RollbackFileOperation::Succeeded
                            | crate::RollbackFileOperation::NotFound
                    ) {
                        match fs::rename(&previous, &current) {
                            Ok(()) => crate::RollbackFileOperation::Succeeded,
                            Err(_) => crate::RollbackFileOperation::Failed,
                        }
                    } else {
                        crate::RollbackFileOperation::Failed
                    };
                    current_hash_matches = expected_hash.is_some_and(|expected| {
                        hash_staged_file(&current)
                            .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
                    });
                }
                let rollback_restored = installed_previous
                    && crate::rollback_restore_satisfied(
                        installed_version.as_deref(),
                        previous_version,
                        remove_outcome,
                        rename_outcome,
                        current_hash_matches,
                    );

                // A persisted rollback intent owns the monitor until it reaches a terminal state.
                // In particular, a restarted helper must never commit the candidate or launch a
                // second normal update while rollback is still pending.
                if state.pending && state.rollback {
                    let rollback_ci_blocked =
                        code_integrity_blocked_since(rollback_started_at, &install_dir);
                    if rollback_restored {
                        if rollback_ci_blocked {
                            let blocked = crate::apply_rollback_outcome(
                                state.clone(),
                                crate::RollbackOutcome::Restored {
                                    file_restored: true,
                                    health_ok,
                                    health_version: health_version.map(str::to_owned),
                                    health_fresh: rollback_health_fresh,
                                    code_integrity_blocked: true,
                                },
                            );
                            let _ = write_update_state(&staged, &blocked);
                            log_install_error("Windows blocked the restored rollback version");
                        } else {
                            match crate::accept_restored_previous(
                                state.clone(),
                                installed_version.as_deref(),
                                health_version,
                                health_ok,
                                rollback_health_fresh,
                                rollback_ci_blocked,
                            ) {
                                crate::RollbackRecovery::Complete(completed) => {
                                    let _ = write_update_state(&staged, &completed);
                                    log_install_error("update rolled back to the previous version");
                                    thread::sleep(Duration::from_secs(15));
                                    continue;
                                }
                                crate::RollbackRecovery::StillWaiting
                                    if rollback_elapsed < Duration::from_secs(600) =>
                                {
                                    thread::sleep(Duration::from_secs(15));
                                    continue;
                                }
                                crate::RollbackRecovery::StillWaiting => {
                                    let timed_out = crate::apply_rollback_outcome(
                                        state.clone(),
                                        crate::RollbackOutcome::Restored {
                                            file_restored: true,
                                            health_ok,
                                            health_version: health_version.map(str::to_owned),
                                            health_fresh: rollback_health_fresh,
                                            code_integrity_blocked: rollback_ci_blocked,
                                        },
                                    );
                                    let _ = write_update_state(&staged, &timed_out);
                                    log_install_error(
                                        "rollback version failed its fresh health check",
                                    );
                                }
                                crate::RollbackRecovery::NotRollback => {}
                            }
                        }
                    } else {
                        let decision = crate::rollback_recovery_decision(
                            false,
                            windows_installer_in_progress(),
                            previous_verified,
                            state.rollback_attempts,
                            crate::MAX_ROLLBACK_ATTEMPTS,
                            rollback_elapsed >= Duration::from_secs(1200),
                        );
                        match decision {
                            crate::RollbackRecoveryDecision::Wait => {}
                            crate::RollbackRecoveryDecision::Recover => {}
                            crate::RollbackRecoveryDecision::Fail(detail) => {
                                let mut failed = crate::apply_rollback_outcome(
                                    state.clone(),
                                    crate::RollbackOutcome::Failed(detail.clone()),
                                );
                                failed.reason_detail = Some(detail);
                                let _ = write_update_state(&staged, &failed);
                                log_install_error(
                                    failed
                                        .reason_detail
                                        .as_deref()
                                        .unwrap_or("rollback failed"),
                                );
                            }
                            crate::RollbackRecoveryDecision::Relaunch => {
                                let trigger_reason = state
                                    .reason_code
                                    .as_deref()
                                    .unwrap_or("health-timeout");
                                let intent = crate::begin_rollback(
                                    state,
                                    trigger_reason,
                                    &now_seconds().to_string(),
                                );
                                if !write_update_state(&staged, &intent) {
                                    log_install_error("cannot persist rollback retry intent");
                                } else {
                                    let result = launch_update_msi(&previous, true).and_then(
                                        |mut child| {
                                            wait_for_exit(&mut child, 1200)
                                                .map_err(|error| error.to_string())
                                        },
                                    );
                                    if matches!(result, Ok(Some(0 | 3010))) {
                                        let current = staged.join("current.msi");
                                        let remove_outcome = match fs::remove_file(&current) {
                                            Ok(()) => crate::RollbackFileOperation::Succeeded,
                                            Err(error)
                                                if error.kind() == std::io::ErrorKind::NotFound =>
                                            {
                                                crate::RollbackFileOperation::NotFound
                                            }
                                            Err(_) => crate::RollbackFileOperation::Failed,
                                        };
                                        let rename_outcome = if matches!(
                                            remove_outcome,
                                            crate::RollbackFileOperation::Succeeded
                                                | crate::RollbackFileOperation::NotFound
                                        ) {
                                            match fs::rename(&previous, &current) {
                                                Ok(()) => crate::RollbackFileOperation::Succeeded,
                                                Err(_) => crate::RollbackFileOperation::Failed,
                                            }
                                        } else {
                                            crate::RollbackFileOperation::Failed
                                        };
                                        let current_hash_matches = intent
                                            .previous_sha256
                                            .as_deref()
                                            .is_some_and(|expected| {
                                                hash_staged_file(&current).is_some_and(|actual| {
                                                    actual.eq_ignore_ascii_case(expected)
                                                })
                                            });
                                        let installed_after_msi = fs::read_to_string(
                                            install_dir.join("VERSION"),
                                        )
                                        .ok()
                                        .map(|value| value.trim().to_owned());
                                        if !crate::rollback_restore_satisfied(
                                            installed_after_msi.as_deref(),
                                            intent.previous_version.as_deref(),
                                            remove_outcome,
                                            rename_outcome,
                                            current_hash_matches,
                                        ) {
                                            let failed = crate::apply_rollback_outcome(
                                                intent,
                                                crate::RollbackOutcome::MsiFailed(
                                                    "rollback package restore failed".into(),
                                                ),
                                            );
                                            let _ = write_update_state(&staged, &failed);
                                            log_install_error("rollback package restore failed");
                                        }
                                    } else {
                                        let failed = crate::apply_rollback_outcome(
                                            intent,
                                            crate::RollbackOutcome::MsiFailed(format!(
                                                "rollback MSI failed: {result:?}"
                                            )),
                                        );
                                        let _ = write_update_state(&staged, &failed);
                                        log_install_error(
                                            failed
                                                .reason_detail
                                                .as_deref()
                                                .unwrap_or("rollback MSI failed"),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    thread::sleep(Duration::from_secs(15));
                    continue;
                }
                let ci_blocked = code_integrity_blocked_since(&state.started_at, &install_dir);
                match crate::update_action(&state, health_version, health_ok, elapsed, ci_blocked) {
                    crate::UpdateAction::Commit => {
                        let mut committed = state;
                        committed.pending = false;
                        let _ = write_update_state(&staged, &committed);
                    }
                    crate::UpdateAction::Rollback(trigger_reason) => {
                        let previous = staged.join("previous.msi");
                        let mut state = state;
                        crate::record_update_reason(&mut state, trigger_reason);
                        let policy = signature_policy();
                        let verified = state.previous_sha256.as_deref().is_some_and(|expected| {
                            hash_staged_file(&previous)
                                .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
                                && verify_authenticode(&previous, &policy).is_ok()
                        });
                        match crate::rollback_plan(&state, previous.is_file(), verified) {
                            crate::RollbackPlan::Unavailable => {
                                let _ = fs::remove_file(staged.join("current.msi"));
                                state = crate::apply_rollback_outcome(
                                    state,
                                    crate::RollbackOutcome::Unavailable,
                                );
                                let _ = write_update_state(&staged, &state);
                                log_install_error(
                                    concat!(
                                        "update failed; rollback unavailable; ",
                                        "manual reinstall required",
                                    ),
                                );
                            }
                            crate::RollbackPlan::Exhausted => {
                                state = crate::apply_rollback_outcome(
                                    state,
                                    crate::RollbackOutcome::Exhausted,
                                );
                                let _ = write_update_state(&staged, &state);
                                log_install_error(
                                    "rollback failed three times; manual reinstall required",
                                );
                            }
                            crate::RollbackPlan::InvalidPackage => {
                                state = crate::apply_rollback_outcome(
                                    state,
                                    crate::RollbackOutcome::InvalidPackage,
                                );
                                let _ = write_update_state(&staged, &state);
                                log_install_error(if state.failed {
                                    concat!(
                                        "rollback package failed verification; ",
                                        "manual reinstall required",
                                    )
                                } else {
                                    concat!(
                                        "rollback package failed verification; ",
                                        "will retry on the next monitor tick",
                                    )
                                });
                            }
                            crate::RollbackPlan::Attempt => {
                                let intent = crate::begin_rollback(
                                    state,
                                    trigger_reason,
                                    &now_seconds().to_string(),
                                );
                                if !write_update_state(&staged, &intent) {
                                    log_install_error("cannot persist rollback intent");
                                    thread::sleep(Duration::from_secs(15));
                                    continue;
                                }
                                let result =
                                    launch_update_msi(&previous, true).and_then(|mut child| {
                                        wait_for_exit(&mut child, 1200)
                                            .map_err(|error| error.to_string())
                                    });
                                if matches!(result, Ok(Some(0 | 3010))) {
                                    // The verified previous package becomes the known-good
                                    // current.msi;
                                    // the failed candidate is discarded.
                                    let current = staged.join("current.msi");
                                    let remove_outcome = match fs::remove_file(&current) {
                                        Ok(()) => crate::RollbackFileOperation::Succeeded,
                                        Err(error)
                                            if error.kind() == std::io::ErrorKind::NotFound =>
                                        {
                                            crate::RollbackFileOperation::NotFound
                                        }
                                        Err(_) => crate::RollbackFileOperation::Failed,
                                    };
                                    let rename_outcome = if matches!(
                                        remove_outcome,
                                        crate::RollbackFileOperation::Succeeded
                                            | crate::RollbackFileOperation::NotFound
                                    ) {
                                        match fs::rename(&previous, &current) {
                                            Ok(()) => crate::RollbackFileOperation::Succeeded,
                                            Err(_) => crate::RollbackFileOperation::Failed,
                                        }
                                    } else {
                                        crate::RollbackFileOperation::Failed
                                    };
                                    let installed_after_msi =
                                        fs::read_to_string(install_dir.join("VERSION"))
                                            .ok()
                                            .map(|value| value.trim().to_owned());
                                    let current_hash_matches = intent
                                        .previous_sha256
                                        .as_deref()
                                        .is_some_and(|expected| {
                                            hash_staged_file(&current).is_some_and(|actual| {
                                                actual.eq_ignore_ascii_case(expected)
                                            })
                                        });
                                    let restored = crate::rollback_restore_satisfied(
                                        installed_after_msi.as_deref(),
                                        intent.previous_version.as_deref(),
                                        remove_outcome,
                                        rename_outcome,
                                        current_hash_matches,
                                    );
                                    if !restored {
                                        let retry = crate::apply_rollback_outcome(
                                            intent,
                                            crate::RollbackOutcome::MsiFailed(
                                                "rollback package restore failed".into(),
                                            ),
                                        );
                                        let _ = write_update_state(&staged, &retry);
                                        log_install_error("rollback package restore failed");
                                        continue;
                                    }
                                    let rollback_started = intent
                                        .rollback_started_at
                                        .as_deref()
                                        .unwrap_or(&intent.started_at);
                                    let rollback_started_seconds = crate::parse_started_at(
                                        rollback_started,
                                    )
                                    .unwrap_or_default();
                                    let mut post_health_ok = false;
                                    let mut post_health_version: Option<String> = None;
                                    let mut post_health_fresh = false;
                                    let mut post_ci_blocked = false;
                                    let deadline = Instant::now() + Duration::from_secs(600);
                                    while Instant::now() < deadline {
                                        post_ci_blocked = code_integrity_blocked_since(
                                            rollback_started,
                                            &install_dir,
                                        );
                                        let post_health =
                                            fs::read_to_string(health_path).ok().and_then(|text| {
                                                serde_json::from_str::<Value>(&text).ok()
                                            });
                                        post_health_ok = post_health
                                            .as_ref()
                                            .and_then(|value| value["ok"].as_bool())
                                            .unwrap_or(false);
                                        post_health_version = post_health
                                            .as_ref()
                                            .and_then(|value| value["version"].as_str())
                                            .map(str::to_owned);
                                        post_health_fresh =
                                            health_is_fresh(health_path, rollback_started_seconds);
                                        if post_ci_blocked
                                            || (post_health_ok
                                                && post_health_fresh
                                                && post_health_version.as_deref()
                                                    == intent.previous_version.as_deref())
                                        {
                                            break;
                                        }
                                        thread::sleep(Duration::from_secs(15));
                                    }
                                    let rolled_back = crate::apply_rollback_outcome(
                                        intent,
                                        crate::RollbackOutcome::Restored {
                                            file_restored: true,
                                            health_ok: post_health_ok,
                                            health_version: post_health_version,
                                            health_fresh: post_health_fresh,
                                            code_integrity_blocked: post_ci_blocked,
                                        },
                                    );
                                    let _ = write_update_state(&staged, &rolled_back);
                                    log_install_error(
                                        rolled_back
                                            .reason_detail
                                            .as_deref()
                                            .unwrap_or("update rollback completed"),
                                    );
                                } else {
                                    let retry = crate::apply_rollback_outcome(
                                        intent,
                                        crate::RollbackOutcome::MsiFailed(format!(
                                            "rollback MSI failed: {result:?}"
                                        )),
                                    );
                                    let _ = write_update_state(&staged, &retry);
                                    log_install_error(&format!(
                                        "rollback attempt {} failed{}",
                                        retry.rollback_attempts,
                                        if retry.failed {
                                            "; manual reinstall required"
                                        } else {
                                            "; will retry on the next monitor tick"
                                        }
                                    ));
                                }
                            }
                        }
                    }
                    crate::UpdateAction::Wait => {}
                }
            }
        }
        thread::sleep(Duration::from_secs(15));
    }
}

fn wait_for_exit(child: &mut Child, timeout_seconds: u64) -> std::io::Result<Option<i32>> {
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_seconds);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.code());
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait()?;
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn error(message: &str, code: u16) -> PipeResponse {
    PipeResponse {
        v: 1,
        request_id: String::new(),
        code,
        stdout: String::new(),
        stderr: message.into(),
    }
}
fn bounded(mut bytes: Vec<u8>) -> String {
    bytes.truncate(MAX_OUTPUT);
    String::from_utf8_lossy(&bytes).into_owned()
}
fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn base64_utf16(value: &str) -> String {
    base64(
        &value
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    )
}
fn base64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    for c in bytes.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
            | c.get(2).copied().unwrap_or(0) as u32;
        result.push(T[(n >> 18 & 63) as usize] as char);
        result.push(T[(n >> 12 & 63) as usize] as char);
        result.push(if c.len() > 1 {
            T[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        result.push(if c.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    result
}
fn rotate_log(path: &Path, limit: u64, count: usize) {
    if fs::metadata(path)
        .map(|m| m.len() >= limit)
        .unwrap_or(false)
    {
        for i in (1..=count).rev() {
            let _ = fs::rename(
                path.with_extension(format!("log.{i}")),
                path.with_extension(format!("log.{}", i + 1)),
            );
        }
        let _ = fs::rename(path, path.with_extension("log.1"));
    }
}

fn verify_authenticode(path: &Path, policy: &crate::SignaturePolicy) -> Result<(), &'static str> {
    let script = r#"$s=Get-AuthenticodeSignature -LiteralPath $env:MNSCLOUD_STAGED_MSI; [ordered]@{status=[string]$s.Status;subject=[string]$s.SignerCertificate.Subject;thumbprint=[string]$s.SignerCertificate.Thumbprint}|ConvertTo-Json -Compress"#;
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("MNSCLOUD_STAGED_MSI", path)
        .output();
    let output = output.map_err(|_| "could not run Authenticode verification")?;
    let result = serde_json::from_slice::<AuthenticodeResult>(&output.stdout)
        .map_err(|_| "Authenticode verification returned invalid output")?;
    if accepts_signature(&result, policy) {
        Ok(())
    } else if result.status == "UnknownError" && !policy.thumbprints.is_empty() {
        Err("MSI signature rejected: signer thumbprint is not pinned")
    } else if result.status == "HashMismatch" {
        Err("MSI signature rejected: Authenticode hash mismatch")
    } else if result.status == "NotSigned" {
        Err("MSI signature rejected: MSI is not signed")
    } else if policy.subject.is_some() && !policy.thumbprints.is_empty() {
        Err("MSI signature rejected: signer subject or thumbprint does not match policy")
    } else if policy.subject.is_some() {
        Err("MSI signature rejected: signer subject does not match policy")
    } else {
        Err("MSI signature rejected by policy")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_child_drains_output_larger_than_the_pipe_buffer() {
        let mut child = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::Error.Write('e' * 20000); [Console]::Out.Write('o' * 20000)",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn powershell");
        let started = Instant::now();
        let (success, stdout, stderr) = collect_child(&mut child, 60).expect("collect child");
        assert!(success);
        assert!(started.elapsed() < Duration::from_secs(50));
        assert_eq!(stdout.len(), 20000);
        assert_eq!(stderr.len(), 20000);
    }
}
