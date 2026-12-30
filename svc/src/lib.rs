use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentConfig {
    pub proxy: Option<String>,
    pub no_proxy: Option<String>,
    pub require_signature: bool,
    pub require_signature_explicit: bool,
    pub signer_subject: Option<String>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            proxy: None,
            no_proxy: None,
            require_signature: true,
            require_signature_explicit: false,
            signer_subject: None,
        }
    }
}

pub fn parse_config(input: &str) -> AgentConfig {
    let mut config = AgentConfig::default();
    let mut section = "";
    for raw in input.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len() - 1];
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        match (section, key.trim()) {
            ("agent", "proxy") if !value.is_empty() => config.proxy = Some(value.to_owned()),
            ("agent", "no_proxy") if !value.is_empty() => config.no_proxy = Some(value.to_owned()),
            ("update", "require_signature") => {
                config.require_signature_explicit = true;
                config.require_signature =
                    !matches!(value.to_ascii_lowercase().as_str(), "false" | "0" | "no");
            }
            ("update", "signer_subject") if !value.is_empty() => {
                config.signer_subject = Some(value.to_owned())
            }
            _ => {}
        }
    }
    config
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallValues {
    pub api_base: Option<String>,
    pub enrollment_token: Option<String>,
    pub install_label: Option<String>,
    pub proxy: Option<String>,
    pub no_proxy: Option<String>,
    pub require_signature: Option<String>,
}

pub fn install_json(values: &InstallValues) -> String {
    let mut object = serde_json::Map::new();
    let insert =
        |object: &mut serde_json::Map<String, Value>, key: &str, value: &Option<String>| {
            if let Some(value) = value.as_deref().filter(|value| !value.is_empty()) {
                object.insert(key.into(), Value::String(value.into()));
            }
        };
    insert(&mut object, "apiBase", &values.api_base);
    insert(&mut object, "enrollmentToken", &values.enrollment_token);
    insert(&mut object, "installLabel", &values.install_label);
    insert(&mut object, "proxy", &values.proxy);
    insert(&mut object, "noProxy", &values.no_proxy);
    object.insert(
        "requireSignature".into(),
        Value::Bool(values.require_signature.as_deref() != Some("0")),
    );
    Value::Object(object).to_string()
}

#[derive(Debug, Deserialize)]
pub struct PipeRequest {
    pub v: u8,
    pub id: String,
    pub params: Value,
    #[serde(rename = "requestId")]
    pub request_id: String,
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
pub struct PipeResponse {
    pub v: u8,
    #[serde(rename = "requestId")]
    pub request_id: String,
    pub code: u16,
    pub stdout: String,
    pub stderr: String,
}

pub const MAX_REQUEST: usize = 64 * 1024;
pub const MAX_OUTPUT: usize = 1024 * 1024;
pub const MAX_RESPONSE_FRAME: usize = MAX_OUTPUT + 64 * 1024;
pub const MAX_UPDATE_STATE_BYTES: usize = 64 * 1024;

pub fn encode_pipe_frame(json: &[u8]) -> Result<Vec<u8>, &'static str> {
    if json.len() > MAX_REQUEST {
        return Err("frame too large");
    }
    if json.contains(&b'\n') {
        return Err("frame contains newline");
    }
    let mut frame = Vec::with_capacity(json.len() + 1);
    frame.extend_from_slice(json);
    frame.push(b'\n');
    Ok(frame)
}

pub fn encode_response_frame(json: &[u8]) -> Result<Vec<u8>, &'static str> {
    if json.len() > MAX_RESPONSE_FRAME {
        return Err("frame too large");
    }
    if json.contains(&b'\n') {
        return Err("frame contains newline");
    }
    let mut frame = Vec::with_capacity(json.len() + 1);
    frame.extend_from_slice(json);
    frame.push(b'\n');
    Ok(frame)
}

pub fn decode_pipe_frame(buffer: &[u8]) -> Result<&[u8], &'static str> {
    let Some(end) = buffer.iter().position(|byte| *byte == b'\n') else {
        return Err("incomplete frame");
    };
    if end > MAX_REQUEST {
        return Err("frame too large");
    }
    Ok(&buffer[..end])
}

pub fn decode_response_frame(buffer: &[u8]) -> Result<&[u8], &'static str> {
    let Some(end) = buffer.iter().position(|byte| *byte == b'\n') else {
        return Err("incomplete frame");
    };
    if end > MAX_RESPONSE_FRAME {
        return Err("frame too large");
    }
    Ok(&buffer[..end])
}

pub fn parse_request(line: &[u8]) -> Result<PipeRequest, &'static str> {
    if line.len() > MAX_REQUEST {
        return Err("request too large");
    }
    let request: PipeRequest = serde_json::from_slice(line).map_err(|_| "invalid JSON")?;
    if request.v != 1 || request.id.is_empty() || request.request_id.is_empty() {
        return Err("invalid request");
    }
    Ok(request)
}

#[derive(Debug, Clone, Copy)]
pub struct Script {
    pub id: &'static str,
    pub params: &'static str,
    pub source: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/scripts.rs"));

fn type_matches(value: &Value, kind: &str) -> bool {
    match kind {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.as_i64().is_some(),
        "string[]" => value
            .as_array()
            .is_some_and(|a| a.iter().all(Value::is_string)),
        _ => false,
    }
}

pub fn validate_script(id: &str, params: &Value) -> Result<&'static Script, &'static str> {
    let script = SCRIPTS
        .iter()
        .find(|script| script.id == id)
        .ok_or("unknown script")?;
    let schema: BTreeMap<String, Value> =
        serde_json::from_str(script.params).map_err(|_| "invalid schema")?;
    let object = params.as_object().ok_or("params must be object")?;
    if object.len() != schema.len() {
        return Err("params do not match schema");
    }
    for (key, spec) in schema {
        let kind = spec["type"].as_str().ok_or("invalid schema")?;
        let value = object.get(&key).ok_or("missing parameter")?;
        if !type_matches(value, kind) {
            return Err("parameter type mismatch");
        }
        if let Some(enums) = spec["enum"].as_array() {
            if !enums.iter().any(|item| item == value) {
                return Err("parameter value not allowed");
            }
        }
    }
    Ok(script)
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateState {
    pub pending: bool,
    pub version: String,
    #[serde(rename = "startedAt")]
    pub started_at: String,
    #[serde(default, rename = "rollbackStartedAt")]
    pub rollback_started_at: Option<String>,
    #[serde(
        default,
        rename = "rollbackInstalledAt",
        skip_serializing_if = "Option::is_none"
    )]
    pub rollback_installed_at: Option<String>,
    pub rollback: bool,
    #[serde(default, rename = "rollbackAttempts")]
    pub rollback_attempts: u8,
    #[serde(default, rename = "previousSha256")]
    pub previous_sha256: Option<String>,
    #[serde(default, rename = "previousVersion")]
    pub previous_version: Option<String>,
    #[serde(default)]
    pub failed: bool,
    #[serde(default, rename = "reasonCode")]
    pub reason_code: Option<String>,
    #[serde(default, rename = "failureReasons")]
    pub failure_reasons: Vec<String>,
    #[serde(default, rename = "reasonDetail")]
    pub reason_detail: Option<String>,
    #[serde(default, rename = "jobUUID")]
    pub job_uuid: Option<String>,
}

pub fn staged_dacl_needs_fix(sddl: &str) -> bool {
    let Some(dacl) = sddl.strip_prefix("D:") else {
        return true;
    };
    let flags_end = dacl.find('(').unwrap_or(dacl.len());
    if !dacl[..flags_end].contains('P') {
        return true;
    }
    let mut rest = &dacl[flags_end..];
    let mut ace_count = 0;
    while !rest.is_empty() {
        let Some(end) = rest.find(')') else {
            return true;
        };
        let ace = &rest[1..end];
        let fields: Vec<_> = ace.split(';').collect();
        if fields.len() < 6 {
            return true;
        }
        let sid = fields[5];
        if !sid.eq_ignore_ascii_case("SY") && !sid.eq_ignore_ascii_case("BA") {
            return true;
        }
        ace_count += 1;
        rest = &rest[end + 1..];
    }
    ace_count == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateAction {
    Wait,
    Commit,
    Rollback(&'static str),
}

/// `wevtutil qe` arguments for Code Integrity events since `since`. The query must be one
/// `/q:<query>` argument: `wevtutil` rejects a separate `/q` value with "too many arguments".
pub fn code_integrity_query_args(event_id: u32, since: &str) -> Vec<String> {
    vec![
        "qe".to_owned(),
        "Microsoft-Windows-CodeIntegrity/Operational".to_owned(),
        format!("/q:*[System[(EventID={event_id}) and TimeCreated[@SystemTime >= '{since}']]]"),
        "/f:text".to_owned(),
        "/rd:true".to_owned(),
        "/c:20".to_owned(),
    ]
}

pub fn code_integrity_event_matches(event_id: u32, message: &str, install_dir: &str) -> bool {
    if !matches!(event_id, 3033 | 3077 | 3118) {
        return false;
    }
    let normalize = |value: &str| {
        value
            .replace('/', "\\")
            .trim_end_matches(['\\', ' '])
            .to_ascii_lowercase()
    };
    let path = normalize(install_dir);
    let message = normalize(message);
    ["mnscloud-agent.exe", "mnscloud-agent-svc.exe"]
        .iter()
        .any(|exe| {
            message.contains(&format!("{path}\\{exe}"))
                || path
                    .split_once(':')
                    .is_some_and(|(_, rest)| nt_device_path_matches(&message, rest, exe))
        })
}

/// Code Integrity renders image paths in NT device form
/// (`\Device\HarddiskVolume3\Program Files\...`), not with a drive letter: match the install
/// directory without its drive when a `\device\<volume>` prefix directly precedes it.
fn nt_device_path_matches(message: &str, rest: &str, exe: &str) -> bool {
    if !rest.starts_with('\\') {
        return false;
    }
    let needle = format!("{rest}\\{exe}");
    message.match_indices(&needle).any(|(index, _)| {
        let before = &message[..index];
        before.rfind("\\device\\").is_some_and(|start| {
            let volume = &before[start + "\\device\\".len()..];
            !volume.is_empty() && !volume.contains(['\\', ' ', '(', ')'])
        })
    })
}

pub fn record_update_reason(state: &mut UpdateState, reason: &str) {
    if !state.failure_reasons.iter().any(|item| item == reason) {
        state.failure_reasons.push(reason.to_owned());
    }
    state.reason_code = Some(reason.to_owned());
}

pub const MAX_ROLLBACK_ATTEMPTS: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackRecoveryDecision {
    Wait,
    Relaunch,
    Fail(String),
    Recover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackFileOperation {
    Succeeded,
    NotFound,
    NotAttempted,
    Failed,
}

/// Decide what a pending rollback should do after a helper restart or an MSI failure.
///
/// The caller only passes `installed_previous = true` after the restored package has also
/// satisfied `rollback_restore_satisfied`.
pub fn rollback_recovery_decision(
    installed_previous: bool,
    msi_in_progress: bool,
    previous_verified: bool,
    attempts: u8,
    max_attempts: u8,
    rollback_deadline_elapsed: bool,
) -> RollbackRecoveryDecision {
    if msi_in_progress {
        if rollback_deadline_elapsed {
            return RollbackRecoveryDecision::Fail("windows installer busy".into());
        }
        return RollbackRecoveryDecision::Wait;
    }
    if installed_previous {
        return RollbackRecoveryDecision::Recover;
    }
    if !previous_verified {
        return RollbackRecoveryDecision::Fail(
            "previous.msi hash or signature verification failed".into(),
        );
    }
    if attempts >= max_attempts {
        return RollbackRecoveryDecision::Fail("rollback attempts exhausted".into());
    }
    RollbackRecoveryDecision::Relaunch
}

pub fn timestamp_is_strictly_after(timestamp_seconds: u64, after_seconds: u64) -> bool {
    timestamp_seconds > after_seconds
}

/// Persist the state transition that makes one rollback attempt durable before starting MSI.
pub fn begin_rollback(
    mut state: UpdateState,
    trigger_reason: &str,
    rollback_started_at: &str,
) -> UpdateState {
    record_update_reason(&mut state, trigger_reason);
    state.rollback = true;
    state.rollback_started_at = Some(rollback_started_at.to_owned());
    state.rollback_installed_at = None;
    state.rollback_attempts = state.rollback_attempts.saturating_add(1);
    state.reason_detail = Some("rollback MSI started".into());
    state
}

pub fn restored_version_cutoff(state: &UpdateState) -> Option<&str> {
    state.rollback_installed_at.as_deref()
}

/// Record the first observation of the restored package. The caller must skip all restored-version
/// health and Code Integrity judgment for this tick so the restored agent can start cleanly.
pub fn observe_restored_version(
    mut state: UpdateState,
    installed_previous: bool,
    msi_in_progress: bool,
    now: &str,
) -> Option<UpdateState> {
    if installed_previous && !msi_in_progress && state.rollback_installed_at.is_none() {
        state.rollback_installed_at = Some(now.to_owned());
        Some(state)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackPlan {
    Attempt,
    Unavailable,
    InvalidPackage,
    Exhausted,
}

pub fn rollback_plan(
    state: &UpdateState,
    previous_exists: bool,
    previous_verified: bool,
) -> RollbackPlan {
    if !previous_exists || state.previous_sha256.is_none() {
        RollbackPlan::Unavailable
    } else {
        match rollback_recovery_decision(
            false,
            false,
            previous_verified,
            state.rollback_attempts,
            MAX_ROLLBACK_ATTEMPTS,
            false,
        ) {
            RollbackRecoveryDecision::Relaunch => RollbackPlan::Attempt,
            RollbackRecoveryDecision::Fail(detail) if detail == "rollback attempts exhausted" => {
                RollbackPlan::Exhausted
            }
            RollbackRecoveryDecision::Fail(_) => RollbackPlan::InvalidPackage,
            RollbackRecoveryDecision::Wait | RollbackRecoveryDecision::Recover => {
                RollbackPlan::Attempt
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum RollbackRecovery {
    NotRollback,
    StillWaiting,
    Complete(UpdateState),
}

/// Accept a rollback that completed before the helper was replaced. The package file may already
/// have been restored by the previous helper, so installed VERSION is the recovery authority.
pub fn accept_restored_previous(
    mut state: UpdateState,
    installed_version: Option<&str>,
    health_version: Option<&str>,
    health_ok: bool,
    health_fresh: bool,
    code_integrity_blocked: bool,
) -> RollbackRecovery {
    let Some(previous) = state.previous_version.as_deref() else {
        return RollbackRecovery::NotRollback;
    };
    if !state.pending || !state.rollback {
        return RollbackRecovery::NotRollback;
    }
    if installed_version != Some(previous) {
        return RollbackRecovery::NotRollback;
    }
    if code_integrity_blocked || !health_ok || !health_fresh || health_version != Some(previous) {
        return RollbackRecovery::StillWaiting;
    }

    state.pending = false;
    state.failed = true;
    state.rollback = true;
    state.previous_sha256 = None;
    state.reason_detail = Some("rolled back to the previous version".into());
    RollbackRecovery::Complete(state)
}

/// Whether the rollback package has already been restored, including after a helper restart.
pub fn rollback_restore_satisfied(
    installed_version: Option<&str>,
    previous_version: Option<&str>,
    remove_outcome: RollbackFileOperation,
    rename_outcome: RollbackFileOperation,
    current_hash_matches: bool,
) -> bool {
    previous_version.is_some_and(|expected| {
        installed_version == Some(expected)
            && current_hash_matches
            && matches!(
                remove_outcome,
                RollbackFileOperation::Succeeded
                    | RollbackFileOperation::NotFound
                    | RollbackFileOperation::NotAttempted
            )
            && matches!(
                rename_outcome,
                RollbackFileOperation::Succeeded | RollbackFileOperation::NotAttempted
            )
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackOutcome {
    Unavailable,
    Exhausted,
    InvalidPackage,
    MsiFailed(String),
    Failed(String),
    Restored {
        file_restored: bool,
        health_ok: bool,
        health_version: Option<String>,
        health_fresh: bool,
        code_integrity_blocked: bool,
    },
}

/// Apply facts gathered by the Windows helper to the update state. This is deliberately platform
/// independent so Linux CI exercises every terminal and bounded-retry transition.
pub fn apply_rollback_outcome(mut state: UpdateState, outcome: RollbackOutcome) -> UpdateState {
    let trigger_reason = state
        .reason_code
        .clone()
        .unwrap_or_else(|| "health-timeout".into());
    record_update_reason(&mut state, &trigger_reason);
    match outcome {
        RollbackOutcome::Unavailable => {
            state.pending = false;
            state.failed = true;
            record_update_reason(&mut state, "rollback-unavailable");
            state.reason_detail = Some("no verified previous.msi".into());
        }
        RollbackOutcome::Exhausted => {
            state.pending = false;
            state.failed = true;
            record_update_reason(&mut state, "rollback-failed");
            state.reason_detail = Some("rollback attempts exhausted".into());
        }
        RollbackOutcome::InvalidPackage => {
            state.rollback_attempts = state.rollback_attempts.saturating_add(1);
            state.pending = false;
            state.failed = true;
            record_update_reason(&mut state, "rollback-failed");
            state.reason_detail = Some("previous.msi hash or signature verification failed".into());
        }
        RollbackOutcome::MsiFailed(detail) => {
            state.reason_detail = Some(detail.clone());
            if state.rollback_attempts >= MAX_ROLLBACK_ATTEMPTS {
                state.pending = false;
                state.failed = true;
                record_update_reason(&mut state, "rollback-failed");
                state.reason_detail = Some(detail);
            }
        }
        RollbackOutcome::Failed(detail) => {
            state.pending = false;
            state.failed = true;
            record_update_reason(&mut state, "rollback-failed");
            state.reason_detail = Some(detail);
        }
        RollbackOutcome::Restored {
            file_restored,
            health_ok,
            health_version,
            health_fresh,
            code_integrity_blocked,
        } => {
            state.pending = false;
            state.failed = true;
            state.rollback = true;
            state.previous_sha256 = None;
            if !file_restored {
                record_update_reason(&mut state, "rollback-failed");
                state.reason_detail = Some("rollback MSI or package restore failed".into());
            } else if code_integrity_blocked {
                record_update_reason(&mut state, "code-integrity-blocked");
                record_update_reason(&mut state, "rollback-failed");
                state.reason_detail = Some("Windows also blocked the rollback version".into());
            } else if !health_fresh
                || !health_ok
                || !state
                    .previous_version
                    .as_deref()
                    .is_some_and(|expected| health_version.as_deref() == Some(expected))
            {
                record_update_reason(&mut state, "health-timeout");
                record_update_reason(&mut state, "rollback-failed");
                state.reason_detail = Some("rollback version failed its fresh health check".into());
            } else {
                state.reason_detail = Some("rolled back to the previous version".into());
            }
        }
    }
    state
}

/// Complete the result of one rollback operation. A restored previous version is still a failed
/// update: the trigger reason remains the job failure reason and the detail explains recovery.
pub fn complete_rollback(
    mut state: UpdateState,
    trigger_reason: &str,
    msiexec_ok: bool,
    file_restored: bool,
    health_ok: bool,
    health_version: Option<&str>,
    code_integrity_blocked: bool,
) -> UpdateState {
    record_update_reason(&mut state, trigger_reason);
    apply_rollback_outcome(
        state,
        RollbackOutcome::Restored {
            file_restored: msiexec_ok && file_restored,
            health_ok,
            health_version: health_version.map(str::to_owned),
            health_fresh: true,
            code_integrity_blocked,
        },
    )
}

/// The staged current.msi is a known-good rollback package only when the last recorded update
/// finished (committed or restored by rollback), never while pending or after rollback failed.
pub fn staged_current_is_known_good(state: Option<&UpdateState>) -> bool {
    state.is_some_and(|state| {
        !state.pending
            && (!state.failed
                || (state.rollback
                    && !state
                        .failure_reasons
                        .iter()
                        .any(|reason| reason == "rollback-failed")))
    })
}

pub fn update_action(
    state: &UpdateState,
    health_version: Option<&str>,
    health_ok: bool,
    health_fresh: bool,
    elapsed: Duration,
    code_integrity_blocked: bool,
) -> UpdateAction {
    if !state.pending {
        return UpdateAction::Wait;
    }
    if state.rollback {
        return UpdateAction::Wait;
    }
    if code_integrity_blocked {
        UpdateAction::Rollback("code-integrity-blocked")
    } else if health_ok && health_fresh && health_version == Some(state.version.as_str()) {
        UpdateAction::Commit
    } else if elapsed >= Duration::from_secs(600) {
        UpdateAction::Rollback("health-timeout")
    } else {
        UpdateAction::Wait
    }
}

pub fn parse_started_at(value: &str) -> Option<u64> {
    value.parse().ok()
}

pub fn elapsed_since(started_at: &str, now: u64) -> Option<Duration> {
    parse_started_at(started_at).map(|started| Duration::from_secs(now.saturating_sub(started)))
}

pub fn valid_version(value: &str) -> bool {
    let mut parts = value.split('.');
    let valid_part = |part: Option<&str>| {
        part.is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    };
    valid_part(parts.next())
        && valid_part(parts.next())
        && valid_part(parts.next())
        && parts.next().is_none()
}

fn parse_comparable_version(value: &str) -> Option<[u64; 3]> {
    let mut parsed = [0_u64; 3];
    let mut count = 0;
    for part in value.split('.') {
        if count == parsed.len()
            || part.is_empty()
            || !part.chars().all(|character| character.is_ascii_digit())
        {
            return None;
        }
        parsed[count] = part.parse().ok()?;
        count += 1;
    }
    (count == parsed.len()).then_some(parsed)
}

/// Defense-in-depth check for an API-declared forward-update version.
/// The MSI independently compares its real ProductVersion; rollback invokes the verified staged
/// previous MSI directly and does not use this function.
pub fn validate_forward_update_version(
    installed_version: &str,
    target_version: &str,
) -> Result<(), &'static str> {
    let installed =
        parse_comparable_version(installed_version).ok_or("invalid installed version")?;
    let target = parse_comparable_version(target_version).ok_or("invalid target version")?;
    if target <= installed {
        return Err("target version must be newer than installed version");
    }
    Ok(())
}

pub fn windows_update_msi_args(package: &str, log_path: &str, rollback: bool) -> Vec<String> {
    let mut arguments = vec![
        "/i".into(),
        package.into(),
        "/qn".into(),
        "/norestart".into(),
        "/l*v".into(),
        log_path.into(),
    ];
    if rollback {
        arguments.push("MNSCLOUD_ROLLBACK=1".into());
    }
    arguments
}

pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsUpdateApplyParams {
    pub msi_path: String,
    pub sha256: String,
    pub version: String,
    pub job_uuid: Option<String>,
}

/// Validate the narrow parameter contract shared by the Deno client and Windows helper.
/// Keeping this platform-independent lets Linux CI exercise the helper boundary too.
pub fn validate_windows_update_apply_params(
    params: &Value,
) -> Result<WindowsUpdateApplyParams, &'static str> {
    let Some(object) = params.as_object() else {
        return Err("params must be object");
    };
    let keys = object.keys().map(String::as_str).collect::<Vec<_>>();
    if (keys.len() != 3 && keys.len() != 4)
        || !keys
            .iter()
            .all(|key| matches!(*key, "msiPath" | "sha256" | "version" | "jobUUID"))
        || (keys.len() == 4 && !object.contains_key("jobUUID"))
    {
        return Err("unexpected update parameter");
    }
    let Some(msi_path) = object.get("msiPath").and_then(Value::as_str) else {
        return Err("missing update parameter");
    };
    let Some(sha256) = object.get("sha256").and_then(Value::as_str) else {
        return Err("missing update parameter");
    };
    let Some(version) = object.get("version").and_then(Value::as_str) else {
        return Err("missing update parameter");
    };
    let path_bytes = msi_path.as_bytes();
    if path_bytes.len() < 4
        || !path_bytes[0].is_ascii_alphabetic()
        || path_bytes[1] != b':'
        || path_bytes[2] != b'\\'
        || msi_path.len() > 503
        || !msi_path.to_ascii_lowercase().ends_with(".msi")
        || msi_path.contains('\0')
        || msi_path.contains("..")
    {
        return Err("invalid MSI path");
    }
    if !valid_sha256(sha256)
        || version.is_empty()
        || version.len() > 64
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
    {
        return Err("invalid hash or version");
    }
    let job_uuid = match object.get("jobUUID") {
        None => None,
        Some(value) => {
            let Some(value) = value.as_str() else {
                return Err("invalid job UUID");
            };
            if value.is_empty()
                || value.len() > 128
                || !value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                return Err("invalid job UUID");
            }
            Some(value.to_owned())
        }
    };
    Ok(WindowsUpdateApplyParams {
        msi_path: msi_path.to_owned(),
        sha256: sha256.to_owned(),
        version: version.to_owned(),
        job_uuid,
    })
}

pub fn validate_windows_update_state_read_params(params: &Value) -> Result<(), &'static str> {
    if params.as_object().is_some_and(|object| object.is_empty()) {
        Ok(())
    } else {
        Err("update state read params must be empty")
    }
}

pub fn parse_update_state_bytes(bytes: &[u8]) -> Result<UpdateState, &'static str> {
    if bytes.len() > MAX_UPDATE_STATE_BYTES {
        return Err("update state exceeds the size limit");
    }
    serde_json::from_slice(bytes).map_err(|_| "invalid update state")
}

fn valid_rfc3339(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20 || bytes.get(10) != Some(&b'T') {
        return false;
    }
    let digit = |index: usize| bytes.get(index).is_some_and(u8::is_ascii_digit);
    if !(0..4).all(digit)
        || !(5..7).all(digit)
        || !(8..10).all(digit)
        || !(11..13).all(digit)
        || !(14..16).all(digit)
        || !(17..19).all(digit)
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return false;
    }
    let suffix = &value[19..];
    suffix == "Z"
        || (suffix.len() == 6
            && matches!(suffix.as_bytes().first(), Some(b'+' | b'-'))
            && suffix.as_bytes().get(3) == Some(&b':')
            && suffix.as_bytes()[1..3].iter().all(u8::is_ascii_digit)
            && suffix.as_bytes()[4..6].iter().all(u8::is_ascii_digit))
}

fn valid_unix_seconds(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 20
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok()
}

fn bounded_printable(value: &str, limit: usize) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(limit)
        .collect()
}

fn known_update_reason(value: &str) -> &'static str {
    match value {
        "code-integrity-blocked" => "code-integrity-blocked",
        "health-timeout" => "health-timeout",
        "rollback-unavailable" => "rollback-unavailable",
        "rollback-failed" => "rollback-failed",
        _ => "unknown",
    }
}

/// Return only the bounded update fields the unprivileged Agent needs after the helper reads the
/// protected staging directory. A missing state is explicit so a pipe or ACL error cannot look
/// like an absent update.
pub fn sanitize_update_state(state: Option<&UpdateState>) -> Result<Value, &'static str> {
    let Some(state) = state else {
        return Ok(serde_json::json!({ "status": "none" }));
    };
    if state.version.len() > 64
        || !valid_version(&state.version)
        || state
            .previous_version
            .as_deref()
            .is_some_and(|value| value.len() > 64 || !valid_version(value))
    {
        return Err("invalid update state version");
    }
    if state.job_uuid.as_deref().is_some_and(|value| {
        value.is_empty()
            || value.len() > 128
            || !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    }) {
        return Err("invalid update state job UUID");
    }
    let reasons = state
        .failure_reasons
        .iter()
        .take(8)
        .map(|reason| known_update_reason(reason).to_owned())
        .collect::<Vec<_>>();
    let detail = state
        .reason_detail
        .as_deref()
        .map(|value| bounded_printable(value, 512));
    let mut response = serde_json::json!({
        "status": "present",
        "pending": state.pending,
        "version": state.version,
        "rollback": state.rollback,
        "rollbackAttempts": state.rollback_attempts,
        "previousVersion": state.previous_version,
        "failed": state.failed,
        "reasonCode": state.reason_code.as_deref().map(known_update_reason),
        "failureReasons": reasons,
        "reasonDetail": detail,
        "jobUUID": state.job_uuid.as_deref(),
    });
    if valid_rfc3339(&state.started_at) {
        response["startedAt"] = Value::String(state.started_at.to_owned());
    }
    if let Some(value) = state
        .rollback_started_at
        .as_deref()
        .filter(|value| valid_unix_seconds(value))
    {
        response["rollbackStartedAt"] = Value::String(value.to_owned());
    }
    if let Some(value) = state
        .rollback_installed_at
        .as_deref()
        .filter(|value| valid_unix_seconds(value))
    {
        response["rollbackInstalledAt"] = Value::String(value.to_owned());
    }
    Ok(response)
}

pub fn valid_package_install(id: &str, path: &str) -> bool {
    let id_ok = matches!(
        id,
        "crowdsec" | "crowdsec-firewall-bouncer" | "dotnet-runtime-10"
    );
    let path = path.to_ascii_lowercase();
    let path_ok = path.len() <= 512
        && path.starts_with("c:\\programdata\\mnscloud\\agent\\")
        && (path.ends_with(".msi") || path.ends_with(".exe"))
        && !path.contains("..")
        && !path.contains('*')
        && !path.contains('?');
    id_ok && path_ok
}

pub fn backoff(attempt: u32) -> Duration {
    Duration::from_secs(1_u64.checked_shl(attempt.min(8)).unwrap_or(256).min(300))
}

pub fn virtual_service_sid(service_name: &str) -> String {
    let uppercase = service_name.to_ascii_uppercase();
    let utf16: Vec<u8> = uppercase
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let digest = Sha1::digest(utf16); // NOSONAR: Windows derives NT SERVICE SIDs with SHA-1 (not a security hash here)
    let words = (0..digest.len() / 4).map(|i| {
        let at = i * 4;
        u32::from_le_bytes([digest[at], digest[at + 1], digest[at + 2], digest[at + 3]]).to_string()
    });
    format!("S-1-5-80-{}", words.collect::<Vec<_>>().join("-"))
}

pub fn canonical_windows_path(value: &str) -> String {
    value.replace('/', "\\").to_ascii_lowercase()
}

pub fn expected_agent_path(actual: &str, install_dir: &str) -> bool {
    let expected = format!(
        r"{}\mnscloud-agent.exe",
        install_dir.trim_end_matches(['\\', '/'])
    );
    canonical_windows_path(actual) == canonical_windows_path(&expected)
}

pub fn expected_service_path(actual: &str, install_dir: &str) -> bool {
    let expected = format!(
        r"{}\mnscloud-agent-svc.exe",
        install_dir.trim_end_matches(['\\', '/'])
    );
    canonical_windows_path(actual) == canonical_windows_path(&expected)
}

pub fn authorized_token_sid(sid: &str, service_sid: &str) -> bool {
    sid.eq_ignore_ascii_case(service_sid) || sid.eq_ignore_ascii_case("S-1-5-18")
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AuthenticodeResult {
    pub status: String,
    pub subject: String,
    pub thumbprint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignaturePolicy {
    pub require: bool,
    pub subject: Option<String>,
    /// Pinned signer certificate thumbprints (SHA-1, hex). When not empty the signer must match one.
    pub thumbprints: Vec<String>,
}

pub fn parse_thumbprints(value: &str) -> Vec<String> {
    value
        .split([',', ';', ' ', '\n'])
        .map(|part| part.trim().to_ascii_uppercase())
        .filter(|part| part.len() == 40 && part.chars().all(|c| c.is_ascii_hexdigit()))
        .collect()
}

pub fn accepts_signature(result: &AuthenticodeResult, policy: &SignaturePolicy) -> bool {
    if !policy.require {
        return true;
    }
    let subject_ok = policy
        .subject
        .as_deref()
        .is_some_and(|subject| result.subject == subject);
    let thumbprint_ok = policy.thumbprints.is_empty()
        || policy
            .thumbprints
            .iter()
            .any(|pin| pin.eq_ignore_ascii_case(result.thumbprint.trim()));
    // A publicly trusted chain is "Valid". A provisional MNSCloud certificate (self-signed, not in
    // the machine root store) reports "UnknownError" while the signature itself is intact; it is
    // accepted only when the signer thumbprint is pinned, which is a stronger check than public
    // trust. Tampered files report "HashMismatch" and unsigned files "NotSigned": never accepted.
    // With a thumbprint pin the subject check is redundant and would block a certificate switch
    // (the new certificate has another subject), so the pin alone decides.
    let pinned = !policy.thumbprints.is_empty() && thumbprint_ok;
    let status_ok = result.status == "Valid" || (pinned && result.status == "UnknownError");
    status_ok && (pinned || subject_ok) && thumbprint_ok
}

pub mod eventlog;
pub mod host_metrics;
#[cfg(windows)]
pub mod windows_runtime;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_and_overrides() {
        let config = parse_config(
            "[agent]\nproxy = http://proxy\n[update]\nrequire_signature=false\nsigner_subject=CN=x",
        );
        assert_eq!(config.proxy.as_deref(), Some("http://proxy"));
        assert!(!config.require_signature);
        assert!(config.require_signature_explicit);
        assert_eq!(config.signer_subject.as_deref(), Some("CN=x"));
    }

    #[test]
    fn install_json_serializes_full_values() {
        let values = InstallValues {
            api_base: Some("https://api.example".into()),
            enrollment_token: Some("secret".into()),
            install_label: Some("office".into()),
            proxy: Some("http://proxy".into()),
            no_proxy: Some("localhost".into()),
            require_signature: Some("1".into()),
        };
        assert_eq!(
            install_json(&values),
            r#"{"apiBase":"https://api.example","enrollmentToken":"secret","installLabel":"office","noProxy":"localhost","proxy":"http://proxy","requireSignature":true}"#
        );
    }

    #[test]
    fn install_json_omits_empty_token() {
        let values = InstallValues {
            api_base: Some("https://api.example".into()),
            enrollment_token: Some(String::new()),
            ..InstallValues::default()
        };
        assert_eq!(
            install_json(&values),
            r#"{"apiBase":"https://api.example","requireSignature":true}"#
        );
    }

    #[test]
    fn install_json_require_signature_zero_is_false() {
        let values = InstallValues {
            require_signature: Some("0".into()),
            ..InstallValues::default()
        };
        assert_eq!(install_json(&values), r#"{"requireSignature":false}"#);
    }

    #[test]
    fn install_json_missing_require_signature_is_true() {
        assert_eq!(
            install_json(&InstallValues::default()),
            r#"{"requireSignature":true}"#
        );
    }

    #[test]
    fn validates_manifest_schema() {
        assert!(validate_script("windows-posture", &serde_json::json!({})).is_ok());
        assert!(validate_script(
            "defender-update",
            &serde_json::json!({"action":"quick_scan"})
        )
        .is_err());
    }

    #[test]
    fn request_limits_and_shape() {
        let request = parse_request(br#"{"v":1,"id":"x","params":{},"requestId":"r"}"#).unwrap();
        assert_eq!(request.id, "x");
        assert!(parse_request(&vec![b'x'; MAX_REQUEST + 1]).is_err());
    }

    #[test]
    fn pipe_frame_round_trip_uses_one_newline() {
        let frame = encode_pipe_frame(br#"{"v":1}"#).unwrap();
        assert_eq!(frame, b"{\"v\":1}\n");
        assert_eq!(decode_pipe_frame(&frame).unwrap(), br#"{"v":1}"#);
        assert_eq!(decode_pipe_frame(b"partial"), Err("incomplete frame"));
        assert_eq!(
            encode_pipe_frame(b"bad\njson"),
            Err("frame contains newline")
        );
    }

    #[test]
    fn response_frame_limit_includes_output_overhead() {
        assert_eq!(MAX_RESPONSE_FRAME, MAX_OUTPUT + 64 * 1024);
        assert!(encode_response_frame(&vec![b'x'; MAX_RESPONSE_FRAME]).is_ok());
        assert!(encode_response_frame(&vec![b'x'; MAX_RESPONSE_FRAME + 1]).is_err());
        let mut frame = vec![b'x'; MAX_RESPONSE_FRAME];
        frame.push(b'\n');
        assert!(decode_response_frame(&frame).is_ok());
    }

    #[test]
    fn update_state_transitions() {
        let state = UpdateState {
            pending: true,
            version: "1".into(),
            started_at: "100".into(),
            rollback_started_at: None,
            rollback_installed_at: None,
            rollback: false,
            rollback_attempts: 0,
            previous_sha256: None,
            previous_version: None,
            failed: false,
            reason_code: None,
            failure_reasons: vec![],
            reason_detail: None,
            job_uuid: None,
        };
        assert_eq!(
            update_action(&state, Some("1"), true, true, Duration::ZERO, false),
            UpdateAction::Commit
        );
        assert_eq!(
            update_action(
                &state,
                Some("2"),
                true,
                true,
                Duration::from_secs(600),
                false,
            ),
            UpdateAction::Rollback("health-timeout")
        );
        assert_eq!(
            update_action(&state, None, false, false, Duration::ZERO, true),
            UpdateAction::Rollback("code-integrity-blocked")
        );
    }

    fn rollback_test_state() -> UpdateState {
        UpdateState {
            pending: true,
            version: "1.2.3".into(),
            started_at: "100".into(),
            rollback_started_at: None,
            rollback_installed_at: None,
            rollback: false,
            rollback_attempts: 0,
            previous_sha256: Some("a".repeat(64)),
            previous_version: Some("1.2.2".into()),
            failed: false,
            reason_code: None,
            failure_reasons: vec![],
            reason_detail: None,
            job_uuid: Some("job-rollback".into()),
        }
    }

    #[test]
    fn begin_rollback_persists_one_attempt_and_round_trips() {
        let state = begin_rollback(rollback_test_state(), "code-integrity-blocked", "200");
        assert!(state.rollback);
        assert_eq!(state.rollback_attempts, 1);
        assert_eq!(state.reason_code.as_deref(), Some("code-integrity-blocked"));
        assert_eq!(state.failure_reasons, ["code-integrity-blocked"]);
        assert_eq!(state.reason_detail.as_deref(), Some("rollback MSI started"));
        assert!(serde_json::to_value(&state)
            .unwrap()
            .get("rollbackInstalledAt")
            .is_none());

        let reloaded: UpdateState =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        assert_eq!(reloaded.rollback_attempts, 1);
        assert_eq!(reloaded.rollback_started_at.as_deref(), Some("200"));
        assert_eq!(reloaded.rollback_installed_at, None);
        assert_eq!(reloaded.reason_code, state.reason_code);
        assert_eq!(reloaded.job_uuid, Some("job-rollback".into()));

        let mut state = state;
        state.rollback_installed_at = Some("300".into());
        let reloaded: UpdateState =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        assert_eq!(reloaded.rollback_installed_at.as_deref(), Some("300"));
    }

    #[test]
    fn first_restored_observation_records_cutoff_and_defers_judgment() {
        let state = begin_rollback(rollback_test_state(), "code-integrity-blocked", "200");
        let observed = observe_restored_version(state, true, false, "300")
            .expect("first restored observation should record a cutoff");
        assert_eq!(restored_version_cutoff(&observed), Some("300"));
        assert_eq!(observe_restored_version(observed, true, false, "400"), None);
    }

    #[test]
    fn restored_version_cutoff_excludes_events_before_install_observation() {
        let mut state = begin_rollback(rollback_test_state(), "code-integrity-blocked", "200");
        state.rollback_installed_at = Some("300".into());
        assert_eq!(restored_version_cutoff(&state), Some("300"));
        assert_ne!(
            restored_version_cutoff(&state),
            state.rollback_started_at.as_deref()
        );
    }

    #[test]
    fn restored_observation_waits_until_msi_is_finished() {
        let state = begin_rollback(rollback_test_state(), "code-integrity-blocked", "200");
        assert_eq!(observe_restored_version(state, true, true, "300"), None);
        assert_eq!(
            rollback_recovery_decision(true, true, true, 1, MAX_ROLLBACK_ATTEMPTS, false),
            RollbackRecoveryDecision::Wait
        );
    }

    #[test]
    fn rollback_attempt_is_bounded_after_persisted_intent() {
        let mut state = rollback_test_state();
        state.rollback_attempts = MAX_ROLLBACK_ATTEMPTS;
        assert_eq!(rollback_plan(&state, true, true), RollbackPlan::Exhausted);
    }

    #[test]
    fn rollback_recovery_decision_covers_wait_relaunch_fail_and_recover() {
        assert_eq!(
            rollback_recovery_decision(false, true, true, 1, MAX_ROLLBACK_ATTEMPTS, true),
            RollbackRecoveryDecision::Fail("windows installer busy".into())
        );
        assert_eq!(
            rollback_recovery_decision(false, true, true, 1, MAX_ROLLBACK_ATTEMPTS, false),
            RollbackRecoveryDecision::Wait
        );
        assert_eq!(
            rollback_recovery_decision(false, false, true, 1, MAX_ROLLBACK_ATTEMPTS, false),
            RollbackRecoveryDecision::Relaunch
        );
        assert_eq!(
            rollback_recovery_decision(true, false, false, 1, MAX_ROLLBACK_ATTEMPTS, false),
            RollbackRecoveryDecision::Recover
        );
        assert_eq!(
            rollback_recovery_decision(false, false, false, 1, MAX_ROLLBACK_ATTEMPTS, true),
            RollbackRecoveryDecision::Fail(
                "previous.msi hash or signature verification failed".into()
            )
        );
        assert_eq!(
            rollback_recovery_decision(
                false,
                false,
                true,
                MAX_ROLLBACK_ATTEMPTS,
                MAX_ROLLBACK_ATTEMPTS,
                true,
            ),
            RollbackRecoveryDecision::Fail("rollback attempts exhausted".into())
        );
    }

    #[test]
    fn rollback_recovery_relaunches_after_msi_failure_until_bound() {
        let mut state = begin_rollback(rollback_test_state(), "health-timeout", "200");
        state = apply_rollback_outcome(
            state,
            RollbackOutcome::MsiFailed("rollback MSI failed: exit 1603".into()),
        );
        assert_eq!(state.rollback_attempts, 1);
        assert_eq!(
            rollback_recovery_decision(
                false,
                false,
                true,
                state.rollback_attempts,
                MAX_ROLLBACK_ATTEMPTS,
                true,
            ),
            RollbackRecoveryDecision::Relaunch
        );
        state.rollback_attempts = MAX_ROLLBACK_ATTEMPTS;
        assert!(matches!(
            rollback_recovery_decision(
                false,
                false,
                true,
                state.rollback_attempts,
                MAX_ROLLBACK_ATTEMPTS,
                true,
            ),
            RollbackRecoveryDecision::Fail(_)
        ));
    }

    #[test]
    fn health_timestamp_equal_to_rollback_start_is_not_fresh() {
        assert!(!timestamp_is_strictly_after(200, 200));
        assert!(timestamp_is_strictly_after(201, 200));
    }

    #[test]
    fn restored_previous_acceptance_is_idempotent_and_keeps_trigger_reason() {
        let state = begin_rollback(rollback_test_state(), "code-integrity-blocked", "200");
        let recovery =
            accept_restored_previous(state, Some("1.2.2"), Some("1.2.2"), true, true, false);
        let RollbackRecovery::Complete(completed) = recovery else {
            panic!("expected completed rollback recovery");
        };
        assert!(!completed.pending && completed.failed && completed.rollback);
        assert_eq!(
            completed.reason_code.as_deref(),
            Some("code-integrity-blocked")
        );
        assert_eq!(completed.failure_reasons, ["code-integrity-blocked"]);
        assert_eq!(
            completed.reason_detail.as_deref(),
            Some("rolled back to the previous version")
        );
        assert_eq!(completed.previous_sha256, None);
    }

    #[test]
    fn blocked_restored_version_fails_rollback_and_keeps_reasons() {
        let state = begin_rollback(rollback_test_state(), "health-timeout", "200");
        assert_eq!(
            accept_restored_previous(state, Some("1.2.2"), Some("1.2.2"), true, true, true,),
            RollbackRecovery::StillWaiting
        );
        let failed = apply_rollback_outcome(
            begin_rollback(rollback_test_state(), "health-timeout", "200"),
            RollbackOutcome::Restored {
                file_restored: true,
                health_ok: true,
                health_version: Some("1.2.2".into()),
                health_fresh: true,
                code_integrity_blocked: true,
            },
        );
        assert!(failed.failed && !failed.pending);
        assert!(failed.failure_reasons.contains(&"health-timeout".into()));
        assert!(failed.failure_reasons.contains(&"rollback-failed".into()));
    }

    #[test]
    fn restored_previous_acceptance_waits_for_fresh_healthy_health() {
        let state = begin_rollback(rollback_test_state(), "code-integrity-blocked", "200");
        assert_eq!(
            accept_restored_previous(
                state.clone(),
                Some("1.2.2"),
                Some("1.2.2"),
                false,
                true,
                false,
            ),
            RollbackRecovery::StillWaiting
        );
        assert_eq!(
            accept_restored_previous(state, Some("1.2.2"), Some("1.2.2"), true, false, false),
            RollbackRecovery::StillWaiting
        );
        let state = begin_rollback(rollback_test_state(), "code-integrity-blocked", "200");
        assert_eq!(
            accept_restored_previous(state, Some("1.2.2"), Some("1.2.3"), true, true, false),
            RollbackRecovery::StillWaiting
        );
    }

    #[test]
    fn restored_version_allows_missing_previous_package_but_other_versions_do_not() {
        assert!(rollback_restore_satisfied(
            Some("1.2.2"),
            Some("1.2.2"),
            RollbackFileOperation::NotAttempted,
            RollbackFileOperation::NotAttempted,
            true,
        ));
        assert!(!rollback_restore_satisfied(
            Some("1.2.3"),
            Some("1.2.2"),
            RollbackFileOperation::Succeeded,
            RollbackFileOperation::Succeeded,
            true,
        ));
        assert!(!rollback_restore_satisfied(
            Some("1.2.2"),
            Some("1.2.2"),
            RollbackFileOperation::Succeeded,
            RollbackFileOperation::Succeeded,
            false,
        ));
        assert!(!rollback_restore_satisfied(
            Some("1.2.2"),
            Some("1.2.2"),
            RollbackFileOperation::Failed,
            RollbackFileOperation::Succeeded,
            true,
        ));
        assert!(!rollback_restore_satisfied(
            Some("1.2.2"),
            Some("1.2.2"),
            RollbackFileOperation::NotFound,
            RollbackFileOperation::Failed,
            true,
        ));
        assert!(rollback_restore_satisfied(
            Some("1.2.2"),
            Some("1.2.2"),
            RollbackFileOperation::NotFound,
            RollbackFileOperation::Succeeded,
            true,
        ));
        let mut state = rollback_test_state();
        state = begin_rollback(state, "code-integrity-blocked", "200");
        assert_eq!(
            rollback_plan(&state, false, false),
            RollbackPlan::Unavailable
        );
    }

    #[test]
    fn elapsed_and_validation_are_strict() {
        assert_eq!(elapsed_since("100", 160), Some(Duration::from_secs(60)));
        assert_eq!(elapsed_since("bad", 160), None);
        assert!(valid_version("1.2.3"));
        assert!(!valid_version("1.2"));
        assert!(valid_sha256(&"a".repeat(64)));
        assert!(!valid_sha256("deadbeef"));
        assert!(valid_package_install(
            "crowdsec",
            r"C:\ProgramData\MNSCloud\Agent\installers\crowdsec.msi"
        ));
        assert!(!valid_package_install("powershell", r"C:\temp\x.exe"));
    }

    #[test]
    fn rollback_state_never_commits_and_uses_rollback_timestamp() {
        let mut state = rollback_test_state();
        state.rollback = true;
        state.rollback_started_at = Some("500".into());
        assert_eq!(
            update_action(
                &state,
                Some("1.2.3"),
                true,
                true,
                Duration::from_secs(1),
                false,
            ),
            UpdateAction::Wait
        );
        assert_eq!(
            elapsed_since(state.rollback_started_at.as_deref().unwrap(), 1_099),
            Some(Duration::from_secs(599))
        );
        assert_eq!(
            elapsed_since(state.rollback_started_at.as_deref().unwrap(), 1_100),
            Some(Duration::from_secs(600))
        );
    }

    #[test]
    fn forward_update_version_must_be_strictly_newer() {
        assert_eq!(
            validate_forward_update_version("1.2.3", "1.2.3"),
            Err("target version must be newer than installed version")
        );
        assert_eq!(
            validate_forward_update_version("1.2.4", "1.2.3"),
            Err("target version must be newer than installed version")
        );
        assert!(validate_forward_update_version("1.2.3", "1.2.4").is_ok());
    }

    #[test]
    fn forward_update_version_rejects_malformed_versions() {
        assert_eq!(
            validate_forward_update_version("1.2", "1.2.3"),
            Err("invalid installed version")
        );
        assert_eq!(
            validate_forward_update_version("1.2.3", "1.2"),
            Err("invalid target version")
        );
        assert_eq!(
            validate_forward_update_version("1.2.3", "1.2.x"),
            Err("invalid target version")
        );
    }

    #[test]
    fn windows_update_msi_args_mark_only_rollbacks() {
        let rollback = windows_update_msi_args("previous.msi", "update-msi.log", true);
        let forward = windows_update_msi_args("current.msi", "update-msi.log", false);
        assert!(rollback.iter().any(|arg| arg == "MNSCLOUD_ROLLBACK=1"));
        assert!(!forward.iter().any(|arg| arg == "MNSCLOUD_ROLLBACK=1"));
    }

    #[test]
    fn windows_update_apply_params_accept_old_and_job_uuid_forms() {
        let old = serde_json::json!({
            "msiPath": r"C:\ProgramData\MNSCloud\Agent\updates\agent.msi",
            "sha256": "a".repeat(64),
            "version": "1.2.3"
        });
        assert_eq!(
            validate_windows_update_apply_params(&old).unwrap().job_uuid,
            None
        );
        let with_job = serde_json::json!({
            "msiPath": r"C:\ProgramData\MNSCloud\Agent\updates\agent.msi",
            "sha256": "a".repeat(64),
            "version": "1.2.3",
            "jobUUID": "job-health-timeout"
        });
        assert_eq!(
            validate_windows_update_apply_params(&with_job)
                .unwrap()
                .job_uuid
                .as_deref(),
            Some("job-health-timeout")
        );
    }

    #[test]
    fn windows_update_apply_params_reject_unknown_and_malformed_job_uuid() {
        let base = serde_json::json!({
            "msiPath": r"C:\ProgramData\MNSCloud\Agent\updates\agent.msi",
            "sha256": "a".repeat(64),
            "version": "1.2.3"
        });
        let mut unknown = base.as_object().unwrap().clone();
        unknown.insert("extra".into(), Value::String("no".into()));
        assert!(validate_windows_update_apply_params(&Value::Object(unknown)).is_err());
        let mut malformed = base.as_object().unwrap().clone();
        malformed.insert("jobUUID".into(), Value::String("bad uuid".into()));
        assert_eq!(
            validate_windows_update_apply_params(&Value::Object(malformed)),
            Err("invalid job UUID")
        );
    }

    #[test]
    fn service_sid_known_vector() {
        assert_eq!(
            virtual_service_sid("TrustedInstaller"),
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        );
    }

    #[test]
    fn client_identity_comparisons_are_case_insensitive() {
        assert!(expected_agent_path(
            r"C:\Program Files\MNSCloud\Agent\MNSCLOUD-AGENT.EXE",
            r"C:\Program Files\MNSCloud\Agent"
        ));
        assert!(expected_service_path(
            r"C:\Program Files\MNSCloud\Agent\MNSCLOUD-AGENT-SVC.EXE",
            r"C:\Program Files\MNSCloud\Agent"
        ));
        assert!(!expected_service_path(
            r"C:\Program Files\MNSCloud\Agent\other.exe",
            r"C:\Program Files\MNSCloud\Agent"
        ));
        assert!(authorized_token_sid("s-1-5-18", "S-1-5-80-1-2-3-4-5"));
        assert!(!authorized_token_sid("S-1-5-32-545", "S-1-5-80-1-2-3-4-5"));
    }

    #[test]
    fn signature_decision_is_strict() {
        let pin = "A".repeat(40);
        let valid = AuthenticodeResult {
            status: "Valid".into(),
            subject: "CN=MNSCloud".into(),
            thumbprint: pin.to_ascii_lowercase(),
        };
        let policy = |subject: Option<&str>, thumbprints: Vec<String>| SignaturePolicy {
            require: true,
            subject: subject.map(str::to_owned),
            thumbprints,
        };
        assert!(accepts_signature(
            &valid,
            &policy(Some("CN=MNSCloud"), vec![])
        ));
        assert!(accepts_signature(
            &valid,
            &policy(Some("CN=MNSCloud"), vec![pin.clone()])
        ));
        assert!(!accepts_signature(
            &valid,
            &policy(Some("CN=MNSCloud"), vec!["B".repeat(40)])
        ));
        assert!(!accepts_signature(
            &valid,
            &policy(Some("CN=Other"), vec![])
        ));
        assert!(!accepts_signature(&valid, &policy(None, vec![])));
        assert!(!accepts_signature(
            &AuthenticodeResult {
                status: "NotSigned".into(),
                ..valid.clone()
            },
            &policy(Some("CN=MNSCloud"), vec![])
        ));
        assert!(accepts_signature(&valid, &SignaturePolicy::default()));
        assert!(accepts_signature(
            &valid,
            &policy(Some("CN=Old subject"), vec![pin.clone()])
        ));
        let untrusted_root = AuthenticodeResult {
            status: "UnknownError".into(),
            ..valid.clone()
        };
        assert!(accepts_signature(
            &untrusted_root,
            &policy(Some("CN=MNSCloud"), vec![pin.clone()])
        ));
        // An empty registry SignerSubject is intentionally not a subject pin; the
        // compiled thumbprint pin remains sufficient for the provisional signer.
        assert!(accepts_signature(
            &untrusted_root,
            &policy(Some(""), vec![pin.clone()])
        ));
        assert!(!accepts_signature(
            &untrusted_root,
            &policy(Some("CN=MNSCloud"), vec![])
        ));
        let tampered = AuthenticodeResult {
            status: "HashMismatch".into(),
            ..valid.clone()
        };
        assert!(!accepts_signature(
            &tampered,
            &policy(Some("CN=MNSCloud"), vec![pin.clone()])
        ));
        assert_eq!(
            parse_thumbprints(&format!("{}, bad; {}", "a".repeat(40), "b".repeat(40))),
            vec!["A".repeat(40), "B".repeat(40)]
        );
    }

    #[test]
    fn staged_dacl_policy_is_strict() {
        assert!(!staged_dacl_needs_fix(
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ));
        assert!(staged_dacl_needs_fix(
            "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ));
        assert!(staged_dacl_needs_fix(
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)"
        ));
    }

    #[test]
    fn only_finished_updates_leave_a_known_good_package() {
        let mut state: UpdateState = serde_json::from_str(
            r#"{"pending":false,"version":"1.2.3","startedAt":"100","rollback":false}"#,
        )
        .unwrap();
        assert_eq!(state.rollback_started_at, None);
        assert!(staged_current_is_known_good(Some(&state)));
        state.failed = true;
        assert!(!staged_current_is_known_good(Some(&state)));
        state.rollback = true;
        state.failure_reasons = vec!["code-integrity-blocked".into()];
        assert!(staged_current_is_known_good(Some(&state)));
        state.failure_reasons.push("rollback-failed".into());
        assert!(!staged_current_is_known_good(Some(&state)));
        state.failed = false;
        state.pending = true;
        assert!(!staged_current_is_known_good(Some(&state)));
        assert!(!staged_current_is_known_good(None));
    }

    #[test]
    fn old_update_state_defaults_previous_hash() {
        let state: UpdateState = serde_json::from_str(
            r#"{"pending":true,"version":"1.2.3","startedAt":"100","rollback":false}"#,
        )
        .unwrap();
        assert_eq!(state.previous_sha256, None);
        assert_eq!(state.reason_code, None);
    }

    #[test]
    fn update_state_read_validates_empty_params_and_sanitizes_state() {
        assert!(validate_windows_update_state_read_params(&serde_json::json!({})).is_ok());
        assert!(
            validate_windows_update_state_read_params(&serde_json::json!({"path": "x"})).is_err()
        );
        assert_eq!(
            sanitize_update_state(None).unwrap(),
            serde_json::json!({"status": "none"})
        );
        let state = UpdateState {
            pending: false,
            version: "1.2.3".into(),
            started_at: "100".into(),
            rollback_started_at: None,
            rollback_installed_at: None,
            rollback: true,
            rollback_attempts: 3,
            previous_sha256: None,
            previous_version: Some("1.2.2".into()),
            failed: true,
            reason_code: Some("rollback-failed".into()),
            failure_reasons: vec!["rollback-failed".into()],
            reason_detail: Some("x".repeat(600)),
            job_uuid: Some("job-1".into()),
        };
        let sanitized = sanitize_update_state(Some(&state)).unwrap();
        assert_eq!(sanitized["status"], "present");
        assert_eq!(sanitized["jobUUID"], "job-1");
        assert_eq!(sanitized["reasonDetail"].as_str().unwrap().len(), 512);
    }

    #[test]
    fn update_state_read_rejects_oversized_or_malformed_fields() {
        assert!(parse_update_state_bytes(&vec![b' '; MAX_UPDATE_STATE_BYTES + 1]).is_err());
        let mut state: UpdateState = serde_json::from_str(
            r#"{"pending":true,"version":"1.2.3","startedAt":"100","rollback":false}"#,
        )
        .unwrap();
        state.version = "not-a-version".into();
        assert!(sanitize_update_state(Some(&state)).is_err());
        state.version = "1.2.3".into();
        state.job_uuid = Some("not uuid!".into());
        assert!(sanitize_update_state(Some(&state)).is_err());
    }

    #[test]
    fn backoff_is_bounded() {
        assert_eq!(backoff(0), Duration::from_secs(1));
        assert_eq!(backoff(20), Duration::from_secs(256));
    }

    #[test]
    fn code_integrity_messages_match_only_agent_install_paths() {
        let message = r"Code Integrity determined that a process (C:\Program Files\MNSCloud\Agent\mnscloud-agent.exe) attempted to load ...";
        assert!(code_integrity_event_matches(
            3077,
            message,
            r"C:\Program Files\MNSCloud\Agent"
        ));
        assert!(!code_integrity_event_matches(
            3077,
            message,
            r"C:\Program Files\Other\Agent"
        ));
        assert!(!code_integrity_event_matches(
            1000,
            message,
            r"C:\Program Files\MNSCloud\Agent"
        ));
    }

    #[test]
    fn code_integrity_query_is_a_single_q_argument() {
        let args = code_integrity_query_args(3077, "2026-12-29T07:54:24Z");
        assert_eq!(
            args[2],
            "/q:*[System[(EventID=3077) and TimeCreated[@SystemTime >= '2026-12-29T07:54:24Z']]]"
        );
        assert!(!args.iter().any(|arg| arg == "/q"));
        assert_eq!(args.len(), 6);
    }

    #[test]
    fn code_integrity_nt_device_paths_match_agent_install_directory() {
        let message = r"Code Integrity determined that a process (\Device\HarddiskVolume3\Program Files\MNSCloud\Agent\mnscloud-agent-svc.exe) attempted to load \Device\HarddiskVolume3\Program Files\MNSCloud\Agent\mnscloud-agent.exe that did not meet the Enterprise signing level requirements or violated code integrity policy.";
        assert!(code_integrity_event_matches(
            3077,
            message,
            r"C:\Program Files\MNSCloud\Agent"
        ));
        assert!(code_integrity_event_matches(
            3033,
            message,
            r"C:\Program Files\MNSCloud\Agent\"
        ));
        assert!(!code_integrity_event_matches(
            3077,
            message,
            r"C:\Program Files\Other\Agent"
        ));
        let other = r"Code Integrity determined that a process (\Device\HarddiskVolume3\Windows\explorer.exe) attempted to load \Device\HarddiskVolume3\Tools\Program Files\MNSCloud\Agent\mnscloud-agent.exe";
        assert!(!code_integrity_event_matches(
            3077,
            other,
            r"C:\Program Files\MNSCloud\Agent"
        ));
        let unrelated = r"... \Device\HarddiskVolume3\Program Files\MNSCloud\Agent\other.exe";
        assert!(!code_integrity_event_matches(
            3077,
            unrelated,
            r"C:\Program Files\MNSCloud\Agent"
        ));
    }

    #[test]
    fn update_reasons_persist_and_keep_the_trigger_and_rollback_failure() {
        let mut state = UpdateState {
            pending: true,
            version: "1.2.3".into(),
            started_at: "100".into(),
            rollback_started_at: None,
            rollback_installed_at: None,
            rollback: false,
            rollback_attempts: 0,
            previous_sha256: None,
            previous_version: None,
            failed: false,
            reason_code: None,
            failure_reasons: vec![],
            reason_detail: None,
            job_uuid: None,
        };
        state = begin_rollback(state, "code-integrity-blocked", "200");
        state = apply_rollback_outcome(
            state,
            RollbackOutcome::MsiFailed("rollback MSI failed: exit code 1603".into()),
        );
        assert_eq!(state.rollback_attempts, 1);
        assert!(state.pending && !state.failed);
        state = begin_rollback(state, "code-integrity-blocked", "200");
        state = apply_rollback_outcome(
            state,
            RollbackOutcome::MsiFailed("rollback MSI failed: exit code 1603".into()),
        );
        state = begin_rollback(state, "code-integrity-blocked", "200");
        state = apply_rollback_outcome(
            state,
            RollbackOutcome::MsiFailed("rollback MSI failed: exit code 1603".into()),
        );
        assert_eq!(state.reason_code.as_deref(), Some("rollback-failed"));
        assert_eq!(
            state.failure_reasons,
            ["code-integrity-blocked", "rollback-failed"]
        );
        let saved = serde_json::to_string(&state).unwrap();
        let restored: UpdateState = serde_json::from_str(&saved).unwrap();
        assert_eq!(restored.failure_reasons, state.failure_reasons);
    }

    #[test]
    fn rollback_decisions_and_outcomes_are_terminal_and_distinct() {
        let base = || UpdateState {
            pending: true,
            version: "1.2.3".into(),
            started_at: "100".into(),
            rollback_started_at: None,
            rollback_installed_at: None,
            rollback: false,
            rollback_attempts: 0,
            previous_sha256: Some("a".repeat(64)),
            previous_version: Some("1.2.2".into()),
            failed: false,
            reason_code: None,
            failure_reasons: vec![],
            reason_detail: None,
            job_uuid: None,
        };

        let mut restored = base();
        record_update_reason(&mut restored, "code-integrity-blocked");
        let restored = apply_rollback_outcome(
            restored,
            RollbackOutcome::Restored {
                file_restored: true,
                health_ok: true,
                health_version: Some("1.2.2".into()),
                health_fresh: true,
                code_integrity_blocked: false,
            },
        );
        assert!(restored.failed && restored.rollback);
        assert_eq!(
            restored.reason_code.as_deref(),
            Some("code-integrity-blocked")
        );
        assert!(restored
            .reason_detail
            .as_deref()
            .unwrap()
            .contains("rolled back"));

        let unavailable = rollback_plan(&base(), false, false);
        assert_eq!(unavailable, RollbackPlan::Unavailable);

        let mut exhausted_state = base();
        exhausted_state.rollback_attempts = MAX_ROLLBACK_ATTEMPTS;
        assert_eq!(
            rollback_plan(&exhausted_state, true, true),
            RollbackPlan::Exhausted
        );

        let mut failed = base();
        record_update_reason(&mut failed, "code-integrity-blocked");
        let failed = apply_rollback_outcome(
            failed,
            RollbackOutcome::Restored {
                file_restored: true,
                health_ok: true,
                health_version: Some("1.2.2".into()),
                health_fresh: true,
                code_integrity_blocked: true,
            },
        );
        assert_eq!(failed.reason_code.as_deref(), Some("rollback-failed"));
        assert_eq!(
            failed.failure_reasons,
            ["code-integrity-blocked", "rollback-failed"]
        );

        let mut timeout = base();
        record_update_reason(&mut timeout, "health-timeout");
        let timeout = apply_rollback_outcome(
            timeout,
            RollbackOutcome::Restored {
                file_restored: true,
                health_ok: true,
                health_version: Some("1.2.2".into()),
                health_fresh: false,
                code_integrity_blocked: false,
            },
        );
        assert_eq!(timeout.reason_code.as_deref(), Some("rollback-failed"));
        assert!(timeout.failure_reasons.contains(&"health-timeout".into()));
    }

    #[test]
    fn rollback_transition_persists_unavailable_and_bounds_invalid_attempts() {
        let state = || UpdateState {
            pending: true,
            version: "1.2.3".into(),
            started_at: "100".into(),
            rollback_started_at: None,
            rollback_installed_at: None,
            rollback: false,
            rollback_attempts: 0,
            previous_sha256: Some("a".repeat(64)),
            previous_version: Some("1.2.2".into()),
            failed: false,
            reason_code: Some("code-integrity-blocked".into()),
            failure_reasons: vec!["code-integrity-blocked".into()],
            reason_detail: None,
            job_uuid: None,
        };
        let unavailable = apply_rollback_outcome(state(), RollbackOutcome::Unavailable);
        assert!(unavailable.failed && !unavailable.pending);
        assert_eq!(
            unavailable.reason_code.as_deref(),
            Some("rollback-unavailable")
        );
        assert!(unavailable
            .failure_reasons
            .contains(&"code-integrity-blocked".into()));

        let mut retry = state();
        retry.rollback_attempts = MAX_ROLLBACK_ATTEMPTS - 1;
        let exhausted = apply_rollback_outcome(retry, RollbackOutcome::InvalidPackage);
        assert!(exhausted.failed && !exhausted.pending);
        assert_eq!(exhausted.reason_code.as_deref(), Some("rollback-failed"));
    }

    #[test]
    fn update_state_response_bounds_and_validates_strings() {
        let state = UpdateState {
            pending: false,
            version: "1.2.3".into(),
            started_at: "100".into(),
            rollback_started_at: None,
            rollback_installed_at: None,
            rollback: true,
            rollback_attempts: 3,
            previous_sha256: None,
            previous_version: Some("1.2.2".into()),
            failed: true,
            reason_code: Some("forged-reason".into()),
            failure_reasons: vec!["forged-reason".into(), "health-timeout".into()],
            reason_detail: Some("bad\n\u{0000} detail".into()),
            job_uuid: Some("job_1".into()),
        };
        let value = sanitize_update_state(Some(&state)).unwrap();
        assert!(value.get("startedAt").is_none());
        assert!(value.get("rollbackStartedAt").is_none());
        assert_eq!(value["reasonCode"], "unknown");
        assert_eq!(
            value["failureReasons"],
            serde_json::json!(["unknown", "health-timeout"])
        );
        assert_eq!(value["reasonDetail"], "bad detail");

        let mut rfc3339 = state;
        rfc3339.started_at = "2026-12-28T19:43:43Z".into();
        rfc3339.rollback_started_at = Some("1798495365".into());
        let value = sanitize_update_state(Some(&rfc3339)).unwrap();
        assert_eq!(value["startedAt"], "2026-12-28T19:43:43Z");
        assert_eq!(value["rollbackStartedAt"], "1798495365");
        rfc3339.rollback_installed_at = Some("1798495370".into());
        let value = sanitize_update_state(Some(&rfc3339)).unwrap();
        assert_eq!(value["rollbackInstalledAt"], "1798495370");
    }

    #[test]
    fn update_state_response_rejects_malformed_bounded_fields() {
        let mut state: UpdateState = serde_json::from_str(
            r#"{"pending":false,"version":"1.2.3","startedAt":"100","rollback":false}"#,
        )
        .unwrap();
        state.version = "not-a-version".into();
        assert_eq!(
            sanitize_update_state(Some(&state)),
            Err("invalid update state version")
        );
        state.version = "1.2.3".into();
        state.job_uuid = Some("bad uuid".into());
        assert_eq!(
            sanitize_update_state(Some(&state)),
            Err("invalid update state job UUID")
        );
    }
}
