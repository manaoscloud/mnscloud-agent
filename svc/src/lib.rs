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
    pub rollback: bool,
    #[serde(default, rename = "rollbackAttempts")]
    pub rollback_attempts: u8,
    #[serde(default, rename = "previousSha256")]
    pub previous_sha256: Option<String>,
    #[serde(default)]
    pub failed: bool,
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
    Rollback,
}

/// The staged current.msi is a known-good rollback package only when the last recorded update
/// finished (committed or rolled back to a verified package), never while pending or after failing.
pub fn staged_current_is_known_good(state: Option<&UpdateState>) -> bool {
    state.is_some_and(|state| !state.pending && !state.failed)
}

pub fn update_action(
    state: &UpdateState,
    health_version: Option<&str>,
    health_ok: bool,
    elapsed: Duration,
) -> UpdateAction {
    if !state.pending {
        return UpdateAction::Wait;
    }
    if health_ok && health_version == Some(state.version.as_str()) {
        UpdateAction::Commit
    } else if elapsed >= Duration::from_secs(600) {
        UpdateAction::Rollback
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

pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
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
            rollback: false,
            rollback_attempts: 0,
            previous_sha256: None,
            failed: false,
        };
        assert_eq!(
            update_action(&state, Some("1"), true, Duration::ZERO),
            UpdateAction::Commit
        );
        assert_eq!(
            update_action(&state, Some("2"), true, Duration::from_secs(600)),
            UpdateAction::Rollback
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
        assert!(staged_current_is_known_good(Some(&state)));
        state.failed = true;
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
    }

    #[test]
    fn backoff_is_bounded() {
        assert_eq!(backoff(0), Duration::from_secs(1));
        assert_eq!(backoff(20), Duration::from_secs(256));
    }
}
