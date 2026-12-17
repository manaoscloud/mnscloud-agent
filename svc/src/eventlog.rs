//! Bounded Windows Event Log collection.  The policy in this file is portable so it can be
//! tested without a Windows host; only the wevtapi adapter is conditional.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BOOKMARK: usize = 4096;
const MAX_MESSAGE: usize = 2048;
const MAX_PROVIDER: usize = 190;
const MAX_FAILED_LOGONS: usize = 10_000;
const MAX_ACCOUNTS: usize = 5;

#[derive(Debug, Deserialize)]
pub struct Request {
    pub bookmarks: Bookmarks,
    #[serde(rename = "maxEvents")]
    pub max_events: Option<u16>,
}

#[derive(Debug, Deserialize)]
pub struct Bookmarks {
    #[serde(rename = "System")]
    pub system: Option<String>,
    #[serde(rename = "Application")]
    pub application: Option<String>,
    #[serde(rename = "Security")]
    pub security: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Response {
    pub v: u8,
    #[serde(rename = "collectedAt")]
    pub collected_at: String,
    pub channels: Vec<ChannelResult>,
    #[serde(rename = "failedLogons")]
    pub failed_logons: FailedLogons,
}

#[derive(Debug, Serialize)]
pub struct ChannelResult {
    pub channel: &'static str,
    pub bookmark: String,
    pub status: &'static str,
    pub events: Vec<Event>,
}

#[derive(Debug, Serialize)]
pub struct Event {
    #[serde(rename = "recordId")]
    pub record_id: u64,
    pub provider: String,
    #[serde(rename = "eventId")]
    pub event_id: u32,
    pub level: &'static str,
    #[serde(rename = "occurredAt")]
    pub occurred_at: String,
    pub message: String,
}

#[derive(Debug, Default, Serialize)]
pub struct FailedLogons {
    pub count: u32,
    #[serde(rename = "firstAt")]
    pub first_at: Option<String>,
    #[serde(rename = "lastAt")]
    pub last_at: Option<String>,
    pub accounts: Vec<String>,
}

pub fn validate(params: &Value) -> Result<(Request, u16), String> {
    let request: Request = serde_json::from_value(params.clone())
        .map_err(|_| "params must contain bookmarks and optional maxEvents".to_owned())?;
    let object = params.as_object().ok_or("params must be an object")?;
    if object.keys().any(|key| key != "bookmarks" && key != "maxEvents") {
        return Err("params contain an unknown field".into());
    }
    if !object.contains_key("bookmarks") {
        return Err("bookmarks is required".into());
    }
    let bookmark_object = object["bookmarks"].as_object().ok_or("bookmarks must be an object")?;
    if bookmark_object.keys().any(|key| !matches!(key.as_str(), "System" | "Application" | "Security")) {
        return Err("bookmarks contain an unknown channel".into());
    }
    for key in ["System", "Application", "Security"] {
        if let Some(value) = bookmark_object.get(key) && !value.is_null() && !value.is_string() {
            return Err("bookmarks must contain strings or null".into());
        }
    }
    if object.get("maxEvents").is_some_and(Value::is_null) {
        return Err("maxEvents must be an integer from 1 through 100".into());
    }
    for value in [&request.bookmarks.system, &request.bookmarks.application, &request.bookmarks.security] {
        if value.as_ref().is_some_and(|v| v.chars().count() > MAX_BOOKMARK) {
            return Err("bookmark exceeds 4096 characters".into());
        }
    }
    let max_events = request.max_events.unwrap_or(100);
    if !(1..=100).contains(&max_events) {
        return Err("maxEvents must be an integer from 1 through 100".into());
    }
    Ok((request, max_events))
}

pub fn xpath(channel: &str) -> &'static str {
    match channel {
        "System" => "*[System[(Level=1 or Level=2) or EventID=41 or EventID=6008 or EventID=1001 or EventID=7031 or EventID=7034 or EventID=7 or EventID=11 or EventID=51 or EventID=153 or EventID=55 or EventID=98]]",
        "Application" => "*[System[(Level=1 or Level=2) or EventID=1000 or EventID=1002]]",
        "Security" => "*[System[EventID=4625]]",
        _ => "",
    }
}

pub fn is_curated(channel: &str, id: u32) -> bool {
    match channel {
        "System" => matches!(id, 41 | 6008 | 1001 | 7031 | 7034 | 7 | 11 | 51 | 153 | 55 | 98),
        "Application" => matches!(id, 1000 | 1002),
        _ => false,
    }
}

pub fn level(level: u32, event_id: u32) -> &'static str {
    match level {
        1 => "critical",
        2 => "error",
        3 => "warning",
        _ if is_curated("System", event_id) || is_curated("Application", event_id) => "warning",
        _ => "information",
    }
}

pub fn sanitize(value: &str, limit: usize) -> String {
    value.chars().filter(|c| !c.is_control()).take(limit).collect()
}

pub fn sanitize_message(value: &str) -> String {
    sanitize(value, MAX_MESSAGE)
}

pub fn sanitize_provider(value: &str) -> String {
    sanitize(value, MAX_PROVIDER)
}

pub fn bookmark_status(input: Option<&str>, parseable: bool) -> &'static str {
    if input.is_some() && parseable { "ok" } else { "reset" }
}

pub fn add_failed_logon(result: &mut FailedLogons, occurred_at: String, account: Option<&str>) {
    if result.count < MAX_FAILED_LOGONS as u32 {
        result.count += 1;
    }
    if result.first_at.is_none() {
        result.first_at = Some(occurred_at.clone());
    }
    result.last_at = Some(occurred_at);
    if let Some(account) = account {
        let account = sanitize(account, 64);
        if !account.is_empty() && !result.accounts.iter().any(|item| item == &account) {
            result.accounts.push(account);
            result.accounts.sort();
            result.accounts.truncate(MAX_ACCOUNTS);
        }
    }
}

pub fn iso_now() -> String {
    iso_seconds(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs())
}

pub fn iso_seconds(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let rem = seconds % 86_400;
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, (rem / 60) % 60, rem % 60)
}

#[cfg(not(windows))]
pub fn collect(params: &Value) -> Result<String, String> {
    let _ = validate(params)?;
    Err("event log collection is available only on Windows".into())
}

#[cfg(windows)]
mod windows_collector {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::System::EventLog::{
        EvtClose, EvtCreateBookmark, EvtFormatMessage, EvtNext, EvtOpenPublisherMetadata, EvtQuery,
        EvtRender, EvtSeek, EvtUpdateBookmark, EVT_FORMAT_MESSAGE_EVENT, EVT_QUERY_CHANNEL_PATH,
        EVT_QUERY_FORWARD_DIRECTION, EVT_RENDER_BOOKMARK, EVT_RENDER_EVENT_XML, EVT_SEEK_END,
        EVT_SEEK_RELATIVE_TO_BOOKMARK,
    };

    // The native adapter intentionally keeps XML extraction small and bounded.  It does not
    // expose raw event XML to the Agent or to the pipe response.
    pub fn collect(params: &Value) -> Result<String, String> {
        let (request, max_events) = validate(params)?;
        let mut response = Response { v: 1, collected_at: iso_now(), channels: Vec::new(), failed_logons: FailedLogons::default() };
        let mut remaining = max_events as usize;
        for (channel, bookmark) in [("System", request.bookmarks.system), ("Application", request.bookmarks.application), ("Security", request.bookmarks.security)] {
            let channel_limit = if channel == "Security" { MAX_FAILED_LOGONS } else { remaining };
            let (result, used) = collect_channel(channel, bookmark.as_deref(), channel_limit, &mut response.failed_logons)?;
            remaining = remaining.saturating_sub(used);
            response.channels.push(result);
        }
        serde_json::to_string(&response).map_err(|_| "event log response serialization failed".into())
    }

    fn wide(value: &str) -> Vec<u16> { value.encode_utf16().chain(Some(0)).collect() }
    fn render(handle: isize, flags: u32) -> Option<String> {
        let mut needed = 0_u32;
        let mut used = 0_u32;
        let _ = unsafe { EvtRender(0, handle, flags, 0, None, &mut needed, &mut used) };
        if needed == 0 || needed > 256 * 1024 { return None; }
        let mut buffer = vec![0_u8; needed as usize];
        unsafe { EvtRender(0, handle, flags, needed, Some(buffer.as_mut_ptr().cast()), &mut needed, &mut used).ok()?; }
        String::from_utf16(buffer.chunks_exact(2).map(|p| u16::from_ne_bytes([p[0], p[1]])).take_while(|v| *v != 0).collect::<Vec<_>>().as_slice()).ok()
    }
    fn xml_value(xml: &str, tag: &str, attribute: Option<&str>) -> Option<String> {
        let start = xml.find(&format!("<{tag}"))?;
        let tail = &xml[start..];
        if let Some(attribute) = attribute {
            let marker = format!("{attribute}=\"");
            let offset = tail.find(&marker)? + marker.len();
            return Some(tail[offset..].split('"').next()?.to_owned());
        }
        let open = tail.find('>')? + 1;
        Some(tail[open..].split(&format!("</{tag}>" )).next()?.to_owned())
    }

    fn data_value(xml: &str, name: &str) -> Option<String> {
        let marker = format!("<Data Name=\"{name}\">");
        let start = xml.find(&marker)? + marker.len();
        Some(xml[start..].split("</Data>").next()?.to_owned())
    }

    fn event_data_text(xml: &str) -> String {
        let body = xml.split("<EventData>").nth(1).and_then(|v| v.split("</EventData>").next()).unwrap_or("");
        let mut text = String::new();
        let mut inside = false;
        for ch in body.chars() {
            match ch {
                '<' => inside = true,
                '>' => inside = false,
                _ if !inside => { if !ch.is_control() { text.push(ch); } },
                _ => {}
            }
        }
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn event_from_handle(handle: isize, channel: &'static str, failed: &mut FailedLogons) -> Option<Event> {
        let xml = render(handle, EVT_RENDER_EVENT_XML)?;
        let id = xml_value(&xml, "EventID", None)?.parse().ok()?;
        let record_id = xml_value(&xml, "EventRecordID", None)?.parse().ok()?;
        let level_number = xml_value(&xml, "Level", None).and_then(|v| v.parse().ok()).unwrap_or(4);
        let occurred_at = xml_value(&xml, "TimeCreated", Some("SystemTime")).unwrap_or_else(iso_now);
        let provider = sanitize_provider(&xml_value(&xml, "Provider", Some("Name")).unwrap_or_default());
        if channel == "Security" {
            let account = data_value(&xml, "TargetUserName");
            if id == 4625 { add_failed_logon(failed, occurred_at, account.as_deref()); }
            return None;
        }
        // EvtFormatMessage is attempted first. EventData text remains the deterministic fallback
        // when publisher metadata is unavailable (which is common for removed providers).
        let message = format_message(&provider, handle).unwrap_or_else(|| {
            event_data_text(&xml)
        });
        Some(Event { record_id, provider, event_id: id, level: level(level_number, id), occurred_at, message: sanitize_message(&message) })
    }

    fn format_message(provider: &str, event: isize) -> Option<String> {
        let provider_w = wide(provider);
        let metadata = unsafe { EvtOpenPublisherMetadata(0, PCWSTR(provider_w.as_ptr()), PCWSTR::null(), 0, 0).ok()? };
        let mut needed = 0_u32;
        let mut used = 0_u32;
        let _ = unsafe { EvtFormatMessage(metadata, event, 0, 0, None, EVT_FORMAT_MESSAGE_EVENT, 0, None, &mut needed) };
        if needed == 0 || needed > (MAX_MESSAGE * 4) as u32 { unsafe { let _ = EvtClose(metadata); } return None; }
        let mut buffer = vec![0_u16; needed as usize];
        let result = unsafe { EvtFormatMessage(metadata, event, 0, 0, None, EVT_FORMAT_MESSAGE_EVENT, needed, Some(buffer.as_mut_ptr()), &mut used).ok() };
        unsafe { let _ = EvtClose(metadata); }
        result.map(|_| String::from_utf16_lossy(&buffer[..used.saturating_sub(1) as usize]))
    }

    fn collect_channel(channel: &'static str, input: Option<&str>, limit: usize, failed: &mut FailedLogons) -> Result<(ChannelResult, usize), String> {
        let mut bookmark = input.unwrap_or("").to_owned();
        let path = wide(channel);
        let query = wide(xpath(channel));
        let handle = unsafe { EvtQuery(0, PCWSTR(path.as_ptr()), PCWSTR(query.as_ptr()), EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FORWARD_DIRECTION) };
        let Ok(query_handle) = handle else { return Ok((ChannelResult { channel, bookmark, status: "unavailable", events: Vec::new() }, 0)); };
        let bookmark_handle = input
            .map(|value| wide(value))
            .map(|value| unsafe { EvtCreateBookmark(PCWSTR(value.as_ptr())).ok() })
            .unwrap_or_else(|| unsafe { EvtCreateBookmark(PCWSTR::null()).ok() });
        let positioned = input.is_some() && bookmark_handle.is_some_and(|bookmark_handle| unsafe {
            EvtSeek(query_handle, 1, bookmark_handle, 0, EVT_SEEK_RELATIVE_TO_BOOKMARK).is_ok()
        });
        let reset = !positioned;
        let status = bookmark_status(input, positioned);
        if reset {
            unsafe { let _ = EvtSeek(query_handle, -1, 0, 0, EVT_SEEK_END); }
        }
        let mut events = Vec::new();
        let mut handles = [0_isize; 1];
        let mut returned = 0_u32;
        while reset || events.len() < limit {
            if unsafe { EvtNext(query_handle, &mut handles, 0, 0, &mut returned).is_err() } || returned != 1 { break; }
            if !reset {
                if let Some(event) = event_from_handle(handles[0], channel, failed) { events.push(event); }
            }
            if let Some(bookmark_handle) = bookmark_handle {
                unsafe { let _ = EvtUpdateBookmark(bookmark_handle, handles[0]); }
                if let Some(value) = render(bookmark_handle, EVT_RENDER_BOOKMARK) { bookmark = value; }
            }
            unsafe { let _ = EvtClose(handles[0]); }
            returned = 0;
            if reset { break; }
        }
        if let Some(bookmark_handle) = bookmark_handle { unsafe { let _ = EvtClose(bookmark_handle); } }
        unsafe { let _ = EvtClose(query_handle); }
        let used = events.len();
        Ok((ChannelResult { channel, bookmark, status, events: if reset { Vec::new() } else { events } }, if reset { 0 } else { used }))
    }
}

#[cfg(windows)]
pub use windows_collector::collect;

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn xpath_filters_only_contract_ids() { assert!(xpath("System").contains("EventID=41")); assert!(xpath("Security").contains("EventID=4625")); }
    #[test] fn validates_bounds() { assert!(validate(&serde_json::json!({"bookmarks":{},"maxEvents":101})).is_err()); assert!(validate(&serde_json::json!({"bookmarks":{},"maxEvents":1})).is_ok()); }
    #[test] fn bookmark_resets_without_a_parseable_opaque_value() { assert_eq!(bookmark_status(None, false), "reset"); assert_eq!(bookmark_status(Some("opaque"), false), "reset"); assert_eq!(bookmark_status(Some("opaque"), true), "ok"); }
    #[test] fn sanitizes_message() { assert_eq!(sanitize_message("a\n\tb\u{0}"), "ab"); assert_eq!(sanitize_provider(&"x".repeat(200)).len(), 190); }
    #[test] fn aggregates_failed_logons() { let mut out = FailedLogons::default(); for _ in 0..10_005 { add_failed_logon(&mut out, "2026-01-01T00:00:00Z".into(), Some("user")); } assert_eq!(out.count, 10_000); assert_eq!(out.accounts, vec!["user"]); }
}
