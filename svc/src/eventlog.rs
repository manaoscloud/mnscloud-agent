//! Bounded Windows Event Log collection. Policy is portable; wevtapi is Windows-only.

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

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Event {
    pub channel: &'static str,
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

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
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
    if object
        .keys()
        .any(|key| key != "bookmarks" && key != "maxEvents")
    {
        return Err("params contain an unknown field".into());
    }
    if !object.contains_key("bookmarks") {
        return Err("bookmarks is required".into());
    }
    let bookmark_object = object["bookmarks"]
        .as_object()
        .ok_or("bookmarks must be an object")?;
    if bookmark_object
        .keys()
        .any(|key| !matches!(key.as_str(), "System" | "Application" | "Security"))
    {
        return Err("bookmarks contain an unknown channel".into());
    }
    for key in ["System", "Application", "Security"] {
        if let Some(value) = bookmark_object.get(key) {
            if !value.is_null() && !value.is_string() {
                return Err("bookmarks must contain strings or null".into());
            }
        }
    }
    if object.get("maxEvents").is_some_and(Value::is_null) {
        return Err("maxEvents must be an integer from 1 through 100".into());
    }
    for value in [
        &request.bookmarks.system,
        &request.bookmarks.application,
        &request.bookmarks.security,
    ] {
        if value
            .as_ref()
            .is_some_and(|value| value.chars().count() > MAX_BOOKMARK)
        {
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
        "System" => matches!(
            id,
            41 | 6008 | 1001 | 7031 | 7034 | 7 | 11 | 51 | 153 | 55 | 98
        ),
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
    value
        .chars()
        .map(|character| {
            if character.is_control() || character.is_whitespace() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(limit)
        .collect()
}

pub fn sanitize_message(value: &str) -> String {
    sanitize(value, MAX_MESSAGE)
}

pub fn sanitize_provider(value: &str) -> String {
    sanitize(value, MAX_PROVIDER)
}

pub fn bookmark_status(input: Option<&str>, parseable: bool) -> &'static str {
    if input.is_some() && parseable {
        "ok"
    } else {
        "reset"
    }
}

pub fn add_failed_logon(result: &mut FailedLogons, occurred_at: String, account: Option<&str>) {
    if result.count >= MAX_FAILED_LOGONS as u32 {
        return;
    }
    result.count += 1;
    if result.first_at.is_none() {
        result.first_at = Some(occurred_at.clone());
    }
    result.last_at = Some(occurred_at);
    if let Some(account) = account {
        let account = sanitize(account, 64);
        if !account.is_empty()
            && result.accounts.len() < MAX_ACCOUNTS
            && !result.accounts.iter().any(|item| item == &account)
        {
            result.accounts.push(account);
            result.accounts.sort();
        }
    }
}
pub fn iso_now() -> String {
    iso_seconds(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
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
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

#[derive(Debug, Clone)]
pub struct PolicyRecord {
    pub bookmark: String,
    pub event: Option<Event>,
    pub failed_logon: Option<(String, Option<String>)>,
}

#[derive(Debug, Default)]
pub struct PolicyResult {
    pub events: Vec<Event>,
    pub failed_logons: FailedLogons,
    pub bookmark: String,
    pub processed: usize,
}
pub fn process_records(
    records: impl IntoIterator<Item = PolicyRecord>,
    input_bookmark: &str,
    max_events: usize,
    security: bool,
) -> PolicyResult {
    let mut result = PolicyResult {
        bookmark: input_bookmark.into(),
        ..Default::default()
    };
    for record in records {
        if security {
            if result.processed >= MAX_FAILED_LOGONS {
                break;
            }
            let Some((occurred_at, account)) = record.failed_logon else {
                break;
            };
            add_failed_logon(&mut result.failed_logons, occurred_at, account.as_deref());
            result.bookmark = record.bookmark;
            result.processed += 1;
        } else {
            if result.events.len() >= max_events {
                break;
            }
            let Some(event) = record.event else {
                break;
            };
            result.bookmark = record.bookmark;
            result.events.push(event);
            result.processed += 1;
        }
    }
    result
}

/// Finds the start of `<tag` followed by a delimiter, so `<Level` never matches `<Levels`.
#[cfg_attr(not(windows), allow(dead_code))]
fn find_tag(xml: &str, tag: &str) -> Option<usize> {
    let open = format!("<{tag}");
    let mut from = 0;
    while let Some(found) = xml[from..].find(&open) {
        let start = from + found;
        match xml[start + open.len()..].chars().next() {
            Some(' ' | '>' | '/' | '\t' | '\r' | '\n') => return Some(start),
            _ => from = start + open.len(),
        }
    }
    None
}

/// Reads an attribute value written with single quotes (as `EvtRender` emits) or double quotes.
#[cfg_attr(not(windows), allow(dead_code))]
fn attribute_value(element: &str, attribute: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let marker = format!(" {attribute}={quote}");
        if let Some(offset) = element.find(&marker) {
            let rest = &element[offset + marker.len()..];
            return Some(rest[..rest.find(quote)?].to_owned());
        }
    }
    None
}

/// Reads the text of `<tag>` or one attribute of its start tag from rendered event XML.
#[cfg_attr(not(windows), allow(dead_code))]
fn xml_value(xml: &str, tag: &str, attribute: Option<&str>) -> Option<String> {
    let tail = &xml[find_tag(xml, tag)?..];
    let end = tail.find('>')?;
    if let Some(attribute) = attribute {
        return attribute_value(&tail[..end], attribute);
    }
    if tail[..end].ends_with('/') {
        return Some(String::new());
    }
    Some(
        tail[end + 1..]
            .split(&format!("</{tag}>"))
            .next()?
            .to_owned(),
    )
}

/// Reads `<Data Name='name'>value</Data>` from the event's `EventData`, quote style agnostic.
#[cfg_attr(not(windows), allow(dead_code))]
fn data_value(xml: &str, name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let marker = format!("<Data Name={quote}{name}{quote}>");
        if let Some(found) = xml.find(&marker) {
            let start = found + marker.len();
            return Some(xml[start..].split("</Data>").next()?.to_owned());
        }
    }
    None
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
        EvtClose, EvtCreateBookmark, EvtFormatMessage, EvtFormatMessageEvent, EvtNext,
        EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
        EvtQueryReverseDirection, EvtRender, EvtRenderBookmark, EvtRenderEventXml, EvtSeek,
        EvtSeekRelativeToBookmark, EvtUpdateBookmark, EVT_HANDLE,
    };

    pub fn collect(params: &Value) -> Result<String, String> {
        let (request, max_events) = validate(params)?;
        let mut response = Response {
            v: 1,
            collected_at: iso_now(),
            channels: Vec::new(),
            failed_logons: Default::default(),
        };
        let mut remaining = max_events as usize;
        for (channel, bookmark) in [
            ("System", request.bookmarks.system),
            ("Application", request.bookmarks.application),
            ("Security", request.bookmarks.security),
        ] {
            let limit = if channel == "Security" {
                MAX_FAILED_LOGONS
            } else {
                remaining
            };
            let (result, used) = collect_channel(
                channel,
                bookmark.as_deref(),
                limit,
                &mut response.failed_logons,
            )?;
            remaining = remaining.saturating_sub(used);
            response.channels.push(result);
        }
        serde_json::to_string(&response)
            .map_err(|_| "event log response serialization failed".into())
    }
    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    fn render(handle: EVT_HANDLE, flags: u32) -> Option<String> {
        let mut needed = 0_u32;
        let mut used = 0_u32;
        let mut property_count = 0_u32;
        let _ = unsafe {
            EvtRender(
                EVT_HANDLE::default(),
                handle,
                flags,
                0,
                None,
                &mut needed,
                &mut property_count,
            )
        };
        if needed == 0 || needed > 256 * 1024 {
            return None;
        }
        let mut buffer = vec![0_u8; needed as usize];
        unsafe {
            EvtRender(
                EVT_HANDLE::default(),
                handle,
                flags,
                needed,
                Some(buffer.as_mut_ptr().cast()),
                &mut used,
                &mut property_count,
            )
            .ok()?;
        }
        let units = (used as usize / 2).min(buffer.len() / 2);
        let values = buffer[..units * 2]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_ne_bytes(*pair))
            .take_while(|value| *value != 0)
            .collect::<Vec<_>>();
        String::from_utf16(&values).ok()
    }
    fn event_data_text(xml: &str) -> String {
        let body = xml
            .split("<EventData>")
            .nth(1)
            .and_then(|value| value.split("</EventData>").next())
            .unwrap_or("");
        let mut text = String::new();
        let mut inside = false;
        for character in body.chars() {
            match character {
                '<' => inside = true,
                '>' => inside = false,
                _ if !inside => text.push(character),
                _ => {}
            }
        }
        sanitize_message(&text)
    }
    fn format_message(provider: &str, event: EVT_HANDLE) -> Option<String> {
        let provider_w = wide(provider);
        let metadata = unsafe {
            EvtOpenPublisherMetadata(
                EVT_HANDLE::default(),
                PCWSTR(provider_w.as_ptr()),
                PCWSTR::null(),
                0,
                0,
            )
            .ok()?
        };
        let mut used = 0_u32;
        let mut buffer = vec![0_u16; MAX_MESSAGE + 1];
        let result = unsafe {
            EvtFormatMessage(
                metadata,
                event,
                0,
                None,
                EvtFormatMessageEvent.0,
                Some(&mut buffer),
                &mut used,
            )
            .is_ok()
        };
        unsafe {
            let _ = EvtClose(metadata);
        }
        if !result {
            return None;
        }
        let units = (used as usize).min(buffer.len());
        Some(String::from_utf16_lossy(&buffer[..units]))
    }

    fn event_from_handle(handle: EVT_HANDLE, channel: &'static str) -> Option<PolicyRecord> {
        let xml = render(handle, EvtRenderEventXml.0)?;
        let id = xml_value(&xml, "EventID", None)?.parse().ok()?;
        let record_id = xml_value(&xml, "EventRecordID", None)?.parse().ok()?;
        let level_number = xml_value(&xml, "Level", None)
            .and_then(|value| value.parse().ok())
            .unwrap_or(4);
        let occurred_at =
            xml_value(&xml, "TimeCreated", Some("SystemTime")).unwrap_or_else(iso_now);
        let provider =
            sanitize_provider(&xml_value(&xml, "Provider", Some("Name")).unwrap_or_default());
        if channel == "Security" {
            return Some(PolicyRecord {
                bookmark: String::new(),
                event: None,
                failed_logon: (id == 4625)
                    .then(|| (occurred_at, data_value(&xml, "TargetUserName"))),
            });
        }
        let message = format_message(&provider, handle).unwrap_or_else(|| event_data_text(&xml));
        Some(PolicyRecord {
            bookmark: String::new(),
            event: Some(Event {
                channel,
                record_id,
                provider,
                event_id: id,
                level: level(level_number, id),
                occurred_at,
                message: sanitize_message(&message),
            }),
            failed_logon: None,
        })
    }

    fn newest_bookmark(path: PCWSTR) -> Option<String> {
        let query = unsafe {
            EvtQuery(
                EVT_HANDLE::default(),
                path,
                PCWSTR::null(),
                EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
            )
            .ok()?
        };
        let mut handles = [0_isize; 1];
        let mut returned = 0_u32;
        let found = unsafe { EvtNext(query, &mut handles, 0, 0, &mut returned).is_ok() };
        let result = if found && returned == 1 {
            let event = EVT_HANDLE(handles[0]);
            let bookmark = unsafe { EvtCreateBookmark(PCWSTR::null()).ok()? };
            let result = unsafe { EvtUpdateBookmark(bookmark, event).is_ok() }
                .then(|| render(bookmark, EvtRenderBookmark.0))
                .flatten();
            unsafe {
                let _ = EvtClose(bookmark);
                let _ = EvtClose(event);
            }
            result
        } else {
            None
        };
        unsafe {
            let _ = EvtClose(query);
        }
        result
    }
    fn collect_channel(
        channel: &'static str,
        input: Option<&str>,
        limit: usize,
        failed: &mut FailedLogons,
    ) -> Result<(ChannelResult, usize), String> {
        let path = wide(channel);
        let query_text = wide(xpath(channel));
        let query = unsafe {
            EvtQuery(
                EVT_HANDLE::default(),
                PCWSTR(path.as_ptr()),
                PCWSTR(query_text.as_ptr()),
                EvtQueryChannelPath.0 | EvtQueryForwardDirection.0,
            )
        };
        let Ok(query_handle) = query else {
            return Ok((
                ChannelResult {
                    channel,
                    bookmark: input.unwrap_or_default().into(),
                    status: "unavailable",
                    events: Vec::new(),
                },
                0,
            ));
        };
        let input_bookmark = input.unwrap_or_default();
        let bookmark_handle = input
            .map(wide)
            .and_then(|value| unsafe { EvtCreateBookmark(PCWSTR(value.as_ptr())).ok() });
        let positioned = input.is_some()
            && bookmark_handle.is_some_and(|bookmark| unsafe {
                EvtSeek(query_handle, 1, bookmark, 0, EvtSeekRelativeToBookmark.0).is_ok()
            });
        if !positioned {
            let bookmark = newest_bookmark(PCWSTR(path.as_ptr())).unwrap_or_default();
            if let Some(handle) = bookmark_handle {
                unsafe {
                    let _ = EvtClose(handle);
                }
            }
            unsafe {
                let _ = EvtClose(query_handle);
            }
            return Ok((
                ChannelResult {
                    channel,
                    bookmark,
                    status: "reset",
                    events: Vec::new(),
                },
                0,
            ));
        }
        let mut records = Vec::new();
        let mut handles = [0_isize; 1];
        let mut returned = 0_u32;
        while records.len() < limit {
            if unsafe { EvtNext(query_handle, &mut handles, 0, 0, &mut returned).is_err() }
                || returned != 1
            {
                break;
            }
            let handle = EVT_HANDLE(handles[0]);
            let Some(mut record) = event_from_handle(handle, channel) else {
                unsafe {
                    let _ = EvtClose(handle);
                }
                break;
            };
            if let Some(bookmark) = bookmark_handle {
                if unsafe { EvtUpdateBookmark(bookmark, handle).is_err() } {
                    unsafe {
                        let _ = EvtClose(handle);
                    }
                    break;
                }
                let Some(bookmark_xml) = render(bookmark, EvtRenderBookmark.0) else {
                    unsafe {
                        let _ = EvtClose(handle);
                    }
                    break;
                };
                record.bookmark = bookmark_xml;
            }
            records.push(record);
            unsafe {
                let _ = EvtClose(handle);
            }
            returned = 0;
        }
        let policy = process_records(records, input_bookmark, limit, channel == "Security");
        if let Some(handle) = bookmark_handle {
            unsafe {
                let _ = EvtClose(handle);
            }
        }
        unsafe {
            let _ = EvtClose(query_handle);
        }
        if channel == "Security" {
            *failed = policy.failed_logons;
        }
        let used = policy.events.len();
        Ok((
            ChannelResult {
                channel,
                bookmark: policy.bookmark,
                status: "ok",
                events: policy.events,
            },
            used,
        ))
    }
}
#[cfg(windows)]
pub use windows_collector::collect;

#[cfg(test)]
mod tests {
    use super::*;
    fn event(id: u64) -> Event {
        Event {
            channel: "System",
            record_id: id,
            provider: "p".into(),
            event_id: 41,
            level: "critical",
            occurred_at: "2026-01-01T00:00:00Z".into(),
            message: "m".into(),
        }
    }

    const SAMPLE: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='MNSCloudTesteDev'/><EventID Qualifiers='0'>1000</EventID><Level>2</Level><TimeCreated SystemTime='2026-12-17T11:27:41.1234567Z'/><EventRecordID>2688</EventRecordID></System><EventData><Data Name='SubjectUserName'>-</Data><Data Name='TargetUserName'>teste</Data></EventData></Event>";

    #[test]
    fn parses_single_quoted_event_xml() {
        assert_eq!(
            xml_value(SAMPLE, "Provider", Some("Name")).as_deref(),
            Some("MNSCloudTesteDev")
        );
        assert_eq!(xml_value(SAMPLE, "EventID", None).as_deref(), Some("1000"));
        assert_eq!(xml_value(SAMPLE, "Level", None).as_deref(), Some("2"));
        assert_eq!(
            xml_value(SAMPLE, "TimeCreated", Some("SystemTime")).as_deref(),
            Some("2026-12-17T11:27:41.1234567Z")
        );
        assert_eq!(
            xml_value(SAMPLE, "EventRecordID", None).as_deref(),
            Some("2688")
        );
        assert_eq!(
            data_value(SAMPLE, "TargetUserName").as_deref(),
            Some("teste")
        );
        assert_eq!(xml_value(SAMPLE, "Missing", None), None);
    }

    #[test]
    fn parses_double_quoted_event_xml() {
        let xml = r#"<System><Provider Name="Service Control Manager"/><Data Name="TargetUserName">x</Data></System>"#;
        assert_eq!(
            xml_value(xml, "Provider", Some("Name")).as_deref(),
            Some("Service Control Manager")
        );
        assert_eq!(data_value(xml, "TargetUserName").as_deref(), Some("x"));
    }

    #[test]
    fn serializes_event_channel() {
        let value = serde_json::to_value(event(1)).unwrap();
        assert_eq!(value["channel"], "System");
    }

    #[test]
    fn xpath_filters_contract_ids() {
        assert!(xpath("System").contains("EventID=41"));
        assert!(xpath("Application").contains("EventID=1000"));
        assert!(xpath("Security").contains("EventID=4625"));
    }

    #[test]
    fn validates_bounds() {
        assert!(validate(&serde_json::json!({"bookmarks": {}, "maxEvents": 101})).is_err());
        assert!(validate(&serde_json::json!({"bookmarks": {}, "maxEvents": 1})).is_ok());
        assert!(validate(&serde_json::json!({
            "bookmarks": {"System": "x".repeat(4097)}
        }))
        .is_err());
    }

    #[test]
    fn bookmark_reset_status() {
        assert_eq!(bookmark_status(None, false), "reset");
        assert_eq!(bookmark_status(Some("x"), false), "reset");
        assert_eq!(bookmark_status(Some("x"), true), "ok");
    }

    #[test]
    fn sanitizes_newlines_as_spaces() {
        assert_eq!(sanitize_message(" a\r\n\t b\u{0} c "), "a b c");
        assert_eq!(sanitize_provider(&"x".repeat(200)).len(), 190);
    }

    #[test]
    fn aggregates_accounts() {
        let mut out = FailedLogons::default();
        for account in ["z", "y", "x", "w", "v", "u"] {
            add_failed_logon(&mut out, "2026-01-01T00:00:00Z".into(), Some(account));
        }
        assert_eq!(out.count, 6);
        assert_eq!(out.accounts, vec!["v", "w", "x", "y", "z"]);
    }

    #[test]
    fn shared_limit_advances_only_returned_records() {
        let records = (1..=4).map(|id| PolicyRecord {
            bookmark: format!("b{id}"),
            event: Some(event(id)),
            failed_logon: None,
        });
        let result = process_records(records, "old", 2, false);
        assert_eq!(result.events.len(), 2);
        assert_eq!(result.bookmark, "b2");
    }

    #[test]
    fn parse_failure_does_not_advance() {
        let result = process_records(
            [PolicyRecord {
                bookmark: "bad".into(),
                event: None,
                failed_logon: None,
            }],
            "old",
            10,
            false,
        );
        assert_eq!(result.bookmark, "old");
    }

    #[test]
    fn security_caps_processed_records() {
        let records = (0..10_005).map(|id| PolicyRecord {
            bookmark: format!("b{id}"),
            event: None,
            failed_logon: Some(("2026-01-01T00:00:00Z".into(), Some("user".into()))),
        });
        let result = process_records(records, "old", 100, true);
        assert_eq!(result.failed_logons.count, 10_000);
        assert_eq!(result.processed, 10_000);
        assert_eq!(result.bookmark, "b9999");
    }

    #[test]
    fn security_aggregation_preserves_first_and_last_and_sanitizes_account() {
        let result = process_records(
            [
                PolicyRecord {
                    bookmark: "b1".into(),
                    event: None,
                    failed_logon: Some((
                        "2026-01-01T00:00:00Z".into(),
                        Some("first\naccount".into()),
                    )),
                },
                PolicyRecord {
                    bookmark: "b2".into(),
                    event: None,
                    failed_logon: Some(("2026-01-01T00:01:00Z".into(), Some("second".into()))),
                },
            ],
            "old",
            100,
            true,
        );
        assert_eq!(result.failed_logons.count, 2);
        assert_eq!(
            result.failed_logons.first_at.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            result.failed_logons.last_at.as_deref(),
            Some("2026-01-01T00:01:00Z")
        );
        assert_eq!(
            result.failed_logons.accounts,
            vec!["first account", "second"]
        );
        assert_eq!(result.bookmark, "b2");
    }
}
