//! Native, bounded host telemetry for the Windows helper pipe.

use serde::Serialize;
use serde_json::Value;

const MAX_NAME: usize = 190;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ProcessSample {
    pub pid: u32,
    pub name: String,
    #[serde(rename = "cpuPercent")]
    pub cpu_percent: Option<f64>,
    #[serde(rename = "memoryBytes")]
    pub memory_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    StopPending,
    StartPending,
    Paused,
}

pub fn bounded(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME)
        .collect()
}

pub fn skip_instance(name: &str) -> bool {
    name.eq_ignore_ascii_case("_total")
        || name.eq_ignore_ascii_case("idle")
        || name.eq_ignore_ascii_case("system idle process")
}

pub fn top_processes(mut processes: Vec<ProcessSample>, limit: usize) -> Vec<ProcessSample> {
    let limit = limit.clamp(1, 20);
    processes.retain(|p| p.pid != 0 && !skip_instance(&p.name));
    let mut by_cpu = processes.clone();
    by_cpu.sort_by(|a, b| {
        b.cpu_percent
            .unwrap_or(-1.0)
            .total_cmp(&a.cpu_percent.unwrap_or(-1.0))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    processes.sort_by(|a, b| {
        b.memory_bytes
            .cmp(&a.memory_bytes)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    let mut result = Vec::with_capacity(limit * 2);
    for process in by_cpu
        .into_iter()
        .take(limit)
        .chain(processes.into_iter().take(limit))
    {
        if !result.iter().any(|p: &ProcessSample| p.pid == process.pid) {
            result.push(process);
        }
    }
    result
}

pub fn rate(previous: Option<(u64, u64)>, current: (u64, u64), elapsed: f64) -> Option<f64> {
    let (old_value, old_time) = previous?;
    if current.0 < old_value || current.1 <= old_time || elapsed <= 0.0 {
        return None;
    }
    Some((current.0 - old_value) as f64 / elapsed)
}

pub fn delayed_auto_start(start_type: u32, delayed: bool) -> Option<&'static str> {
    (start_type == 2).then_some(if delayed {
        "automatic-delayed"
    } else {
        "automatic"
    })
}

pub fn service_state(state: u32) -> Option<ServiceState> {
    match state {
        1 => Some(ServiceState::Stopped),
        2 => Some(ServiceState::StartPending),
        3 => Some(ServiceState::StopPending),
        7 => Some(ServiceState::Paused),
        _ => None,
    }
}

fn top_limit(params: &Value) -> Result<usize, String> {
    let object = params
        .as_object()
        .ok_or_else(|| "params must be an object".to_owned())?;
    if object.len() > 1 || object.keys().any(|key| key != "topProcesses") {
        return Err("params must contain only topProcesses".into());
    }
    object.get("topProcesses").map_or(Ok(10), |value| {
        value
            .as_u64()
            .filter(|n| (1..=20).contains(n))
            .map(|n| n as usize)
            .ok_or_else(|| "topProcesses must be an integer from 1 through 20".into())
    })
}

#[cfg(not(windows))]
pub fn collect(params: &Value) -> Result<String, String> {
    let _ = top_limit(params)?;
    Err("host metrics are available only on Windows".into())
}

#[cfg(windows)]
mod windows_collector {
    use super::*;
    use std::collections::HashMap;
    use std::mem::size_of;
    use std::sync::{Mutex, OnceLock};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
    };
    use windows::Win32::System::Performance::{
        PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
        PdhGetFormattedCounterValue, PdhOpenQueryW, PDH_FMT_COUNTERVALUE,
        PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_MORE_DATA,
    };
    use windows::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
        QueryServiceConfig2W, QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW,
        SC_ENUM_PROCESS_INFO, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
        SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_DELAYED_AUTO_START_INFO,
        SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATE_ALL,
        SERVICE_WIN32,
    };
    use windows::Win32::System::SystemInformation::{
        GetSystemInfo, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
    };

    #[derive(Serialize)]
    struct Cpu {
        #[serde(rename = "usagePercent")]
        usage_percent: Option<f64>,
        #[serde(rename = "queueLength")]
        queue_length: Option<f64>,
        cores: Vec<Value>,
    }
    #[derive(Serialize)]
    struct Memory {
        #[serde(rename = "totalBytes")]
        total_bytes: u64,
        #[serde(rename = "availableBytes")]
        available_bytes: u64,
        #[serde(rename = "pagefileTotalBytes")]
        pagefile_total_bytes: Option<u64>,
        #[serde(rename = "pagefileUsedBytes")]
        pagefile_used_bytes: Option<u64>,
    }
    #[derive(Serialize)]
    struct Volume {
        name: String,
        label: Option<String>,
        #[serde(rename = "fileSystem")]
        file_system: Option<String>,
        #[serde(rename = "totalBytes")]
        total_bytes: u64,
        #[serde(rename = "freeBytes")]
        free_bytes: u64,
    }
    #[derive(Serialize)]
    struct Snapshot {
        v: u8,
        #[serde(rename = "observedAt")]
        observed_at: String,
        #[serde(rename = "bootTime")]
        boot_time: String,
        #[serde(rename = "uptimeSeconds")]
        uptime_seconds: u64,
        cpu: Cpu,
        memory: Memory,
        volumes: Vec<Volume>,
        #[serde(rename = "physicalDisks")]
        physical_disks: Vec<Value>,
        nics: Vec<Value>,
        services: Vec<Value>,
        #[serde(rename = "topProcesses")]
        top_processes: Vec<ProcessSample>,
    }
    struct Counter {
        handle: isize,
    }
    struct Collector {
        query: isize,
        total_cpu: Option<Counter>,
        queue: Option<Counter>,
        cores: Option<Counter>,
        pagefile: Option<Counter>,
        disk_reads: Option<Counter>,
        disk_writes: Option<Counter>,
        disk_read_latency: Option<Counter>,
        disk_write_latency: Option<Counter>,
        rx_bytes: Option<Counter>,
        tx_bytes: Option<Counter>,
        rx_packets: Option<Counter>,
        tx_packets: Option<Counter>,
        rx_errors: Option<Counter>,
        tx_errors: Option<Counter>,
        rx_discards: Option<Counter>,
        tx_discards: Option<Counter>,
        process_cpu: Option<Counter>,
        process_memory: Option<Counter>,
        process_pid: Option<Counter>,
        cumulative: HashMap<String, (u64, u64)>,
        last_sample: Option<u64>,
    }
    unsafe impl Send for Collector {}
    static COLLECTOR: OnceLock<Mutex<Option<Collector>>> = OnceLock::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }
    fn text(s: &[u16]) -> String {
        String::from_utf16_lossy(s)
            .trim_end_matches('\0')
            .to_owned()
    }
    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
    fn iso(seconds: u64) -> String {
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
    fn add(query: isize, path: &str) -> Option<Counter> {
        let path = wide(path);
        let mut handle = 0;
        (unsafe { PdhAddEnglishCounterW(query, PCWSTR(path.as_ptr()), 0, &mut handle) } == 0)
            .then_some(Counter { handle })
    }
    fn scalar(counter: &Counter) -> Option<f64> {
        let mut value = PDH_FMT_COUNTERVALUE::default();
        let status = unsafe {
            PdhGetFormattedCounterValue(counter.handle, PDH_FMT_DOUBLE, None, &mut value)
        };
        (status == 0 && value.CStatus == 0).then_some(unsafe { value.Anonymous.doubleValue })
    }
    fn array(counter: &Counter) -> Vec<(String, f64)> {
        let (mut bytes, mut count) = (0_u32, 0_u32);
        let status = unsafe {
            PdhGetFormattedCounterArrayW(
                counter.handle,
                PDH_FMT_DOUBLE,
                &mut bytes,
                &mut count,
                None,
            )
        };
        if status != PDH_MORE_DATA || bytes == 0 {
            return Vec::new();
        }
        let item_count = count as usize;
        let mut buffer = vec![0_u64; (bytes as usize).div_ceil(size_of::<u64>())];
        if unsafe {
            PdhGetFormattedCounterArrayW(
                counter.handle,
                PDH_FMT_DOUBLE,
                &mut bytes,
                &mut count,
                Some(buffer.as_mut_ptr().cast()),
            )
        } != 0
        {
            return Vec::new();
        }
        let items = unsafe {
            std::slice::from_raw_parts(
                buffer.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>(),
                item_count,
            )
        };
        items
            .iter()
            .filter_map(|item| {
                if !matches!(item.FmtValue.CStatus, 0 | 1) {
                    return None;
                }
                let name = unsafe { item.szName.to_string().ok()? };
                let value = unsafe { item.FmtValue.Anonymous.doubleValue };
                Some((bounded(&name), value))
            })
            .collect()
    }
    fn map(counter: Option<&Counter>) -> HashMap<String, f64> {
        counter.map(array).unwrap_or_default().into_iter().collect()
    }
    fn names(maps: &[&HashMap<String, f64>]) -> Vec<String> {
        let mut result: Vec<_> = maps
            .iter()
            .flat_map(|m| m.keys())
            .filter(|n| !skip_instance(n))
            .cloned()
            .collect();
        result.sort();
        result.dedup();
        result
    }
    fn volumes() -> Vec<Volume> {
        let mut buffer = vec![0_u16; 512];
        let length = unsafe { GetLogicalDriveStringsW(Some(&mut buffer)) } as usize;
        let mut result = Vec::new();
        for drive in buffer[..length.min(buffer.len())]
            .split(|c| *c == 0)
            .filter(|d| !d.is_empty())
        {
            let root = text(drive);
            let root_w = wide(&root);
            if unsafe { GetDriveTypeW(PCWSTR(root_w.as_ptr())) } != 3 {
                continue;
            }
            let (mut total, mut free) = (0_u64, 0_u64);
            if unsafe {
                GetDiskFreeSpaceExW(
                    PCWSTR(root_w.as_ptr()),
                    None,
                    Some(&mut total),
                    Some(&mut free),
                )
            }
            .is_err()
            {
                continue;
            }
            let (mut label, mut fs) = (vec![0_u16; 256], vec![0_u16; 256]);
            let ok = unsafe {
                GetVolumeInformationW(
                    PCWSTR(root_w.as_ptr()),
                    Some(&mut label),
                    None,
                    None,
                    None,
                    Some(&mut fs),
                )
            }
            .is_ok();
            result.push(Volume {
                name: bounded(root.trim_end_matches('\\')),
                label: ok.then(|| bounded(&text(&label))).filter(|s| !s.is_empty()),
                file_system: ok.then(|| bounded(&text(&fs))).filter(|s| !s.is_empty()),
                total_bytes: total,
                free_bytes: free,
            });
        }
        result
    }
    fn open_collector() -> Option<Collector> {
        let mut query = 0;
        if unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut query) } != 0 {
            return None;
        }
        Some(Collector {
            query,
            total_cpu: add(query, r"\Processor(_Total)\% Processor Time"),
            queue: add(query, r"\System\Processor Queue Length"),
            cores: add(query, r"\Processor(*)\% Processor Time"),
            pagefile: add(query, r"\Paging File(_Total)\% Usage"),
            disk_reads: add(query, r"\PhysicalDisk(*)\Disk Reads/sec"),
            disk_writes: add(query, r"\PhysicalDisk(*)\Disk Writes/sec"),
            disk_read_latency: add(query, r"\PhysicalDisk(*)\Avg. Disk sec/Read"),
            disk_write_latency: add(query, r"\PhysicalDisk(*)\Avg. Disk sec/Write"),
            rx_bytes: add(query, r"\Network Interface(*)\Bytes Received/sec"),
            tx_bytes: add(query, r"\Network Interface(*)\Bytes Sent/sec"),
            rx_packets: add(query, r"\Network Interface(*)\Packets Received/sec"),
            tx_packets: add(query, r"\Network Interface(*)\Packets Sent/sec"),
            rx_errors: add(query, r"\Network Interface(*)\Packets Received Errors"),
            tx_errors: add(query, r"\Network Interface(*)\Packets Outbound Errors"),
            rx_discards: add(query, r"\Network Interface(*)\Packets Received Discarded"),
            tx_discards: add(query, r"\Network Interface(*)\Packets Outbound Discarded"),
            process_cpu: add(query, r"\Process(*)\% Processor Time"),
            process_memory: add(query, r"\Process(*)\Working Set - Private"),
            process_pid: add(query, r"\Process(*)\ID Process"),
            cumulative: HashMap::new(),
            last_sample: None,
        })
    }
    impl Drop for Collector {
        fn drop(&mut self) {
            let _ = unsafe { PdhCloseQuery(self.query) };
        }
    }
    fn service_json() -> Vec<Value> {
        // EnumServicesStatusExW needs SC_MANAGER_ENUMERATE_SERVICE; CONNECT alone
        // makes the size probe fail and the list come back empty.
        let Ok(manager) = (unsafe {
            OpenSCManagerW(
                None,
                None,
                SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
            )
        }) else {
            return Vec::new();
        };
        let (mut needed, mut returned, mut resume) = (0_u32, 0_u32, 0_u32);
        let _ = unsafe {
            EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                None,
                &mut needed,
                &mut returned,
                Some(&mut resume as *mut u32),
                None,
            )
        };
        if needed == 0 {
            unsafe {
                let _ = CloseServiceHandle(manager);
            };
            return Vec::new();
        }
        // Headroom for services registered between the size probe and the read;
        // restart the enumeration from the first entry.
        let size = needed as usize + 16 * 1024;
        resume = 0;
        let mut buffer = vec![0_u64; size.div_ceil(size_of::<u64>())];
        let bytes =
            unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), size) };
        if unsafe {
            EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                Some(bytes),
                &mut needed,
                &mut returned,
                Some(&mut resume as *mut u32),
                None,
            )
        }
        .is_err()
        {
            unsafe {
                let _ = CloseServiceHandle(manager);
            };
            return Vec::new();
        }
        let entries = unsafe {
            std::slice::from_raw_parts(
                buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                returned as usize,
            )
        };
        let mut result = Vec::new();
        for entry in entries {
            let state = entry.ServiceStatusProcess.dwCurrentState;
            if state == SERVICE_RUNNING {
                continue;
            }
            let name = unsafe { entry.lpServiceName.to_string().unwrap_or_default() };
            let display = unsafe { entry.lpDisplayName.to_string().unwrap_or_default() };
            let name_w = wide(&name);
            let Ok(service) = (unsafe {
                OpenServiceW(
                    manager,
                    PCWSTR(name_w.as_ptr()),
                    SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
                )
            }) else {
                continue;
            };
            let mut config_size = 0;
            let _ = unsafe { QueryServiceConfigW(service, None, 0, &mut config_size) };
            if config_size == 0 {
                unsafe {
                    let _ = CloseServiceHandle(service);
                };
                continue;
            }
            let mut config_buffer = vec![0_u64; (config_size as usize).div_ceil(size_of::<u64>())];
            if unsafe {
                QueryServiceConfigW(
                    service,
                    Some(config_buffer.as_mut_ptr().cast()),
                    config_size,
                    &mut config_size,
                )
            }
            .is_err()
            {
                unsafe {
                    let _ = CloseServiceHandle(service);
                };
                continue;
            }
            let config = unsafe {
                &*config_buffer
                    .as_ptr()
                    .cast::<windows::Win32::System::Services::QUERY_SERVICE_CONFIGW>()
            };
            if config.dwStartType.0 != 2 {
                unsafe {
                    let _ = CloseServiceHandle(service);
                };
                continue;
            }
            let mut delayed_size = size_of::<SERVICE_DELAYED_AUTO_START_INFO>() as u32;
            let mut delayed_buffer =
                vec![0_u64; delayed_size.div_ceil(size_of::<u64>() as u32) as usize];
            let delayed_bytes = unsafe {
                std::slice::from_raw_parts_mut(
                    delayed_buffer.as_mut_ptr().cast::<u8>(),
                    delayed_buffer.len() * size_of::<u64>(),
                )
            };
            let delayed_result = unsafe {
                QueryServiceConfig2W(
                    service,
                    SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                    Some(delayed_bytes),
                    &mut delayed_size,
                )
            };
            let delayed_auto = delayed_result.is_ok()
                && unsafe {
                    (*delayed_buffer
                        .as_ptr()
                        .cast::<SERVICE_DELAYED_AUTO_START_INFO>())
                    .fDelayedAutostart
                    .as_bool()
                };
            unsafe {
                let _ = CloseServiceHandle(service);
            };
            let Some(start_type) = delayed_auto_start(config.dwStartType.0, delayed_auto) else {
                continue;
            };
            let Some(state) = service_state(state.0) else {
                continue;
            };
            let state = match state {
                ServiceState::Stopped => "stopped",
                ServiceState::StopPending => "stop-pending",
                ServiceState::StartPending => "start-pending",
                ServiceState::Paused => "paused",
            };
            result.push(serde_json::json!({
                "name": bounded(&name),
                "displayName": bounded(&display),
                "startType": start_type,
                "state": state,
            }));
            if result.len() == 100 {
                break;
            }
        }
        unsafe {
            let _ = CloseServiceHandle(manager);
        };
        result
    }
    fn disks(c: &Collector) -> Vec<Value> {
        let r = map(c.disk_reads.as_ref());
        let w = map(c.disk_writes.as_ref());
        let rl = map(c.disk_read_latency.as_ref());
        let wl = map(c.disk_write_latency.as_ref());
        names(&[&r, &w, &rl, &wl])
            .into_iter()
            .map(|n| {
                serde_json::json!({
                    "name": n,
                    "readIops": r.get(&n),
                    "writeIops": w.get(&n),
                    "readLatencyMs": rl.get(&n).map(|v| v * 1000.0),
                    "writeLatencyMs": wl.get(&n).map(|v| v * 1000.0),
                })
            })
            .collect()
    }
    fn nics(c: &mut Collector, elapsed: f64) -> Vec<Value> {
        let rx = map(c.rx_bytes.as_ref());
        let tx = map(c.tx_bytes.as_ref());
        let rp = map(c.rx_packets.as_ref());
        let tp = map(c.tx_packets.as_ref());
        let re = map(c.rx_errors.as_ref());
        let te = map(c.tx_errors.as_ref());
        let rd = map(c.rx_discards.as_ref());
        let td = map(c.tx_discards.as_ref());
        let stamp = now();
        let cumulative = |c: &mut Collector, key: String, value: Option<&f64>| {
            let current = (*value? as u64, stamp);
            let previous = c.cumulative.insert(key, current);
            rate(previous, current, elapsed)
        };
        names(&[&rx, &tx, &rp, &tp])
            .into_iter()
            .map(|n| {
                serde_json::json!({
                    "name": n,
                    "rxBps": rx.get(&n).map(|v| v * 8.0),
                    "txBps": tx.get(&n).map(|v| v * 8.0),
                    "rxPps": rp.get(&n),
                    "txPps": tp.get(&n),
                    "rxErrorsPs": cumulative(c, format!("re:{n}"), re.get(&n)),
                    "txErrorsPs": cumulative(c, format!("te:{n}"), te.get(&n)),
                    "rxDropsPs": cumulative(c, format!("rd:{n}"), rd.get(&n)),
                    "txDropsPs": cumulative(c, format!("td:{n}"), td.get(&n)),
                })
            })
            .collect()
    }
    fn processes(c: &Collector) -> Vec<ProcessSample> {
        let cpu = map(c.process_cpu.as_ref());
        let memory = map(c.process_memory.as_ref());
        let pids = map(c.process_pid.as_ref());
        let mut info = SYSTEM_INFO::default();
        unsafe { GetSystemInfo(&mut info) };
        let divisor = f64::from(info.dwNumberOfProcessors.max(1));
        names(&[&cpu, &memory, &pids])
            .into_iter()
            .filter_map(|n| {
                Some(ProcessSample {
                    pid: pids.get(&n)?.round() as u32,
                    name: bounded(&n),
                    cpu_percent: cpu.get(&n).map(|v| v / divisor),
                    memory_bytes: memory.get(&n).copied().unwrap_or_default().max(0.0) as u64,
                })
            })
            .collect()
    }
    pub fn collect(params: &Value) -> Result<String, String> {
        let limit = top_limit(params)?;
        let uptime = unsafe { GetTickCount64() / 1000 };
        let observed = now();
        let mut status = MEMORYSTATUSEX {
            dwLength: size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        let ok = unsafe { GlobalMemoryStatusEx(&mut status).is_ok() };
        let mut memory = if ok {
            Memory {
                total_bytes: status.ullTotalPhys,
                available_bytes: status.ullAvailPhys,
                pagefile_total_bytes: Some(
                    status.ullTotalPageFile.saturating_sub(status.ullTotalPhys),
                ),
                pagefile_used_bytes: Some(
                    status
                        .ullTotalPageFile
                        .saturating_sub(status.ullAvailPageFile)
                        .saturating_sub(status.ullTotalPhys),
                ),
            }
        } else {
            Memory {
                total_bytes: 0,
                available_bytes: 0,
                pagefile_total_bytes: None,
                pagefile_used_bytes: None,
            }
        };
        let mut guard = COLLECTOR
            .get_or_init(|| Mutex::new(None))
            .lock()
            .map_err(|_| "collector mutex poisoned")?;
        if guard.is_none() {
            *guard = open_collector();
            if let Some(c) = guard.as_ref() {
                let _ = unsafe { PdhCollectQueryData(c.query) };
                thread::sleep(Duration::from_secs(1));
            }
        }
        let (usage, queue, cores, physical_disks, network, top, page_usage) =
            if let Some(c) = guard.as_mut() {
                let _ = unsafe { PdhCollectQueryData(c.query) };
                let stamp = now();
                let elapsed = c
                    .last_sample
                    .map(|p| stamp.saturating_sub(p) as f64)
                    .filter(|e| *e > 0.0)
                    .unwrap_or(1.0);
                c.last_sample = Some(stamp);
                let cores = c
                    .cores
                    .as_ref()
                    .map(array)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(n, _)| !skip_instance(n))
                    .map(|(n, v)| serde_json::json!({ "name": n, "usagePercent": v }))
                    .collect();
                (
                    c.total_cpu.as_ref().and_then(scalar),
                    c.queue.as_ref().and_then(scalar),
                    cores,
                    disks(c),
                    nics(c, elapsed),
                    top_processes(processes(c), limit),
                    c.pagefile.as_ref().and_then(scalar),
                )
            } else {
                (
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
            };
        if let Some(usage) = page_usage {
            if let Some(total) = memory.pagefile_total_bytes {
                memory.pagefile_used_bytes = Some(total * usage.clamp(0.0, 100.0) as u64 / 100);
            }
        }
        serde_json::to_string(&Snapshot {
            v: 1,
            observed_at: iso(observed),
            boot_time: iso(observed.saturating_sub(uptime)),
            uptime_seconds: uptime,
            cpu: Cpu {
                usage_percent: usage,
                queue_length: queue,
                cores,
            },
            memory,
            volumes: volumes(),
            physical_disks,
            nics: network,
            services: service_json(),
            top_processes: top,
        })
        .map_err(|e| e.to_string())
    }
}

#[cfg(windows)]
pub use windows_collector::collect;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_control_and_length() {
        assert_eq!(bounded("a\n\tb"), "ab");
        assert_eq!(bounded(&"x".repeat(300)).len(), MAX_NAME);
    }
    #[test]
    fn top_is_union_and_excludes_idle() {
        let p = |pid, cpu, memory, name: &str| ProcessSample {
            pid,
            name: name.into(),
            cpu_percent: Some(cpu),
            memory_bytes: memory,
        };
        let result = top_processes(
            vec![p(1, 90.0, 1, "a"), p(2, 1.0, 20, "b"), p(3, 0.0, 2, "Idle")],
            1,
        );
        assert_eq!(result.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![1, 2]);
    }
    #[test]
    fn rate_rejects_reset() {
        assert_eq!(rate(Some((10, 10)), (9, 20), 1.0), None);
        assert_eq!(rate(Some((10, 10)), (20, 15), 5.0), Some(2.0));
    }
    #[test]
    fn maps_service_values_and_skips_instances() {
        assert_eq!(delayed_auto_start(2, true), Some("automatic-delayed"));
        assert_eq!(delayed_auto_start(3, true), None);
        assert_eq!(service_state(3), Some(ServiceState::StopPending));
        assert!(skip_instance("_Total"));
        assert!(skip_instance("System Idle Process"));
    }
}
