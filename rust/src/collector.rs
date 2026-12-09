use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;

use chrono::Local;
use serde_json::Value;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::models::{ConnectionRecord, ProcessRecord, SystemSnapshot};
use crate::rule_engine::extract_command_line_indicators;

pub fn get_timestamp() -> String {
    Local::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, false)
}

#[derive(Debug, Clone)]
pub struct GpuUsage {
    pub percent: f32,
    pub engine_type: String,
}

/// Collect Windows GPU engine utilization grouped by PID.
pub fn collect_gpu_usage_by_pid() -> HashMap<u32, GpuUsage> {
    if !cfg!(windows) {
        return HashMap::new();
    }

    let script = "$ErrorActionPreference='Stop'; (Get-Counter '\\GPU Engine(*)\\Utilization Percentage').CounterSamples | Select-Object InstanceName,CookedValue | ConvertTo-Json -Compress";
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let Ok(output) = cmd.output() else {
        return HashMap::new();
    };
    if !output.status.success() || output.stdout.is_empty() {
        return HashMap::new();
    }

    let Ok(parsed) = serde_json::from_slice::<Value>(&output.stdout) else {
        return HashMap::new();
    };

    let samples: Vec<Value> = match parsed {
        Value::Array(arr) => arr,
         obj @ Value::Object(_) => vec![obj],
        _ => return HashMap::new(),
    };

    let mut by_pid_and_engine: HashMap<(u32, String), f32> = HashMap::new();
    for sample in samples {
        let Some(instance) = sample.get("InstanceName").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some((pid, engine_type)) = parse_gpu_instance_name(instance) else {
            continue;
        };
        let cooked = sample
            .get("CookedValue")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
            .max(0.0) as f32;
        *by_pid_and_engine.entry((pid, engine_type)).or_insert(0.0) += cooked;
    }

    let mut best_by_pid: HashMap<u32, GpuUsage> = HashMap::new();
    for ((pid, engine_type), total) in by_pid_and_engine {
        let capped = ((total.min(100.0) * 10.0).round()) / 10.0;
        let replace = match best_by_pid.get(&pid) {
            None => true,
            Some(existing) => capped > existing.percent,
        };
        if replace {
            best_by_pid.insert(
                pid,
                GpuUsage {
                    percent: capped,
                    engine_type,
                },
            );
        }
    }
    best_by_pid
}

pub fn parse_gpu_instance_name(instance: &str) -> Option<(u32, String)> {
    let lower = instance.to_lowercase();
    let after_pid = lower.strip_prefix("pid_")?;
    let (pid_str, rest) = after_pid.split_once('_')?;
    let pid = pid_str.parse::<u32>().ok()?;
    let (_, eng_str) = rest.rsplit_once("_engtype_")?;
    let engine_type = eng_str.trim();
    let engine = if engine_type.is_empty() {
        "unknown".to_string()
    } else {
        engine_type.to_string()
    };
    Some((pid, engine))
}

#[cfg(windows)]
pub fn collect_connections() -> Vec<ConnectionRecord> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let now = get_timestamp();
    let mut records = Vec::new();

    // IPv4 TCP Table
    unsafe {
        let mut size: u32 = 0;
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size > 0 {
            let mut buffer = vec![0u8; size as usize];
            let ret = GetExtendedTcpTable(
                buffer.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret == NO_ERROR {
                let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let rows_ptr = table.table.as_ptr();
                let rows = std::slice::from_raw_parts(rows_ptr, count);
                for row in rows {
                    let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
                    let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
                    let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                    let status = tcp_state_to_str(row.dwState).to_string();
                    let remote_address = if remote_ip.is_unspecified() && remote_port == 0 {
                        None
                    } else {
                        Some(format!("{}:{}", remote_ip, remote_port))
                    };
                    records.push(ConnectionRecord {
                        timestamp: now.clone(),
                        pid: Some(row.dwOwningPid),
                        family: "AF_INET".to_string(),
                        conn_type: "SOCK_STREAM".to_string(),
                        local_address: Some(format!("{}:{}", local_ip, local_port)),
                        remote_address,
                        status,
                    });
                }
            }
        }

        // IPv6 TCP Table
        let mut size6: u32 = 0;
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size6,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size6 > 0 {
            let mut buffer6 = vec![0u8; size6 as usize];
            let ret6 = GetExtendedTcpTable(
                buffer6.as_mut_ptr() as *mut _,
                &mut size6,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret6 == NO_ERROR {
                let table6 = &*(buffer6.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let count6 = table6.dwNumEntries as usize;
                let rows_ptr6 = table6.table.as_ptr();
                let rows6: &[MIB_TCP6ROW_OWNER_PID] =
                    std::slice::from_raw_parts(rows_ptr6, count6);
                for row in rows6 {
                    let local_ip = Ipv6Addr::from(row.ucLocalAddr);
                    let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let remote_ip = Ipv6Addr::from(row.ucRemoteAddr);
                    let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                    let status = tcp_state_to_str(row.dwState).to_string();
                    let remote_address = if remote_ip.is_unspecified() && remote_port == 0 {
                        None
                    } else {
                        Some(format!("[{}]:{}", remote_ip, remote_port))
                    };
                    records.push(ConnectionRecord {
                        timestamp: now.clone(),
                        pid: Some(row.dwOwningPid),
                        family: "AF_INET6".to_string(),
                        conn_type: "SOCK_STREAM".to_string(),
                        local_address: Some(format!("[{}]:{}", local_ip, local_port)),
                        remote_address,
                        status,
                    });
                }
            }
        }
    }

    records
}

#[cfg(not(windows))]
pub fn collect_connections() -> Vec<ConnectionRecord> {
    Vec::new()
}

fn tcp_state_to_str(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

pub struct SystemCollector {
    sys: System,
    hostname: String,
}

impl SystemCollector {
    pub fn new() -> Self {
        let mut sys = System::new_all();
        sys.refresh_cpu_all();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            Self::process_refresh_kind(),
        );
        let hostname = System::host_name()
            .or_else(|| std::env::var("COMPUTERNAME").ok())
            .unwrap_or_else(|| "unknown".to_string());
        Self { sys, hostname }
    }

    fn process_refresh_kind() -> ProcessRefreshKind {
        ProcessRefreshKind::everything()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always)
            .with_user(UpdateKind::Always)
    }

    pub fn collect_snapshot(&mut self) -> SystemSnapshot {
        self.sys.refresh_cpu_all();
        self.sys.refresh_memory();
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            Self::process_refresh_kind(),
        );

        let timestamp = get_timestamp();
        let total_mem = self.sys.total_memory().max(1) as f32;
        let system_cpu_percent = self.sys.global_cpu_usage();
        let gpu_by_pid = collect_gpu_usage_by_pid();
        let connections = collect_connections();

        let mut processes = Vec::with_capacity(self.sys.processes().len());
        for (pid, proc) in self.sys.processes() {
            let pid_u32 = pid.as_u32();
            let cmd_parts: Vec<String> = proc
                .cmd()
                .iter()
                .map(|os| os.to_string_lossy().into_owned())
                .collect();
            let indicators = extract_command_line_indicators(&cmd_parts);
            let exe = proc
                .exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let gpu = gpu_by_pid.get(&pid_u32);

            processes.push(ProcessRecord {
                timestamp: timestamp.clone(),
                pid: pid_u32,
                ppid: proc.parent().map(|p| p.as_u32()),
                name: proc.name().to_string_lossy().into_owned(),
                command_line_indicators: indicators,
                exe,
                username: proc.user_id().map(|u| u.to_string()),
                cpu_percent: proc.cpu_usage(),
                memory_percent: (proc.memory() as f32 / total_mem) * 100.0,
                status: format!("{:?}", proc.status()),
                create_time: proc.start_time(),
                gpu_engine_percent: gpu.map(|g| g.percent),
                gpu_engine_type: gpu.map(|g| g.engine_type.clone()),
            });
        }

        SystemSnapshot {
            timestamp,
            hostname: self.hostname.clone(),
            os: if cfg!(windows) {
                "nt".to_string()
            } else {
                std::env::consts::OS.to_string()
            },
            event_type: "system_snapshot".to_string(),
            system_cpu_percent,
            process_count: processes.len(),
            processes,
            connections,
        }
    }
}
