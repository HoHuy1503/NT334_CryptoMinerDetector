use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

use chrono::{DateTime, Local, TimeZone};

use crate::models::{AlertTrace, ConnectionRecord, DetectionAlert, ProcessRecord};

pub fn format_epoch_local(epoch_secs: u64) -> Option<String> {
    if epoch_secs == 0 {
        return None;
    }
    Local
        .timestamp_opt(epoch_secs as i64, 0)
        .single()
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, false))
}

fn is_local_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn extract_host_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let after_scheme = trimmed.split_once("://").map(|(_, rest)| rest).unwrap_or(trimmed);
    let authority = after_scheme.split('/').next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if host_port.starts_with('[') {
        host_port.split(']').next().map(|h| h.trim_start_matches('['))
    } else {
        host_port.split(':').next()
    }?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

pub fn trace_alert(
    alert: &DetectionAlert,
    processes: &HashMap<u32, &ProcessRecord>,
    connections: &[ConnectionRecord],
) -> AlertTrace {
    let pid = alert.pid;
    let proc = processes.get(&pid).copied();
    let ppid = proc.and_then(|p| p.ppid);
    let parent = ppid.and_then(|id| processes.get(&id).copied()).filter(|parent_proc| {
        let p_time = proc.map(|p| p.create_time).unwrap_or(0);
        parent_proc.create_time <= p_time || p_time == 0
    });

    let active_conns: BTreeSet<String> = connections
        .iter()
        .filter(|c| c.pid == Some(pid) && c.status.eq_ignore_ascii_case("ESTABLISHED"))
        .filter_map(|c| c.remote_address.clone())
        .collect();

    let mut trace = AlertTrace {
        parent_pid: ppid,
        parent_name: parent.map(|p| p.name.clone()),
        parent_path: parent.map(|p| p.exe.clone()).filter(|s| !s.is_empty()),
        file_created: None,
        download_host: None,
        connections: active_conns.into_iter().collect(),
    };

    let path = alert.executable_path.as_str();
    if !cfg!(windows) || !is_local_drive_path(path) {
        return trace;
    }

    if let Ok(meta) = fs::metadata(path) {
        if let Ok(created) = meta.created() {
            if let Ok(dur) = created.duration_since(UNIX_EPOCH) {
                trace.file_created = format_epoch_local(dur.as_secs());
            }
        }
    }

    // Read NTFS Alternate Data Stream <path>:Zone.Identifier
    let ads_path = format!("{}:Zone.Identifier", path);
    if let Ok(mut file) = fs::File::open(Path::new(&ads_path)) {
        let mut buf = vec![0u8; 8192];
        if let Ok(n) = file.read(&mut buf) {
            let content = String::from_utf8_lossy(&buf[..n]);
            for line in content.lines() {
                if let Some((key, value)) = line.split_once('=') {
                    if key.trim().trim_start_matches('\u{feff}').eq_ignore_ascii_case("hosturl") {
                        trace.download_host = extract_host_from_url(value);
                        break;
                    }
                }
            }
        }
    }

    trace
}

pub fn trace_text(alert: &DetectionAlert) -> String {
    let missing = "Chưa có dữ liệu";
    let trace = alert.trace.clone().unwrap_or_default();
    let exe = if alert.executable_path.is_empty() {
        missing
    } else {
        alert.executable_path.as_str()
    };
    let file_created = trace.file_created.as_deref().unwrap_or(missing);
    let proc_started = format_epoch_local(alert.process_created_at).unwrap_or_else(|| missing.to_string());
    let download_host = trace.download_host.as_deref().unwrap_or(missing);
    let parent_info = trace
        .parent_path
        .as_deref()
        .or(trace.parent_name.as_deref())
        .unwrap_or(missing);
    let parent_pid_str = trace
        .parent_pid
        .map(|p| p.to_string())
        .unwrap_or_else(|| "None".to_string());
    let conns_str = if trace.connections.is_empty() {
        missing.to_string()
    } else {
        trace.connections.join(", ")
    };

    [
        format!("Tiến trình: {} (PID {})", alert.process_name, alert.pid),
        format!("Ghi nhận: {}", alert.timestamp),
        format!("Tệp thực thi: {}", exe),
        format!("Thời điểm tạo tệp trên ổ hiện tại: {}", file_created),
        format!("Tiến trình bắt đầu: {}", proc_started),
        format!("Nguồn tải do Windows lưu: {}", download_host),
        format!("PID cha: {} | {}", parent_pid_str, parent_info),
        format!("Đầu mạng kết nối tại lúc cảnh báo: {}", conns_str),
        String::new(),
        "Thời điểm tạo tệp có thể thay đổi khi sao chép. Đầu mạng đang kết nối chưa xác định ai khởi chạy tiến trình.".to_string(),
        "Để điều tra chạy từ xa, đối chiếu giờ khởi chạy với nhật ký Security 4688 và phiên đăng nhập 4624 qua Logon ID khi có dữ liệu kiểm toán.".to_string(),
        "Nếu nghi máy đang bị điều khiển, hãy ngắt mạng để cô lập. Nếu đã xác minh tệp, mở Windows Defender Firewall with Advanced Security (wf.msc), tạo Outbound Rule kiểu Program, chọn đúng đường dẫn rồi chọn Block the connection. Quy tắc chặn kết nối đi, tiến trình vẫn có thể chạy.".to_string(),
    ]
    .join("\n")
}

pub fn display_time(iso_str: &str) -> String {
    DateTime::parse_from_rfc3339(iso_str)
        .map(|dt| dt.with_timezone(&Local).format("%d/%m/%Y %H:%M:%S").to_string())
        .unwrap_or_else(|_| iso_str.to_string())
}
