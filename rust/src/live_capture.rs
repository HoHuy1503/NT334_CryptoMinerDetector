use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use chrono::{DateTime, Local};
use sysinfo::Networks;

use crate::models::{FlowTripletResult, LivePacketRow};

pub fn find_dumpcap() -> PathBuf {
    let default = PathBuf::from(r"C:\Program Files\Wireshark\dumpcap.exe");
    if default.is_file() {
        return default;
    }
    PathBuf::from("dumpcap")
}

pub fn find_tshark() -> PathBuf {
    let default = PathBuf::from(r"C:\Program Files\Wireshark\tshark.exe");
    if default.is_file() {
        return default;
    }
    PathBuf::from("tshark")
}

/// Returns vector of `(display_label, capture_device_id)`.
pub fn list_interfaces() -> Vec<(String, String)> {
    let mut cmd = Command::new(find_dumpcap());
    cmd.arg("-D");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let Ok(output) = cmd.output() else {
        return Vec::new();
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut results = Vec::new();
    let mut used_labels = BTreeSet::new();

    for line in stdout.lines() {
        let Some((_, entry)) = line.split_once(". ") else {
            continue;
        };
        let (device, label_raw) = match entry.split_once(" (") {
            Some((dev, desc)) => (dev.trim(), desc.trim_end_matches(')').trim()),
            None => (entry.trim(), entry.trim()),
        };
        let base = if device.to_lowercase().ends_with("npf_loopback") {
            "Loopback".to_string()
        } else {
            label_raw.to_string()
        };
        let mut label = base.clone();
        let mut idx = 1;
        while used_labels.contains(&label) {
            idx += 1;
            label = format!("{} ({})", base, idx);
        }
        used_labels.insert(label.clone());
        results.push((label, device.to_string()));
    }
    results
}

/// Build a BPF capture filter that only captures unicast traffic of this local machine.
pub fn local_host_capture_filter(adapter_label: Option<&str>) -> String {
    let networks = Networks::new_with_refreshed_list();
    let mut ips = BTreeSet::new();

    for (if_name, data) in &networks {
        if let Some(target) = adapter_label {
            if !if_name.eq_ignore_ascii_case(target) {
                continue;
            }
        }
        for ip_net in data.ip_networks() {
            if is_usable_local_unicast(&ip_net.addr) {
                ips.insert(ip_net.addr.to_string());
            }
        }
    }

    if ips.is_empty() {
        for (_, data) in &networks {
            for ip_net in data.ip_networks() {
                if is_usable_local_unicast(&ip_net.addr) {
                    ips.insert(ip_net.addr.to_string());
                }
            }
        }
    }

    if ips.is_empty() {
        return "not broadcast and not multicast".to_string();
    }

    let clauses: Vec<String> = ips.into_iter().map(|ip| format!("host {}", ip)).collect();
    format!("({}) and not broadcast and not multicast", clauses.join(" or "))
}

fn is_usable_local_unicast(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unspecified()
                && !v6.is_unicast_link_local()
        }
    }
}

pub fn sniff_live<F, D>(
    interface: String,
    adapter_label: Option<String>,
    pcap_path: PathBuf,
    stop: Arc<AtomicBool>,
    mut on_packet: F,
    on_done: D,
) where
    F: FnMut(LivePacketRow) + Send + 'static,
    D: FnOnce(PathBuf, DateTime<Local>, Option<String>) + Send + 'static,
{
    let since = Local::now();
    if let Some(parent) = pcap_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let bpf = local_host_capture_filter(adapter_label.as_deref());

    let mut cmd = Command::new(find_tshark());
    cmd.args([
        "-l",
        "-n",
        "-P",
        "-p",
        "-f",
        &bpf,
        "-i",
        &interface,
        "-w",
        &pcap_path.to_string_lossy(),
        "-T",
        "fields",
        "-E",
        "occurrence=f",
        "-E",
        "separator=\t",
        "-e",
        "frame.number",
        "-e",
        "frame.time_relative",
        "-e",
        "ip.src",
        "-e",
        "ipv6.src",
        "-e",
        "ip.dst",
        "-e",
        "ipv6.dst",
        "-e",
        "tcp.srcport",
        "-e",
        "udp.srcport",
        "-e",
        "tcp.dstport",
        "-e",
        "udp.dstport",
        "-e",
        "_ws.col.Protocol",
        "-e",
        "frame.len",
        "-e",
        "_ws.col.Info",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            on_done(
                pcap_path,
                since,
                Some(format!("Không thể khởi chạy TShark: {}", err)),
            );
            return;
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stop_reader = Arc::clone(&stop);

    let stderr_handle = thread::spawn(move || {
        let mut err_buf = String::new();
        if let Some(mut err) = stderr {
            let _ = err.read_to_string(&mut err_buf);
        }
        err_buf
    });

    let reader_handle = thread::spawn(move || {
        if let Some(out) = stdout {
            let reader = BufReader::new(out);
            for line in reader.lines() {
                if stop_reader.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(text) = line else { break };
                let parts: Vec<&str> = text.split('\t').collect();
                let get = |idx: usize| parts.get(idx).copied().unwrap_or("");
                let no = get(0).parse::<u64>().unwrap_or(0);
                let rel_raw = get(1);
                let time_rel = rel_raw
                    .parse::<f64>()
                    .map(|v| format!("{:.4}", v))
                    .unwrap_or_else(|_| rel_raw.to_string());
                let src_ip = if !get(2).is_empty() {
                    get(2)
                } else if !get(3).is_empty() {
                    get(3)
                } else {
                    "—"
                };
                let dst_ip = if !get(4).is_empty() {
                    get(4)
                } else if !get(5).is_empty() {
                    get(5)
                } else {
                    "—"
                };
                let sport = if !get(6).is_empty() { get(6) } else { get(7) };
                let dport = if !get(8).is_empty() { get(8) } else { get(9) };
                let src = if !sport.is_empty() {
                    format!("{}:{}", src_ip, sport)
                } else {
                    src_ip.to_string()
                };
                let dst = if !dport.is_empty() {
                    format!("{}:{}", dst_ip, dport)
                } else {
                    dst_ip.to_string()
                };
                let proto = if !get(10).is_empty() { get(10) } else { "RAW" };
                let length = get(11).parse::<usize>().unwrap_or(0);
                let info = get(12).to_string();

                on_packet(LivePacketRow {
                    no,
                    time_rel,
                    src,
                    dst,
                    protocol: proto.to_string(),
                    length,
                    info,
                });
            }
        }
    });

    while !stop.load(Ordering::Relaxed) {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(120));
    }

    if stop.load(Ordering::Relaxed) {
        let _ = child.kill();
    }
    let status = child.wait();
    let _ = reader_handle.join();
    let stderr_text = stderr_handle.join().unwrap_or_default();

    let mut error_msg = None;
    if !stop.load(Ordering::Relaxed) {
        if let Ok(st) = status {
            if !st.success() {
                let detail = stderr_text.trim();
                if detail.is_empty() {
                    error_msg = Some(format!("TShark kết thúc với mã: {}", st));
                } else {
                    error_msg = Some(detail.lines().last().unwrap_or(detail).to_string());
                }
            }
        }
    }

    on_done(pcap_path, since, error_msg);
}

/// Embed J48 classification results into the PCAPNG Section Header Block comment option.
pub fn annotate_pcapng(path: &Path, rows: &[FlowTripletResult]) -> Result<(), String> {
    let mut source = File::open(path).map_err(|e| e.to_string())?;
    let mut prefix = [0u8; 12];
    source
        .read_exact(&mut prefix)
        .map_err(|_| "Tệp không đủ độ dài PCAPNG header".to_string())?;
    if &prefix[0..4] != b"\x0a\x0d\x0d\x0a" {
        return Err("Không phải định dạng PCAPNG (Section Header Block)".to_string());
    }
    let little_endian = &prefix[8..12] == b"\x4d\x3c\x2b\x1a";
    let read_u32 = |b: &[u8]| -> u32 {
        let arr: [u8; 4] = b.try_into().unwrap();
        if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };
    let write_u32 = |v: u32| -> [u8; 4] {
        if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let write_u16 = |v: u16| -> [u8; 2] {
        if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };

    let size = read_u32(&prefix[4..8]) as usize;
    if size < 28 {
        return Err("Kích thước PCAPNG section header không hợp lệ".to_string());
    }
    let mut body = Vec::with_capacity(size - 12);
    body.extend_from_slice(&prefix[8..12]);
    let mut rest_body = vec![0u8; size - 16];
    source
        .read_exact(&mut rest_body)
        .map_err(|e| e.to_string())?;
    body.extend_from_slice(&rest_body);

    let mut trailing_len = [0u8; 4];
    source
        .read_exact(&mut trailing_len)
        .map_err(|e| e.to_string())?;
    if trailing_len != prefix[4..8] {
        return Err("PCAPNG section header thiếu độ dài kết thúc".to_string());
    }
    if body.len() > 16 && body.ends_with(&[0, 0, 0, 0]) {
        body.truncate(body.len() - 4);
    }

    let mut csv_buf = Vec::new();
    {
        let mut wtr = csv::WriterBuilder::new()
            .terminator(csv::Terminator::Any(b'\n'))
            .from_writer(&mut csv_buf);
        for row in rows {
            wtr.serialize(row).map_err(|e| e.to_string())?;
        }
        wtr.flush().map_err(|e| e.to_string())?;
    }
    let text = format!(
        "CryptoMinerDetector J48\n{}",
        String::from_utf8_lossy(&csv_buf)
    );

    let mut comments = Vec::new();
    let mut chunk = Vec::new();
    for line in text.split_inclusive('\n') {
        let data = line.as_bytes();
        if chunk.len() + data.len() > 60000 {
            comments.extend_from_slice(&write_u16(1));
            comments.extend_from_slice(&write_u16(chunk.len() as u16));
            comments.extend_from_slice(&chunk);
            let pad = (4 - (chunk.len() % 4)) % 4;
            comments.extend(std::iter::repeat(0u8).take(pad));
            chunk.clear();
        }
        chunk.extend_from_slice(data);
    }
    if !chunk.is_empty() {
        comments.extend_from_slice(&write_u16(1));
        comments.extend_from_slice(&write_u16(chunk.len() as u16));
        comments.extend_from_slice(&chunk);
        let pad = (4 - (chunk.len() % 4)) % 4;
        comments.extend(std::iter::repeat(0u8).take(pad));
    }

    let new_len = (body.len() + comments.len() + 16) as u32;
    let len_bytes = write_u32(new_len);

    let temp_path = path.with_extension("annotated.tmp");
    {
        let mut out = File::create(&temp_path).map_err(|e| e.to_string())?;
        out.write_all(&prefix[0..4]).map_err(|e| e.to_string())?;
        out.write_all(&len_bytes).map_err(|e| e.to_string())?;
        out.write_all(&body).map_err(|e| e.to_string())?;
        out.write_all(&comments).map_err(|e| e.to_string())?;
        out.write_all(&[0, 0, 0, 0]).map_err(|e| e.to_string())?;
        out.write_all(&len_bytes).map_err(|e| e.to_string())?;
        std::io::copy(&mut source, &mut out).map_err(|e| e.to_string())?;
    }
    fs::rename(&temp_path, path).map_err(|e| e.to_string())?;
    Ok(())
}
