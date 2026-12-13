use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use chrono::{DateTime, Local};
use sysinfo::Networks;

use crate::models::{FlowTripletResult, LivePacketRow};
use crate::traffic_forensics::CAPTURE_COMMENT;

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
    if adapter_label.is_some_and(|label| label.eq_ignore_ascii_case("loopback") || label == "lo") {
        return "host 127.0.0.1 or host ::1".to_string();
    }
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

#[cfg(windows)]
fn capture_command(args: &[&str]) -> std::io::Result<Command> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let exe = std::env::current_exe()?;
    #[cfg(test)]
    let exe = exe.ancestors().skip(1)
        .map(|dir| dir.join("crypto_miner_detector.exe"))
        .find(|path| path.is_file())
        .ok_or_else(|| std::io::Error::other("Build the executable before running the live test"))?;
    let mut command = Command::new(exe);
    command.arg("--capture-helper").args(args)
        .stdin(Stdio::piped()).creation_flags(CREATE_NO_WINDOW);
    Ok(command)
}

#[cfg(not(windows))]
fn capture_command(args: &[&str]) -> std::io::Result<Command> {
    let mut command = Command::new(find_tshark());
    command.args(args).stdin(Stdio::null());
    Ok(command)
}

#[cfg(windows)]
pub(crate) fn capture_helper(args: &[String]) -> std::io::Result<()> {
    use std::io;
    use std::sync::mpsc;
    use std::time::Instant;
    use windows_sys::Win32::System::Console::{
        GenerateConsoleCtrlEvent, GetConsoleProcessList, GetConsoleWindow, SetConsoleCtrlHandler,
        CTRL_BREAK_EVENT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};

    unsafe extern "system" fn handle_break(event: u32) -> i32 {
        i32::from(event == CTRL_BREAK_EVENT)
    }

    // The helper's console isolates the stop event from the UI and the user's terminal.
    unsafe {
        let mut console_pid = 0;
        if GetConsoleProcessList(&mut console_pid, 1) != 1 || console_pid != std::process::id() {
            return Err(io::Error::other("Tiến trình bắt gói cần console riêng"));
        }
        let hwnd = GetConsoleWindow();
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_HIDE);
        }
        if SetConsoleCtrlHandler(Some(handle_break), 1) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut tshark = Command::new(find_tshark()).args(args).stdin(Stdio::null()).spawn()?;
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        let _ = sender.send(());
    });
    let mut deadline = None;
    loop {
        if let Some(status) = tshark.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!("TShark kết thúc với mã {status}")))
            };
        }
        if let Some(until) = deadline {
            if Instant::now() >= until {
                let _ = tshark.kill();
                let _ = tshark.wait();
                return Err(io::Error::other("TShark không phản hồi khi dừng bắt gói"));
            }
            thread::sleep(Duration::from_millis(50));
        } else if receiver.recv_timeout(Duration::from_millis(50)).is_ok() {
            if unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0) } == 0 {
                let error = io::Error::last_os_error();
                let _ = tshark.kill();
                let _ = tshark.wait();
                return Err(error);
            }
            deadline = Some(Instant::now() + Duration::from_secs(8));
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

    let pcap_name = pcap_path.to_string_lossy();
    let args = [
        "-l",
        "-n",
        "-P",
        "-p",
        "-f",
        &bpf,
        "-i",
        &interface,
        "-w",
        &pcap_name,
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
    ];

    let mut child = match capture_command(&args).and_then(|mut cmd| {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
    }) {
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
                let Ok(text) = line else { break };
                if stop_reader.load(Ordering::Relaxed) {
                    continue;
                }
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
        if !matches!(child.try_wait(), Ok(None)) {
            break;
        }
        thread::sleep(Duration::from_millis(120));
    }

    let forced_stop = stop.load(Ordering::Relaxed) && child.stdin.is_none();
    if forced_stop {
        let _ = child.kill();
    }
    drop(child.stdin.take());
    let status = child.wait();
    let _ = reader_handle.join();
    let stderr_text = stderr_handle.join().unwrap_or_default();

    let error_msg = match status {
        Ok(status) if status.success() || forced_stop => None,
        Ok(status) => Some(stderr_text.lines().rev().find(|line| !line.trim().is_empty())
            .map(str::to_string).unwrap_or_else(|| format!("TShark kết thúc với mã: {status}"))),
        Err(err) => Some(err.to_string()),
    };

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
        "{CAPTURE_COMMENT}{}",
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
