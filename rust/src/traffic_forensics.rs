use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Local};
use etherparse::{LaxPacketHeaders, NetHeaders, TransportHeader};
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::PcapNgReader;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;
use pcap_file::pcapng::blocks::section_header::SectionHeaderOption;
use pcap_file::pcapng::Block;
use pcap_file::DataLink;
use serde::Deserialize;
use serde_json::Value;

use crate::models::FlowTripletResult;

pub const CAPTURE_COMMENT: &str = "CryptoMinerDetector J48\n";
const MICROS_PER_SECOND: i64 = 1_000_000;
type Triplet = (Ipv4Addr, Ipv4Addr, u16);
type RecordedProcesses = HashMap<Triplet, String>;
type SocketPair = (String, String);

#[derive(Deserialize)]
struct RecordedProcessRow {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    dport: u16,
    processes: String,
}

fn saved_processes(options: &[SectionHeaderOption<'_>]) -> RecordedProcesses {
    let mut csv = None;
    for option in options {
        if let SectionHeaderOption::Comment(text) = option {
            if let Some(header) = text.strip_prefix(CAPTURE_COMMENT) {
                csv = Some(header.to_string());
            } else if let Some(content) = &mut csv {
                content.push_str(text);
            }
        }
    }
    let Some(csv) = csv else { return HashMap::new() };
    csv::Reader::from_reader(csv.as_bytes())
        .deserialize::<RecordedProcessRow>()
        .filter_map(Result::ok)
        .filter(|row| !row.processes.is_empty())
        .map(|row| ((row.src, row.dst, row.dport), row.processes))
        .collect()
}

#[derive(Debug, Default, Clone)]
struct DirectionalFlow {
    packets: usize,
    octets: usize,
    flags: u8,
    first_sec: Option<i64>,
    last_sec: Option<i64>,
}

impl DirectionalFlow {
    fn update(&mut self, ts: i64, ip_len: usize, tcp_flags: u8) {
        self.packets += 1;
        self.octets += ip_len;
        self.flags |= tcp_flags;
        self.first_sec = Some(self.first_sec.map_or(ts, |f| f.min(ts)));
        self.last_sec = Some(self.last_sec.map_or(ts, |l| l.max(ts)));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CanonicalEndpointPair {
    a: (Ipv4Addr, u16),
    b: (Ipv4Addr, u16),
}

impl CanonicalEndpointPair {
    fn new(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16) -> Self {
        let ep1 = (src, sport);
        let ep2 = (dst, dport);
        if ep1 <= ep2 {
            Self { a: ep1, b: ep2 }
        } else {
            Self { a: ep2, b: ep1 }
        }
    }
}

#[derive(Debug, Default)]
struct StreamEvidence {
    initiator: Option<String>,
    hosts: BTreeSet<String>,
    notify_senders: BTreeSet<String>,
    submit_senders: BTreeSet<String>,
    endpoints: Option<SocketPair>,
    window: Option<(i64, i64)>,
}

struct TcpStream {
    id: usize,
    opener: Option<(Ipv4Addr, u16, u32)>,
    reset: bool,
}

fn packet_headers(link: DataLink, data: &[u8]) -> Option<LaxPacketHeaders<'_>> {
    match link {
        DataLink::ETHERNET => LaxPacketHeaders::from_ethernet(data).ok(),
        DataLink::RAW | DataLink::IPV4 => LaxPacketHeaders::from_ip(data).ok(),
        DataLink::NULL | DataLink::LOOP if data.starts_with(&[2, 0, 0, 0])
            || data.starts_with(&[0, 0, 0, 2]) => LaxPacketHeaders::from_ip(&data[4..]).ok(),
        DataLink::LINUX_SLL if data.get(14..16) == Some(&[8, 0]) =>
            LaxPacketHeaders::from_ip(&data[16..]).ok(),
        DataLink::LINUX_SLL2 if data.len() >= 20 && data.starts_with(&[8, 0]) =>
            LaxPacketHeaders::from_ip(&data[20..]).ok(),
        _ => None,
    }
}

fn scan_capture(
    path: &Path,
    mut handle: impl FnMut(i64, DataLink, usize, &[u8]),
) -> Result<RecordedProcesses, String> {
    let mut file = BufReader::new(File::open(path).map_err(|e| format!("Không mở được PCAP: {e}"))?);
    let mut magic = [0; 4];
    file.read_exact(&mut magic).map_err(|e| format!("PCAP thiếu tiêu đề: {e}"))?;
    file.rewind().map_err(|e| e.to_string())?;
    if magic == *b"\x0a\x0d\x0d\x0a" {
        let mut reader = PcapNgReader::new(file).map_err(|e| format!("Lỗi đọc PCAPNG: {e}"))?;
        let recorded = saved_processes(&reader.section().options);
        let mut interfaces = Vec::new();
        while let Some(block) = reader.next_block() {
            match block.map_err(|e| format!("Lỗi đọc khối PCAPNG: {e}"))? {
                Block::SectionHeader(_) => interfaces.clear(),
                Block::InterfaceDescription(interface) => {
                    let mut resolution = 6;
                    let mut offset = 0;
                    for option in interface.options {
                        match option {
                            InterfaceDescriptionOption::IfTsResol(value) => resolution = value,
                            InterfaceDescriptionOption::IfTsOffset(value) => offset = value as i64,
                            _ => {}
                        }
                    }
                    let ticks_per_second = if resolution & 0x80 == 0 {
                        10_u128.checked_pow(resolution.into()).unwrap_or(u128::MAX)
                    } else {
                        1_u128 << (resolution & 0x7f)
                    };
                    interfaces.push((interface.linktype, ticks_per_second, offset));
                }
                Block::EnhancedPacket(packet) => {
                    let &(link, ticks_per_second, offset) = interfaces
                        .get(packet.interface_id as usize)
                        .ok_or_else(|| format!("PCAPNG thiếu card mạng {}", packet.interface_id))?;
                    // pcap-file 2.0 stores the raw tick counter in Duration as nanoseconds.
                    let micros = packet.timestamp.as_nanos() * MICROS_PER_SECOND as u128 / ticks_per_second;
                    let timestamp = i64::try_from(micros as i128 + i128::from(offset) * i128::from(MICROS_PER_SECOND))
                        .map_err(|_| "Thời gian PCAPNG ngoài phạm vi hỗ trợ".to_string())?;
                    handle(timestamp, link, packet.original_len as usize, &packet.data);
                }
                _ => {}
            }
        }
        Ok(recorded)
    } else {
        let mut reader = PcapReader::new(file).map_err(|e| format!("Lỗi đọc PCAP: {e}"))?;
        let link = reader.header().datalink;
        while let Some(packet) = reader.next_packet() {
            let packet = packet.map_err(|e| format!("Lỗi đọc gói PCAP: {e}"))?;
            handle(packet.timestamp.as_micros() as i64, link, packet.orig_len as usize, &packet.data);
        }
        Ok(HashMap::new())
    }
}

/// Pure Rust offline & live PCAP/PCAPNG feature extractor, DPI Stratum detector, and J48 classifier.
pub fn analyze_capture(
    capture_path: &Path,
    snapshots_path: Option<&Path>,
    since: Option<DateTime<Local>>,
) -> Result<Vec<FlowTripletResult>, String> {
    let mut next_stream_id: usize = 0;
    let mut stream_map: HashMap<CanonicalEndpointPair, TcpStream> = HashMap::new();
    let mut stream_evidence: HashMap<usize, StreamEvidence> = HashMap::new();
    let mut directional_flows: BTreeMap<(usize, Ipv4Addr, u16, Ipv4Addr, u16), DirectionalFlow> =
        BTreeMap::new();
    let mut triplet_streams: BTreeMap<(Ipv4Addr, Ipv4Addr, u16), BTreeSet<usize>> = BTreeMap::new();

    let local_capture_dir = Path::new("data").join("pcaps");
    let local_snapshot = capture_path
        .file_stem().and_then(|name| name.to_str())
        .filter(|name| name.starts_with("session_") || name.starts_with("traffic_"))
        .and_then(|_| capture_path.canonicalize().ok())
        .zip(local_capture_dir.canonicalize().ok())
        .filter(|(capture, directory)| capture.parent() == Some(directory.as_path()))
        .map(|_| PathBuf::from("data").join("system_events.jsonl"));
    let snapshots_path = snapshots_path.or(local_snapshot.as_deref());
    let recorded = scan_capture(capture_path, |timestamp, link, original_len, raw| {
        let Some(headers) = packet_headers(link, raw) else { return };
        let Some(NetHeaders::Ipv4(ipv4, _)) = headers.net else { return };
        let Some(TransportHeader::Tcp(tcp)) = headers.transport else { return };
        let src = Ipv4Addr::from(ipv4.source);
        let dst = Ipv4Addr::from(ipv4.destination);
        let sport = tcp.source_port;
        let dport = tcp.destination_port;
        let payload = headers.payload.slice();
        let ip_len = if ipv4.total_len == 0 {
            // Windows TCP segmentation offload can leave Total Length unset.
            ipv4.header_len() + tcp.header_len() + payload.len()
                + original_len.saturating_sub(raw.len())
        } else {
            ipv4.total_len as usize
        };

        let mut flags: u8 = 0;
        if tcp.fin {
            flags |= 0x01;
        }
        if tcp.syn {
            flags |= 0x02;
        }
        if tcp.rst {
            flags |= 0x04;
        }
        if tcp.psh {
            flags |= 0x08;
        }
        if tcp.ack {
            flags |= 0x10;
        }
        if tcp.urg {
            flags |= 0x20;
        }
        if tcp.ece {
            flags |= 0x40;
        }
        if tcp.cwr {
            flags |= 0x80;
        }

        let pair = CanonicalEndpointPair::new(src, sport, dst, dport);
        let opener = (tcp.syn && !tcp.ack).then_some((src, sport, tcp.sequence_number));
        let mut new_stream = || {
            let id = next_stream_id;
            next_stream_id += 1;
            TcpStream { id, opener, reset: false }
        };
        let stream = stream_map.entry(pair).or_insert_with(&mut new_stream);
        if opener.is_some() && (stream.reset || stream.opener != opener) {
            *stream = new_stream();
        }
        stream.reset |= tcp.rst;
        let stream_id = stream.id;

        directional_flows
            .entry((stream_id, src, sport, dst, dport))
            .or_default()
            .update(timestamp.div_euclid(MICROS_PER_SECOND), ip_len, flags);

        triplet_streams
            .entry((src, dst, dport))
            .or_default()
            .insert(stream_id);

        let ev = stream_evidence.entry(stream_id).or_default();
        if ev.endpoints.is_none() {
            ev.endpoints = Some(sorted_pair(&format!("{src}:{sport}"), &format!("{dst}:{dport}")));
        }
        if snapshots_path.is_some() {
            let (first, last) = ev.window.unwrap_or((timestamp, timestamp));
            ev.window = Some((first.min(timestamp), last.max(timestamp)));
        }
        if tcp.syn && !tcp.ack && ev.initiator.is_none() {
            ev.initiator = Some(format!("{}:{}", src, sport));
        }

        if !payload.is_empty() && payload.len() <= 131_072 {
            if let Some(sni) = extract_tls_sni(payload) {
                ev.hosts.insert(sni);
            } else if let Some(host) = extract_http_host(payload) {
                ev.hosts.insert(host);
            }
            inspect_stratum_payload(payload, &format!("{}:{}", src, sport), ev);
        }
    })?;

    let windows = stream_evidence.values().filter_map(|ev| ev.window);
    let first = since.map(|time| time.timestamp_micros()).or_else(|| windows.clone().map(|w| w.0).min());
    let last = if since.is_some() { i64::MAX } else { windows.map(|w| w.1).max().unwrap_or(0) };
    let pairs = stream_evidence.values().filter_map(|ev| ev.endpoints.as_ref()).collect();
    let owners = load_socket_owners(snapshots_path, first, last, &pairs);

    // Group directional flows by (src, dst, dport) just like extract_features.py
    let mut grouped: BTreeMap<(Ipv4Addr, Ipv4Addr, u16), Vec<(u16, DirectionalFlow)>> =
        BTreeMap::new();
    for ((_, src, sport, dst, dport), flow) in directional_flows {
        grouped
            .entry((src, dst, dport))
            .or_default()
            .push((sport, flow));
    }

    let mut results = Vec::with_capacity(grouped.len());
    for ((src, dst, dport), entries) in grouped {
        let n = entries.len();
        if n == 0 {
            continue;
        }
        let packets: usize = entries.iter().map(|(_, f)| f.packets).sum();
        if packets == 0 {
            continue;
        }
        let size: usize = entries.iter().map(|(_, f)| f.octets).sum();
        let min_first = entries.iter().filter_map(|(_, f)| f.first_sec).min().unwrap_or(0);
        let max_last = entries.iter().filter_map(|(_, f)| f.last_sec).max().unwrap_or(0);
        let seconds = max_last.saturating_sub(min_first);

        let ackpush_count = entries
            .iter()
            .filter(|(_, f)| f.flags == 16 || f.flags == 24)
            .count();
        let ackpush_ratio = (100 * ackpush_count / n) as i64;
        let bpp = (size / packets) as i64;
        let ppf = (packets / n) as i64;
        let ppm = if seconds < 5 {
            -1
        } else {
            ((packets as i64) * 60) / seconds
        };
        let req_count = entries.iter().filter(|(sport, _)| *sport > dport).count();
        let request_ratio = (100 * req_count / n) as i64;
        let syn_ratio = (100 * entries.iter().filter(|(_, f)| (f.flags & 2) != 0).count() / n) as i64;
        let rst_ratio = (100 * entries.iter().filter(|(_, f)| (f.flags & 4) != 0).count() / n) as i64;
        let fin_ratio = (100 * entries.iter().filter(|(_, f)| (f.flags & 1) != 0).count() / n) as i64;

        let streams_set = triplet_streams
            .get(&(src, dst, dport))
            .cloned()
            .unwrap_or_default();

        let mut domains = BTreeSet::new();
        let mut initiators = BTreeSet::new();
        let mut processes = BTreeSet::new();
        let recorded_processes = recorded.get(&(src, dst, dport));
        let mut stratum_streams = Vec::new();
        let mut stream_ids_str = Vec::new();

        for sid in &streams_set {
            stream_ids_str.push(sid.to_string());
            if let Some(ev) = stream_evidence.get(sid) {
                for h in &ev.hosts {
                    domains.insert(h.clone());
                }
                if let Some(ref init) = ev.initiator {
                    initiators.insert(init.clone());
                }
                let has_bidirectional_stratum = ev
                    .notify_senders
                    .iter()
                    .any(|a| ev.submit_senders.iter().any(|b| a != b));
                if has_bidirectional_stratum {
                    stratum_streams.push(sid.to_string());
                }
                if recorded_processes.is_none() {
                    if let Some((pair, window)) = ev.endpoints.as_ref().zip(ev.window) {
                        let (first, last) = since.map_or(window, |start| (start.timestamp_micros(), i64::MAX));
                        if let Some(candidates) = owners.get(pair) {
                            for candidate in candidates {
                                if candidate.first <= last && candidate.last >= first {
                                    processes.insert(candidate.name.as_str());
                                }
                            }
                        }
                    }
                }
            }
        }

        let prediction = crate::traffic_model::predict([
            ackpush_ratio as f64, bpp as f64, ppf as f64, ppm as f64,
            request_ratio as f64, syn_ratio as f64, rst_ratio as f64, fin_ratio as f64,
        ]);

        results.push(FlowTripletResult {
            src: src.to_string(),
            dst: dst.to_string(),
            dport,
            flows: n,
            packets,
            ip_bytes: size,
            ackpush_ratio,
            bpp,
            ppf,
            ppm,
            request_ratio,
            syn_ratio,
            rst_ratio,
            fin_ratio,
            prediction: prediction.to_string(),
            domains: domains.into_iter().collect::<Vec<_>>().join(", "),
            streams: stream_ids_str.join(", "),
            initiators: initiators.into_iter().collect::<Vec<_>>().join(", "),
            processes: recorded_processes.cloned()
                .unwrap_or_else(|| processes.into_iter().collect::<Vec<_>>().join(", ")),
            stratum_streams: stratum_streams.join(", "),
        });
    }

    results.sort_by_key(|r| r.prediction != "miner");
    Ok(results)
}

fn inspect_stratum_payload(payload: &[u8], sender: &str, ev: &mut StreamEvidence) {
    for line in payload.split(|&b| b == b'\n') {
        let trimmed = line
            .iter()
            .copied()
            .skip_while(|b| b.is_ascii_whitespace())
            .collect::<Vec<u8>>();
        if !trimmed.starts_with(b"{") {
            continue;
        }
        let Ok(val) = serde_json::from_slice::<Value>(&trimmed) else {
            continue;
        };
        let Some(method) = val.get("method").and_then(|m| m.as_str()) else {
            continue;
        };
        match method {
            "mining.notify" => {
                ev.notify_senders.insert(sender.to_string());
            }
            "mining.submit" => {
                ev.submit_senders.insert(sender.to_string());
            }
            _ => {}
        }
    }
}

fn extract_http_host(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    let first_line = text.lines().next()?;
    if !(first_line.starts_with("GET ")
        || first_line.starts_with("POST ")
        || first_line.starts_with("CONNECT ")
        || first_line.starts_with("HEAD "))
    {
        return None;
    }
    for line in text.lines().skip(1).take(20) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host = v.trim();
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

/// Pure Rust TLS ClientHello SNI parser (no external tshark needed).
fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    // TLS record header: ContentType(0x16 = Handshake), Version(2), Length(2)
    if payload.len() < 43 || payload[0] != 0x16 {
        return None;
    }
    // Handshake Type 0x01 = ClientHello
    if payload[5] != 0x01 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32; // Skip Handshake header(4) + ClientVersion(2) + Random(32)
    if pos >= payload.len() {
        return None;
    }
    let session_id_len = payload[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if pos + 1 > payload.len() {
        return None;
    }
    let comp_methods_len = payload[pos] as usize;
    pos += 1 + comp_methods_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let extensions_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let end = (pos + extensions_len).min(payload.len());

    while pos + 4 <= end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > end {
            break;
        }
        // Extension type 0x0000 is server_name (SNI)
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
            let mut sni_pos = pos + 2;
            let sni_end = (sni_pos + list_len).min(pos + ext_len);
            while sni_pos + 3 <= sni_end {
                let name_type = payload[sni_pos];
                let name_len =
                    u16::from_be_bytes([payload[sni_pos + 1], payload[sni_pos + 2]]) as usize;
                sni_pos += 3;
                if sni_pos + name_len > sni_end {
                    break;
                }
                if name_type == 0 {
                    if let Ok(host) = std::str::from_utf8(&payload[sni_pos..sni_pos + name_len]) {
                        if !host.is_empty() {
                            return Some(host.to_string());
                        }
                    }
                }
                sni_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

fn sorted_pair(a: &str, b: &str) -> SocketPair {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

// Python and Rust serialize different process details. Only read the shared fields.
#[derive(Deserialize)]
struct SocketSnapshot {
    timestamp: String,
    #[serde(default)]
    processes: Vec<SocketProcess>,
    #[serde(default)]
    connections: Vec<SocketSample>,
}

#[derive(Deserialize)]
struct SocketProcess {
    pid: u32,
    name: Option<String>,
}

#[derive(Deserialize)]
struct SocketSample {
    pid: Option<u32>,
    local_address: Option<String>,
    remote_address: Option<String>,
    timestamp: Option<String>,
    #[serde(alias = "type")]
    conn_type: Option<Value>,
}

struct SocketOwner {
    first: i64,
    last: i64,
    name: String,
}

fn load_socket_owners(
    snapshots_path: Option<&Path>,
    first: Option<i64>,
    last: i64,
    pairs: &HashSet<&SocketPair>,
) -> HashMap<SocketPair, Vec<SocketOwner>> {
    let mut owners: HashMap<SocketPair, Vec<SocketOwner>> = HashMap::new();
    let (Some(path), Some(first)) = (snapshots_path, first) else {
        return owners;
    };
    let Ok(file) = File::open(path) else {
        return owners;
    };
    let reader = BufReader::new(file);
    for line in reader.lines() {
        let Ok(text) = line else { continue };
        let Ok(snap) = serde_json::from_str::<SocketSnapshot>(text.trim_start_matches('\u{feff}')) else {
            continue;
        };
        let names: HashMap<_, _> = snap
            .processes
            .iter()
            .filter_map(|p| p.name.as_deref().map(|name| (p.pid, name)))
            .collect();
        for conn in &snap.connections {
            let (Some(pid), Some(local), Some(remote)) = (
                conn.pid, conn.local_address.as_deref(), conn.remote_address.as_deref(),
            ) else { continue };
            if conn.conn_type.as_ref().is_some_and(|kind| {
                kind.as_i64() != Some(1) && !matches!(kind.as_str(), Some("1" | "SOCK_STREAM"))
            }) {
                continue;
            }
            let key = sorted_pair(local, remote);
            if !pairs.contains(&key) {
                continue;
            }
            let timestamp = conn.timestamp.as_deref().unwrap_or(&snap.timestamp);
            let Ok(observed) = DateTime::parse_from_rfc3339(timestamp) else { continue };
            let observed_first = observed.timestamp_micros();
            // Older Rust snapshots recorded socket times only to the nearest whole second.
            let observed_last = if timestamp.contains('.') {
                observed_first
            } else {
                observed_first.saturating_add(MICROS_PER_SECOND - 1)
            };
            if observed_first > last || observed_last < first {
                continue;
            }
            let proc_name = names.get(&pid).copied().unwrap_or("?");
            owners
                .entry(key)
                .or_default()
                .push(SocketOwner {
                    first: observed_first,
                    last: observed_last,
                    name: format!("{pid} ({proc_name})"),
                });
        }
    }
    owners
}
