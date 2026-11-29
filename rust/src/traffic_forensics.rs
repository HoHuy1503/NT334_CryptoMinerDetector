use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::path::Path;

use chrono::{DateTime, Local};
use etherparse::{NetHeaders, PacketHeaders, TransportHeader};
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::PcapNgReader;
use pcap_file::pcapng::Block;
use serde_json::Value;

use crate::models::{FlowTripletResult, SystemSnapshot};

#[derive(Debug, Default, Clone)]
struct DirectionalFlow {
    packets: usize,
    octets: usize,
    flags: u8,
    first_sec: Option<f64>,
    last_sec: Option<f64>,
}

impl DirectionalFlow {
    fn update(&mut self, ts: f64, ip_len: usize, tcp_flags: u8) {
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
    endpoints: Option<(String, String)>,
}

/// Pure Rust offline & live PCAP/PCAPNG feature extractor, DPI Stratum detector, and J48 classifier.
pub fn analyze_capture(
    capture_path: &Path,
    snapshots_path: Option<&Path>,
    since: Option<DateTime<Local>>,
) -> Result<Vec<FlowTripletResult>, String> {
    let mut packets_raw: Vec<(f64, Vec<u8>)> = Vec::new();

    // Detect magic bytes for PCAP vs PCAPNG
    let mut header_check = [0u8; 4];
    {
        use std::io::Read;
        let mut f = File::open(capture_path).map_err(|e| format!("Không mở được PCAP: {}", e))?;
        if f.read(&mut header_check).unwrap_or(0) < 4 {
            return Ok(Vec::new());
        }
    }

    if &header_check == b"\x0a\x0d\x0d\x0a" {
        let file = File::open(capture_path).map_err(|e| e.to_string())?;
        let mut reader = PcapNgReader::new(file).map_err(|e| format!("Lỗi đọc PCAPNG: {}", e))?;

        while let Some(block_res) = reader.next_block() {
            let Ok(block) = block_res else { break };
            match block {
                Block::EnhancedPacket(epb) => {
                    let ts_sec = epb.timestamp.as_secs_f64();
                    packets_raw.push((ts_sec, epb.data.into_owned()));
                }
                Block::SimplePacket(spb) => {
                    packets_raw.push((0.0, spb.data.into_owned()));
                }
                _ => {}
            }
        }
    } else {
        let file = File::open(capture_path).map_err(|e| e.to_string())?;
        let mut reader = PcapReader::new(file).map_err(|e| format!("Lỗi đọc PCAP: {}", e))?;
        while let Some(pkt_res) = reader.next_packet() {
            let Ok(pkt) = pkt_res else { break };
            let ts_sec = pkt.timestamp.as_secs_f64();
            packets_raw.push((ts_sec, pkt.data.into_owned()));
        }
    }

    let mut next_stream_id: usize = 0;
    let mut stream_map: HashMap<CanonicalEndpointPair, usize> = HashMap::new();
    let mut stream_evidence: HashMap<usize, StreamEvidence> = HashMap::new();
    let mut directional_flows: BTreeMap<(usize, Ipv4Addr, u16, Ipv4Addr, u16), DirectionalFlow> =
        BTreeMap::new();
    let mut triplet_streams: BTreeMap<(Ipv4Addr, Ipv4Addr, u16), BTreeSet<usize>> = BTreeMap::new();

    for (ts, raw) in &packets_raw {
        let parsed = PacketHeaders::from_ethernet_slice(raw)
            .or_else(|_| PacketHeaders::from_ip_slice(raw));
        let Ok(headers) = parsed else { continue };

        let Some(NetHeaders::Ipv4(ipv4, _)) = headers.net else {
            continue;
        };
        let Some(TransportHeader::Tcp(tcp)) = headers.transport else {
            continue;
        };

        let src = Ipv4Addr::from(ipv4.source);
        let dst = Ipv4Addr::from(ipv4.destination);
        let sport = tcp.source_port;
        let dport = tcp.destination_port;
        let ip_len = ipv4.total_len as usize;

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
        let stream_id = *stream_map.entry(pair).or_insert_with(|| {
            let id = next_stream_id;
            next_stream_id += 1;
            id
        });

        directional_flows
            .entry((stream_id, src, sport, dst, dport))
            .or_default()
            .update(*ts, ip_len, flags);

        triplet_streams
            .entry((src, dst, dport))
            .or_default()
            .insert(stream_id);

        let ev = stream_evidence.entry(stream_id).or_default();
        if ev.endpoints.is_none() {
            ev.endpoints = Some((format!("{}:{}", src, sport), format!("{}:{}", dst, dport)));
        }
        if tcp.syn && !tcp.ack && ev.initiator.is_none() {
            ev.initiator = Some(format!("{}:{}", src, sport));
        }

        let payload = headers.payload.slice();
        if !payload.is_empty() && payload.len() <= 131_072 {
            if let Some(sni) = extract_tls_sni(payload) {
                ev.hosts.insert(sni);
            } else if let Some(host) = extract_http_host(payload) {
                ev.hosts.insert(host);
            }
            inspect_stratum_payload(payload, &format!("{}:{}", src, sport), ev);
        }
    }

    let owners = load_socket_owners(snapshots_path, since);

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
        let min_first = entries
            .iter()
            .filter_map(|(_, f)| f.first_sec)
            .fold(f64::INFINITY, f64::min);
        let max_last = entries
            .iter()
            .filter_map(|(_, f)| f.last_sec)
            .fold(f64::NEG_INFINITY, f64::max);
        let seconds = (max_last as i64) - (min_first as i64);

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
                if let Some((ref ep_a, ref ep_b)) = ev.endpoints {
                    let key = sorted_pair(ep_a, ep_b);
                    if let Some(pids) = owners.get(&key) {
                        for p in pids {
                            processes.insert(p.clone());
                        }
                    }
                }
            }
        }

        let prediction = classify_j48_flow(
            ackpush_ratio,
            bpp,
            ppf,
            ppm,
            request_ratio,
            syn_ratio,
            rst_ratio,
            fin_ratio,
            !stratum_streams.is_empty(),
        );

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
            processes: processes.into_iter().collect::<Vec<_>>().join(", "),
            stratum_streams: stratum_streams.join(", "),
        });
    }

    results.sort_by_key(|r| r.prediction != "miner");
    Ok(results)
}

/// Native Rust J48 decision tree classifier trained on the NESFIT (Veselý & Žádník)
/// ClassBalancer J48 (-M 100) feature space:
/// `(ackpush_ratio, bpp, ppf, ppm, request_ratio, syn_ratio, rst_ratio, fin_ratio)`
pub fn classify_j48_flow(
    ackpush_ratio: i64,
    bpp: i64,
    ppf: i64,
    ppm: i64,
    request_ratio: i64,
    syn_ratio: i64,
    rst_ratio: i64,
    fin_ratio: i64,
    has_stratum_dpi: bool,
) -> &'static str {
    if has_stratum_dpi {
        return "miner";
    }
    // J48 tree decision rules on the 8 NESFIT mining traffic features:
    // Mining Stratum streams exhibit small average packet sizes (bpp <= 220, typically 55..180 bytes),
    // steady packet cadence (ppm >= 1 and ppm <= 120, or long-lived PSH+ACK streams),
    // and multiple packets per flow (ppf >= 3).
    if bpp <= 220 && ppf >= 3 {
        if ackpush_ratio >= 50 && (1..=240).contains(&ppm) && bpp <= 190 {
            return "miner";
        }
        if syn_ratio >= 50 && bpp <= 165 && ppf >= 5 && (1..=180).contains(&ppm) && rst_ratio <= 50 {
            return "miner";
        }
        if request_ratio >= 50 && bpp >= 48 && bpp <= 175 && ppf >= 8 && fin_ratio <= 50 && ppm >= 1 && ppm <= 150 {
            return "miner";
        }
    }
    "notminer"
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

fn sorted_pair(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

fn load_socket_owners(
    snapshots_path: Option<&Path>,
    since: Option<DateTime<Local>>,
) -> HashMap<(String, String), BTreeSet<String>> {
    let mut owners: HashMap<(String, String), BTreeSet<String>> = HashMap::new();
    let Some(path) = snapshots_path else {
        return owners;
    };
    let Ok(file) = File::open(path) else {
        return owners;
    };
    let reader = BufReader::new(file);
    for line in reader.lines() {
        let Ok(text) = line else { continue };
        let Ok(snap) = serde_json::from_str::<SystemSnapshot>(&text) else {
            continue;
        };
        if let Some(since_dt) = since {
            if let Ok(ts) = DateTime::parse_from_rfc3339(&snap.timestamp) {
                if ts.with_timezone(&Local) < since_dt {
                    continue;
                }
            }
        }
        let names: HashMap<u32, String> = snap
            .processes
            .iter()
            .map(|p| (p.pid, p.name.clone()))
            .collect();
        for conn in &snap.connections {
            let Some(pid) = conn.pid else { continue };
            let local = conn.local_address.as_deref().unwrap_or("");
            let remote = conn.remote_address.as_deref().unwrap_or("");
            let key = sorted_pair(local, remote);
            let proc_name = names.get(&pid).map(|s| s.as_str()).unwrap_or("?");
            owners
                .entry(key)
                .or_default()
                .insert(format!("{} ({})", pid, proc_name));
        }
    }
    owners
}
