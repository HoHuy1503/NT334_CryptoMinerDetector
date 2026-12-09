use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde_json::json;

use crate::models::{
    ConnectionRecord, DetectionAlert, ProcessIdentity, RuleIndicator, SystemSnapshot,
};

pub const SUSPICIOUS_PROCESS_NAMES: &[&str] = &[
    "xmrig",
    "minerd",
    "cpuminer",
    "phoenixminer",
    "nbminer",
    "lolminer",
    "teamredminer",
    "gminer",
    "t-rex",
    "trex",
    "srbminer-multi",
    "srbminer",
    "forge",
    "rgminer",
    "krig-miner",
    "krig",
    "excavator",
    "bzminer",
    "rigel",
    "onezerominer",
    "wildrig",
    "nanominer",
    "bminer",
];

pub const COMMON_POOL_PORTS: &[u16] = &[
    25, 1145, 1177, 1180, 1199, 1777, 1800, 2053, 3000, 3100, 3112, 3333, 3334, 3335, 3336, 3443,
    4001, 4002, 4003, 4444, 4501, 4553, 5555, 6666, 6800, 7019, 7021, 7026, 7027, 7029, 7031, 7038,
    7040, 7043, 7048, 7049, 7777, 8019, 8021, 8026, 8027, 8029, 8031, 8038, 8040, 8043, 8048, 8049,
    8888, 9009, 9200, 9999, 13333, 14433, 14444, 20000, 33443, 55555, 57778,
];

pub const CPU_HIGH_PERCENT: f32 = 80.0;
pub const CPU_HIGH_STREAK: u32 = 5;
pub const IDLE_SYSTEM_CPU_MAX: f32 = 20.0;
pub const PROCESS_CPU_WHILE_IDLE_MIN: f32 = 20.0;
pub const IDLE_CPU_REQUIRED_SAMPLES: u32 = 10;
pub const GPU_HIGH_PERCENT: f32 = 60.0;
pub const GPU_HIGH_REQUIRED_SAMPLES: u32 = 10;
pub const PUBLIC_CONNECTION_STREAK: u32 = 10;

pub const INACTIVE_CONNECTION_STATES: &[&str] = &[
    "CLOSE_WAIT",
    "TIME_WAIT",
    "FIN_WAIT1",
    "FIN_WAIT2",
    "CLOSING",
    "CLOSED",
    "LAST_ACK",
];

pub const LOW_REPUTATION_PATHS: &[&str] = &[
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
];

pub const STRATUM_URI_MARKERS: &[&str] = &[
    "stratum+tcp://",
    "stratum+ssl://",
    "stratum+tls://",
    "stratum+http://",
    "stratum+https://",
    "stratum1+tcp://",
    "stratum1+ssl://",
    "stratum2+tcp://",
    "stratum2+ssl://",
    "stratum://",
];

pub const KNOWN_POOL_DOMAIN_MARKERS: &[&str] = &[
    "kryptex.network",
    "nicehash.com",
    "poolbinance.com",
    "binance.com:8888",
    "binance.com:3333",
    "binance.com:1800",
    "binance.com:443",
    "emcd.io",
    "emcd.pool",
    "antpool.com",
    "mining-dutch.nl",
    "braiins.com",
    "slushpool.com",
];

const POOL_CLI_FLAGS: &[&str] = &["--pool", "-o", "--url", "--stratum", "-s"];
const WALLET_OR_ALGO_CLI_FLAGS: &[&str] = &[
    "--wallet",
    "-u",
    "--user",
    "--userpass",
    "--algorithm",
    "--algo",
    "-a",
    "--coin",
];

pub fn extract_command_line_indicators(command_parts: &[String]) -> Vec<String> {
    if command_parts.is_empty() {
        return Vec::new();
    }
    let command_text = command_parts.join(" ").to_lowercase();
    let mut indicators = Vec::new();

    if STRATUM_URI_MARKERS.iter().any(|m| command_text.contains(m)) {
        indicators.push("STRATUM_POOL_URI".to_string());
    }
    if KNOWN_POOL_DOMAIN_MARKERS
        .iter()
        .any(|m| command_text.contains(m))
    {
        indicators.push("KNOWN_MINING_POOL_DOMAIN".to_string());
    }

    let tokens: HashSet<String> = command_parts
        .iter()
        .map(|p| p.trim())
        .filter(|p| p.starts_with('-'))
        .map(|p| {
            p.split('=')
                .next()
                .unwrap_or(p)
                .to_lowercase()
        })
        .collect();

    let has_pool_flag = POOL_CLI_FLAGS.iter().any(|f| tokens.contains(*f));
    let has_wallet_or_algo = WALLET_OR_ALGO_CLI_FLAGS
        .iter()
        .any(|f| tokens.contains(*f));

    if has_pool_flag && has_wallet_or_algo {
        indicators.push("MINER_CLI_FLAGS".to_string());
    }

    indicators
}

#[derive(Default, Debug, Clone)]
pub struct DetectorState {
    pub cpu_streaks: HashMap<ProcessIdentity, u32>,
    pub idle_cpu_streaks: HashMap<ProcessIdentity, u32>,
    pub gpu_streaks: HashMap<ProcessIdentity, u32>,
    pub connection_streaks: HashMap<ProcessIdentity, HashMap<String, u32>>,
}

pub fn parse_port(address: Option<&str>) -> Option<u16> {
    let addr = address?;
    let (_, port_str) = addr.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

pub fn parse_remote_ip(address: Option<&str>) -> Option<IpAddr> {
    let addr = address?;
    let (host, _) = addr.rsplit_once(':')?;
    let clean = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    clean.parse::<IpAddr>().ok()
}

pub fn is_global_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !(v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unicast_link_local()
                && !(v6.segments()[0] & 0xfe00 == 0xfc00)
                && !(v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8)
        }
    }
}

pub fn detect(snapshot: &SystemSnapshot, state: &mut DetectorState) -> Vec<DetectionAlert> {
    let hostname = if snapshot.hostname.is_empty() {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_string())
    } else {
        snapshot.hostname.clone()
    };

    let mut by_pid: HashMap<u32, Vec<&ConnectionRecord>> = HashMap::new();
    for conn in &snapshot.connections {
        if let Some(pid) = conn.pid {
            by_pid.entry(pid).or_default().push(conn);
        }
    }

    let mut process_identities: HashMap<u32, ProcessIdentity> = HashMap::new();
    for proc in &snapshot.processes {
        if proc.pid == 0 {
            continue;
        }
        process_identities.insert(proc.pid, ProcessIdentity::from_process(proc));
    }

    let current_identities: HashSet<ProcessIdentity> =
        process_identities.values().cloned().collect();
    state
        .cpu_streaks
        .retain(|id, _| current_identities.contains(id));
    state
        .idle_cpu_streaks
        .retain(|id, _| current_identities.contains(id));
    state
        .gpu_streaks
        .retain(|id, _| current_identities.contains(id));

    let mut observed_public: HashMap<ProcessIdentity, HashSet<String>> = HashMap::new();
    for conn in &snapshot.connections {
        if !conn.status.eq_ignore_ascii_case("ESTABLISHED") {
            continue;
        }
        let Some(pid) = conn.pid else { continue };
        let Some(identity) = process_identities.get(&pid) else {
            continue;
        };
        let Some(remote_ip) = parse_remote_ip(conn.remote_address.as_deref()) else {
            continue;
        };
        if is_global_public_ip(&remote_ip) {
            observed_public
                .entry(identity.clone())
                .or_default()
                .insert(remote_ip.to_string());
        }
    }

    let mut next_connection_streaks: HashMap<ProcessIdentity, HashMap<String, u32>> =
        HashMap::new();
    for (identity, endpoints) in observed_public {
        let previous = state.connection_streaks.get(&identity);
        let mut updated = HashMap::new();
        for endpoint in endpoints {
            let count = previous
                .and_then(|m| m.get(&endpoint))
                .copied()
                .unwrap_or(0)
                + 1;
            updated.insert(endpoint, count);
        }
        next_connection_streaks.insert(identity, updated);
    }
    state.connection_streaks = next_connection_streaks;

    let mut alerts = Vec::new();

    for proc in &snapshot.processes {
        if proc.pid == 0 {
            continue;
        }
        let identity = ProcessIdentity::from_process(proc);
        let mut indicators: Vec<RuleIndicator> = Vec::new();

        // 1. SUSTAINED_HIGH_CPU
        if proc.cpu_percent >= CPU_HIGH_PERCENT {
            let streak = state.cpu_streaks.entry(identity.clone()).or_insert(0);
            *streak += 1;
            if *streak >= CPU_HIGH_STREAK {
                indicators.push(RuleIndicator {
                    rule_id: "SUSTAINED_HIGH_CPU".to_string(),
                    points: 0,
                    details: json!({
                        "cpu_percent": proc.cpu_percent,
                        "consecutive_samples": *streak,
                        "threshold_percent": CPU_HIGH_PERCENT,
                        "required_samples": CPU_HIGH_STREAK,
                    }),
                });
            }
        } else {
            state.cpu_streaks.remove(&identity);
        }

        // 2. SUSTAINED_PROCESS_CPU_WHILE_SYSTEM_IDLE
        if snapshot.system_cpu_percent <= IDLE_SYSTEM_CPU_MAX
            && proc.cpu_percent >= PROCESS_CPU_WHILE_IDLE_MIN
        {
            let streak = state.idle_cpu_streaks.entry(identity.clone()).or_insert(0);
            *streak += 1;
            if *streak >= IDLE_CPU_REQUIRED_SAMPLES {
                indicators.push(RuleIndicator {
                    rule_id: "SUSTAINED_PROCESS_CPU_WHILE_SYSTEM_IDLE".to_string(),
                    points: 0,
                    details: json!({
                        "process_cpu_percent": proc.cpu_percent,
                        "system_cpu_percent": snapshot.system_cpu_percent,
                        "consecutive_samples": *streak,
                        "required_samples": IDLE_CPU_REQUIRED_SAMPLES,
                    }),
                });
            }
        } else {
            state.idle_cpu_streaks.remove(&identity);
        }

        // 3. SUSTAINED_GPU_ENGINE_ACTIVITY
        let gpu_percent = proc.gpu_engine_percent.unwrap_or(0.0);
        if gpu_percent >= GPU_HIGH_PERCENT {
            let streak = state.gpu_streaks.entry(identity.clone()).or_insert(0);
            *streak += 1;
            if *streak >= GPU_HIGH_REQUIRED_SAMPLES {
                indicators.push(RuleIndicator {
                    rule_id: "SUSTAINED_GPU_ENGINE_ACTIVITY".to_string(),
                    points: 0,
                    details: json!({
                        "gpu_engine_percent": gpu_percent,
                        "gpu_engine_type": proc.gpu_engine_type,
                        "consecutive_samples": *streak,
                        "required_samples": GPU_HIGH_REQUIRED_SAMPLES,
                        "note": "Sustained GPU activity can also come from games or compute workloads.",
                    }),
                });
            }
        } else {
            state.gpu_streaks.remove(&identity);
        }

        // 4. EXECUTABLE_IN_USER_TEMP_LOCATION
        let normalized_exe = proc.exe.replace('/', "\\").to_lowercase();
        let path_markers: Vec<&str> = LOW_REPUTATION_PATHS
            .iter()
            .copied()
            .filter(|marker| normalized_exe.contains(marker))
            .collect();
        if !path_markers.is_empty() {
            indicators.push(RuleIndicator {
                rule_id: "EXECUTABLE_IN_USER_TEMP_LOCATION".to_string(),
                points: 0,
                details: json!({
                    "executable_path": proc.exe,
                    "matched_location_patterns": path_markers,
                    "note": "Location is an investigation hint, not proof of maliciousness.",
                }),
            });
        }

        // 5. MINER_PROCESS_NAME
        let base_name = proc
            .name
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or(&proc.name)
            .to_lowercase();
        let normalized_name = base_name.strip_suffix(".exe").unwrap_or(&base_name);
        if SUSPICIOUS_PROCESS_NAMES.contains(&normalized_name) {
            indicators.push(RuleIndicator {
                rule_id: "MINER_PROCESS_NAME".to_string(),
                points: 0,
                details: json!({
                    "matched_name": proc.name,
                    "normalized_name": normalized_name,
                    "match": "exact, case-insensitive, optional .exe suffix removed",
                }),
            });
        }

        // 6. Tiered Command-Line Scoring:
        //    - MINING_STRATUM_COMMAND_LINE for STRATUM_POOL_URI or KNOWN_MINING_POOL_DOMAIN
        //    - MINING_CLI_FLAG_COMBINATION for MINER_CLI_FLAGS alone
        let high_conf_cmd: Vec<String> = ["STRATUM_POOL_URI", "KNOWN_MINING_POOL_DOMAIN"]
            .iter()
            .filter(|m| proc.command_line_indicators.iter().any(|c| c == **m))
            .map(|s| (*s).to_string())
            .collect();
        if !high_conf_cmd.is_empty() {
            let pattern_label = if high_conf_cmd == vec!["STRATUM_POOL_URI".to_string()] {
                "stratum pool URI".to_string()
            } else {
                high_conf_cmd.join(",")
            };
            indicators.push(RuleIndicator {
                rule_id: "MINING_STRATUM_COMMAND_LINE".to_string(),
                points: 0,
                details: json!({
                    "matched_pattern": pattern_label,
                    "matched_indicators": high_conf_cmd,
                    "raw_command_line_logged": false,
                }),
            });
        } else if proc
            .command_line_indicators
            .iter()
            .any(|c| c == "MINER_CLI_FLAGS")
        {
            indicators.push(RuleIndicator {
                rule_id: "MINING_CLI_FLAG_COMBINATION".to_string(),
                points: 0,
                details: json!({
                    "matched_pattern": "pool and wallet/algorithm CLI flags",
                    "matched_indicators": ["MINER_CLI_FLAGS"],
                    "raw_command_line_logged": false,
                }),
            });
        }

        // 7. MINING_POOL_PORT
        let mut pool_port_matches = Vec::new();
        if let Some(conns) = by_pid.get(&proc.pid) {
            for conn in conns {
                let status_upper = conn.status.to_uppercase();
                if INACTIVE_CONNECTION_STATES.contains(&status_upper.as_str()) {
                    continue;
                }
                if let Some(port) = parse_port(conn.remote_address.as_deref()) {
                    if COMMON_POOL_PORTS.contains(&port) {
                        pool_port_matches.push(json!({
                            "remote_address": conn.remote_address,
                            "status": conn.status,
                            "matched_port": port,
                        }));
                    }
                }
            }
        }
        if !pool_port_matches.is_empty() {
            indicators.push(RuleIndicator {
                rule_id: "MINING_POOL_PORT".to_string(),
                points: 0,
                details: json!({
                    "connections": pool_port_matches,
                    "matched_ports": COMMON_POOL_PORTS,
                }),
            });
        }

        // 8. PERSISTENT_EXTERNAL_CONNECTION
        let mut persistent_endpoints = Vec::new();
        if let Some(streaks) = state.connection_streaks.get(&identity) {
            for (endpoint, count) in streaks {
                if *count >= PUBLIC_CONNECTION_STREAK {
                    persistent_endpoints.push(json!({
                        "remote_ip": endpoint,
                        "consecutive_samples": count,
                    }));
                }
            }
        }
        if !persistent_endpoints.is_empty() {
            indicators.push(RuleIndicator {
                rule_id: "PERSISTENT_EXTERNAL_CONNECTION".to_string(),
                points: 0,
                details: json!({
                    "endpoints": persistent_endpoints,
                    "required_samples": PUBLIC_CONNECTION_STREAK,
                    "note": "Persistent public-IP traffic is common in legitimate software too.",
                }),
            });
        }

        // 9. BEHAVIORAL_COMPUTE_AND_NETWORK_SYNERGY
        let compute_rules: Vec<String> = indicators
            .iter()
            .map(|i| i.rule_id.as_str())
            .filter(|id| {
                matches!(
                    *id,
                    "SUSTAINED_HIGH_CPU"
                        | "SUSTAINED_PROCESS_CPU_WHILE_SYSTEM_IDLE"
                        | "SUSTAINED_GPU_ENGINE_ACTIVITY"
                )
            })
            .map(String::from)
            .collect();
        let network_rules: Vec<String> = indicators
            .iter()
            .map(|i| i.rule_id.as_str())
            .filter(|id| matches!(*id, "MINING_POOL_PORT" | "PERSISTENT_EXTERNAL_CONNECTION"))
            .map(String::from)
            .collect();

        if !compute_rules.is_empty() && !network_rules.is_empty() {
            indicators.push(RuleIndicator {
                rule_id: "BEHAVIORAL_COMPUTE_AND_NETWORK_SYNERGY".to_string(),
                points: 0,
                details: json!({
                    "compute_indicators": compute_rules,
                    "network_indicators": network_rules,
                    "note": "Combined sustained compute load and active external/pool connection behavior.",
                }),
            });
        }

        if !indicators.is_empty() {
            let mut seen = std::collections::HashSet::new();
            for indicator in &mut indicators {
                let group = match indicator.rule_id.as_str() {
                    "SUSTAINED_HIGH_CPU" | "SUSTAINED_PROCESS_CPU_WHILE_SYSTEM_IDLE" | "SUSTAINED_GPU_ENGINE_ACTIVITY" => "compute",
                    "MINING_POOL_PORT" | "PERSISTENT_EXTERNAL_CONNECTION" => "network",
                    "MINER_PROCESS_NAME" | "MINING_STRATUM_COMMAND_LINE" | "MINING_CLI_FLAG_COMBINATION" => "identity_or_config",
                    _ => continue,
                };
                if seen.insert(group) {
                    indicator.points = 1;
                }
            }
            let score = seen.len() as u32;
            let severity = if score == 3 {
                "high"
            } else if score == 2 {
                "medium"
            } else {
                "low"
            };
            alerts.push(DetectionAlert {
                event_type: "detection_alert".to_string(),
                timestamp: snapshot.timestamp.clone(),
                hostname: hostname.clone(),
                pid: proc.pid,
                process_name: proc.name.clone(),
                process_created_at: proc.create_time,
                executable_path: proc.exe.clone(),
                rule_id: "PROCESS_RISK_SUMMARY".to_string(),
                severity: severity.to_string(),
                score,
                message: "Số nhóm dấu hiệu quan sát được (0–3). Dùng để ưu tiên kiểm tra.".to_string(),
                indicators,
                trace: None,
            });
        }
    }

    alerts
}

pub fn format_alert(alert: &DetectionAlert) -> String {
    let rules: Vec<&str> = alert
        .indicators
        .iter()
        .map(|i| i.rule_id.as_str())
        .collect();
    format!(
        "[{}] PID={} {} | score={} | rules={}",
        alert.severity.to_uppercase(),
        alert.pid,
        alert.process_name,
        alert.score,
        rules.join(",")
    )
}

#[cfg(test)]
mod evidence_score_tests {
    use super::*;

    #[test]
    fn counts_families_even_when_multiple_rules_fire() {
        let mut snapshot: SystemSnapshot = serde_json::from_value(json!({
            "timestamp": "test", "hostname": "test", "os": "nt", "event_type": "snapshot",
            "system_cpu_percent": 12, "process_count": 1, "processes": [{
                "timestamp": "test", "pid": 42, "name": "game.exe", "command_line_indicators": [],
                "exe": "", "cpu_percent": 95, "memory_percent": 1, "status": "running",
                "create_time": 1, "gpu_engine_percent": 88
            }],
            "connections": [{"timestamp": "test", "pid": 42, "family": "IPv4",
                "conn_type": "TCP", "remote_address": "1.1.1.1:3333", "status": "ESTABLISHED"}]
        })).unwrap();
        let mut state = DetectorState::default();
        for _ in 0..10 {
            detect(&snapshot, &mut state);
        }
        let alert = detect(&snapshot, &mut state).pop().unwrap();
        assert_eq!((alert.score, alert.severity.as_str()), (2, "medium"));
        snapshot.processes[0].command_line_indicators.push("STRATUM_POOL_URI".into());
        let alert = detect(&snapshot, &mut state).pop().unwrap();
        assert_eq!((alert.score, alert.severity.as_str()), (3, "high"));
        assert_eq!(alert.indicators.iter().map(|i| i.points).sum::<u32>(), 3);
    }
}
