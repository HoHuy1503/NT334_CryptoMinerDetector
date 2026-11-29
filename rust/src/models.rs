use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub timestamp: String,
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub command_line_indicators: Vec<String>,
    pub exe: String,
    pub username: Option<String>,
    pub cpu_percent: f32,
    pub memory_percent: f32,
    pub status: String,
    pub create_time: u64,
    pub gpu_engine_percent: Option<f32>,
    pub gpu_engine_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub timestamp: String,
    pub pid: Option<u32>,
    pub family: String,
    pub conn_type: String,
    pub local_address: Option<String>,
    pub remote_address: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub timestamp: String,
    pub hostname: String,
    pub os: String,
    pub event_type: String,
    pub system_cpu_percent: f32,
    pub process_count: usize,
    pub processes: Vec<ProcessRecord>,
    pub connections: Vec<ConnectionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleIndicator {
    pub rule_id: String,
    pub points: u32,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlertTrace {
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    pub parent_path: Option<String>,
    pub file_created: Option<String>,
    pub download_host: Option<String>,
    pub connections: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionAlert {
    pub event_type: String,
    pub timestamp: String,
    pub hostname: String,
    pub pid: u32,
    pub process_name: String,
    pub process_created_at: u64,
    pub executable_path: String,
    pub rule_id: String,
    pub severity: String,
    pub score: u32,
    pub message: String,
    pub indicators: Vec<RuleIndicator>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace: Option<AlertTrace>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub create_time: u64,
    pub exe_lower: String,
    pub name_lower: String,
}

impl ProcessIdentity {
    pub fn from_process(proc: &ProcessRecord) -> Self {
        Self {
            pid: proc.pid,
            create_time: proc.create_time,
            exe_lower: proc.exe.to_lowercase(),
            name_lower: proc.name.to_lowercase(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MonitorStatus {
    pub timestamp: String,
    pub hostname: String,
    pub processes: usize,
    pub connections: usize,
    pub alerts: usize,
    pub system_cpu_percent: f32,
}

#[derive(Debug, Clone)]
pub struct LivePacketRow {
    pub no: u64,
    pub time_rel: String,
    pub src: String,
    pub dst: String,
    pub protocol: String,
    pub length: usize,
    pub info: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowTripletResult {
    pub src: String,
    pub dst: String,
    pub dport: u16,
    pub flows: usize,
    pub packets: usize,
    pub ip_bytes: usize,
    pub ackpush_ratio: i64,
    pub bpp: i64,
    pub ppf: i64,
    pub ppm: i64,
    pub request_ratio: i64,
    pub syn_ratio: i64,
    pub rst_ratio: i64,
    pub fin_ratio: i64,
    pub prediction: String,
    pub domains: String,
    pub streams: String,
    pub initiators: String,
    pub processes: String,
    pub stratum_streams: String,
}
