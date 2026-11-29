use std::collections::{BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use eframe::egui;
use egui_extras::{Column, TableBuilder};

use crate::collector::SystemCollector;
use crate::live_capture::{annotate_pcapng, list_interfaces, local_host_capture_filter, sniff_live};
use crate::models::{DetectionAlert, FlowTripletResult, LivePacketRow, MonitorStatus};
use crate::rule_engine::{detect, DetectorState};
use crate::threat_intel::ThreatIntelClient;
use crate::trace::{display_time, trace_alert, trace_text};
use crate::traffic_forensics::analyze_capture;

pub enum AppEvent {
    Interfaces(Vec<(String, String)>),
    Info(String),
    Status(MonitorStatus),
    Alert {
        alert: DetectionAlert,
        identity_key: (String, u32, u64),
        prev_score: Option<u32>,
        score_changed: bool,
    },
    TrafficPacket(LivePacketRow),
    TrafficDone {
        pcap_path: PathBuf,
        since: DateTime<Local>,
        error: Option<String>,
    },
    CaptureResult {
        name: String,
        rows: Vec<FlowTripletResult>,
    },
    Stopped(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ActiveTab {
    Monitor,
    ResultsProcesses,
    ResultsPcap,
}

#[derive(Debug, Clone)]
struct ProcessSummaryRow {
    process: String,
    pid: u32,
    severity: String,
    score: u32,
    count: usize,
    first_seen: String,
    last_seen: String,
    indicators: BTreeSet<String>,
    latest_alert: DetectionAlert,
}

#[derive(Debug, Clone)]
struct AdminLogLine {
    text: String,
}

pub struct DetectorGuiApp {
    tx: Sender<AppEvent>,
    rx: Receiver<AppEvent>,
    active_tab: ActiveTab,

    interfaces: Vec<(String, String)>,
    selected_interface_idx: usize,

    monitor_running: bool,
    monitor_stop: Option<Arc<AtomicBool>>,
    status_text: String,
    summary_text: String,

    admin_logs: Vec<AdminLogLine>,
    log_line_index_by_identity: HashMap<(String, u32, u64), usize>,

    alert_change_events: usize,
    process_rows: HashMap<(String, u32, u64), ProcessSummaryRow>,
    selected_trace_alert: Option<DetectionAlert>,

    // On-demand Wireshark-like live traffic sniffer
    traffic_window_open: bool,
    traffic_running: bool,
    traffic_stop: Option<Arc<AtomicBool>>,
    traffic_packets: Vec<LivePacketRow>,
    traffic_total_count: usize,
    traffic_status: String,
    pending_save_pcap: Option<(PathBuf, DateTime<Local>, usize)>,

    // Offline / analyzed PCAP J48 results
    pcap_file_name: String,
    pcap_rows: Vec<FlowTripletResult>,
    selected_pcap_row: Option<usize>,
    pcap_status: String,
}

impl DetectorGuiApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_vietnamese_fonts(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        let tx_if = tx.clone();
        thread::spawn(move || {
            let ifs = list_interfaces();
            let _ = tx_if.send(AppEvent::Interfaces(ifs));
        });

        Self {
            tx,
            rx,
            active_tab: ActiveTab::Monitor,
            interfaces: Vec::new(),
            selected_interface_idx: 0,
            monitor_running: false,
            monitor_stop: None,
            status_text: "Đang dừng".to_string(),
            summary_text: "Chưa có dữ liệu giám sát.".to_string(),
            admin_logs: Vec::new(),
            log_line_index_by_identity: HashMap::new(),
            alert_change_events: 0,
            process_rows: HashMap::new(),
            selected_trace_alert: None,
            traffic_window_open: false,
            traffic_running: false,
            traffic_stop: None,
            traffic_packets: Vec::new(),
            traffic_total_count: 0,
            traffic_status: "Chưa bắt gói.".to_string(),
            pending_save_pcap: None,
            pcap_file_name: String::new(),
            pcap_rows: Vec::new(),
            selected_pcap_row: None,
            pcap_status: "Chọn bản ghi PCAP hoặc PCAPNG để phân tích J48.".to_string(),
        }
    }

    fn append_info_log(&mut self, msg: impl Into<String>) {
        let now = Local::now().format("%H:%M:%S");
        self.admin_logs.push(AdminLogLine {
            text: format!("[{}] {}", now, msg.into()),
        });
    }

    fn upsert_alert_log(
        &mut self,
        identity_key: (String, u32, u64),
        alert: &DetectionAlert,
        prev_score: Option<u32>,
        score_changed: bool,
        samples: usize,
    ) {
        let now = Local::now().format("%H:%M:%S");
        let sev = alert.severity.to_uppercase();
        let rules: Vec<&str> = alert
            .indicators
            .iter()
            .map(|i| i.rule_id.as_str())
            .collect();
        let (tag, score_str) = match prev_score {
            None => ("NEW", format!("score={}", alert.score)),
            Some(prev) if score_changed => {
                let delta = (alert.score as i64) - (prev as i64);
                let sign = if delta >= 0 { "+" } else { "" };
                ("CHG", format!("score={}->{} ({}{})", prev, alert.score, sign, delta))
            }
            Some(_) => ("TRK", format!("score={}", alert.score)),
        };

        let line_text = format!(
            "[{}] [{:<6}] [{}] PID={:<6} {:<18} | {:<18} | n={:<3} | {}",
            now,
            sev,
            tag,
            alert.pid,
            alert.process_name,
            score_str,
            samples,
            rules.join(",")
        );

        if !score_changed {
            if let Some(&idx) = self.log_line_index_by_identity.get(&identity_key) {
                if let Some(slot) = self.admin_logs.get_mut(idx) {
                    slot.text = line_text;
                    return;
                }
            }
        }

        let new_idx = self.admin_logs.len();
        self.admin_logs.push(AdminLogLine { text: line_text });
        self.log_line_index_by_identity
            .insert(identity_key, new_idx);
    }

    fn start_monitor(&mut self) {
        if self.monitor_running {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        self.monitor_stop = Some(Arc::clone(&stop));
        self.monitor_running = true;
        self.status_text = "Đang khởi động...".to_string();

        let tx = self.tx.clone();
        thread::spawn(move || {
            run_monitor_loop(stop, tx);
        });
    }

    fn stop_monitor(&mut self) {
        if let Some(ref stop) = self.monitor_stop {
            self.status_text = "Đang dừng...".to_string();
            stop.store(true, Ordering::Relaxed);
        }
    }

    fn toggle_traffic(&mut self) {
        if self.traffic_running {
            self.stop_traffic_sniff();
        } else {
            self.start_traffic_sniff();
        }
    }

    fn start_traffic_sniff(&mut self) {
        let Some((label, device)) = self.interfaces.get(self.selected_interface_idx).cloned()
        else {
            self.append_info_log("[SNIFF:ERR] Chưa tìm thấy card mạng khả dụng (kiểm tra Npcap/Wireshark).");
            return;
        };

        self.traffic_packets.clear();
        self.traffic_total_count = 0;
        self.traffic_window_open = true;
        self.traffic_running = true;

        let stop = Arc::new(AtomicBool::new(false));
        self.traffic_stop = Some(Arc::clone(&stop));

        let temp_dir = PathBuf::from("data").join("pcaps");
        let _ = fs::create_dir_all(&temp_dir);
        let temp_pcap = temp_dir.join(
            Local::now()
                .format("live_sniff_%Y%m%d_%H%M%S_%f.pcapng")
                .to_string(),
        );

        let bpf = local_host_capture_filter(Some(&label));
        self.traffic_status = format!("Đang bắt gói của máy trên {} [{}]… (0 gói)", label, bpf);
        self.append_info_log(format!("[SNIFF:ON] interface='{}' filter='{}'", label, bpf));

        let tx_pkt = self.tx.clone();
        let tx_done = self.tx.clone();
        thread::spawn(move || {
            sniff_live(
                device,
                Some(label),
                temp_pcap,
                stop,
                move |pkt| {
                    let _ = tx_pkt.send(AppEvent::TrafficPacket(pkt));
                },
                move |pcap_path, since, error| {
                    let _ = tx_done.send(AppEvent::TrafficDone {
                        pcap_path,
                        since,
                        error,
                    });
                },
            );
        });
    }

    fn stop_traffic_sniff(&mut self) {
        if let Some(ref stop) = self.traffic_stop {
            self.traffic_status = "Đang dừng bắt gói…".to_string();
            stop.store(true, Ordering::Relaxed);
        }
    }

    fn open_pcap_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("PCAP / PCAPNG", &["pcap", "pcapng", "cap"])
            .set_title("Chọn bản ghi PCAP hoặc PCAPNG")
            .pick_file()
        else {
            return;
        };
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "capture.pcapng".to_string());
        self.pcap_status = format!("Đang phân tích {}…", file_name);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let snap_path = PathBuf::from("data").join("system_events.jsonl");
            match analyze_capture(&path, Some(&snap_path), None) {
                Ok(rows) => {
                    let _ = tx.send(AppEvent::CaptureResult {
                        name: file_name,
                        rows,
                    });
                }
                Err(err) => {
                    let _ = tx.send(AppEvent::Info(format!("[J48:ERR] {}: {}", file_name, err)));
                }
            }
        });
    }

    fn poll_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                AppEvent::Interfaces(ifs) => {
                    if let Some(pref_idx) = ifs
                        .iter()
                        .position(|(name, _)| name == "Wi-Fi" || name == "Ethernet")
                    {
                        self.selected_interface_idx = pref_idx;
                    }
                    self.interfaces = ifs;
                }
                AppEvent::Info(msg) => {
                    self.append_info_log(msg);
                }
                AppEvent::Status(st) => {
                    if self.monitor_running {
                        self.status_text = "Đang giám sát".to_string();
                    }
                    self.summary_text = format!(
                        "Máy: {}  |  Tiến trình: {}  |  Kết nối: {}  |  CPU toàn máy: {:.1}%  |  Cảnh báo: {}  |  Cập nhật: {}",
                        st.hostname,
                        st.processes,
                        st.connections,
                        st.system_cpu_percent,
                        st.alerts,
                        display_time(&st.timestamp)
                    );
                }
                AppEvent::Alert {
                    alert,
                    identity_key,
                    prev_score,
                    score_changed,
                } => {
                    let sev_upper = alert.severity.to_uppercase();
                    let sev_rank = |s: &str| match s {
                        "HIGH" => 3,
                        "MEDIUM" => 2,
                        _ => 1,
                    };
                    let inds: BTreeSet<String> = alert
                        .indicators
                        .iter()
                        .map(|i| i.rule_id.clone())
                        .collect();

                    let entry = self
                        .process_rows
                        .entry(identity_key.clone())
                        .or_insert_with(|| ProcessSummaryRow {
                            process: alert.process_name.clone(),
                            pid: alert.pid,
                            severity: sev_upper.clone(),
                            score: alert.score,
                            count: 0,
                            first_seen: alert.timestamp.clone(),
                            last_seen: alert.timestamp.clone(),
                            indicators: BTreeSet::new(),
                            latest_alert: alert.clone(),
                        });
                    entry.count += 1;
                    entry.last_seen = alert.timestamp.clone();
                    entry.score = entry.score.max(alert.score);
                    entry.indicators.extend(inds);
                    if sev_rank(&sev_upper) > sev_rank(&entry.severity) {
                        entry.severity = sev_upper;
                    }
                    entry.latest_alert = alert.clone();
                    let samples = entry.count;

                    if score_changed {
                        self.alert_change_events += 1;
                    }
                    self.upsert_alert_log(
                        identity_key,
                        &alert,
                        prev_score,
                        score_changed,
                        samples,
                    );
                }
                AppEvent::TrafficPacket(pkt) => {
                    self.traffic_total_count += 1;
                    if self.traffic_packets.len() >= 2000 {
                        self.traffic_packets.drain(0..200);
                    }
                    self.traffic_packets.push(pkt);
                    self.traffic_status =
                        format!("Đang bắt gói của máy… ({} gói)", self.traffic_total_count);
                }
                AppEvent::TrafficDone {
                    pcap_path,
                    since,
                    error,
                } => {
                    self.traffic_running = false;
                    self.traffic_stop = None;
                    if let Some(err) = error {
                        self.append_info_log(format!("[SNIFF:ERR] {}", err));
                        self.traffic_status = format!("Lỗi bắt gói: {}", err);
                    } else {
                        self.append_info_log(format!(
                            "[SNIFF:OFF] packets={}",
                            self.traffic_total_count
                        ));
                        self.traffic_status =
                            format!("Đã dừng bắt gói ({} gói).", self.traffic_total_count);
                    }
                    let has_data = pcap_path.is_file()
                        && fs::metadata(&pcap_path)
                            .map(|m| m.len() > 0)
                            .unwrap_or(false);
                    if has_data {
                        self.pending_save_pcap =
                            Some((pcap_path, since, self.traffic_total_count));
                    } else {
                        let _ = fs::remove_file(pcap_path);
                    }
                }
                AppEvent::CaptureResult { name, rows } => {
                    let hits = rows.iter().filter(|r| r.prediction == "miner").count();
                    self.pcap_status = format!(
                        "{}   |   {} bộ ba IPv4/TCP   |   {} dự đoán miner",
                        name,
                        rows.len(),
                        hits
                    );
                    self.append_info_log(format!(
                        "[J48:DONE] file={} triplets={} miner_hits={}",
                        name,
                        rows.len(),
                        hits
                    ));
                    self.pcap_file_name = name;
                    self.selected_pcap_row = if rows.is_empty() { None } else { Some(0) };
                    self.pcap_rows = rows;
                }
                AppEvent::Stopped(msg) => {
                    self.monitor_running = false;
                    self.monitor_stop = None;
                    self.status_text = "Đã dừng".to_string();
                    self.append_info_log(msg);
                }
            }
        }
    }
}

impl eframe::App for DetectorGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();
        ctx.request_repaint_after(Duration::from_millis(100));

        egui::TopBottomPanel::top("header_panel").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.heading(
                egui::RichText::new("CryptoMinerDetector")
                    .size(22.0)
                    .strong(),
            );
            ui.label("Giám sát hành vi tiến trình, CPU, GPU, kết nối mạng và phân tích luồng J48");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.active_tab, ActiveTab::Monitor, "Giám sát");
                ui.selectable_value(
                    &mut self.active_tab,
                    ActiveTab::ResultsProcesses,
                    "Kết quả Tiến trình",
                );
                ui.selectable_value(
                    &mut self.active_tab,
                    ActiveTab::ResultsPcap,
                    "Lưu lượng PCAP (J48)",
                );
            });
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.active_tab {
            ActiveTab::Monitor => self.render_monitor_tab(ui),
            ActiveTab::ResultsProcesses => self.render_processes_tab(ui),
            ActiveTab::ResultsPcap => self.render_pcap_tab(ui),
        });

        self.render_traffic_window(ctx);
        self.render_save_pcap_prompt(ctx);
        self.render_trace_modal(ctx);
    }
}

impl DetectorGuiApp {
    fn render_monitor_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let current_if_label = self
                .interfaces
                .get(self.selected_interface_idx)
                .map(|(l, _)| l.as_str())
                .unwrap_or("Chưa có card mạng");

            ui.add_enabled_ui(!self.traffic_running, |ui| {
                egui::ComboBox::from_id_salt("nic_selector")
                    .selected_text(current_if_label)
                    .width(220.0)
                    .show_ui(ui, |ui| {
                        for (idx, (label, _)) in self.interfaces.iter().enumerate() {
                            ui.selectable_value(&mut self.selected_interface_idx, idx, label);
                        }
                    });
            });

            if ui
                .add_enabled(!self.monitor_running, egui::Button::new("Bắt đầu giám sát"))
                .clicked()
            {
                self.start_monitor();
            }
            if ui
                .add_enabled(self.monitor_running, egui::Button::new("Dừng"))
                .clicked()
            {
                self.stop_monitor();
            }

            let traffic_btn_text = if self.traffic_running {
                "Tắt Traffic"
            } else {
                "Hiện Traffic"
            };
            if ui
                .add_enabled(!self.interfaces.is_empty(), egui::Button::new(traffic_btn_text))
                .clicked()
            {
                self.toggle_traffic();
            }

            ui.separator();
            ui.label(egui::RichText::new(&self.status_text).strong());
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("Trạng thái máy").strong());
            ui.label(&self.summary_text);
        });

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(
                egui::RichText::new(
                    "Nhật ký quản trị (cập nhật tại chỗ, chỉ thêm dòng khi tiến trình đổi điểm)",
                )
                .strong(),
            );
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for line in &self.admin_logs {
                        ui.label(egui::RichText::new(&line.text).monospace().size(12.5));
                    }
                });
        });
    }

    fn render_processes_tab(&mut self, ui: &mut egui::Ui) {
        let mut high = 0;
        let mut medium = 0;
        let mut low = 0;
        for row in self.process_rows.values() {
            match row.severity.as_str() {
                "HIGH" => high += 1,
                "MEDIUM" => medium += 1,
                _ => low += 1,
            }
        }

        ui.group(|ui| {
            ui.label(format!(
                "Sự kiện đổi điểm: {}  |  Tiến trình: {}  |  Mức cao: {}  |  Trung bình: {}  |  Thấp: {}",
                self.alert_change_events,
                self.process_rows.len(),
                high,
                medium,
                low
            ));
        });
        ui.add_space(6.0);

        let mut rows_vec: Vec<ProcessSummaryRow> = self.process_rows.values().cloned().collect();
        rows_vec.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.pid.cmp(&b.pid)));

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(145.0).at_least(90.0))
            .column(Column::initial(65.0))
            .column(Column::initial(95.0))
            .column(Column::initial(95.0))
            .column(Column::initial(65.0))
            .column(Column::initial(140.0))
            .column(Column::initial(140.0))
            .column(Column::remainder().at_least(200.0))
            .header(24.0, |mut header| {
                for title in [
                    "Tiến trình",
                    "PID",
                    "Mức cao nhất",
                    "Điểm cao nhất",
                    "Số lần",
                    "Phát hiện đầu",
                    "Gần nhất",
                    "Dấu hiệu & Thao tác",
                ] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|mut body| {
                for row in &rows_vec {
                    body.row(24.0, |mut tr| {
                        tr.col(|ui| {
                            ui.label(&row.process);
                        });
                        tr.col(|ui| {
                            ui.label(row.pid.to_string());
                        });
                        tr.col(|ui| {
                            ui.label(&row.severity);
                        });
                        tr.col(|ui| {
                            ui.label(row.score.to_string());
                        });
                        tr.col(|ui| {
                            ui.label(row.count.to_string());
                        });
                        tr.col(|ui| {
                            ui.label(display_time(&row.first_seen));
                        });
                        tr.col(|ui| {
                            ui.label(display_time(&row.last_seen));
                        });
                        tr.col(|ui| {
                            if ui.small_button("Truy vết").clicked() {
                                self.selected_trace_alert = Some(row.latest_alert.clone());
                            }
                            if ui.small_button("Mở thư mục").clicked() {
                                open_executable_folder(&row.latest_alert.executable_path);
                            }
                            let inds: Vec<&str> =
                                row.indicators.iter().map(|s| s.as_str()).collect();
                            ui.label(inds.join(", "));
                        });
                    });
                }
            });
    }

    fn render_pcap_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Mở PCAP…").clicked() {
                self.open_pcap_dialog();
            }
            ui.label(&self.pcap_status);
        });
        ui.add_space(6.0);

        egui::TopBottomPanel::bottom("pcap_details_panel")
            .resizable(true)
            .default_height(145.0)
            .show_inside(ui, |ui| {
                ui.strong("Chi tiết bộ ba & Bằng chứng TCP/Stratum:");
                if let Some(idx) = self.selected_pcap_row {
                    if let Some(r) = self.pcap_rows.get(idx) {
                        let detail_text = [
                            format!(
                                "Tên miền quan sát: {}",
                                if r.domains.is_empty() {
                                    "Chưa thấy TLS SNI / HTTP Host"
                                } else {
                                    &r.domains
                                }
                            ),
                            format!(
                                "TCP stream: {}",
                                if r.streams.is_empty() { "—" } else { &r.streams }
                            ),
                            format!(
                                "Bên gửi SYN đầu: {}",
                                if r.initiators.is_empty() {
                                    "Chưa quan sát"
                                } else {
                                    &r.initiators
                                }
                            ),
                            format!(
                                "PID ứng viên cùng phiên: {}",
                                if r.processes.is_empty() {
                                    "Chưa đối chiếu được"
                                } else {
                                    &r.processes
                                }
                            ),
                            format!(
                                "Stream có mining.notify và mining.submit ngược chiều: {}",
                                if r.stratum_streams.is_empty() {
                                    "Chưa quan sát"
                                } else {
                                    &r.stratum_streams
                                }
                            ),
                            format!(
                                "ackpush_ratio: {} | bpp: {} | ppf: {} | ppm: {} | request_ratio: {} | syn_ratio: {} | rst_ratio: {} | fin_ratio: {}",
                                r.ackpush_ratio, r.bpp, r.ppf, r.ppm, r.request_ratio, r.syn_ratio, r.rst_ratio, r.fin_ratio
                            ),
                        ]
                        .join("\n");
                        ui.label(egui::RichText::new(detail_text).monospace());
                    }
                } else {
                    ui.label("Chọn một dòng bên trên để xem chi tiết đặc trưng J48 và bằng chứng.");
                }
            });

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::initial(180.0))
            .column(Column::initial(180.0))
            .column(Column::initial(100.0))
            .column(Column::remainder())
            .header(24.0, |mut header| {
                for title in ["IP nguồn", "IP đích", "Cổng đích", "Dự đoán J48"] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|mut body| {
                for (idx, row) in self.pcap_rows.iter().enumerate() {
                    body.row(22.0, |mut tr| {
                        tr.col(|ui| {
                            if ui
                                .selectable_label(self.selected_pcap_row == Some(idx), &row.src)
                                .clicked()
                            {
                                self.selected_pcap_row = Some(idx);
                            }
                        });
                        tr.col(|ui| {
                            ui.label(&row.dst);
                        });
                        tr.col(|ui| {
                            ui.label(row.dport.to_string());
                        });
                        tr.col(|ui| {
                            ui.label(&row.prediction);
                        });
                    });
                }
            });
    }

    fn render_traffic_window(&mut self, ctx: &egui::Context) {
        if !self.traffic_window_open {
            return;
        }
        let mut open = self.traffic_window_open;
        let mut request_stop = false;

        egui::Window::new("Live Traffic Sniffer (Local Host Unicast)")
            .open(&mut open)
            .default_size([920.0, 480.0])
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(&self.traffic_status);
                    if self.traffic_running && ui.button("Dừng & Lưu PCAP…").clicked() {
                        request_stop = true;
                    }
                });
                ui.separator();

                TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .stick_to_bottom(true)
                    .column(Column::initial(60.0))
                    .column(Column::initial(80.0))
                    .column(Column::initial(175.0))
                    .column(Column::initial(175.0))
                    .column(Column::initial(80.0))
                    .column(Column::initial(70.0))
                    .column(Column::remainder().at_least(200.0))
                    .header(22.0, |mut header| {
                        for title in [
                            "No.",
                            "Time (s)",
                            "Source",
                            "Destination",
                            "Protocol",
                            "Length",
                            "Info",
                        ] {
                            header.col(|ui| {
                                ui.strong(title);
                            });
                        }
                    })
                    .body(|mut body| {
                        for pkt in &self.traffic_packets {
                            body.row(20.0, |mut tr| {
                                tr.col(|ui| {
                                    ui.label(pkt.no.to_string());
                                });
                                tr.col(|ui| {
                                    ui.label(&pkt.time_rel);
                                });
                                tr.col(|ui| {
                                    ui.label(&pkt.src);
                                });
                                tr.col(|ui| {
                                    ui.label(&pkt.dst);
                                });
                                tr.col(|ui| {
                                    ui.label(&pkt.protocol);
                                });
                                tr.col(|ui| {
                                    ui.label(pkt.length.to_string());
                                });
                                tr.col(|ui| {
                                    ui.label(&pkt.info);
                                });
                            });
                        }
                    });
            });

        if request_stop || (!open && self.traffic_running) {
            self.stop_traffic_sniff();
        }
        self.traffic_window_open = open;
    }

    fn render_save_pcap_prompt(&mut self, ctx: &egui::Context) {
        let Some((temp_path, since, count)) = self.pending_save_pcap.clone() else {
            return;
        };

        egui::Window::new("Lưu bản ghi PCAP")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!(
                    "Đã bắt được {} gói tin từ máy hiện tại.\nBạn có muốn lưu file PCAP này không?",
                    count
                ));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("Lưu file PCAP…").clicked() {
                        self.pending_save_pcap = None;
                        let default_name = Local::now()
                            .format("traffic_%Y%m%d_%H%M%S.pcapng")
                            .to_string();
                        if let Some(dest) = rfd::FileDialog::new()
                            .set_title("Lưu bản ghi PCAPNG")
                            .set_file_name(&default_name)
                            .add_filter("PCAPNG", &["pcapng", "pcap"])
                            .save_file()
                        {
                            if fs::rename(&temp_path, &dest).is_err() {
                                let _ = fs::copy(&temp_path, &dest);
                                let _ = fs::remove_file(&temp_path);
                            }
                            self.append_info_log(format!("[PCAP:SAVED] {}", dest.display()));
                            let tx = self.tx.clone();
                            thread::spawn(move || {
                                let snap_path = PathBuf::from("data").join("system_events.jsonl");
                                let name = dest
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| "traffic.pcapng".to_string());
                                match analyze_capture(&dest, Some(&snap_path), Some(since)) {
                                    Ok(rows) => {
                                        let _ = annotate_pcapng(&dest, &rows);
                                        let _ = tx.send(AppEvent::CaptureResult { name, rows });
                                    }
                                    Err(err) => {
                                        let _ = tx.send(AppEvent::Info(format!(
                                            "[J48:SKIP] {}: {}",
                                            name, err
                                        )));
                                    }
                                }
                            });
                        } else {
                            let _ = fs::remove_file(&temp_path);
                            self.append_info_log("[PCAP:DISCARDED] Đã hủy lưu file.");
                        }
                    }

                    if ui.button("Không lưu (Xóa)").clicked() {
                        self.pending_save_pcap = None;
                        let _ = fs::remove_file(&temp_path);
                        self.append_info_log("[PCAP:DISCARDED] Không lưu file PCAP.");
                    }
                });
            });
    }

    fn render_trace_modal(&mut self, ctx: &egui::Context) {
        let Some(alert) = self.selected_trace_alert.clone() else {
            return;
        };
        let mut open = true;
        egui::Window::new("Truy vết tại lần cảnh báo gần nhất")
            .open(&mut open)
            .default_size([760.0, 380.0])
            .show(ctx, |ui| {
                let text = trace_text(&alert);
                egui::ScrollArea::both().show(ui, |ui| {
                    ui.label(egui::RichText::new(text).monospace().size(13.0));
                });
            });
        if !open {
            self.selected_trace_alert = None;
        }
    }
}

fn configure_vietnamese_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    let proportional_candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
    ];
    for path in proportional_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts.font_data.insert(
                "vn_proportional".to_owned(),
                egui::FontData::from_owned(bytes),
            );
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "vn_proportional".to_owned());
            break;
        }
    }

    let mono_candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\cour.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
    ];
    for path in mono_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts
                .font_data
                .insert("vn_monospace".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .insert(0, "vn_monospace".to_owned());
            break;
        }
    }

    ctx.set_fonts(fonts);
}

fn open_executable_folder(exe_path: &str) {
    if exe_path.is_empty() {
        return;
    }
    let path = PathBuf::from(exe_path);
    if let Some(parent) = path.parent() {
        if parent.is_dir() {
            let _ = Command::new("explorer.exe").arg(parent).spawn();
        }
    }
}

pub fn run_monitor_loop(stop: Arc<AtomicBool>, tx: Sender<AppEvent>) {
    let output_dir = PathBuf::from("data");
    let _ = fs::create_dir_all(&output_dir);
    let snapshot_file = output_dir.join("system_events.jsonl");
    let alert_file = output_dir.join("alerts.jsonl");

    let threat_intel = ThreatIntelClient::new(std::env::var("MALWAREBAZAAR_AUTH_KEY").ok());
    let mut collector = SystemCollector::new();
    let mut state = DetectorState::default();
    let mut tracked_scores: HashMap<(String, u32, u64), u32> = HashMap::new();
    let mut total_alerts: usize = 0;

    let hostname = sysinfo::System::host_name().unwrap_or_else(|| "unknown".to_string());
    let _ = tx.send(AppEvent::Info(format!(
        "[INIT] host={} os={} interval=3s ti={}",
        hostname,
        std::env::consts::OS,
        if threat_intel.enabled() { "on" } else { "off" }
    )));

    // Warm up initial CPU delta
    thread::sleep(Duration::from_millis(250));

    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        let snapshot = collector.collect_snapshot();
        if stop.load(Ordering::Relaxed) {
            break;
        }

        if let Ok(line) = serde_json::to_string(&snapshot) {
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&snapshot_file)
            {
                let _ = writeln!(f, "{}", line);
            }
        }

        let alerts = detect(&snapshot, &mut state);
        let by_pid: HashMap<u32, _> = snapshot.processes.iter().map(|p| (p.pid, p)).collect();

        for mut alert in alerts {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            alert.trace = Some(trace_alert(&alert, &by_pid, &snapshot.connections));
            alert = threat_intel.enrich_alert(alert);

            let identity_key = (
                alert.hostname.clone(),
                alert.pid,
                alert.process_created_at,
            );
            let prev_score = tracked_scores.get(&identity_key).copied();
            let score_changed = prev_score != Some(alert.score);
            tracked_scores.insert(identity_key.clone(), alert.score);

            if score_changed {
                total_alerts += 1;
                if let Ok(line) = serde_json::to_string(&alert) {
                    if let Ok(mut f) = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&alert_file)
                    {
                        let _ = writeln!(f, "{}", line);
                    }
                }
            }

            let _ = tx.send(AppEvent::Alert {
                alert,
                identity_key,
                prev_score,
                score_changed,
            });
        }

        let _ = tx.send(AppEvent::Status(MonitorStatus {
            timestamp: snapshot.timestamp.clone(),
            hostname: snapshot.hostname.clone(),
            processes: snapshot.process_count,
            connections: snapshot.connections.len(),
            alerts: total_alerts,
            system_cpu_percent: snapshot.system_cpu_percent,
        }));

        let elapsed = started.elapsed();
        let target = Duration::from_secs(3);
        if elapsed < target {
            let remaining = target - elapsed;
            let steps = (remaining.as_millis() / 100).max(1);
            for _ in 0..steps {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }

    let _ = tx.send(AppEvent::Stopped(
        "[STOP] Đã dừng giám sát tiến trình.".to_string(),
    ));
}
