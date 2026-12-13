mod collector;
mod gui;
mod live_capture;
mod models;
mod rule_engine;
mod threat_intel;
mod trace;
mod traffic_forensics;
mod traffic_model;

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

use gui::{run_monitor_loop, AppEvent, DetectorGuiApp};
use models::{DetectionAlert, SystemSnapshot};
use rule_engine::format_alert;
use traffic_forensics::analyze_capture;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        run_gui();
        return;
    }

    match args[0].as_str() {
        #[cfg(windows)]
        "--capture-helper" => {
            if let Err(err) = live_capture::capture_helper(&args[1..]) {
                eprintln!("{err}");
                std::process::exit(1);
            }
        }
        "--headless" | "monitor" => run_headless(),
        "--inspect-pid" | "inspect-pid" => {
            let Some(pid_str) = args.get(1) else {
                eprintln!("Usage: crypto_miner_detector --inspect-pid <PID> [system_events.jsonl]");
                std::process::exit(2);
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                eprintln!("Invalid PID: {}", pid_str);
                std::process::exit(2);
            };
            let log_path = args
                .get(2)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("data").join("system_events.jsonl"));
            std::process::exit(inspect_pid(pid, &log_path));
        }
        "--review-logs" | "review-logs" => {
            let snap_path = args
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("data").join("system_events.jsonl"));
            let alert_path = args
                .get(2)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("data").join("alerts.jsonl"));
            std::process::exit(review_logs(&snap_path, &alert_path));
        }
        "--analyze-pcap" | "analyze-pcap" => {
            let Some(pcap_arg) = args.get(1) else {
                eprintln!("Usage: crypto_miner_detector --analyze-pcap <capture.pcapng>");
                std::process::exit(2);
            };
            let pcap_path = PathBuf::from(pcap_arg);
            match analyze_capture(&pcap_path, None, None) {
                Ok(rows) => {
                    let mut wtr = csv::Writer::from_writer(std::io::stdout());
                    for row in rows {
                        let _ = wtr.serialize(row);
                    }
                    let _ = wtr.flush();
                }
                Err(err) => {
                    eprintln!("Error: {}", err);
                    std::process::exit(1);
                }
            }
        }
        "--predict-features" => {
            let Some(path) = args.get(1) else {
                eprintln!("Usage: crypto_miner_detector --predict-features <features.csv>");
                std::process::exit(2);
            };
            if let Err(err) = predict_features(Path::new(path)) {
                eprintln!("Error: {err}");
                std::process::exit(1);
            }
        }
        "--help" | "-h" => {
            println!("CryptoMinerDetector (Pure Rust)");
            println!("  (no args)                           Launch Desktop GUI");
            println!("  --headless                          Run console monitor (writes data/*.jsonl)");
            println!("  --inspect-pid <PID> [log_path]      Inspect PID in latest snapshot");
            println!("  --review-logs [snapshots] [alerts]  Review JSONL logs integrity and summary");
            println!("  --analyze-pcap <file.pcapng>        Extract 8 flow features, DPI & J48 predictions");
            println!("  --predict-features <features.csv>   Run J48 on the same feature CSV as Weka");
        }
        other => {
            eprintln!("Unknown option: {}. Run with --help for usage.", other);
            std::process::exit(2);
        }
    }
}

fn predict_features(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut input = csv::Reader::from_path(path)?;
    let mut header = input.headers()?.clone();
    let mut columns = [0; 8];
    for (index, name) in [
        "ackpush_ratio", "bpp", "ppf", "ppm", "request_ratio",
        "syn_ratio", "rst_ratio", "fin_ratio",
    ].iter().enumerate() {
        columns[index] = header.iter().position(|field| field == *name)
            .ok_or_else(|| format!("Missing feature column: {name}"))?;
    }
    if header.iter().any(|field| field == "prediction") {
        return Err("Input already has a prediction column".into());
    }
    header.push_field("prediction");
    let mut output = csv::Writer::from_writer(std::io::stdout().lock());
    output.write_record(&header)?;
    for (index, record) in input.records().enumerate() {
        let mut record = record?;
        let mut features = [0.0_f64; 8];
        for (value, column) in features.iter_mut().zip(columns) {
            *value = record[column].parse()?;
            if !value.is_finite() {
                return Err(format!("Invalid numeric feature on input row {}", index + 2).into());
            }
        }
        record.push_field(traffic_model::predict(features));
        output.write_record(&record)?;
    }
    output.flush()?;
    Ok(())
}

fn run_gui() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{GetConsoleProcessList, GetConsoleWindow};
        use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};
        unsafe {
            let mut console_pid = 0;
            if GetConsoleProcessList(&mut console_pid, 1) == 1
                && console_pid == std::process::id()
            {
                let hwnd = GetConsoleWindow();
                if !hwnd.is_null() {
                    ShowWindow(hwnd, SW_HIDE);
                }
            }
        }
    }
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1260.0, 760.0])
            .with_min_inner_size([820.0, 540.0])
            .with_title("CryptoMinerDetector"),
        ..Default::default()
    };
    if let Err(err) = eframe::run_native(
        "CryptoMinerDetector",
        options,
        Box::new(|cc| Ok(Box::new(DetectorGuiApp::new(cc)))),
    ) {
        eprintln!("GUI error: {}", err);
    }
}

fn run_headless() {
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        run_monitor_loop(stop, tx);
    });

    while let Ok(ev) = rx.recv() {
        match ev {
            AppEvent::Info(msg) | AppEvent::Stopped(msg) => {
                println!("{}", msg);
            }
            AppEvent::Alert {
                alert,
                prev_score,
                score_changed,
                ..
            } => {
                if score_changed {
                    match prev_score {
                        None => println!("[NEW] {}", format_alert(&alert)),
                        Some(prev) => println!(
                            "[CHG prev={}->{}] {}",
                            prev,
                            alert.score,
                            format_alert(&alert)
                        ),
                    }
                }
            }
            _ => {}
        }
    }
    let _ = handle.join();
}

fn inspect_pid(pid: u32, log_path: &Path) -> i32 {
    let Ok(file) = File::open(log_path) else {
        println!("Không tìm thấy snapshot hợp lệ trong: {}", log_path.display());
        return 2;
    };
    let reader = BufReader::new(file);
    let mut latest: Option<SystemSnapshot> = None;
    for line in reader.lines() {
        if let Ok(text) = line {
            if let Ok(snap) = serde_json::from_str::<SystemSnapshot>(&text) {
                if snap.event_type == "system_snapshot" {
                    latest = Some(snap);
                }
            }
        }
    }
    let Some(snapshot) = latest else {
        println!("Không tìm thấy snapshot hợp lệ trong: {}", log_path.display());
        return 2;
    };
    let Some(proc) = snapshot.processes.iter().find(|p| p.pid == pid) else {
        println!(
            "PID {} không có trong snapshot mới nhất ({}).",
            pid, snapshot.timestamp
        );
        return 1;
    };

    println!("=== Process from latest snapshot ===");
    println!("Timestamp: {}", snapshot.timestamp);
    println!("Hostname: {}", snapshot.hostname);
    println!("pid: {}", proc.pid);
    println!("ppid: {:?}", proc.ppid);
    println!("name: {}", proc.name);
    println!("exe: {}", proc.exe);
    println!("username: {:?}", proc.username);
    println!("status: {}", proc.status);
    println!("cpu_percent: {:.1}", proc.cpu_percent);
    println!("memory_percent: {:.2}", proc.memory_percent);
    println!("create_time: {}", proc.create_time);

    let conns: Vec<_> = snapshot
        .connections
        .iter()
        .filter(|c| c.pid == Some(pid))
        .collect();
    println!("Connections ({}):", conns.len());
    for c in conns {
        println!(
            "  {} {} -> {}",
            c.status,
            c.local_address.as_deref().unwrap_or("—"),
            c.remote_address.as_deref().unwrap_or("—")
        );
    }
    0
}

fn review_logs(snapshot_path: &Path, alert_path: &Path) -> i32 {
    let mut snapshots = Vec::new();
    let mut bad_snapshots = 0;
    if let Ok(f) = File::open(snapshot_path) {
        for line in BufReader::new(f).lines().flatten() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<SystemSnapshot>(&line) {
                Ok(s) if s.event_type == "system_snapshot" => snapshots.push(s),
                _ => bad_snapshots += 1,
            }
        }
    }

    let mut alerts = Vec::new();
    let mut bad_alerts = 0;
    let mut sev_counts: HashMap<String, usize> = HashMap::new();
    if let Ok(f) = File::open(alert_path) {
        for line in BufReader::new(f).lines().flatten() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<DetectionAlert>(&line) {
                Ok(a) if a.event_type == "detection_alert" => {
                    *sev_counts.entry(a.severity.to_lowercase()).or_insert(0) += 1;
                    alerts.push(a);
                }
                _ => bad_alerts += 1,
            }
        }
    }

    println!("=== CryptoMinerDetector log review (Rust read-only) ===");
    println!("Snapshot file: {}", snapshot_path.display());
    println!("Alert file: {}", alert_path.display());
    println!("Valid snapshots: {}", snapshots.len());
    if let (Some(first), Some(last)) = (snapshots.first(), snapshots.last()) {
        println!("Snapshot time range: {} to {}", first.timestamp, last.timestamp);
        println!("Latest host: {}", last.hostname);
    }
    println!("Valid alerts: {}", alerts.len());
    println!(
        "Severity counts: high={}, medium={}, low={}",
        sev_counts.get("high").copied().unwrap_or(0),
        sev_counts.get("medium").copied().unwrap_or(0),
        sev_counts.get("low").copied().unwrap_or(0)
    );
    println!("Snapshots parse issues: malformed={}", bad_snapshots);
    println!("Alerts parse issues: malformed={}", bad_alerts);

    if snapshots.is_empty() && alerts.is_empty() {
        1
    } else {
        0
    }
}
