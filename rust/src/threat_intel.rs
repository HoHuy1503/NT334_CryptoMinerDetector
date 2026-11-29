use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::models::{DetectionAlert, RuleIndicator};

const API_URL: &str = "https://mb-api.abuse.ch/api/v1/";
const NEGATIVE_CACHE_SECONDS: u64 = 3600;

#[derive(Debug, Clone)]
struct LookupResult {
    status: String,
    sha256: Option<String>,
    signature: Option<String>,
    first_seen: Option<String>,
    file_type: Option<String>,
}

struct CacheEntry {
    fingerprint: (u128, u64),
    submitted_at: Instant,
    result: Option<LookupResult>,
}

#[derive(Clone)]
pub struct ThreatIntelClient {
    api_key: Option<String>,
    cache: Arc<Mutex<HashMap<String, CacheEntry>>>,
}

impl ThreatIntelClient {
    pub fn new(api_key: Option<String>) -> Self {
        let cleaned = api_key
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        Self {
            api_key: cleaned,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn enabled(&self) -> bool {
        self.api_key.is_some()
    }

    pub fn enrich_alert(&self, mut alert: DetectionAlert) -> DetectionAlert {
        let Some(api_key) = self.api_key.clone() else {
            return alert;
        };
        if alert.executable_path.is_empty() {
            return alert;
        }
        let Ok(meta) = fs::metadata(&alert.executable_path) else {
            return alert;
        };
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let fingerprint = (mtime_ns, meta.len());
        let key = alert.executable_path.to_lowercase();
        let now = Instant::now();

        let mut cache_guard = match self.cache.lock() {
            Ok(g) => g,
            Err(_) => return alert,
        };

        let should_submit = match cache_guard.get(&key) {
            None => true,
            Some(entry) if entry.fingerprint != fingerprint => true,
            Some(entry) => {
                if let Some(ref res) = entry.result {
                    res.status != "known_malware"
                        && now.duration_since(entry.submitted_at).as_secs() >= NEGATIVE_CACHE_SECONDS
                } else {
                    false
                }
            }
        };

        if should_submit {
            cache_guard.insert(
                key.clone(),
                CacheEntry {
                    fingerprint,
                    submitted_at: now,
                    result: None,
                },
            );
            let cache_clone = Arc::clone(&self.cache);
            let exe_path = alert.executable_path.clone();
            thread::spawn(move || {
                let res = hash_and_lookup(&exe_path, &api_key);
                if let Ok(mut guard) = cache_clone.lock() {
                    if let Some(entry) = guard.get_mut(&key) {
                        if entry.fingerprint == fingerprint {
                            entry.result = Some(res);
                        }
                    }
                }
            });
            return alert;
        }

        if let Some(entry) = cache_guard.get(&key) {
            if let Some(ref res) = entry.result {
                if res.status == "known_malware" {
                    let already_present = alert
                        .indicators
                        .iter()
                        .any(|i| i.rule_id == "THREAT_INTEL_HASH_MATCH");
                    if !already_present {
                        alert.indicators.push(RuleIndicator {
                            rule_id: "THREAT_INTEL_HASH_MATCH".to_string(),
                            points: 60,
                            details: json!({
                                "sha256": res.sha256,
                                "signature": res.signature,
                                "first_seen": res.first_seen,
                                "file_type": res.file_type,
                                "note": "MalwareBazaar reports known malware reputation; this does not by itself prove crypto-mining activity.",
                            }),
                        });
                    }
                    alert.score = (alert.score + 60).min(100);
                    alert.severity = "high".to_string();
                }
            }
        }

        alert
    }
}

fn hash_and_lookup(executable: &str, api_key: &str) -> LookupResult {
    let Ok(mut file) = File::open(executable) else {
        return LookupResult {
            status: "unavailable".to_string(),
            sha256: None,
            signature: None,
            first_seen: None,
            file_type: None,
        };
    };

    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buffer[..n]),
            Err(_) => {
                return LookupResult {
                    status: "unavailable".to_string(),
                    sha256: None,
                    signature: None,
                    first_seen: None,
                    file_type: None,
                }
            }
        }
    }
    let sha256 = format!("{:x}", hasher.finalize());

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .build();
    let resp = agent
        .post(API_URL)
        .set("Auth-Key", api_key)
        .set("User-Agent", "CryptoMinerDetector-Rust/1.0")
        .send_form(&[("query", "get_info"), ("hash", &sha256)]);

    let Ok(response) = resp else {
        return LookupResult {
            status: "unavailable".to_string(),
            sha256: Some(sha256),
            signature: None,
            first_seen: None,
            file_type: None,
        };
    };

    let Ok(payload) = response.into_json::<Value>() else {
        return LookupResult {
            status: "unavailable".to_string(),
            sha256: Some(sha256),
            signature: None,
            first_seen: None,
            file_type: None,
        };
    };

    let query_status = payload.get("query_status").and_then(|v| v.as_str());
    if query_status == Some("hash_not_found") {
        return LookupResult {
            status: "not_found".to_string(),
            sha256: Some(sha256),
            signature: None,
            first_seen: None,
            file_type: None,
        };
    }

    if query_status == Some("ok") {
        if let Some(first) = payload
            .get("data")
            .and_then(|d| d.as_array())
            .and_then(|a| a.first())
        {
            return LookupResult {
                status: "known_malware".to_string(),
                sha256: Some(sha256),
                signature: first
                    .get("signature")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                first_seen: first
                    .get("first_seen")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                file_type: first
                    .get("file_type")
                    .and_then(|v| v.as_str())
                    .map(String::from),
            };
        }
    }

    LookupResult {
        status: "unavailable".to_string(),
        sha256: Some(sha256),
        signature: None,
        first_seen: None,
        file_type: None,
    }
}
