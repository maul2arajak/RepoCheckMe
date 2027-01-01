use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

pub fn is_on_path(bin: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        let candidate = dir.join(bin);
        if Path::new(&candidate).is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{bin}.exe"));
            if Path::new(&exe).is_file() {
                return true;
            }
            let cmd = dir.join(format!("{bin}.cmd"));
            if Path::new(&cmd).is_file() {
                return true;
            }
        }
        false
    })
}

/// Mengecek ketersediaan tool keamanan eksternal di PATH (untuk persiapan Tahap 2+).
pub fn detect_local_engines() -> Value {
    json!({
        "yara_x": { "installed": is_on_path("yr"), "binary": "yr", "stage": "Tahap 2" },
        "clamav": { "installed": is_on_path("clamscan"), "binary": "clamscan", "stage": "Tahap 2" },
        "osv_scanner_cli": { "installed": is_on_path("osv-scanner"), "binary": "osv-scanner", "stage": "Tahap 1 (API aktif)" },
        "gitleaks": { "installed": is_on_path("gitleaks"), "binary": "gitleaks", "stage": "Tahap 2" },
        "semgrep": { "installed": is_on_path("semgrep"), "binary": "semgrep", "stage": "Tahap 3" },
    })
}

fn get_vt_api_key() -> Option<String> {
    std::env::var("VIRUSTOTAL_API_KEY")
        .or_else(|_| std::env::var("VT_API_KEY"))
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
}

pub fn virustotal_configured() -> bool {
    get_vt_api_key().is_some()
}

/// Cek reputasi hash SHA-256 ke VirusTotal API v3 jika `VIRUSTOTAL_API_KEY` (atau `VT_API_KEY`) diset.
pub async fn check_virustotal_hash(sha256: &str) -> Value {
    let Some(api_key) = get_vt_api_key() else {
        return json!({
            "status": "unconfigured",
            "message": "Set environment variable VIRUSTOTAL_API_KEY atau VT_API_KEY untuk mengaktifkan cek hash VirusTotal v3.",
        });
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("RepoCheckMe/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            return json!({ "status": "offline", "message": "Gagal membuat koneksi VirusTotal." })
        }
    };

    let url = format!("https://www.virustotal.com/api/v3/files/{sha256}");
    let res = match client.get(url).header("x-apikey", api_key).send().await {
        Ok(r) => r,
        Err(_) => {
            return json!({ "status": "offline", "message": "Tidak bisa menghubungi VirusTotal API." })
        }
    };

    if res.status() == reqwest::StatusCode::NOT_FOUND {
        return json!({
            "status": "not_found",
            "malicious": 0,
            "suspicious": 0,
            "total": 0,
            "message": "Hash belum pernah tercatat di database VirusTotal.",
        });
    }
    if !res.status().is_success() {
        return json!({
            "status": "error",
            "message": format!("VirusTotal API mengembalikan status {}.", res.status().as_u16()),
        });
    }

    let Ok(body) = res.json::<Value>().await else {
        return json!({ "status": "error", "message": "Respons VirusTotal tidak valid." });
    };

    let stats = &body["data"]["attributes"]["last_analysis_stats"];
    let malicious = stats["malicious"].as_u64().unwrap_or(0);
    let suspicious = stats["suspicious"].as_u64().unwrap_or(0);
    let harmless = stats["harmless"].as_u64().unwrap_or(0);
    let undetected = stats["undetected"].as_u64().unwrap_or(0);
    let total = malicious + suspicious + harmless + undetected;

    json!({
        "status": "ok",
        "malicious": malicious,
        "suspicious": suspicious,
        "total": total,
        "permalink": format!("https://www.virustotal.com/gui/file/{sha256}"),
    })
}

/// Cek skor reputasi praktik keamanan repo dari OpenSSF Scorecard API publik (tanpa API key).
pub async fn check_openssf_scorecard(owner: &str, repo: &str) -> Value {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent(concat!("RepoCheckMe/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            return json!({ "status": "offline", "message": "Gagal membuat koneksi Scorecard." })
        }
    };

    let url = format!("https://api.securityscorecards.dev/projects/github.com/{owner}/{repo}");
    let res = match client.get(url).send().await {
        Ok(r) => r,
        Err(_) => {
            return json!({ "status": "offline", "message": "Tidak bisa menghubungi OpenSSF Scorecard API." })
        }
    };

    if res.status() == reqwest::StatusCode::NOT_FOUND {
        return json!({
            "status": "not_indexed",
            "message": "Repositori belum terindeks oleh OpenSSF Scorecard.",
        });
    }
    if !res.status().is_success() {
        return json!({
            "status": "error",
            "message": format!("Scorecard API mengembalikan status {}.", res.status().as_u16()),
        });
    }

    let Ok(body) = res.json::<Value>().await else {
        return json!({ "status": "error", "message": "Respons Scorecard tidak valid." });
    };

    let score = body["score"].as_f64();
    let date = body["date"].as_str().unwrap_or("");
    let checks: Vec<Value> = body["checks"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .take(8)
                .map(|c| {
                    json!({
                        "name": c["name"].as_str().unwrap_or(""),
                        "score": c["score"].as_i64().unwrap_or(-1),
                        "reason": c["reason"].as_str().unwrap_or(""),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    json!({
        "status": "ok",
        "score": score,
        "date": date,
        "checks": checks,
    })
}

/// Cek link di URLhaus. Aktif hanya jika URLHAUS_AUTH_KEY diisi. `None` berarti tidak dicek.
pub async fn check_urlhaus(link: &str) -> Option<bool> {
    let key = std::env::var("URLHAUS_AUTH_KEY")
        .ok()
        .filter(|k| !k.is_empty())?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .ok()?;
    // Body form-urlencoded disusun lewat Url agar karakter khusus ter-encode.
    let mut encoder = reqwest::Url::parse("http://x/").ok()?;
    encoder.query_pairs_mut().append_pair("url", link);
    let body: Value = client
        .post("https://urlhaus-api.abuse.ch/v1/url/")
        .header("Auth-Key", key)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(encoder.query().unwrap_or("").to_string())
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;
    match body["query_status"].as_str() {
        Some("ok") => Some(true),
        Some("no_results") => Some(false),
        _ => None,
    }
}
