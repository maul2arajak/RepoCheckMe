use crate::filters::{is_git_metadata, is_zip_slip};
use crate::integrations::is_on_path;
use serde_json::{json, Value};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

const MAX_EXTRACT_FILES: usize = 2000;
const MAX_EXTRACT_BYTES: u64 = 100 * 1024 * 1024;
const MAX_SINGLE_FILE: u64 = 10 * 1024 * 1024;
const ENGINE_TIMEOUT_SECS: u64 = 30;
const YARA_RULE_FILE: &str = "rules/repocheckme.yar";

/// Mengekstrak file ZIP secara aman ke folder sementara (mencegah Zip Slip, zip bomb, dan `.git/`).
pub fn safe_extract_to_dir(data: &[u8], dest: &Path) -> Result<usize, String> {
    let mut zip = zip::ZipArchive::new(Cursor::new(data)).map_err(|_| "File ZIP tidak valid".to_string())?;
    let mut extracted = 0usize;
    let mut total_bytes = 0u64;

    for i in 0..zip.len() {
        if extracted >= MAX_EXTRACT_FILES {
            break;
        }
        let entry = match zip.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if entry.is_dir() || entry.encrypted() {
            continue;
        }
        let raw_name = entry.name().to_string();
        if is_zip_slip(&raw_name) || is_git_metadata(&raw_name.to_lowercase()) {
            continue;
        }
        let entry_size = entry.size();
        if entry_size > MAX_SINGLE_FILE {
            continue;
        }
        total_bytes = total_bytes.saturating_add(entry_size);
        if total_bytes > MAX_EXTRACT_BYTES {
            break;
        }

        // Susun ulang komponen path hanya dengan Normal segments untuk keamanan ganda.
        let mut clean = PathBuf::new();
        for comp in Path::new(&raw_name).components() {
            if let Component::Normal(part) = comp {
                clean.push(part);
            }
        }
        if clean.as_os_str().is_empty() {
            continue;
        }
        let out_path = dest.join(clean);
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut buf = Vec::new();
        if entry.take(MAX_SINGLE_FILE + 1).read_to_end(&mut buf).is_ok() && (buf.len() as u64) <= MAX_SINGLE_FILE {
            if fs::write(&out_path, buf).is_ok() {
                extracted += 1;
            }
        }
    }
    Ok(extracted)
}

async fn run_cmd(bin: &str, args: &[&str]) -> Result<(Option<i32>, String, String), String> {
    let fut = Command::new(bin).args(args).kill_on_drop(true).output();
    let output = tokio::time::timeout(Duration::from_secs(ENGINE_TIMEOUT_SECS), fut)
        .await
        .map_err(|_| format!("{bin} timeout (>{ENGINE_TIMEOUT_SECS}s)"))?
        .map_err(|e| format!("Gagal menjalankan {bin}: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    Ok((output.status.code(), stdout, stderr))
}

fn resolve_yara_rule_path() -> Option<PathBuf> {
    let direct = PathBuf::from(YARA_RULE_FILE);
    if direct.is_file() {
        return Some(direct);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let nearby = dir.join(YARA_RULE_FILE);
            if nearby.is_file() {
                return Some(nearby);
            }
        }
    }
    None
}

async fn run_yara_x(scan_dir: &Path) -> Value {
    if !is_on_path("yr") {
        return json!({
            "status": "not_installed",
            "findings_count": 0,
            "matches": [],
            "message": "Binary `yr` (YARA-X) belum terpasang di PATH. File rule siap di rules/repocheckme.yar.",
        });
    }
    let Some(rule_path) = resolve_yara_rule_path() else {
        return json!({
            "status": "missing_rules",
            "findings_count": 0,
            "matches": [],
            "message": "File rules/repocheckme.yar tidak ditemukan.",
        });
    };
    let rule_str = rule_path.to_string_lossy();
    let dir_str = scan_dir.to_string_lossy();
    match run_cmd("yr", &["scan", "-r", &rule_str, &dir_str]).await {
        Ok((_, stdout, _)) => {
            let matches: Vec<Value> = stdout
                .lines()
                .filter(|l| !l.trim().is_empty())
                .take(30)
                .map(|line| {
                    let mut parts = line.splitn(2, ' ');
                    json!({
                        "rule": parts.next().unwrap_or("unknown"),
                        "file": parts.next().unwrap_or("").trim(),
                    })
                })
                .collect();
            json!({
                "status": "ok",
                "findings_count": matches.len(),
                "matches": matches,
            })
        }
        Err(msg) => json!({ "status": "error", "findings_count": 0, "matches": [], "message": msg }),
    }
}

async fn run_clamav(scan_dir: &Path) -> Value {
    if !is_on_path("clamscan") {
        return json!({
            "status": "not_installed",
            "infected_count": 0,
            "infected": [],
            "message": "Binary `clamscan` (ClamAV) belum terpasang di PATH.",
        });
    }
    let dir_str = scan_dir.to_string_lossy();
    match run_cmd("clamscan", &["--no-summary", "--infected", "-r", &dir_str]).await {
        Ok((code, stdout, stderr)) => match code {
            Some(0) => json!({
                "status": "ok",
                "infected_count": 0,
                "infected": [],
            }),
            Some(1) => {
                let infected: Vec<String> = stdout
                    .lines()
                    .filter(|l| l.ends_with("FOUND"))
                    .take(30)
                    .map(|l| l.trim().to_string())
                    .collect();
                json!({
                    "status": "ok",
                    "infected_count": infected.len().max(1),
                    "infected": infected,
                })
            }
            _ => json!({
                "status": "error",
                "infected_count": 0,
                "infected": [],
                "message": stderr.trim().chars().take(120).collect::<String>(),
            }),
        },
        Err(msg) => json!({ "status": "error", "infected_count": 0, "infected": [], "message": msg }),
    }
}

async fn run_gitleaks(scan_dir: &Path) -> Value {
    if !is_on_path("gitleaks") {
        return json!({
            "status": "not_installed",
            "findings_count": 0,
            "findings": [],
            "message": "Binary `gitleaks` belum terpasang di PATH.",
        });
    }
    let dir_str = scan_dir.to_string_lossy();
    match run_cmd(
        "gitleaks",
        &[
            "dir",
            "--no-banner",
            "--redact",
            "--exit-code",
            "0",
            "--report-format",
            "json",
            "--report-path",
            "-",
            &dir_str,
        ],
    )
    .await
    {
        Ok((_, stdout, _)) => {
            let parsed: Vec<Value> = serde_json::from_str(&stdout).unwrap_or_default();
            let findings: Vec<Value> = parsed
                .iter()
                .take(30)
                .map(|item| {
                    json!({
                        "rule": item["RuleID"].as_str().unwrap_or(""),
                        "file": item["File"].as_str().unwrap_or(""),
                        "line": item["StartLine"].as_u64().unwrap_or(0),
                    })
                })
                .collect();
            json!({
                "status": "ok",
                "findings_count": parsed.len(),
                "findings": findings,
            })
        }
        Err(msg) => json!({ "status": "error", "findings_count": 0, "findings": [], "message": msg }),
    }
}

async fn run_semgrep(scan_dir: &Path) -> Value {
    if !is_on_path("semgrep") {
        return json!({
            "status": "not_installed",
            "findings_count": 0,
            "findings": [],
            "message": "Binary `semgrep` belum terpasang di PATH.",
        });
    }
    let dir_str = scan_dir.to_string_lossy();
    match run_cmd(
        "semgrep",
        &["scan", "--quiet", "--json", "--config", "auto", "--no-git-ignore", &dir_str],
    )
    .await
    {
        Ok((_, stdout, _)) => {
            let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|_| json!({}));
            let results = parsed["results"].as_array().cloned().unwrap_or_default();
            let findings: Vec<Value> = results
                .iter()
                .take(30)
                .map(|item| {
                    json!({
                        "rule": item["check_id"].as_str().unwrap_or(""),
                        "file": item["path"].as_str().unwrap_or(""),
                        "line": item["start"]["line"].as_u64().unwrap_or(0),
                        "severity": item["extra"]["severity"].as_str().unwrap_or("WARNING"),
                    })
                })
                .collect();
            json!({
                "status": "ok",
                "findings_count": results.len(),
                "findings": findings,
            })
        }
        Err(msg) => json!({ "status": "error", "findings_count": 0, "findings": [], "message": msg }),
    }
}

/// Menjalankan semua CLI keamanan lokal yang tersedia (YARA-X, ClamAV, Gitleaks, Semgrep).
/// Folder sementara hanya dibuat jika minimal satu tool lokal benar-benar terpasang.
pub async fn run_local_cli_engines(data: Vec<u8>) -> Value {
    let any_installed = is_on_path("yr")
        || is_on_path("clamscan")
        || is_on_path("gitleaks")
        || is_on_path("semgrep");

    if !any_installed {
        return json!({
            "yara_x": {
                "status": "not_installed",
                "findings_count": 0,
                "matches": [],
                "message": "Binary `yr` (YARA-X) belum terpasang di PATH. File rule siap di rules/repocheckme.yar.",
            },
            "clamav": {
                "status": "not_installed",
                "infected_count": 0,
                "infected": [],
                "message": "Binary `clamscan` (ClamAV) belum terpasang di PATH.",
            },
            "gitleaks": {
                "status": "not_installed",
                "findings_count": 0,
                "findings": [],
                "message": "Binary `gitleaks` belum terpasang di PATH.",
            },
            "semgrep": {
                "status": "not_installed",
                "findings_count": 0,
                "findings": [],
                "message": "Binary `semgrep` belum terpasang di PATH.",
            },
        });
    }

    let tmp = match tempfile::tempdir() {
        Ok(t) => t,
        Err(_) => {
            return json!({
                "yara_x": { "status": "error", "message": "Gagal membuat folder sementara." },
                "clamav": { "status": "error", "message": "Gagal membuat folder sementara." },
                "gitleaks": { "status": "error", "message": "Gagal membuat folder sementara." },
                "semgrep": { "status": "error", "message": "Gagal membuat folder sementara." },
            });
        }
    };

    let tmp_path = tmp.path().to_path_buf();
    let extract_res = tokio::task::spawn_blocking(move || safe_extract_to_dir(&data, &tmp_path)).await;
    if !matches!(extract_res, Ok(Ok(_))) {
        return json!({
            "yara_x": { "status": "error", "message": "Ekstraksi sementara gagal." },
            "clamav": { "status": "error", "message": "Ekstraksi sementara gagal." },
            "gitleaks": { "status": "error", "message": "Ekstraksi sementara gagal." },
            "semgrep": { "status": "error", "message": "Ekstraksi sementara gagal." },
        });
    }

    let dir = tmp.path();
    let (yara_x, clamav, gitleaks, semgrep) = tokio::join!(
        run_yara_x(dir),
        run_clamav(dir),
        run_gitleaks(dir),
        run_semgrep(dir),
    );

    json!({
        "yara_x": yara_x,
        "clamav": clamav,
        "gitleaks": gitleaks,
        "semgrep": semgrep,
    })
}
