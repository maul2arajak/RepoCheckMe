use crate::filters::{is_git_metadata, is_zip_slip};
use crate::integrations::is_on_path;
use serde_json::{json, Value};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::process::Command;

const MAX_EXTRACT_FILES: usize = 2000;
const MAX_EXTRACT_BYTES: u64 = 100 * 1024 * 1024;
const MAX_SINGLE_FILE: u64 = 25 * 1024 * 1024;
const ENGINE_TIMEOUT_SECS: u64 = 30;
const CLAMAV_SIGNATURE_MAX_AGE_SECS: u64 = 48 * 60 * 60;
/// ClamAV perlu waktu memuat database; bisa diatur lewat CLAMAV_TIMEOUT_SECS.
fn clamav_timeout() -> u64 {
    std::env::var("CLAMAV_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(180)
}
const YARA_RULE_FILE: &str = "rules/repocheckme.yar";

#[derive(Debug, Default)]
pub struct ExtractionSummary {
    pub extracted_files: usize,
    pub skipped_files: usize,
    pub excluded_files: usize,
    pub truncated: bool,
}

impl ExtractionSummary {
    fn is_complete(&self) -> bool {
        !self.truncated && self.skipped_files == 0 && self.excluded_files == 0
    }
}

/// Mengekstrak file ZIP secara aman ke folder sementara (mencegah Zip Slip, zip bomb, dan `.git/`).
pub fn safe_extract_with_report(data: &[u8], dest: &Path) -> Result<ExtractionSummary, String> {
    let mut zip =
        zip::ZipArchive::new(Cursor::new(data)).map_err(|_| "File ZIP tidak valid".to_string())?;
    let mut summary = ExtractionSummary::default();
    let mut total_bytes = 0u64;

    for i in 0..zip.len() {
        if summary.extracted_files >= MAX_EXTRACT_FILES {
            summary.truncated = true;
            break;
        }
        let entry = match zip.by_index(i) {
            Ok(e) => e,
            Err(_) => {
                summary.skipped_files += 1;
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }
        if entry.encrypted() {
            summary.skipped_files += 1;
            continue;
        }
        let raw_name = entry.name().to_string();
        if is_zip_slip(&raw_name) {
            summary.skipped_files += 1;
            continue;
        }
        if is_git_metadata(&raw_name.to_lowercase()) {
            summary.excluded_files += 1;
            continue;
        }
        let entry_size = entry.size();
        if entry_size > MAX_SINGLE_FILE {
            summary.skipped_files += 1;
            continue;
        }
        total_bytes = total_bytes.saturating_add(entry_size);
        if total_bytes > MAX_EXTRACT_BYTES {
            summary.truncated = true;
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
            summary.skipped_files += 1;
            continue;
        }
        let out_path = dest.join(clean);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|_| "Gagal menyiapkan folder ekstraksi scanner.".to_string())?;
        }
        let mut buf = Vec::new();
        if entry
            .take(MAX_SINGLE_FILE + 1)
            .read_to_end(&mut buf)
            .is_err()
            || (buf.len() as u64) > MAX_SINGLE_FILE
        {
            summary.skipped_files += 1;
            continue;
        }
        fs::write(&out_path, buf)
            .map_err(|_| "Gagal menulis file sementara scanner.".to_string())?;
        summary.extracted_files += 1;
    }
    Ok(summary)
}

async fn run_cmd(
    bin: &str,
    args: &[&str],
    secs: u64,
) -> Result<(Option<i32>, String, String), String> {
    let fut = Command::new(bin).args(args).kill_on_drop(true).output();
    let output = tokio::time::timeout(Duration::from_secs(secs), fut)
        .await
        .map_err(|_| format!("{bin} timeout (>{secs}s)"))?
        .map_err(|e| format!("Gagal menjalankan {bin}: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    Ok((output.status.code(), stdout, stderr))
}

pub(crate) fn clamav_signature_info(version_output: &str, now: SystemTime) -> Value {
    let mut parts = version_output.trim().splitn(3, '/');
    let _engine_version = parts.next();
    let Some(database_version) = parts.next().map(str::trim) else {
        return json!({
            "status": "unknown",
            "message": "Versi database signature ClamAV tidak dapat dibaca.",
        });
    };
    let Some(database_date) = parts.next() else {
        return json!({
            "status": "unknown",
            "message": "Tanggal database signature ClamAV tidak tersedia.",
        });
    };
    let Some((published_at, published_at_unix)) = parse_clamav_database_date(database_date) else {
        return json!({
            "status": "unknown",
            "database_version": database_version,
            "message": "Format tanggal database signature ClamAV tidak dikenali.",
        });
    };
    let Ok(now_unix) = now.duration_since(UNIX_EPOCH) else {
        return json!({
            "status": "unknown",
            "database_version": database_version,
            "published_at": published_at,
            "message": "Waktu sistem tidak valid.",
        });
    };
    let now_unix = now_unix.as_secs();
    if published_at_unix > now_unix {
        return json!({
            "status": "unknown",
            "database_version": database_version,
            "published_at": published_at,
            "message": "Waktu database signature berada di masa depan; periksa jam sistem.",
        });
    }

    let age_secs = now_unix - published_at_unix;
    json!({
        "status": if age_secs <= CLAMAV_SIGNATURE_MAX_AGE_SECS { "fresh" } else { "stale" },
        "database_version": database_version,
        "published_at": published_at,
        "age_hours": age_secs.div_ceil(3600),
        "max_age_hours": CLAMAV_SIGNATURE_MAX_AGE_SECS / 3600,
    })
}

fn parse_clamav_database_date(date: &str) -> Option<(String, u64)> {
    let parts: Vec<&str> = date.split_whitespace().collect();
    if parts.len() != 5 {
        return None;
    }

    let month = match parts[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day: u32 = parts[2].parse().ok()?;
    let year: i64 = parts[4].parse().ok()?;
    if !(1970..=9999).contains(&year) || day == 0 || day > days_in_month(year, month) {
        return None;
    }

    let time: Vec<u32> = parts[3]
        .split(':')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    if time.len() != 3 || time[0] > 23 || time[1] > 59 || time[2] > 59 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let timestamp = days
        .checked_mul(86_400)?
        .checked_add(i64::from(time[0] * 3600 + time[1] * 60 + time[2]))?;
    let timestamp = u64::try_from(timestamp).ok()?;
    Some((
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            time[0], time[1], time[2]
        ),
        timestamp,
    ))
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - if month <= 2 { 1 } else { 0 };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let adjusted_month = i64::from(month) + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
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
    match run_cmd(
        "yr",
        &["scan", "-r", &rule_str, &dir_str],
        ENGINE_TIMEOUT_SECS,
    )
    .await
    {
        Ok((Some(0), stdout, _)) => {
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
        Ok(_) => {
            json!({ "status": "error", "findings_count": 0, "matches": [], "message": "yr gagal dijalankan" })
        }
        Err(msg) => {
            json!({ "status": "error", "findings_count": 0, "matches": [], "message": msg })
        }
    }
}

async fn run_clamav(scan_dir: &Path) -> Value {
    if !is_on_path("clamscan") {
        return json!({
            "status": "not_installed",
            "infected_count": 0,
            "infected": [],
            "signature": {
                "status": "unknown",
                "message": "Database signature tidak dapat diperiksa tanpa ClamAV.",
            },
            "message": "Binary `clamscan` (ClamAV) belum terpasang di PATH.",
        });
    }
    let dir_str = scan_dir.to_string_lossy();
    let version_args = ["--version"];
    let scan_args = ["--no-summary", "--infected", "-r", dir_str.as_ref()];
    let (version_result, scan_result) = tokio::join!(
        run_cmd("clamscan", &version_args, ENGINE_TIMEOUT_SECS),
        run_cmd("clamscan", &scan_args, clamav_timeout())
    );
    let signature = match version_result {
        Ok((Some(0), stdout, _)) => clamav_signature_info(&stdout, SystemTime::now()),
        Ok((_, _, stderr)) => json!({
            "status": "unknown",
            "message": stderr.trim().chars().take(120).collect::<String>(),
        }),
        Err(message) => json!({ "status": "unknown", "message": message }),
    };
    let mut result = match scan_result {
        Ok((code, stdout, stderr)) => match code {
            Some(0) => json!({
                "status": "ok",
                "infected_count": 0,
                "infected": [],
            }),
            Some(1) => {
                let infected_count = stdout
                    .lines()
                    .filter(|line| line.trim_end().ends_with(" FOUND"))
                    .count();
                let infected = parse_clamav_infections(&stdout, scan_dir);
                json!({
                    "status": "ok",
                    "infected_count": infected_count.max(1),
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
        Err(msg) => {
            json!({ "status": "error", "infected_count": 0, "infected": [], "message": msg })
        }
    };
    result["signature"] = signature;
    result
}

pub(crate) fn parse_clamav_infections(stdout: &str, scan_dir: &Path) -> Vec<Value> {
    stdout
        .lines()
        .filter_map(|line| {
            let detection = line.trim().strip_suffix(" FOUND")?;
            let (scanned_path, signature) = detection.rsplit_once(": ")?;
            let path = Path::new(scanned_path)
                .strip_prefix(scan_dir)
                .ok()
                .map(|relative| relative.to_string_lossy().replace('\\', "/"));
            Some(json!({
                "path": path,
                "signature": signature.trim(),
            }))
        })
        .take(30)
        .collect()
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
        ENGINE_TIMEOUT_SECS,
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
        Err(msg) => {
            json!({ "status": "error", "findings_count": 0, "findings": [], "message": msg })
        }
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
        &[
            "scan",
            "--quiet",
            "--json",
            "--config",
            "auto",
            "--no-git-ignore",
            &dir_str,
        ],
        ENGINE_TIMEOUT_SECS,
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
        Err(msg) => {
            json!({ "status": "error", "findings_count": 0, "findings": [], "message": msg })
        }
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
            "extraction": {
                "status": "not_run",
                "files_scanned": 0,
                "skipped_files": 0,
                "excluded_files": 0,
                "message": "Engine antivirus lokal tidak terpasang.",
            },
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
                "signature": {
                    "status": "unknown",
                    "message": "Database signature tidak dapat diperiksa tanpa ClamAV.",
                },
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
                "extraction": {
                    "status": "error",
                    "files_scanned": 0,
                    "skipped_files": 0,
                    "excluded_files": 0,
                    "message": "Gagal membuat folder sementara.",
                },
                "yara_x": { "status": "error", "message": "Gagal membuat folder sementara." },
                "clamav": { "status": "error", "message": "Gagal membuat folder sementara." },
                "gitleaks": { "status": "error", "message": "Gagal membuat folder sementara." },
                "semgrep": { "status": "error", "message": "Gagal membuat folder sementara." },
            });
        }
    };

    let tmp_path = tmp.path().to_path_buf();
    let extraction =
        match tokio::task::spawn_blocking(move || safe_extract_with_report(&data, &tmp_path)).await
        {
            Ok(Ok(summary)) => summary,
            _ => {
                return json!({
                    "extraction": {
                        "status": "error",
                        "files_scanned": 0,
                        "skipped_files": 0,
                        "excluded_files": 0,
                        "message": "Ekstraksi sementara gagal.",
                    },
                    "yara_x": { "status": "error", "message": "Ekstraksi sementara gagal." },
                    "clamav": { "status": "error", "message": "Ekstraksi sementara gagal." },
                    "gitleaks": { "status": "error", "message": "Ekstraksi sementara gagal." },
                    "semgrep": { "status": "error", "message": "Ekstraksi sementara gagal." },
                });
            }
        };

    let dir = tmp.path();
    let (yara_x, clamav, gitleaks, semgrep) = tokio::join!(
        run_yara_x(dir),
        run_clamav(dir),
        run_gitleaks(dir),
        run_semgrep(dir),
    );

    json!({
        "extraction": {
            "status": if extraction.is_complete() { "complete" } else { "limited" },
            "files_scanned": extraction.extracted_files,
            "skipped_files": extraction.skipped_files,
            "excluded_files": extraction.excluded_files,
            "truncated": extraction.truncated,
            "limits": {
                "max_files": MAX_EXTRACT_FILES,
                "max_total_bytes": MAX_EXTRACT_BYTES,
                "max_single_file_bytes": MAX_SINGLE_FILE,
            }
        },
        "yara_x": yara_x,
        "clamav": clamav,
        "gitleaks": gitleaks,
        "semgrep": semgrep,
    })
}
