use crate::engines::run_local_cli_engines;
use crate::integrations::{
    check_openssf_scorecard, check_urlhaus, check_virustotal_hash, detect_local_engines,
    virustotal_configured,
};
use crate::jobs::JobQueue;
use crate::osv::scan_osv;
use crate::rules::RULES;
use crate::scanner::{scan_zip_with_deps, verdict_from_score};
use axum::{
    extract::{Multipart, Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;

pub const MAX_ZIP: usize = 25 * 1024 * 1024;
pub type Fail = (StatusCode, Json<Value>);

pub fn fail(msg: &str) -> Fail {
    (StatusCode::BAD_REQUEST, Json(json!({ "detail": msg })))
}

pub fn wrap_in_zip(name: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .filter(|n| !n.is_empty() && *n != "..")
        .unwrap_or("upload");
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    writer
        .start_file(base, options)
        .map_err(|_| "Gagal menyiapkan file".to_string())?;
    writer
        .write_all(data)
        .map_err(|_| "Gagal menyiapkan file".to_string())?;
    writer
        .finish()
        .map(|c| c.into_inner())
        .map_err(|_| "Gagal menyiapkan file".to_string())
}

async fn execute_full_scan(
    name: String,
    data: Vec<u8>,
    github_repo: Option<(String, String)>,
) -> Result<Value, String> {
    // File tunggal (PDF, Word, gambar, dll) dibungkus ZIP agar alurnya sama.
    let original = if data.starts_with(b"PK") && name.to_lowercase().ends_with(".zip") {
        None
    } else {
        Some((format!("{:x}", Sha256::digest(&data)), data.len()))
    };
    let data = match original {
        Some(_) if !name.to_lowercase().ends_with(".zip") => wrap_in_zip(&name, &data)?,
        _ => data,
    };
    let raw_for_cli = data.clone();
    let mut output = tokio::task::spawn_blocking(move || scan_zip_with_deps(name, &data))
        .await
        .map_err(|_| "Pemindaian gagal".to_string())?
        .map_err(|(_, body)| {
            body["detail"]
                .as_str()
                .unwrap_or("Pemindaian gagal")
                .to_string()
        })?;

    // Hash yang dilaporkan dan dicek di VirusTotal harus milik file asli.
    if let Some((sha, size)) = original {
        output.report["sha256"] = json!(sha.clone());
        output.report["size_bytes"] = json!(size);
        output.sha256 = sha;
    }

    let (osv_res, vt_res, scorecard_res, cli_res) = match github_repo {
        Some((owner, repo)) => {
            let (osv, vt, sc, cli) = tokio::join!(
                scan_osv(output.packages),
                check_virustotal_hash(&output.sha256),
                check_openssf_scorecard(&owner, &repo),
                run_local_cli_engines(raw_for_cli),
            );
            (osv, vt, sc, cli)
        }
        None => {
            let (osv, vt, cli) = tokio::join!(
                scan_osv(output.packages),
                check_virustotal_hash(&output.sha256),
                run_local_cli_engines(raw_for_cli),
            );
            (
                osv,
                vt,
                json!({
                    "status": "not_applicable",
                    "message": "OpenSSF Scorecard hanya tersedia saat memindai URL GitHub.",
                }),
                cli,
            )
        }
    };

    output.report["engines"] = json!({
        "static_rust": { "status": "ok", "rules_count": RULES.len() },
        "osv": osv_res,
        "virustotal": vt_res,
        "openssf_scorecard": scorecard_res,
        "yara_x": cli_res["yara_x"],
        "clamav": cli_res["clamav"],
        "gitleaks": cli_res["gitleaks"],
        "semgrep": cli_res["semgrep"],
        "local_extraction": cli_res["extraction"],
    });

    attach_clamav_findings(&mut output.report);
    apply_engine_scores(&mut output.report);
    check_qr_links(&mut output.report).await;

    if let Some(text) = crate::extras::explain(&output.report).await {
        output.report["ai_summary"] = json!(text);
    }
    if let Ok(db) = std::env::var("REPORT_DB") {
        let report = output.report.clone();
        if let Ok(Some(id)) =
            tokio::task::spawn_blocking(move || crate::extras::save(&db, &report)).await
        {
            output.report["report_id"] = json!(id);
        }
    }

    Ok(output.report)
}

pub(crate) fn attach_clamav_findings(report: &mut Value) -> usize {
    let infected = report["engines"]["clamav"]["infected"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut attached = 0;
    if let Some(files) = report["files"].as_array_mut() {
        for detection in &infected {
            let Some(path) = detection["path"].as_str() else {
                continue;
            };
            let path = path.replace('\\', "/");
            let Some(file) = files.iter_mut().find(|file| {
                file["path"]
                    .as_str()
                    .is_some_and(|file_path| file_path.replace('\\', "/") == path)
            }) else {
                continue;
            };
            let signature = detection["signature"].as_str().unwrap_or("Malware");
            let rule_name = format!("ClamAV: {signature}");
            let Some(findings) = file["findings"].as_array_mut() else {
                continue;
            };
            if findings
                .iter()
                .any(|finding| finding["ruleName"] == rule_name)
            {
                continue;
            }
            findings.push(json!({
                "ruleId": "CLAMAV_SIGNATURE",
                "ruleName": rule_name,
                "category": "malware",
                "confidence": "high",
                "severity": "critical",
                "weight": 100,
                "lineNumber": 0,
                "matchCount": 1,
                "snippet": format!("Signature ClamAV: {signature}"),
                "desc": "ClamAV mendeteksi signature malware pada file ini.",
            }));
            file["severity"] = json!("critical");
            attached += 1;
        }
    }

    let detection_count = report["engines"]["clamav"]["infected_count"]
        .as_u64()
        .unwrap_or(infected.len() as u64);
    if detection_count > 0 {
        let file_counts = report["files"].as_array().map(|files| {
            (
                files
                    .iter()
                    .filter(|file| file["severity"] == "critical")
                    .count(),
                files
                    .iter()
                    .filter(|file| file["severity"] == "warning")
                    .count(),
                files
                    .iter()
                    .filter(|file| file["severity"] == "clean")
                    .count(),
            )
        });
        if let Some((critical, warning, clean)) = file_counts {
            report["summary"]["critical_files"] = json!(critical);
            report["summary"]["warning_files"] = json!(warning);
            report["summary"]["clean_files"] = json!(clean);
        }
        let total_findings = report["summary"]["total_findings"]
            .as_u64()
            .unwrap_or(0)
            .saturating_add(detection_count);
        report["summary"]["total_findings"] = json!(total_findings);
        let malware_count = report["summary"]["categories"]["malware"]
            .as_u64()
            .unwrap_or(0)
            .saturating_add(detection_count);
        report["summary"]["categories"]["malware"] = json!(malware_count);
    }

    attached
}

/// Menaikkan skor minimum berdasarkan temuan engine, lalu menghitung ulang verdict.
pub fn apply_engine_scores(report: &mut Value) {
    let e = &report["engines"];
    let count = |name: &str, key: &str| e[name][key].as_u64().unwrap_or(0);
    let checks = [
        (
            count("clamav", "infected_count") > 0,
            100,
            "ClamAV mendeteksi malware",
        ),
        (
            count("virustotal", "malicious") > 0,
            100,
            "VirusTotal mendeteksi malware",
        ),
        (
            count("yara_x", "findings_count") > 0,
            70,
            "Cocok dengan aturan YARA-X",
        ),
        (
            count("gitleaks", "findings_count") > 0,
            40,
            "Gitleaks menemukan rahasia bocor",
        ),
        (
            count("semgrep", "findings_count") > 0,
            20,
            "Semgrep menemukan kode berisiko",
        ),
        (
            count("osv", "vulnerable_count") > 0,
            20,
            "Ada library dengan kerentanan (OSV)",
        ),
        (
            count("virustotal", "suspicious") > 0,
            20,
            "VirusTotal menandai mencurigakan",
        ),
        // Engine yang terpasang tetapi gagal tidak boleh berakhir sebagai SAFE.
        (
            ["clamav", "yara_x", "gitleaks", "semgrep"]
                .iter()
                .any(|n| e[*n]["status"] == "error"),
            20,
            "Ada engine yang gagal berjalan",
        ),
    ];
    let floor = checks
        .iter()
        .filter(|c| c.0)
        .map(|c| c.1)
        .max()
        .unwrap_or(0);
    let mut reasons: Vec<String> = checks
        .iter()
        .filter(|c| c.0)
        .map(|c| c.2.to_string())
        .collect();
    let mut top: Vec<(u64, String)> = report["files"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|f| f["findings"].as_array().into_iter().flatten())
        .filter_map(|f| {
            Some((
                f["weight"].as_u64().filter(|w| *w > 0)?,
                f["ruleName"].as_str()?.to_string(),
            ))
        })
        .collect();
    top.sort_by(|a, b| b.cmp(a));
    top.dedup_by(|a, b| a.1 == b.1);
    reasons.extend(top.into_iter().take(3).map(|t| t.1));
    let score = report["risk_score"].as_u64().unwrap_or(0).max(floor);
    let clamav_status = e["clamav"]["status"]
        .as_str()
        .unwrap_or("not_run")
        .to_string();
    let clamav_signature = e["clamav"]["signature"].as_object().map_or_else(
        || {
            json!({
                "status": "unknown",
                "message": "Informasi database signature ClamAV tidak tersedia.",
            })
        },
        |_| e["clamav"]["signature"].clone(),
    );
    let signature_status = clamav_signature["status"].as_str().unwrap_or("unknown");
    let mut limitations = Vec::new();
    if clamav_status != "ok" {
        limitations.push(match clamav_status.as_str() {
            "not_installed" => {
                "ClamAV belum terpasang; pemindaian antivirus signature tidak dilakukan."
            }
            "error" => "ClamAV gagal menyelesaikan pemindaian.",
            _ => "Status pemindaian ClamAV tidak dapat dipastikan.",
        });
    } else if signature_status != "fresh" {
        limitations.push(match signature_status {
            "stale" => "Database signature ClamAV berumur lebih dari 48 jam.",
            _ => "Umur database signature ClamAV tidak dapat diverifikasi.",
        });
    }

    let extraction = e["local_extraction"].clone();
    let extraction_status = extraction["status"].as_str().unwrap_or("not_reported");
    if extraction_status != "complete" && clamav_status == "ok" {
        limitations.push("Cakupan ekstraksi antivirus lokal tidak lengkap atau tidak diketahui.");
    } else if matches!(extraction_status, "limited" | "error") {
        limitations.push("Scanner antivirus lokal tidak dapat mengekstrak semua file.");
    }
    let static_skipped = report["summary"]["skipped_files"].as_u64().unwrap_or(0);
    if static_skipped > 0 {
        limitations.push("Sebagian file dilewati oleh analisis statis.");
    }
    let coverage_status = if limitations.is_empty() {
        "complete"
    } else {
        "limited"
    };

    report["risk_score"] = json!(score);
    report["risk_level"] = json!(crate::scoring::level(score));
    report["score_reasons"] = json!(reasons);
    report["scan_coverage"] = json!({
        "status": coverage_status,
        "limitations": limitations,
        "clamav_status": clamav_status,
        "clamav_signature": clamav_signature,
        "local_extraction": extraction,
        "static_files_scanned": report["summary"]["scanned_files"].as_u64().unwrap_or(0),
        "static_files_skipped": static_skipped,
    });
    report["verdict"] = if score < 20 && coverage_status == "limited" {
        json!("INCOMPLETE")
    } else {
        json!(verdict_from_score(score))
    };
}

/// Cek maksimal 5 link dari QR ke URLhaus; jika tercatat, skor menjadi 100.
async fn check_qr_links(report: &mut Value) {
    let links: Vec<String> = report["files"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|f| f["findings"].as_array().into_iter().flatten())
        .filter(|f| f["category"] == "qr")
        .filter_map(|f| f["snippet"].as_str())
        .filter(|s| s.starts_with("http"))
        .take(5)
        .map(String::from)
        .collect();
    for link in links {
        if check_urlhaus(&link).await == Some(true) {
            report["risk_score"] = json!(100);
            report["verdict"] = json!("DANGEROUS");
            report["risk_level"] = json!("Kritis");
            if let Some(r) = report["score_reasons"].as_array_mut() {
                r.insert(0, json!("Link QR tercatat berbahaya di URLhaus"));
            }
        }
    }
}

pub async fn get_report(AxumPath(id): AxumPath<String>) -> Result<Json<Value>, Fail> {
    let missing = || {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Laporan tidak ditemukan" })),
        )
    };
    let db = std::env::var("REPORT_DB").map_err(|_| missing())?;
    tokio::task::spawn_blocking(move || crate::extras::load(&db, &id))
        .await
        .ok()
        .flatten()
        .map(Json)
        .ok_or_else(missing)
}

async fn run_scan(
    name: String,
    data: Vec<u8>,
    github_repo: Option<(String, String)>,
) -> Result<Json<Value>, Fail> {
    execute_full_scan(name, data, github_repo)
        .await
        .map(Json)
        .map_err(|msg| fail(&msg))
}

async fn extract_zip_field(mut form: Multipart) -> Result<(String, Vec<u8>), Fail> {
    while let Some(field) = form.next_field().await.map_err(|_| fail("Upload gagal"))? {
        if field.name() == Some("file") {
            let name = field.file_name().unwrap_or("upload.zip").to_string();
            let data = field
                .bytes()
                .await
                .map_err(|_| fail("Upload gagal (maksimal 25 MB)"))?;
            return Ok((name, data.to_vec()));
        }
    }
    Err(fail("Field 'file' tidak ada"))
}

async fn download_github_zip(
    url: &str,
    branch: Option<&str>,
) -> Result<(String, String, String, Vec<u8>), Fail> {
    let (owner, repo, git_ref) = parse_github_url(url, branch)
        .ok_or_else(|| fail("Format URL tidak valid. Gunakan: https://github.com/user/repo"))?;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .user_agent(concat!("RepoCheckMe/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| fail("Gagal membuat koneksi"))?;

    let download_url = format!("https://codeload.github.com/{owner}/{repo}/zip/{git_ref}");
    let mut res = client
        .get(download_url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| fail("Repo atau branch tidak bisa diunduh (privat atau tidak ada?)"))?;

    let mut data = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| fail("Unduhan terputus"))? {
        data.extend_from_slice(&chunk);
        if data.len() > MAX_ZIP {
            return Err(fail("Repo lebih dari 25 MB"));
        }
    }

    Ok((owner, repo, git_ref, data))
}

pub async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "repocheckme",
        "version": env!("CARGO_PKG_VERSION"),
        "rules_count": RULES.len(),
        "integrations": {
            "osv_api": "enabled",
            "openssf_scorecard_api": "enabled",
            "virustotal_api": if virustotal_configured() { "configured" } else { "unconfigured" },
            "job_queue": "enabled",
        },
        "local_engines": detect_local_engines(),
    }))
}

pub async fn list_rules() -> Json<Value> {
    let items: Vec<Value> = RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "category": r.category,
                "confidence": r.confidence,
                "severity": r.severity,
                "weight": r.weight,
                "exts": r.exts,
                "desc": r.desc,
            })
        })
        .collect();
    Json(json!({ "count": items.len(), "rules": items }))
}

fn queue_full() -> Fail {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({ "detail": "Antrean penuh, coba lagi nanti" })),
    )
}

pub async fn upload_zip(form: Multipart) -> Result<Json<Value>, Fail> {
    let (name, data) = extract_zip_field(form).await?;
    run_scan(name, data, None).await
}

pub async fn enqueue_zip_job(
    State(queue): State<JobQueue>,
    form: Multipart,
) -> Result<(StatusCode, Json<Value>), Fail> {
    let (name, data) = extract_zip_field(form).await?;
    let target = name.clone();
    let rec = queue
        .enqueue(target, "zip".into(), move || {
            execute_full_scan(name, data, None)
        })
        .await
        .ok_or_else(queue_full)?;
    Ok((StatusCode::ACCEPTED, Json(rec.to_summary())))
}

pub fn parse_github_url(
    url: &str,
    branch_override: Option<&str>,
) -> Option<(String, String, String)> {
    let valid = Regex::new(
        r"^https://github\.com/([A-Za-z0-9-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?(?:/tree/([A-Za-z0-9_./-]+))?/?$",
    )
    .expect("regex");
    let c = valid.captures(url.trim())?;
    let owner = c[1].to_string();
    let repo = c["repo"].to_string();
    let git_ref = branch_override
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .or_else(|| c.get(3).map(|m| m.as_str()))
        .unwrap_or("HEAD")
        .to_string();
    if !git_ref
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-' | '/'))
    {
        return None;
    }
    Some((owner, repo, git_ref))
}

pub async fn scan_github(Json(body): Json<Value>) -> Result<Json<Value>, Fail> {
    let url = body["repo_url"].as_str().unwrap_or("");
    let branch = body["branch"].as_str();
    let (owner, repo, _git_ref, data) = download_github_zip(url, branch).await?;
    run_scan(format!("{repo}.zip"), data, Some((owner, repo))).await
}

pub async fn enqueue_github_job(
    State(queue): State<JobQueue>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), Fail> {
    let url = body["repo_url"].as_str().unwrap_or("").to_string();
    let branch = body["branch"].as_str().map(String::from);
    let (owner, repo, _git_ref) = parse_github_url(&url, branch.as_deref())
        .ok_or_else(|| fail("Format URL tidak valid. Gunakan: https://github.com/user/repo"))?;
    let target = format!("https://github.com/{owner}/{repo}");
    let rec = queue
        .enqueue(target, "github".into(), move || async move {
            let (owner, repo, _git_ref, data) = download_github_zip(&url, branch.as_deref())
                .await
                .map_err(|(_, body)| {
                    body["detail"]
                        .as_str()
                        .unwrap_or("Gagal mengunduh repo")
                        .to_string()
                })?;
            execute_full_scan(format!("{repo}.zip"), data, Some((owner, repo))).await
        })
        .await
        .ok_or_else(queue_full)?;
    Ok((StatusCode::ACCEPTED, Json(rec.to_summary())))
}

/// Daftar semua job hanya untuk admin: set ADMIN_TOKEN lalu kirim header `x-admin-token`.
pub async fn list_jobs(
    State(queue): State<JobQueue>,
    headers: HeaderMap,
) -> Result<Json<Value>, Fail> {
    let token = std::env::var("ADMIN_TOKEN").unwrap_or_default();
    let sent = headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if token.is_empty() || sent != token {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Tidak ditemukan" })),
        ));
    }
    let jobs = queue.list_recent().await;
    Ok(Json(json!({ "count": jobs.len(), "jobs": jobs })))
}

pub async fn get_job(
    State(queue): State<JobQueue>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, Fail> {
    match queue.get(&id).await {
        Some(rec) => Ok(Json(rec.to_detail())),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Job tidak ditemukan" })),
        )),
    }
}
