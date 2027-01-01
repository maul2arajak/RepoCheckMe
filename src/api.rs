use crate::engines::run_local_cli_engines;
use crate::integrations::{check_openssf_scorecard, check_virustotal_hash, detect_local_engines, virustotal_configured};
use crate::jobs::JobQueue;
use crate::osv::scan_osv;
use crate::rules::RULES;
use crate::scanner::scan_zip_with_deps;
use axum::{
    extract::{Multipart, Path as AxumPath, State},
    http::StatusCode,
    Json,
};
use regex::Regex;
use serde_json::{json, Value};

pub const MAX_ZIP: usize = 25 * 1024 * 1024;
pub type Fail = (StatusCode, Json<Value>);

pub fn fail(msg: &str) -> Fail {
    (StatusCode::BAD_REQUEST, Json(json!({ "detail": msg })))
}

async fn execute_full_scan(name: String, data: Vec<u8>, github_repo: Option<(String, String)>) -> Result<Value, String> {
    let raw_for_cli = data.clone();
    let mut output = tokio::task::spawn_blocking(move || scan_zip_with_deps(name, &data))
        .await
        .map_err(|_| "Pemindaian gagal".to_string())?
        .map_err(|(_, body)| body["detail"].as_str().unwrap_or("Pemindaian gagal").to_string())?;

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

    // Eskalasi skor ke 100 (DANGEROUS) bila antivirus ClamAV atau VirusTotal mendeteksi malware.
    let clamav_infected = cli_res["clamav"]["infected_count"].as_u64().unwrap_or(0) > 0;
    let vt_malicious = vt_res["malicious"].as_u64().unwrap_or(0) > 0;
    if clamav_infected || vt_malicious {
        output.report["risk_score"] = json!(100);
        output.report["verdict"] = json!("DANGEROUS");
    }

    output.report["engines"] = json!({
        "static_rust": { "status": "ok", "rules_count": RULES.len() },
        "osv": osv_res,
        "virustotal": vt_res,
        "openssf_scorecard": scorecard_res,
        "yara_x": cli_res["yara_x"],
        "clamav": cli_res["clamav"],
        "gitleaks": cli_res["gitleaks"],
        "semgrep": cli_res["semgrep"],
    });

    Ok(output.report)
}

async fn run_scan(name: String, data: Vec<u8>, github_repo: Option<(String, String)>) -> Result<Json<Value>, Fail> {
    execute_full_scan(name, data, github_repo)
        .await
        .map(Json)
        .map_err(|msg| fail(&msg))
}

async fn extract_zip_field(mut form: Multipart) -> Result<(String, Vec<u8>), Fail> {
    while let Some(field) = form.next_field().await.map_err(|_| fail("Upload gagal"))? {
        if field.name() == Some("file") {
            let name = field.file_name().unwrap_or("upload.zip").to_string();
            let data = field.bytes().await.map_err(|_| fail("Upload gagal (maksimal 25 MB)"))?;
            return Ok((name, data.to_vec()));
        }
    }
    Err(fail("Field 'file' tidak ada"))
}

async fn download_github_zip(url: &str, branch: Option<&str>) -> Result<(String, String, String, Vec<u8>), Fail> {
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

pub async fn upload_zip(form: Multipart) -> Result<Json<Value>, Fail> {
    let (name, data) = extract_zip_field(form).await?;
    run_scan(name, data, None).await
}

pub async fn enqueue_zip_job(State(queue): State<JobQueue>, form: Multipart) -> Result<(StatusCode, Json<Value>), Fail> {
    let (name, data) = extract_zip_field(form).await?;
    let target = name.clone();
    let rec = queue
        .enqueue(target, "zip".into(), move || execute_full_scan(name, data, None))
        .await;
    Ok((StatusCode::ACCEPTED, Json(rec.to_summary())))
}

pub fn parse_github_url(url: &str, branch_override: Option<&str>) -> Option<(String, String, String)> {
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
    if !git_ref.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-' | '/')) {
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
                .map_err(|(_, body)| body["detail"].as_str().unwrap_or("Gagal mengunduh repo").to_string())?;
            execute_full_scan(format!("{repo}.zip"), data, Some((owner, repo))).await
        })
        .await;
    Ok((StatusCode::ACCEPTED, Json(rec.to_summary())))
}

pub async fn list_jobs(State(queue): State<JobQueue>) -> Json<Value> {
    let jobs = queue.list_recent().await;
    Json(json!({ "count": jobs.len(), "jobs": jobs }))
}

pub async fn get_job(State(queue): State<JobQueue>, AxumPath(id): AxumPath<String>) -> Result<Json<Value>, Fail> {
    match queue.get(&id).await {
        Some(rec) => Ok(Json(rec.to_detail())),
        None => Err((StatusCode::NOT_FOUND, Json(json!({ "detail": "Job tidak ditemukan" })))),
    }
}
