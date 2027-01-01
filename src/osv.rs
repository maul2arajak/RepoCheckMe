use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;

const MAX_PACKAGES: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageRef {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub source_file: String,
}

fn clean_semver(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches(['^', '~', '=', 'v', 'V']);
    if trimmed.is_empty()
        || trimmed == "*"
        || trimmed.eq_ignore_ascii_case("latest")
        || trimmed.contains([' ', '<', '>', '|', ',', '*', ':'])
        || trimmed.contains('/')
    {
        return None;
    }
    if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn parse_requirements_txt(path: &str, text: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        if l.is_empty() || l.starts_with('-') {
            continue;
        }
        if let Some((raw_name, raw_ver)) = l.split_once("==") {
            let name = raw_name.split(['[', ';']).next().unwrap_or("").trim();
            let ver = raw_ver.split(';').next().unwrap_or("").trim();
            if !name.is_empty() {
                if let Some(version) = clean_semver(ver) {
                    out.push(PackageRef {
                        ecosystem: "PyPI".into(),
                        name: name.to_string(),
                        version,
                        source_file: path.to_string(),
                    });
                }
            }
        }
    }
    out
}

fn parse_package_json(path: &str, text: &str) -> Vec<PackageRef> {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["dependencies", "devDependencies"] {
        if let Some(obj) = val.get(section).and_then(Value::as_object) {
            for (name, ver_val) in obj {
                if let Some(raw_ver) = ver_val.as_str() {
                    if let Some(version) = clean_semver(raw_ver) {
                        out.push(PackageRef {
                            ecosystem: "npm".into(),
                            name: name.clone(),
                            version,
                            source_file: path.to_string(),
                        });
                    }
                }
            }
        }
    }
    out
}

fn parse_cargo_lock(path: &str, text: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut in_pkg = false;

    let flush = |out: &mut Vec<PackageRef>, n: &mut Option<String>, v: &mut Option<String>| {
        if let (Some(name), Some(version)) = (n.take(), v.take()) {
            out.push(PackageRef {
                ecosystem: "crates.io".into(),
                name,
                version,
                source_file: path.to_string(),
            });
        }
    };

    for line in text.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            flush(&mut out, &mut name, &mut version);
            in_pkg = true;
            continue;
        }
        if t.starts_with('[') {
            flush(&mut out, &mut name, &mut version);
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(rest) = t.strip_prefix("name = ") {
            name = Some(rest.trim_matches('"').to_string());
        } else if let Some(rest) = t.strip_prefix("version = ") {
            version = clean_semver(rest.trim_matches('"'));
        }
    }
    flush(&mut out, &mut name, &mut version);
    out
}

fn parse_go_mod(path: &str, text: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    let mut in_require_block = false;
    for line in text.lines() {
        let l = line.split("//").next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        if l == "require (" {
            in_require_block = true;
            continue;
        }
        if in_require_block && l == ")" {
            in_require_block = false;
            continue;
        }
        let target = if let Some(rest) = l.strip_prefix("require ") {
            rest.trim()
        } else if in_require_block {
            l
        } else {
            continue;
        };
        let mut parts = target.split_whitespace();
        if let (Some(module), Some(raw_ver)) = (parts.next(), parts.next()) {
            if let Some(version) = clean_semver(raw_ver) {
                out.push(PackageRef {
                    ecosystem: "Go".into(),
                    name: module.to_string(),
                    version,
                    source_file: path.to_string(),
                });
            }
        }
    }
    out
}

pub fn extract_packages_from_file(path: &str, text: &str) -> Vec<PackageRef> {
    let lower = path.to_lowercase();
    let base = lower.rsplit('/').next().unwrap_or("");
    match base {
        "requirements.txt" => parse_requirements_txt(path, text),
        "package.json" => parse_package_json(path, text),
        "cargo.lock" => parse_cargo_lock(path, text),
        "go.mod" => parse_go_mod(path, text),
        _ => Vec::new(),
    }
}

pub fn dedupe_and_cap(packages: Vec<PackageRef>) -> Vec<PackageRef> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for pkg in packages {
        let key = (pkg.ecosystem.clone(), pkg.name.clone(), pkg.version.clone());
        if seen.insert(key) {
            out.push(pkg);
            if out.len() >= MAX_PACKAGES {
                break;
            }
        }
    }
    out
}

/// Memeriksa daftar dependency terhadap OSV Batch API (`https://api.osv.dev/v1/querybatch`).
/// Tidak membutuhkan API key. Aman gagal secara halus jika offline.
pub async fn scan_osv(packages: Vec<PackageRef>) -> Value {
    let packages = dedupe_and_cap(packages);
    if packages.is_empty() {
        return json!({
            "status": "no_deps",
            "checked_count": 0,
            "vulnerable_count": 0,
            "vulnerabilities": [],
            "message": "Tidak ditemukan manifest dependency yang didukung (package.json, requirements.txt, Cargo.lock, go.mod).",
        });
    }

    let queries: Vec<Value> = packages
        .iter()
        .map(|p| {
            json!({
                "version": p.version,
                "package": {
                    "name": p.name,
                    "ecosystem": p.ecosystem,
                }
            })
        })
        .collect();

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("RepoCheckMe/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            return json!({
                "status": "offline",
                "checked_count": 0,
                "vulnerable_count": 0,
                "vulnerabilities": [],
                "message": "Gagal membuat koneksi ke OSV API.",
            });
        }
    };

    let res = match client
        .post("https://api.osv.dev/v1/querybatch")
        .json(&json!({ "queries": queries }))
        .send()
        .await
        .and_then(|r| r.error_for_status())
    {
        Ok(r) => r,
        Err(_) => {
            return json!({
                "status": "offline",
                "checked_count": packages.len(),
                "vulnerable_count": 0,
                "vulnerabilities": [],
                "message": "Tidak bisa menghubungi OSV API (mode offline / timeout).",
            });
        }
    };

    let Ok(body) = res.json::<Value>().await else {
        return json!({
            "status": "offline",
            "checked_count": packages.len(),
            "vulnerable_count": 0,
            "vulnerabilities": [],
            "message": "Respons OSV API tidak valid.",
        });
    };

    let mut vulnerabilities = Vec::new();
    if let Some(results) = body.get("results").and_then(Value::as_array) {
        for (pkg, r) in packages.iter().zip(results.iter()) {
            let Some(vulns) = r.get("vulns").and_then(Value::as_array) else {
                continue;
            };
            if vulns.is_empty() {
                continue;
            }
            let ids: Vec<String> = vulns
                .iter()
                .filter_map(|v| v.get("id").and_then(Value::as_str).map(String::from))
                .take(5)
                .collect();
            vulnerabilities.push(json!({
                "ecosystem": pkg.ecosystem,
                "package": pkg.name,
                "version": pkg.version,
                "source_file": pkg.source_file,
                "count": vulns.len(),
                "ids": ids,
            }));
        }
    }

    json!({
        "status": "ok",
        "checked_count": packages.len(),
        "vulnerable_count": vulnerabilities.len(),
        "vulnerabilities": vulnerabilities,
    })
}
