use crate::api::{fail, Fail};
use crate::filters::{
    detect_spoofed_executable, has_double_extension_trick, has_socket_rev_shell_combo,
    is_comment_line, is_git_metadata, is_minified_or_vendor_path, is_suspicious_base64_line,
    is_test_or_doc_path, is_zip_slip, redact_line, rule_applies,
};
use crate::osv::{extract_packages_from_file, PackageRef};
use crate::rules::{compile_rules, BIN_EXTS, LARGE_ASSET_EXTS, RULES, SAFE_KNOWN_BINARIES};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::time::Instant;

pub struct ScanOutput {
    pub report: Value,
    pub packages: Vec<PackageRef>,
    pub sha256: String,
}

const MAX_FILE: u64 = 5 * 1024 * 1024;
const MAX_TOTAL: u64 = 200 * 1024 * 1024;
const MAX_COUNT: usize = 5000;
const MAX_RATIO: u64 = 200;

#[allow(clippy::too_many_arguments)]
fn finding(
    id: &str,
    name: &str,
    category: &str,
    confidence: &str,
    sev: &str,
    weight: u64,
    line: usize,
    match_count: usize,
    snippet: &str,
    desc: &str,
) -> Value {
    json!({
        "ruleId": id,
        "ruleName": name,
        "category": category,
        "confidence": confidence,
        "severity": sev,
        "weight": weight,
        "lineNumber": line,
        "matchCount": match_count,
        "snippet": snippet.chars().take(140).collect::<String>(),
        "desc": desc,
    })
}

pub fn scan_text_file(path: &str, text: &str, compiled: &[Regex]) -> Vec<Value> {
    let lower = path.to_lowercase();
    let base = lower.rsplit('/').next().unwrap_or("");
    let is_min = is_minified_or_vendor_path(&lower);
    let is_test_or_doc = is_test_or_doc_path(&lower);
    let mut found = Vec::new();
    let ext = base.rsplit_once('.').map_or("", |x| x.1);
    let is_doc = matches!(ext, "md" | "markdown" | "rst" | "txt" | "adoc");
    let is_script = matches!(ext, "sh" | "bash" | "bat" | "cmd" | "ps1" | "vbs");

    for (rule, re) in RULES.iter().zip(compiled) {
        if !rule_applies(rule.exts, &lower, base) {
            continue;
        }
        let critical = rule.severity == "critical";
        if rule.skip_minified && is_min && !critical {
            continue;
        }
        // Folder test/docs: dokumen dilewati, script tetap penuh, kode lain turun jadi peringatan.
        let mut downgrade = false;
        if rule.skip_docs_or_tests && is_test_or_doc {
            if is_doc || (!is_script && !critical) {
                continue;
            }
            downgrade = !is_script;
        }

        let mut first_hit: Option<(usize, String)> = None;
        let mut hit_count = 0usize;

        // Untuk aturan berbasis pemanggilan fungsi, abaikan teks di komentar dan string.
        let code = if matches!(
            rule.id,
            "DYNAMIC_EXEC" | "SUBPROCESS_SHELL" | "TROJAN_INJECT"
        ) {
            crate::ast::code_only(&lower, text)
        } else {
            None
        };
        let code_lines: Option<Vec<&str>> = code.as_deref().map(|c| c.lines().collect());

        for (n, line) in text.lines().enumerate() {
            if rule.skip_comments && is_comment_line(line, &lower) {
                continue;
            }
            let is_match = if rule.id == "BASE64_OBF" {
                is_suspicious_base64_line(line, re)
            } else {
                re.is_match(
                    code_lines
                        .as_ref()
                        .and_then(|c| c.get(n).copied())
                        .unwrap_or(line),
                )
            };
            if is_match {
                hit_count += 1;
                if first_hit.is_none() {
                    let clean_snippet = if rule.redact_match {
                        redact_line(line.trim(), re)
                    } else {
                        line.trim().to_string()
                    };
                    first_hit = Some((n + 1, clean_snippet));
                }
            }
        }

        if let Some((line_no, snippet)) = first_hit {
            found.push(finding(
                rule.id,
                rule.name,
                rule.category,
                rule.confidence,
                if downgrade { "warning" } else { rule.severity },
                if downgrade { 20 } else { rule.weight },
                line_no,
                hit_count,
                &snippet,
                rule.desc,
            ));
        }
    }

    if !found.iter().any(|f| f["ruleId"] == "PY_REV_SHELL") {
        if let Some((line_no, snippet)) = has_socket_rev_shell_combo(text, &lower) {
            found.push(finding(
                "PY_REV_SHELL",
                "Indikasi Reverse Shell",
                "reverse-shell",
                "high",
                "critical",
                45,
                line_no,
                1,
                &snippet,
                "Kombinasi socket dengan eksekusi shell/redirect sering dipakai untuk kendali jarak jauh.",
            ));
        }
    }

    found
}

/// Satu aturan dihitung sekali, memakai bobot tertingginya.
fn record_weights(rule_scores: &mut HashMap<String, u64>, findings: &[Value]) {
    for f in findings {
        let id = f["ruleId"].as_str().unwrap_or("").to_string();
        let weight = f["weight"].as_u64().unwrap_or(0);
        let entry = rule_scores.entry(id).or_insert(0);
        *entry = (*entry).max(weight);
    }
}

pub fn verdict_from_score(score: u64) -> &'static str {
    if score >= 70 {
        "DANGEROUS"
    } else if score >= 20 {
        "SUSPICIOUS"
    } else {
        "SAFE"
    }
}

pub fn scan_zip_with_deps(name: String, data: &[u8]) -> Result<ScanOutput, Fail> {
    let started = Instant::now();
    let compiled = compile_rules();
    let mut zip = zip::ZipArchive::new(Cursor::new(data))
        .map_err(|_| fail("File ZIP rusak atau tidak valid"))?;
    if zip.len() > MAX_COUNT {
        return Err(fail("Jumlah file terlalu banyak"));
    }

    let (mut files, mut unpacked) = (Vec::new(), 0u64);
    let mut packages = Vec::new();
    let mut rule_scores: HashMap<String, u64> = HashMap::new();
    let mut categories: HashMap<String, usize> = HashMap::new();
    let mut ext_counts: HashMap<String, usize> = HashMap::new();
    let mut scanned_files = 0usize;
    let mut skipped_files = 0usize;
    let mut total_findings = 0usize;

    for i in 0..zip.len() {
        let (path, size, compressed_size, encrypted) = {
            let f = zip.by_index_raw(i).map_err(|_| fail("ZIP rusak"))?;
            if f.is_dir() {
                continue;
            }
            (
                f.name().to_string(),
                f.size(),
                f.compressed_size(),
                f.encrypted(),
            )
        };

        let lower = path.to_lowercase();
        if is_git_metadata(&lower) {
            skipped_files += 1;
            continue;
        }

        // Deteksi rasio kompresi ekstrem (indikasi zip bomb) sebelum ekstraksi.
        if size > 1024 * 1024 && compressed_size > 0 && size / compressed_size > MAX_RATIO {
            return Err(fail(
                "Terdeteksi rasio kompresi ekstrem (kemungkinan zip bomb)",
            ));
        }

        unpacked = unpacked.saturating_add(size);
        if unpacked > MAX_TOTAL {
            return Err(fail("Isi ZIP terlalu besar (kemungkinan zip bomb)"));
        }

        let base = lower.rsplit('/').next().unwrap_or("");
        let ext = base.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        if !ext.is_empty() && ext.len() <= 12 {
            *ext_counts.entry(format!(".{ext}")).or_insert(0) += 1;
        }

        let mut found = Vec::new();

        if is_zip_slip(&path) {
            found.push(finding(
                "ZIP_SLIP",
                "Potensi Path Traversal (Zip Slip)",
                "archive",
                "high",
                "critical",
                45,
                0,
                1,
                &path,
                "Bisa menimpa file sistem saat diekstrak.",
            ));
        }

        if has_double_extension_trick(base) {
            found.push(finding(
                "DOUBLE_EXTENSION",
                "Ekstensi Ganda Mencurigakan",
                "archive",
                "high",
                "critical",
                35,
                0,
                1,
                &path,
                "Nama file menyamar sebagai dokumen/gambar padahal berakhiran executable.",
            ));
        }

        if BIN_EXTS.contains(&ext) && !SAFE_KNOWN_BINARIES.contains(&base) {
            let (sev, w) = match ext {
                "exe" | "scr" | "msi" => ("critical", 32),
                "dll" | "vbs" | "apk" => ("warning", 16),
                _ => ("warning", 8),
            };
            found.push(finding(
                "BINARY_ASSET",
                "File Executable / Biner",
                "binary",
                "medium",
                sev,
                w,
                0,
                1,
                &path,
                "Verifikasi file ini sebelum dijalankan.",
            ));
        }

        let limit = if crate::documents::is_document(ext) {
            25 * 1024 * 1024
        } else {
            MAX_FILE
        };
        let mut bytes = Vec::new();
        let read_ok = !encrypted
            && match zip.by_index(i) {
                Ok(f) => f.take(limit + 1).read_to_end(&mut bytes).is_ok(),
                Err(_) => false,
            };

        let mut preview = String::new();
        if !read_ok {
            skipped_files += 1;
            found.push(finding(
                "NOT_SCANNED",
                "Isi Tidak Diperiksa",
                "archive",
                "medium",
                "warning",
                20,
                0,
                1,
                &path,
                "File berpassword atau rusak.",
            ));
        } else if bytes.len() as u64 > limit {
            skipped_files += 1;
            if !LARGE_ASSET_EXTS.contains(&ext) {
                found.push(finding(
                    "NOT_SCANNED_LARGE",
                    "File Besar Tidak Dipindai",
                    "archive",
                    "low",
                    "warning",
                    5,
                    0,
                    1,
                    &path,
                    "Ukuran file melebihi batas pemindaian statis 5 MB.",
                ));
            }
        } else {
            scanned_files += 1;
            if matches!(ext, "png" | "jpg" | "jpeg" | "gif") {
                for text in crate::qr::decode(&bytes) {
                    let reasons = crate::qr::link_warnings(&text);
                    let (id, name, weight, desc) = if reasons.is_empty() {
                        (
                            "QR_CONTENT",
                            "Isi Kode QR",
                            0,
                            "Pastikan Anda mengenal tujuannya sebelum membuka atau membayar."
                                .to_string(),
                        )
                    } else {
                        (
                            "QR_SUSPICIOUS",
                            "Link QR Mencurigakan",
                            25,
                            format!("Perhatian: {}.", reasons.join(", ")),
                        )
                    };
                    found.push(finding(
                        id, name, "qr", "medium", "warning", weight, 0, 1, &text, &desc,
                    ));
                }
            }
            for (id, name, sev, weight, desc) in crate::documents::inspect(ext, &bytes) {
                found.push(finding(
                    id, name, "document", "medium", sev, weight, 0, 1, &path, desc,
                ));
            }
            if let Some(kind) = detect_spoofed_executable(ext, &bytes) {
                found.push(finding(
                    "SPOOFED_EXTENSION",
                    "Penyamaran File Executable",
                    "binary",
                    "high",
                    "critical",
                    45,
                    0,
                    1,
                    &format!("{path} ({kind})"),
                    "Isi file sebenarnya adalah executable biner, tidak sesuai dengan ekstensinya.",
                ));
            } else if !bytes.contains(&0) {
                let text = String::from_utf8_lossy(&bytes);
                preview = text.chars().take(6000).collect();
                found.extend(scan_text_file(&path, &text, &compiled));
                packages.extend(extract_packages_from_file(&path, &text));
            }
        }

        for f in &found {
            let cat = f["category"].as_str().unwrap_or("other").to_string();
            *categories.entry(cat).or_insert(0) += 1;
        }
        total_findings += found.len();
        record_weights(&mut rule_scores, &found);

        let severity = if found.iter().any(|f| f["severity"] == "critical") {
            "critical"
        } else if found.is_empty() {
            "clean"
        } else {
            "warning"
        };

        files.push(json!({
            "path": path,
            "size": size,
            "severity": severity,
            "findings": found,
            "previewText": preview,
        }));
    }

    let score = crate::scoring::score(rule_scores.values().copied());
    let sha: String = Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let critical_files = files.iter().filter(|f| f["severity"] == "critical").count();
    let warning_files = files.iter().filter(|f| f["severity"] == "warning").count();
    let clean_files = files.iter().filter(|f| f["severity"] == "clean").count();

    let mut top_langs: Vec<(String, usize)> = ext_counts.into_iter().collect();
    top_langs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let languages: Vec<Value> = top_langs
        .into_iter()
        .take(6)
        .map(|(ext, count)| json!({ "ext": ext, "count": count }))
        .collect();

    let report = json!({
        "filename": name,
        "sha256": sha,
        "size_bytes": data.len(),
        "risk_score": score,
        "verdict": verdict_from_score(score),
        "scan_duration_ms": started.elapsed().as_millis() as u64,
        "total_files": files.len(),
        "summary": {
            "critical_files": critical_files,
            "warning_files": warning_files,
            "clean_files": clean_files,
            "scanned_files": scanned_files,
            "skipped_files": skipped_files,
            "total_findings": total_findings,
            "categories": categories,
        },
        "languages": languages,
        "files": files,
    });

    Ok(ScanOutput {
        report,
        packages,
        sha256: sha,
    })
}

#[cfg(test)]
pub fn scan_zip(name: String, data: &[u8]) -> Result<Value, Fail> {
    scan_zip_with_deps(name, data).map(|out| out.report)
}
