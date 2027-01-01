use crate::rules::{BIN_EXTS, DANGEROUS_EXEC_EXTS, DECOY_EXTS};
use regex::Regex;

pub fn is_windows_abs(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\')
}

pub fn is_zip_slip(path: &str) -> bool {
    path.starts_with('/')
        || path.starts_with('\\')
        || is_windows_abs(path)
        || path.split(['/', '\\']).any(|seg| seg == "..")
}

pub fn has_path_segment(lower: &str, segments: &[&str]) -> bool {
    lower.split('/').any(|seg| segments.contains(&seg))
}

pub fn is_git_metadata(lower: &str) -> bool {
    has_path_segment(lower, &[".git"])
}

pub fn is_minified_or_vendor_path(lower: &str) -> bool {
    has_path_segment(
        lower,
        &[
            "node_modules",
            "vendor",
            "dist",
            "build",
            ".next",
            "third_party",
        ],
    ) || lower.ends_with(".min.js")
        || lower.ends_with(".min.css")
        || lower.ends_with(".bundle.js")
        || lower.ends_with(".chunk.js")
        || lower.ends_with(".map")
}

pub fn is_test_or_doc_path(lower: &str) -> bool {
    let base = lower.rsplit('/').next().unwrap_or("");
    has_path_segment(
        lower,
        &[
            "test",
            "tests",
            "__tests__",
            "spec",
            "specs",
            "docs",
            "doc",
            "examples",
            "example",
            "fixtures",
        ],
    ) || base == "tests.rs"
        || base.ends_with("_test.rs")
        || base.contains(".test.")
        || base.contains(".spec.")
        || base.ends_with("_test.py")
        || base.ends_with("_test.go")
        || base.ends_with("_test.js")
        || base.ends_with("_test.ts")
        || base.starts_with("test_")
}

pub fn is_comment_line(line: &str, lower_path: &str) -> bool {
    let t = line.trim_start();
    if t.is_empty() {
        return false;
    }
    if t.starts_with("/*")
        || t.starts_with("* ")
        || t == "*"
        || t.starts_with("*/")
        || t.starts_with("<!--")
    {
        return true;
    }
    let ext = lower_path.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match ext {
        "py" | "sh" | "bash" | "pl" | "rb" | "ps1" => t.starts_with('#'),
        "js" | "ts" | "jsx" | "tsx" | "go" | "rs" | "java" | "c" | "cpp" => t.starts_with("//"),
        "php" => t.starts_with("//") || t.starts_with('#'),
        "bat" | "cmd" => {
            let tl = t.to_ascii_lowercase();
            t.starts_with("::") || tl.starts_with("rem ") || tl == "rem"
        }
        _ => {
            t.starts_with('#')
                && (lower_path.ends_with("dockerfile") || lower_path.ends_with("makefile"))
        }
    }
}

pub fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

pub fn is_suspicious_base64_line(line: &str, re: &Regex) -> bool {
    let lower = line.to_ascii_lowercase();
    const SAFE_MARKERS: &[&str] = &[
        "data:image/",
        "data:font/",
        "data:audio/",
        "data:video/",
        "-----begin ",
        "integrity=",
        "sha512-",
        "sha384-",
        "sha256-",
    ];
    if SAFE_MARKERS.iter().any(|m| lower.contains(m)) {
        return false;
    }
    for m in re.find_iter(line) {
        let core = m.as_str().trim_end_matches('=');
        // Lewati string hex murni (hash/key).
        if core.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let has_upper = core.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = core.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = core.bytes().any(|b| b.is_ascii_digit());
        let has_b64_sym = core.bytes().any(|b| b == b'+' || b == b'/');
        if (has_upper && has_lower && (has_digit || has_b64_sym)) && shannon_entropy(core) >= 4.2 {
            return true;
        }
    }
    false
}

/// Menyamarkan secret/token pada cuplikan kode agar laporan pemindaian tidak ikut membocorkan kredensial.
pub fn redact_line(line: &str, re: &Regex) -> String {
    re.replace_all(line, |caps: &regex::Captures| {
        let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
        if matched.starts_with("-----BEGIN") {
            return matched.to_string();
        }
        let chars: Vec<char> = matched.chars().collect();
        if chars.len() <= 14 {
            return "***REDACTED***".to_string();
        }
        let head: String = chars[..6].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{head}***{tail}")
    })
    .into_owned()
}

/// Mendeteksi nama file dengan ekstensi ganda tipuan, misalnya `laporan.pdf.exe` atau `foto.jpg.ps1`.
pub fn has_double_extension_trick(base_lower: &str) -> bool {
    let parts: Vec<&str> = base_lower.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = parts[parts.len() - 1];
    let prev = parts[parts.len() - 2];
    DANGEROUS_EXEC_EXTS.contains(&last) && DECOY_EXTS.contains(&prev)
}

/// Mendeteksi file yang menyamarkan executable asli (PE/ELF/Mach-O) sebagai ekstensi non-biner (mis. `.png`, `.txt`, `.py`).
pub fn detect_spoofed_executable(ext: &str, bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 64 || BIN_EXTS.contains(&ext) || ext.is_empty() {
        return None;
    }
    // Cek header PE Windows: dimulai "MZ" dan memiliki signature "PE\0\0" pada offset e_lfanew.
    if bytes[0] == b'M' && bytes[1] == b'Z' {
        let offset = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
        if offset + 4 <= bytes.len() && &bytes[offset..offset + 4] == b"PE\0\0" {
            return Some("PE/EXE Windows");
        }
    }
    // Cek header ELF Linux: 0x7F 'E' 'L' 'F'
    if bytes.starts_with(b"\x7fELF") {
        return Some("ELF Linux");
    }
    // Cek header Mach-O macOS 64-bit / 32-bit
    if bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || bytes.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
    {
        return Some("Mach-O macOS");
    }
    None
}

/// Hanya tandai `socket.socket(` / `fsockopen(` jika disertai eksekusi shell dan redirect stream.
pub fn has_socket_rev_shell_combo(text: &str, lower_path: &str) -> Option<(usize, String)> {
    let is_py = lower_path.ends_with(".py");
    let is_php = lower_path.ends_with(".php");
    if !is_py && !is_php {
        return None;
    }
    let has_socket = if is_py {
        text.contains("socket.socket(")
    } else {
        text.to_ascii_lowercase().contains("fsockopen(")
    };
    if !has_socket {
        return None;
    }
    let shell_indicators: &[&str] = if is_py {
        &[
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.run",
            "/bin/sh",
            "/bin/bash",
            "cmd.exe",
        ]
    } else {
        &[
            "proc_open(",
            "shell_exec(",
            "passthru(",
            "/bin/sh",
            "/bin/bash",
            "cmd.exe",
        ]
    };
    let lower = text.to_ascii_lowercase();
    let has_shell = shell_indicators
        .iter()
        .any(|k| lower.contains(&k.to_ascii_lowercase()));
    let has_redirect = if is_py {
        lower.contains("dup2(") || lower.contains("fileno(") || lower.contains("pty.spawn")
    } else {
        lower.contains("exec(") || lower.contains("proc_open(") || lower.contains("popen(")
    };
    if has_shell && has_redirect {
        let needle = if is_py {
            "socket.socket("
        } else {
            "fsockopen("
        };
        if let Some((n, line)) = text.lines().enumerate().find(|(_, l)| {
            !is_comment_line(l, lower_path)
                && l.to_ascii_lowercase()
                    .contains(&needle.to_ascii_lowercase())
        }) {
            return Some((n + 1, line.trim().to_string()));
        }
    }
    None
}

pub fn rule_applies(exts: &str, lower: &str, base: &str) -> bool {
    exts.split(' ').any(|e| {
        if e.starts_with('.') {
            lower.ends_with(e)
        } else {
            base == e
        }
    })
}
