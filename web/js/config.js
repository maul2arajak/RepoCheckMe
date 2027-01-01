// ---------- STATE APLIKASI ----------
let currentReport = null;
let activeFilter = 'all';
let selectedFilePath = null;
let scanHistory = [];
let riskChartInstance = null;

let themeState = { mode: 'light', accent: 'zinc' };
try {
  const savedTheme = localStorage.getItem('repocheckme_theme_v1');
  if (savedTheme) themeState = { ...themeState, ...JSON.parse(savedTheme) };
  const savedHist = localStorage.getItem('repocheckme_history_v1');
  if (savedHist) scanHistory = JSON.parse(savedHist);
} catch (_) {}

// ---------- CONTOH DOKUMENTASI API ----------
const API_SNIPPETS = {
  upload: {
    title: 'POST /api/v1/scan/zip — cURL & JSON Response',
    code: `# Upload file ZIP via cURL
curl -X POST https://api.repocheckme.app/api/v1/scan/zip \\
  -H "X-API-Key: rcm_live_example_key" \\
  -F "file=@sample-repo.zip"

# Contoh Response JSON
{
  "job_id": "scan_8f3a1c29",
  "filename": "sample-repo.zip",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb924...",
  "risk_score": 82,
  "verdict": "DANGEROUS",
  "engines": {
    "static_ast": "flagged (2 critical)",
    "yara_rules": "matched: py_reverse_shell",
    "clamav": "OK",
    "virustotal_v3": "3/72 vendors flagged"
  },
  "summary": {
    "total_files": 14,
    "critical": 2,
    "warning": 1,
    "clean": 11
  }
}`
  },
  github: {
    title: 'POST /api/v1/scan/github — Scan dari URL Repository',
    code: `# Kirim URL repo GitHub
curl -X POST https://api.repocheckme.app/api/v1/scan/github \\
  -H "Content-Type: application/json" \\
  -d '{
    "repo_url": "https://github.com/owner/project",
    "branch": "main",
    "deep_scan": true
  }'

# Alur di Backend:
# 1. Validasi domain hanya github.com
# 2. Unduh /archive/refs/heads/{branch}.zip di Docker sandbox
# 3. Jalankan static scan + YARA + ClamAV + VirusTotal API
# 4. Hapus file sementara & kembalikan JSON hasil`
  },
  fastapi: {
    title: 'main.py — FastAPI Starter',
    code: `from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import hashlib, io, re, zipfile

app = FastAPI(title="RepoCheckMe API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

SUSPICIOUS = [
    ("CRITICAL", "Reverse Shell", r"(socket\\.socket|pty\\.spawn|/bin/bash -i)"),
    ("CRITICAL", "Dropper curl|sh", r"(curl|wget).*\\|\\s*(sh|bash)"),
    ("WARNING", "Subprocess Shell", r"subprocess\\.(Popen|run).*shell=True"),
]

@app.post("/api/v1/scan/zip")
async def scan_zip(file: UploadFile = File(...)):
    if not file.filename.endswith(".zip"):
        raise HTTPException(400, "Hanya menerima file .zip")
    data = await file.read()
    if len(data) > 25 * 1024 * 1024:
        raise HTTPException(413, "Ukuran maksimal 25 MB")

    sha256 = hashlib.sha256(data).hexdigest()
    findings = []

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            if info.is_dir() or ".." in info.filename:
                continue  # Cegah Zip Slip
            content = zf.read(info).decode("utf-8", errors="ignore")
            for sev, label, pattern in SUSPICIOUS:
                if re.search(pattern, content, re.I):
                    findings.append({"file": info.filename, "severity": sev, "rule": label})

    score = min(100, sum(35 if f["severity"] == "CRITICAL" else 15 for f in findings))
    return {"filename": file.filename, "sha256": sha256, "risk_score": score, "findings": findings}`
  }
};
