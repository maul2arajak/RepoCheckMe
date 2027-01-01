// ---------- STATE APLIKASI ----------
let currentReport = null;
let activeFilter = 'all';
let selectedFilePath = null;
let scanHistory = [];
let selectedHistoryIds = new Set();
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
    titleKey: 'apiTitleUpload',
    code: {
      id: `curl -F "file=@sample-repo.zip" http://127.0.0.1:8000/api/v1/scan/zip

# Bentuk respons (diringkas, nilai hanya contoh)
{
  "filename": "sample-repo.zip",
  "risk_score": 40,
  "verdict": "SUSPICIOUS",
  "total_files": 1,
  "files": [ { "path": "run.sh", "severity": "critical", "findings": [ ... ] } ],
  "engines": { "clamav": { "status": "not_installed" }, ... }
}`,
      en: `curl -F "file=@sample-repo.zip" http://127.0.0.1:8000/api/v1/scan/zip

# Summarized response shape; values are examples
{
  "filename": "sample-repo.zip",
  "risk_score": 40,
  "verdict": "SUSPICIOUS",
  "total_files": 1,
  "files": [ { "path": "run.sh", "severity": "critical", "findings": [ ... ] } ],
  "engines": { "clamav": { "status": "not_installed" }, ... }
}`
    }
  },
  github: {
    titleKey: 'apiTitleGithub',
    code: {
      id: `curl -H "Content-Type: application/json" \\
  -d '{"repo_url": "https://github.com/owner/project", "branch": "main"}' \\
  http://127.0.0.1:8000/api/v1/scan/github

# Repo publik diunduh dari codeload.github.com (maksimal 25 MB).`,
      en: `curl -H "Content-Type: application/json" \\
  -d '{"repo_url": "https://github.com/owner/project", "branch": "main"}' \\
  http://127.0.0.1:8000/api/v1/scan/github

# Public repositories are downloaded from codeload.github.com (max 25 MB).`
    }
  },
  fastapi: {
    titleKey: 'apiTitleLocal',
    code: {
      id: `git clone https://github.com/maul2arajak/RepoCheckMe.git
cd RepoCheckMe
cargo run
# buka http://127.0.0.1:8000`,
      en: `git clone https://github.com/maul2arajak/RepoCheckMe.git
cd RepoCheckMe
cargo run
# open http://127.0.0.1:8000`
    }
  }
};
