<p align="center">
  <img src="assets/repocheckme-banner.png" alt="RepoCheckMe — GitHub and ZIP Security Scanner" width="900">
</p>

# RepoCheckMe

RepoCheckMe is a Rust-based security scanner for ZIP archives and public GitHub repositories. It analyzes files without executing the code under review.

## Features

- Scan ZIP, PDF, Word, Excel, PowerPoint, image, and other files up to 25 MB, or provide a GitHub URL.
- Inspect PDFs for JavaScript, Office documents for macros and external templates, and PNG files for hidden data.
- Detect malware patterns, ransomware indicators, exposed secrets, ZIP Slip, and disguised executables.
- Check vulnerable dependencies with OSV, repository security practices with OpenSSF Scorecard, and file hashes with VirusTotal.
- Use ClamAV, YARA-X, Gitleaks, and Semgrep when the tools are installed.
- Map ClamAV detections to archive paths and detected signatures.
- Report ClamAV signature age and mark results as limited when signatures are stale or cannot be verified.
- Process scans with a job queue, apply request limits, and deploy with Docker.
- Read QR codes in images and warn about suspicious links.
- Keep scan history in the browser, reopen reports, and delete individual or all entries.
- Export reports as JSON, HTML, or Word (`.doc`); print to PDF from the browser.
- Switch between Indonesian and English, and between light and dark themes.

## Screenshots

| Scanner | Scan results | Scan history |
|---|---|---|
| [![Scanner page](assets/screenshots/scanner.png)](assets/screenshots/scanner.png) | [![Scan results](assets/screenshots/scan-results.png)](assets/screenshots/scan-results.png) | [![Scan history](assets/screenshots/scan-history.png)](assets/screenshots/scan-history.png) |

## Risk scoring

RepoCheckMe adapts CVSS score bands by multiplying its score by 10: Critical 90–100, High 70–89, Medium 40–69, and Low 1–39. The most severe finding determines the band. A result is marked **Dangerous** at 70 or higher and **Caution** at 20 or higher. This is a RepoCheckMe-specific adaptation, not an official CVSS score.

## Run locally

Rust 1.88 or later is required.

```sh
cargo run
cargo test
```

Open <http://127.0.0.1:8000>. To run with Docker:

```sh
docker compose up --build
```

Docker downloads the ClamAV database before starting the server, stores it in the `clamav_db` volume, and checks for signature updates periodically. An internet connection is required for the first run.

## Configuration

| Variable | Purpose | Default |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | Check file hashes with VirusTotal | Empty |
| `URLHAUS_AUTH_KEY` | Check QR-code links with URLhaus | Empty (disabled) |
| `REPORT_DB` | SQLite path; enables shareable report links accessible to anyone who has the link | Empty |
| `ANTHROPIC_API_KEY` | Enable paid AI explanations; only finding names are sent | Empty |
| `AI_MODEL` | Model used for explanations | `claude-haiku-5-5` |
| `ADMIN_TOKEN` | Access the job list with the `x-admin-token` header | Empty (disabled) |
| `RATE_LIMIT_PER_MIN` | Maximum POST requests per IP per minute | `10` |
| `CLAMAV_TIMEOUT_SECS` | ClamAV timeout in seconds | `180` |
| `BIND_ADDR` | Server bind address | `127.0.0.1:8000` |

## Limitations

- A **SAFE** result does not guarantee that a file is malware-free.
- A scan is reported as complete only when ClamAV succeeds, its signatures are no more than 48 hours old, and no files were skipped.
- When not using Docker, install ClamAV and update its signatures separately.
- Pattern matching can produce false positives, including on files in this project's own rules.
- Data sent to external services: file hashes to VirusTotal, dependency lists to OSV, repository names to Scorecard, and QR-code links to URLhaus (when enabled).

See [SECURITY.md](SECURITY.md) for security layers, deployment guidance, and supply-chain practices.
