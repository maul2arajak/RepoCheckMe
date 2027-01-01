# RepoCheckMe Security and Sandbox Guide

This document describes RepoCheckMe's security layers, how to enable optional external tools with pinned versions, and how to run it in a Docker + gVisor sandbox.

## Security layers

| Layer | Implementation | Default status |
|---|---|---|
| Static malware patterns | `src/rules.rs`, `src/filters.rs`, `src/scanner.rs` | Enabled by default (10 rules plus ZIP Slip, double extensions, magic-byte spoofing, and ZIP-bomb compression ratios) |
| **YARA-X** | `rules/repocheckme.yar` and the runner in `src/engines.rs` | Enabled automatically when the `yr` binary is on `PATH` |
| **ClamAV** | `clamscan` runner in `src/engines.rs` | Enabled automatically when `clamscan` is on `PATH` |
| **Gitleaks** | `gitleaks --redact` runner in `src/engines.rs` | Enabled automatically when `gitleaks` is on `PATH` |
| **Semgrep** | `semgrep scan --json` runner in `src/engines.rs` | Enabled automatically when `semgrep` is on `PATH` |
| **OSV vulnerability scan** | `src/osv.rs` (official `api.osv.dev` API) | Enabled by default; no API key required |
| **OpenSSF Scorecard** | `src/integrations.rs` (official `api.securityscorecards.dev` API) | Enabled by default when scanning a GitHub URL |
| **VirusTotal API v3** | `src/integrations.rs` | Enabled when `VIRUSTOTAL_API_KEY` is set |
| **Async job queue** | `src/jobs.rs` (`/api/v1/jobs/*`, up to 2 concurrent jobs) | Enabled by default |
| **Container sandbox** | `Dockerfile` and `docker-compose.yml` (`non-root`, `read_only`, `cap_drop: ALL`, ready for `runsc`/gVisor) | Ready to use |

Docker updates the ClamAV database when the container starts and runs periodic updates. The database is stored in the `clamav_db` volume. If the initial update fails, the container refuses to start; do not disable this check to make a partial scan appear complete. When running `cargo run` directly on the host, install ClamAV and update its signatures separately.

RepoCheckMe reports scan coverage. **SAFE** means only that no findings were produced by the checks that ran successfully. **Limited Scan** means ClamAV was unavailable or some files were skipped. Static scanning cannot guarantee that a file is free of all malware. Signature age is checked using ClamAV's version information; results with signatures older than 48 hours, or with an unverifiable database date, are marked as limited.

## Supply-chain security (pinned versions and checksum verification)

Whenever adding an external security binary (`yr`, `gitleaks`, `osv-scanner`, `clamscan`, or `semgrep`):

1. Pin an exact version; do not use a `latest` tag.
2. Download only from the project's official releases.
3. Verify the downloaded archive's SHA-256 hash against the official checksum before extracting it.

Example for Linux:

```bash
curl -fsSLO "https://github.com/<org>/<repo>/releases/download/v<VERSION>/<file>.tar.gz"
echo "<OFFICIAL_SHA256>  <file>.tar.gz" | sha256sum -c -
```

## Running in Docker (+ gVisor)

```bash
docker compose up --build
```

For additional kernel isolation with **gVisor** on a Linux host with `runsc` installed:

1. Open `docker-compose.yml`.
2. Uncomment the `runtime: runsc` line.
3. Run `docker compose up --build` again.
