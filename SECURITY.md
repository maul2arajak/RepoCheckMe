# Keamanan & Panduan Sandbox RepoCheckMe

Dokumen ini menjelaskan lapisan keamanan yang tersedia di **RepoCheckMe**, cara mengaktifkan tool eksternal opsional dengan **versi terkunci**, dan cara menjalankannya di sandbox **Docker + gVisor**.

## Lapisan Keamanan

| Lapisan | Implementasi | Status Default |
| :--- | :--- | :--- |
| Pola malware statis | `src/rules.rs`, `src/filters.rs`, `src/scanner.rs` | Aktif bawaan (10 rule + Zip Slip, ekstensi ganda, *magic-byte spoofing*, rasio kompresi zip bomb) |
| **YARA-X** | `rules/repocheckme.yar` + runner `src/engines.rs` | Otomatis aktif jika binary `yr` ada di `PATH` |
| **ClamAV** | Runner `clamscan` di `src/engines.rs` | Otomatis aktif jika `clamscan` ada di `PATH` |
| **Gitleaks** | Runner `gitleaks --redact` di `src/engines.rs` | Otomatis aktif jika `gitleaks` ada di `PATH` |
| **Semgrep** | Runner `semgrep scan --json` di `src/engines.rs` | Otomatis aktif jika `semgrep` ada di `PATH` |
| **OSV Vulnerability Scan** | `src/osv.rs` (API resmi `api.osv.dev`) | Aktif bawaan (tanpa API key) |
| **OpenSSF Scorecard** | `src/integrations.rs` (API resmi `api.securityscorecards.dev`) | Aktif bawaan saat scan URL GitHub |
| **VirusTotal API v3** | `src/integrations.rs` | Aktif jika env var `VIRUSTOTAL_API_KEY` diisi |
| **Antrean Job Async** | `src/jobs.rs` (`/api/v1/jobs/*`, batas 2 job paralel) | Aktif bawaan |
| **Sandbox Container** | `Dockerfile` + `docker-compose.yml` (`non-root`, `read_only`, `cap_drop: ALL`, siap `runsc`/gVisor) | Siap dipakai |

Docker memperbarui database ClamAV saat container mulai dan menjalankan updater
berkala. Database disimpan di volume `clamav_db`. Jika pembaruan awal gagal,
container menolak berjalan; jangan menonaktifkan pemeriksaan itu untuk mengubah
hasil scan parsial menjadi seolah-olah lengkap. Saat menjalankan `cargo run`
langsung di host, pasang ClamAV dan perbarui signature secara terpisah.

RepoCheckMe menampilkan status cakupan scan. Hasil `SAFE` hanya berarti tidak
ada temuan dari pemeriksaan yang berhasil dijalankan; status `Pemeriksaan
Terbatas` berarti ClamAV tidak tersedia atau ada file yang dilewati. Tidak ada
hasil pemindaian statis yang menjamin file bebas dari seluruh malware.
Umur signature diperiksa dari versi ClamAV; jika lebih dari 48 jam atau tanggal
database tidak dapat diverifikasi, hasil berisiko rendah ditandai terbatas.

## Keamanan Supply-Chain (Kunci Versi & Verifikasi Checksum)

Setiap kali menambahkan binary keamanan eksternal (`yr`, `gitleaks`, `osv-scanner`, `clamscan`, `semgrep`), **selalu**:
1. Gunakan **nomor versi spesifik** (jangan pakai tag `latest`).
2. Unduh hanya dari rilis resmi proyeknya.
3. Verifikasi hash **SHA-256** arsip unduhan terhadap file checksum resmi sebelum mengekstrak.

Contoh pola aman di Linux:
```bash
curl -fsSLO "https://github.com/<org>/<repo>/releases/download/v<VERSI>/<file>.tar.gz"
echo "<SHA256_RESMI>  <file>.tar.gz" | sha256sum -c -
```

## Menjalankan di Docker (+ gVisor)

```bash
docker compose up --build
```

Untuk isolasi kernel tambahan dengan **gVisor** (Linux host yang sudah memasang `runsc`):
1. Buka `docker-compose.yml`.
2. Hapus tanda komentar `#` pada baris `runtime: runsc`.
3. Jalankan ulang `docker compose up --build`.
