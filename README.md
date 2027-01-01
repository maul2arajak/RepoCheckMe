# RepoCheckMe

Pemeriksa keamanan file ZIP dan repositori GitHub publik, dibuat dengan Rust (Axum).
Kode yang diperiksa tidak dijalankan.

## Fitur
- Upload ZIP, PDF, Word, Excel, PowerPoint, gambar, atau file lain (maks. 25 MB), atau tempel URL GitHub
- Cek JavaScript di PDF, makro dan template luar di dokumen Office, dan data tersembunyi di PNG
- Pola malware, ransomware, secret bocor, zip slip, dan program yang menyamar
- Cek dependency rentan (OSV), OpenSSF Scorecard, dan hash VirusTotal
- Memakai ClamAV, YARA-X, Gitleaks, dan Semgrep jika terpasang
- Temuan malware ClamAV ditautkan ke path file dan signature yang terdeteksi
- Laporan menampilkan versi/umur signature ClamAV dan menandai hasil terbatas jika signature usang atau tidak bisa diverifikasi
- Antrean job, pembatasan request, dan konfigurasi Docker

- Membaca kode QR di gambar dan memberi peringatan untuk link mencurigakan
- Riwayat menyimpan detail laporan di browser, dapat dibuka kembali dan dihapus satu per satu atau sekaligus
- Ekspor laporan JSON/HTML/Word (.doc); cetak ke PDF melalui dialog cetak browser
- Antarmuka bilingual ID/EN dengan transisi tema terang/gelap yang halus; preferensi tersimpan di browser

## Cara menilai
Mengikuti pita CVSS (dikali 10): Kritis 90-100, Tinggi 70-89, Sedang 40-69, Rendah 1-39.
Temuan terparah menentukan pita. Status: Berbahaya mulai 70, Waspada mulai 20.
Ini penyesuaian untuk RepoCheckMe, bukan skor CVSS resmi.

## Menjalankan
Butuh Rust 1.88 atau lebih baru.

    cargo run
    cargo test

Buka http://127.0.0.1:8000. Dengan Docker: `docker compose up --build`.
Docker mengunduh database ClamAV sebelum server berjalan, menyimpannya di volume
`clamav_db`, lalu memeriksa pembaruan signature secara berkala. Docker perlu
koneksi internet saat pertama kali dijalankan.

## Konfigurasi
| Variabel | Fungsi | Default |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | Cek hash di VirusTotal | kosong |
| `URLHAUS_AUTH_KEY` | Cek link dari kode QR di URLhaus | kosong (tidak dicek) |
| `REPORT_DB` | Path file SQLite; mengaktifkan link laporan (siapa pun yang punya link bisa membuka) | kosong |
| `ANTHROPIC_API_KEY` | Penjelasan AI (berbayar); hanya nama temuan yang dikirim | kosong |
| `AI_MODEL` | Model untuk penjelasan | claude-haiku-5-5 |
| `ADMIN_TOKEN` | Akses daftar job lewat header `x-admin-token` | kosong (ditutup) |
| `RATE_LIMIT_PER_MIN` | Batas request POST per IP | 10 |
| `CLAMAV_TIMEOUT_SECS` | Batas waktu ClamAV | 180 |
| `BIND_ADDR` | Alamat server | 127.0.0.1:8000 |

## Keterbatasan
- Hasil "SAFE" bukan jaminan bebas malware.
- Scan hanya dinyatakan lengkap jika ClamAV berhasil, signature berumur maksimal 48 jam, dan tidak ada file yang dilewati.
- Tanpa Docker, ClamAV harus dipasang dan database signature-nya diperbarui sendiri.
- Pencocokan pola bisa salah deteksi, termasuk pada file aturan proyek ini sendiri.
- Data yang dikirim keluar: hash ke VirusTotal, daftar dependency ke OSV, nama repo ke Scorecard, link dari QR ke URLhaus (jika diaktifkan).

Detail keamanan: [SECURITY.md](SECURITY.md)
