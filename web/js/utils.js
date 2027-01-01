const APP_I18N = {
  id: {
    navScanner: 'Scanner',
    navApi: 'API & Stack',
    navHistory: 'Riwayat',
    mainNavigation: 'Navigasi utama',
    pageTitle: 'RepoCheckMe — Pemindai Keamanan GitHub ZIP',
    languageSelector: 'Pilih bahasa',
    themeColor: 'Warna Tema',
    themeMono: 'Tema Mono',
    themeBlue: 'Tema Biru',
    themeGreen: 'Tema Hijau',
    themePurple: 'Tema Ungu',
    themeAmber: 'Tema Amber',
    themeMode: 'Ganti mode terang atau gelap',
    heroTitle: 'Cek keamanan file dan repo GitHub',
    heroDescription: 'Periksa isi arsip <span class="font-mono text-main">.zip</span> sebelum diekstrak atau dijalankan. RepoCheckMe membaca setiap file kode untuk mencari pola malware, backdoor, dan executable asing langsung di server.',
    uploadPrompt: 'Tarik ZIP, PDF, Word, atau gambar ke sini, atau <span class="underline underline-offset-4">pilih dari perangkat</span>',
    uploadLimit: 'Maksimal 25 MB. File diproses di memori server tanpa dieksekusi.',
    githubPlaceholder: 'https://github.com/pemilik/repo',
    runFullScan: 'Run Scan Lengkap',
    githubHint: 'Masukkan URL repo GitHub publik. Pemindaian mencakup file di arsip repo sampai 25 MB dan maksimal 5.000 file; kode hanya dianalisis, tidak dijalankan.',
    scanPreparing: 'Menyiapkan pemindaian...',
    scanPreparingArchive: 'Menyiapkan arsip...',
    resultsStatus: 'Status',
    localUpload: 'Upload Lokal',
    resultSummary: 'Ringkasan pemeriksaan keamanan file arsip.',
    copyHash: 'Salin hash SHA-256',
    riskScore: 'Skor Risiko',
    riskCritical: 'Kritis',
    riskHigh: 'Tinggi',
    riskMedium: 'Sedang',
    riskLow: 'Rendah',
    noFindings: 'Tidak ada temuan',
    downloadJson: 'Unduh JSON',
    exportHtml: 'HTML',
    exportWord: 'Word (.doc)',
    printPdf: 'Cetak / PDF',
    totalFiles: 'Total File',
    critical: 'Kritis',
    warning: 'Peringatan',
    noFindingsShort: 'Tanpa temuan',
    extraEngines: 'Pemeriksaan Engine Tambahan',
    fileList: 'Daftar File',
    searchFiles: 'Cari file...',
    all: 'Semua',
    suspicious: 'Waspada',
    chooseFile: 'Pilih file untuk diperiksa',
    chooseFileHint: 'Klik salah satu file di sebelah kiri untuk melihat hasil pemeriksaan.',
    safeExtraction: '1. Ekstraksi Aman',
    safeExtractionDescription: 'Arsip dibaca langsung di memori tanpa menjalankan kode apa pun, serta mengecek path traversal (Zip Slip).',
    staticAnalysis: '2. Analisis Statis',
    staticAnalysisDescription: 'Mendeteksi pola <span class="font-mono text-main">eval()</span>, reverse shell, obfuscation Base64, hook <span class="font-mono text-main">postinstall</span>, dan file biner.',
    apiCrossCheck: '3. Cross-Check API',
    apiCrossCheckDescription: 'Server memeriksa file dengan ClamAV dan YARA-X. Jika dikonfigurasi, VirusTotal menerima hash SHA-256 untuk cek reputasi.',
    apiHeading: 'Rekomendasi Stack & REST API',
    apiIntroduction: 'Arsitektur backend yang disarankan untuk menghubungkan RepoCheckMe ke mesin antivirus sesungguhnya melalui API.',
    backendApi: 'Backend API',
    frontend: 'Frontend',
    scanEngine: 'Scan Engine',
    threatIntel: 'Threat Intel',
    backendDescription: 'Pemindaian cepat di memori dengan <span class="font-mono">zip</span>, <span class="font-mono">regex</span>, dan <span class="font-mono">sha2</span>.',
    frontendDescription: 'Tailwind CSS untuk tampilan minimalis, responsif, dan upload drag-and-drop cepat.',
    engineDescription: 'ClamAV memeriksa signature binary, YARA mencocokkan aturan pola malware kustom.',
    threatIntelDescription: 'Cek reputasi hash SHA-256 terhadap 70+ mesin antivirus.',
    endpointExamples: 'Contoh Endpoint',
    uploadZipDescription: 'Upload file ZIP langsung (<span class="font-mono">multipart/form-data</span>).',
    githubScanDescription: 'Kirim URL GitHub agar server mengunduh & memindai arsip.',
    localServerDescription: 'Cara menjalankan server Rust di komputer sendiri.',
    backendSecurityNotes: 'Catatan Keamanan Backend',
    dockerNote: 'Jalankan scanner di dalam <strong>Docker container</strong> non-root.',
    zipLimitNote: 'Batasi ukuran ekstraksi untuk mencegah <strong>Zip Bomb</strong> & <strong>Zip Slip</strong>.',
    doNotInstallNote: 'Jangan menjalankan <span class="font-mono">npm install</span> atau <span class="font-mono">setup.py</span> pada repo yang discan.',
    copy: 'Salin',
    scanHistory: 'Riwayat Pemindaian',
    historyDescription: 'Laporan scan baru tersimpan di browser ini dan bisa dibuka kembali. Riwayat lama hanya memiliki ringkasan. Pilih beberapa untuk dihapus.',
    selectedCount: '{count} dipilih',
    deleteSelected: 'Hapus Dipilih',
    deleteAll: 'Hapus Semua',
    emptyHistory: 'Belum ada riwayat pemindaian',
    emptyHistoryHint: 'Unggah file ZIP atau jalankan scan repo GitHub dari tab Scanner.',
    footerStatic: 'RepoCheckMe — Analisis statis di backend Rust & SHA-256.',
    footerEngines: 'Hubungkan ke ClamAV + YARA + VirusTotal v3 untuk produksi.',
    verdictDanger: 'Berbahaya',
    verdictDangerDescription: 'Terdeteksi pola malware atau dropper kritis. Jangan ekstrak atau jalankan file ini.',
    verdictSuspicious: 'Waspada',
    verdictSuspiciousDescription: 'Ditemukan pola kode berisiko atau file executable yang perlu ditinjau manual.',
    verdictNotDetected: 'Tidak terdeteksi',
    verdictNotDetectedDescription: 'Tidak ditemukan temuan dari pemeriksaan yang berhasil dijalankan. Hasil ini bukan jaminan bebas malware.',
    verdictLimited: 'Pemeriksaan Terbatas',
    verdictLimitedDescription: 'Belum semua pemeriksaan antivirus berhasil diselesaikan. Jangan anggap hasil ini sebagai jaminan aman.',
    coverageComplete: 'ClamAV aktif; semua file dalam batas pemindaian berhasil diperiksa.',
    coverageLimitedFallback: 'Sebagian pemeriksaan antivirus tidak tersedia.',
    coverageUnknown: 'Cakupan pemindaian tidak tercatat pada laporan ini. Hasilnya bukan verifikasi antivirus lengkap.',
    coverageLegacySignature: 'Status umur signature ClamAV tidak tercatat pada laporan ini.',
    signatureFresh: 'Database signature ClamAV',
    signatureUpdated: 'diperbarui',
    signatureStale: 'sudah usang',
    signatureUnknown: 'Umur database signature ClamAV tidak dapat diverifikasi.',
    filesNoMatch: 'Tidak ada file yang cocok.',
    filesCount: '{count} file',
    noFileFindingsComplete: 'Tidak ada temuan pada file ini dari pemeriksaan yang dijalankan. Hasil tetap bukan jaminan bebas malware.',
    noFileFindingsLimited: 'Tidak ada temuan dari analisis statis. Pemeriksaan antivirus belum lengkap, jadi file ini belum dapat dinyatakan bebas virus.',
    malwareDetected: '{count} file terdeteksi',
    malwareNoMatch: 'Tidak ada signature malware yang cocok pada file yang dipindai.',
    unknownLocation: 'Lokasi tidak diketahui',
    unknownSignature: 'Signature tidak diketahui',
    pathDetailsUnavailable: 'Detail path tidak tersedia.',
    noFindingsOnFile: 'Tidak ada temuan pada file ini.',
    preview: 'Pratinjau',
    line: 'Baris',
    metadata: 'Metadata',
    score: 'skor',
    matches: 'x cocok',
    vulnerableDependencies: 'Dependency Rentan (OSV):',
    noMatchingHistory: 'Tidak ada riwayat yang cocok.',
    historySelectAll: 'Pilih semua riwayat',
    historyFileName: 'Nama File',
    historySource: 'Sumber',
    status: 'Status',
    findings: 'Temuan',
    time: 'Waktu',
    actions: 'Aksi',
    view: 'Lihat',
    unavailable: 'Tidak tersedia',
    delete: 'Hapus',
    oldReportUnavailable: 'Detail hasil scan lama tidak tersimpan',
    toastCopied: 'Disalin ke clipboard',
    toastCopyFailed: 'Gagal menyalin teks.',
    toastPopupBlocked: 'Popup diblokir. Izinkan popup untuk mencetak laporan ke PDF.',
    toastChoosePdf: 'Di dialog cetak, pilih "Simpan sebagai PDF".',
    toastDownloaded: 'Laporan {format} diunduh',
    toastReportMissing: 'Detail laporan ini tidak ditemukan di penyimpanan browser.',
    toastReportOpenFailed: 'Gagal membuka laporan: {error}',
    toastHistoryDeleteFailed: 'Riwayat tidak dapat dihapus permanen: {error}',
    toastHistoryDetailsCleanupFailed: 'Riwayat dihapus, tetapi detail laporan gagal dibersihkan: {error}',
    toastOneHistoryDeleted: 'Riwayat dihapus',
    toastManyHistoryDeleted: '{count} riwayat dihapus',
    toastInvalidGithub: 'Masukkan URL GitHub yang valid (contoh: https://github.com/user/repo)',
    confirmDeleteHistory: 'Hapus riwayat pemindaian ini?',
    confirmDeleteSelected: 'Hapus {count} riwayat yang dipilih?',
    confirmDeleteAll: 'Hapus semua riwayat pemindaian?',
    toastHistoryDetailsMissing: 'Detail laporan tidak tersimpan: {error}',
    toastHistoryCleanupFailed: 'Gagal membersihkan laporan lama: {error}',
    toastHistorySaveFailed: 'Gagal menyimpan daftar riwayat: {error}',
    toastScanComplete: 'Selesai memindai {filename}',
    toastScanFailed: '{error}',
    toastMaxUpload: 'Ukuran maksimal 25 MB',
    toastCodeCopied: 'Kode disalin',
    toastHashCopied: 'SHA-256 disalin',
    toastReportPrefix: 'Laporan',
    unitsFile: 'file',
    findingsUnit: 'temuan',
    vulnerableUnit: 'rentan',
    rulesUnit: 'rule',
    noRules: 'Belum',
    scoreLabel: 'Skor',
    vulnerableVendorSummary: '{malicious} vendor menandai berbahaya, {suspicious} mencurigakan.',
    noDependencyData: 'Tidak ada data dependency.',
    virusTotalKeyHint: 'Set VIRUSTOTAL_API_KEY untuk cek hash.',
    scorecardAvailable: 'Tersedia untuk scan URL GitHub.',
    noScorecard: 'Belum Ada',
    staticRustDescription: 'Deteksi pola malware, secret, zip slip & spoofing.',
    engineCliFindings: '{count} temuan',
    engineNotInstalled: 'Opsional',
    noEngine: 'Belum',
    yaraDescriptionShort: '{count} kecocokan aturan rules/repocheckme.yar.',
    gitleaksDescriptionShort: '{count} potensi kebocoran secret (redacted).',
    semgrepDescriptionShort: '{count} temuan struktur kode.',
    noTextPreview: 'File non-teks / biner ({size}) — pratinjau tidak tersedia.',
    codePreview: 'Cuplikan Kode',
    selectionLabel: 'Pilih {filename}',
    severity: 'Severity',
    scoreReasons: 'Penyebab skor',
    reportTitle: 'Laporan Pemindaian',
    reportFile: 'File',
    reportSource: 'Sumber',
    reportScore: 'Skor',
    reportTime: 'Waktu',
    reportSummary: 'Ringkasan',
    reportCoverage: 'Cakupan pemeriksaan',
    reportComplete: 'Lengkap',
    reportLimited: 'Terbatas',
    reportUnknown: 'Tidak diketahui (laporan lama)',
    reportCriticalCount: 'kritis',
    reportWarningCount: 'peringatan',
    reportCleanCount: 'tanpa temuan',
    scoreSuffix: 'skor',
    aiExplanation: 'Penjelasan AI:',
    reportLink: 'Link laporan',
    scanningOnServer: 'Memindai di server...',
    serverScanFailed: 'Server gagal memindai',
    sourceGithub: 'GitHub',
    sourceUpload: 'Upload Lokal',
    sourceSavedReport: 'Laporan tersimpan',
    sourceReport: 'Laporan',
    sourceNotFound: 'Tidak ditemukan',
    engineClean: '0 temuan',
    engineOptional: 'Opsional',
    engineError: 'Error',
    engineNotAvailable: 'Belum tersedia.',
    engineNoDeps: 'Kosong',
    engineOffline: 'Offline',
    vtNew: 'Baru',
    vtNotConfigured: 'Belum Diset',
    vtInfo: 'Info',
    noVulnerableDependencies: '0 rentan',
    librariesChecked: '{count} library diperiksa di database OSV.',
    securityScorecardDescription: 'Skor praktik keamanan OpenSSF ({date}).',
    yaraDescription: '{count} kecocokan aturan rules/repocheckme.yar.',
    clamFilesDetected: '{count} file terinfeksi menurut clamscan.',
    gitleaksDescription: '{count} potensi kebocoran secret (redacted).',
    semgrepDescription: '{count} temuan struktur kode.',
    notInstalledOnPath: 'Belum terpasang di PATH.',
    apiTitleUpload: 'POST /api/v1/scan/zip — cURL',
    apiTitleGithub: 'POST /api/v1/scan/github — Scan dari URL',
    apiTitleLocal: 'Menjalankan RepoCheckMe',
    apiCopyComment: '# Bentuk respons (diringkas, nilai hanya contoh)',
    apiGithubComment: '# Repo publik diunduh dari codeload.github.com (maksimal 25 MB).',
    apiLocalComment: '# buka http://127.0.0.1:8000'
  },
  en: {
    navScanner: 'Scanner',
    navApi: 'API & Stack',
    navHistory: 'History',
    mainNavigation: 'Main navigation',
    pageTitle: 'RepoCheckMe — GitHub ZIP Security Scanner',
    languageSelector: 'Choose language',
    themeColor: 'Theme color',
    themeMono: 'Mono theme',
    themeBlue: 'Blue theme',
    themeGreen: 'Green theme',
    themePurple: 'Purple theme',
    themeAmber: 'Amber theme',
    themeMode: 'Toggle light or dark mode',
    heroTitle: 'Check files and GitHub repositories',
    heroDescription: 'Inspect <span class="font-mono text-main">.zip</span> archives before extracting or running them. RepoCheckMe analyzes each code file on the server for malware patterns, backdoors, and unfamiliar executables.',
    uploadPrompt: 'Drop a ZIP, PDF, Word document, or image here, or <span class="underline underline-offset-4">choose a file</span>',
    uploadLimit: 'Maximum 25 MB. Files are processed in server memory and never executed.',
    githubPlaceholder: 'https://github.com/owner/repository',
    runFullScan: 'Run Full Scan',
    githubHint: 'Enter a public GitHub repository URL. The archive is limited to 25 MB and 5,000 files; code is analyzed, never executed.',
    scanPreparing: 'Preparing scan...',
    scanPreparingArchive: 'Preparing archive...',
    resultsStatus: 'Status',
    localUpload: 'Local Upload',
    resultSummary: 'Security scan summary for this archive.',
    copyHash: 'Copy SHA-256 hash',
    riskScore: 'Risk Score',
    riskCritical: 'Critical',
    riskHigh: 'High',
    riskMedium: 'Medium',
    riskLow: 'Low',
    noFindings: 'No findings',
    downloadJson: 'Download JSON',
    exportHtml: 'HTML',
    exportWord: 'Word (.doc)',
    printPdf: 'Print / PDF',
    totalFiles: 'Total Files',
    critical: 'Critical',
    warning: 'Warning',
    noFindingsShort: 'No findings',
    extraEngines: 'Additional Security Engines',
    fileList: 'File List',
    searchFiles: 'Search files...',
    all: 'All',
    suspicious: 'Warning',
    chooseFile: 'Select a file to inspect',
    chooseFileHint: 'Select a file on the left to view its scan results.',
    safeExtraction: '1. Safe Extraction',
    safeExtractionDescription: 'Archives are read in memory without executing code, with path traversal (Zip Slip) checks.',
    staticAnalysis: '2. Static Analysis',
    staticAnalysisDescription: 'Detects patterns such as <span class="font-mono text-main">eval()</span>, reverse shells, Base64 obfuscation, <span class="font-mono text-main">postinstall</span> hooks, and binary files.',
    apiCrossCheck: '3. API Cross-Checks',
    apiCrossCheckDescription: 'The server scans files with ClamAV and YARA-X. If configured, VirusTotal checks the SHA-256 hash reputation.',
    apiHeading: 'Recommended Stack & REST API',
    apiIntroduction: 'A recommended backend architecture for connecting RepoCheckMe to antivirus engines through an API.',
    backendApi: 'Backend API',
    frontend: 'Frontend',
    scanEngine: 'Scan Engine',
    threatIntel: 'Threat Intelligence',
    backendDescription: 'Fast in-memory scanning with <span class="font-mono">zip</span>, <span class="font-mono">regex</span>, and <span class="font-mono">sha2</span>.',
    frontendDescription: 'Tailwind CSS provides a minimal, responsive interface with drag-and-drop uploads.',
    engineDescription: 'ClamAV checks binary signatures; YARA matches custom malware-pattern rules.',
    threatIntelDescription: 'Check SHA-256 hash reputation against 70+ antivirus engines.',
    endpointExamples: 'Endpoint Examples',
    uploadZipDescription: 'Upload a ZIP file directly (<span class="font-mono">multipart/form-data</span>).',
    githubScanDescription: 'Send a GitHub URL for the server to download and scan.',
    localServerDescription: 'Run the Rust server on your own computer.',
    backendSecurityNotes: 'Backend Security Notes',
    dockerNote: 'Run the scanner in a non-root <strong>Docker container</strong>.',
    zipLimitNote: 'Limit extraction size to prevent <strong>Zip Bomb</strong> and <strong>Zip Slip</strong> attacks.',
    doNotInstallNote: 'Never run <span class="font-mono">npm install</span> or <span class="font-mono">setup.py</span> on a repository being scanned.',
    copy: 'Copy',
    scanHistory: 'Scan History',
    historyDescription: 'New scan reports are stored in this browser and can be reopened. Older entries contain summaries only. Select entries to delete.',
    selectedCount: '{count} selected',
    deleteSelected: 'Delete Selected',
    deleteAll: 'Delete All',
    emptyHistory: 'No scan history yet',
    emptyHistoryHint: 'Upload a ZIP file or scan a GitHub repository from the Scanner tab.',
    footerStatic: 'RepoCheckMe — Static analysis on a Rust backend & SHA-256.',
    footerEngines: 'Connect ClamAV + YARA + VirusTotal v3 for production use.',
    verdictDanger: 'Malicious',
    verdictDangerDescription: 'Malware patterns or a critical dropper were detected. Do not extract or run this file.',
    verdictSuspicious: 'Suspicious',
    verdictSuspiciousDescription: 'Risky code patterns or executables that require manual review were found.',
    verdictNotDetected: 'No threats detected',
    verdictNotDetectedDescription: 'No findings were returned by the checks that ran. This does not guarantee the file is malware-free.',
    verdictLimited: 'Limited Scan',
    verdictLimitedDescription: 'Not all antivirus checks completed. Do not treat this result as proof that the file is safe.',
    coverageComplete: 'ClamAV ran and all files within the scan limits were checked.',
    coverageLimitedFallback: 'Some antivirus checks are unavailable.',
    coverageUnknown: 'Scan coverage was not recorded. This is not a complete antivirus verification.',
    coverageLegacySignature: 'ClamAV signature age is not recorded in this report.',
    signatureFresh: 'ClamAV signature database',
    signatureUpdated: 'updated',
    signatureStale: 'is outdated',
    signatureUnknown: 'ClamAV signature database age could not be verified.',
    filesNoMatch: 'No matching files.',
    filesCount: '{count} files',
    noFileFindingsComplete: 'No findings were reported for this file by the checks that ran. This does not guarantee that it is malware-free.',
    noFileFindingsLimited: 'Static analysis found no issues. Antivirus coverage is incomplete, so this file cannot be declared malware-free.',
    malwareDetected: '{count} infected files',
    malwareNoMatch: 'No malware signatures matched the scanned files.',
    unknownLocation: 'Location unknown',
    unknownSignature: 'Signature unknown',
    pathDetailsUnavailable: 'File path details are unavailable.',
    noFindingsOnFile: 'No findings for this file.',
    preview: 'Preview',
    line: 'Line',
    metadata: 'Metadata',
    score: 'score',
    matches: 'matches',
    vulnerableDependencies: 'Vulnerable Dependencies (OSV):',
    noMatchingHistory: 'No matching history entries.',
    historySelectAll: 'Select all history entries',
    historyFileName: 'File Name',
    historySource: 'Source',
    status: 'Status',
    findings: 'Findings',
    time: 'Time',
    actions: 'Actions',
    view: 'View',
    unavailable: 'Unavailable',
    delete: 'Delete',
    oldReportUnavailable: 'Details for this older scan were not stored',
    toastCopied: 'Copied to clipboard',
    toastCopyFailed: 'Failed to copy text.',
    toastPopupBlocked: 'Pop-up blocked. Allow pop-ups to print the report as PDF.',
    toastChoosePdf: 'In the print dialog, choose "Save as PDF".',
    toastDownloaded: '{format} report downloaded',
    toastReportMissing: 'Report details were not found in browser storage.',
    toastReportOpenFailed: 'Could not open report: {error}',
    toastHistoryDeleteFailed: 'History could not be permanently deleted: {error}',
    toastHistoryDetailsCleanupFailed: 'History was deleted, but its saved report details could not be removed: {error}',
    toastOneHistoryDeleted: 'History entry deleted',
    toastManyHistoryDeleted: '{count} history entries deleted',
    toastInvalidGithub: 'Enter a valid GitHub URL (for example: https://github.com/user/repo)',
    confirmDeleteHistory: 'Delete this scan history entry?',
    confirmDeleteSelected: 'Delete the {count} selected history entries?',
    confirmDeleteAll: 'Delete all scan history?',
    toastHistoryDetailsMissing: 'Report details were not saved: {error}',
    toastHistoryCleanupFailed: 'Could not clean up an old report: {error}',
    toastHistorySaveFailed: 'Could not save the history list: {error}',
    toastScanComplete: 'Finished scanning {filename}',
    toastScanFailed: '{error}',
    toastMaxUpload: 'Maximum file size is 25 MB',
    toastCodeCopied: 'Code copied',
    toastHashCopied: 'SHA-256 copied',
    toastReportPrefix: 'Report',
    unitsFile: 'files',
    findingsUnit: 'findings',
    vulnerableUnit: 'vulnerable',
    rulesUnit: 'rules',
    noRules: 'Not available',
    scoreLabel: 'Score',
    vulnerableVendorSummary: '{malicious} vendors marked this as malicious, {suspicious} as suspicious.',
    noDependencyData: 'No dependency data.',
    virusTotalKeyHint: 'Set VIRUSTOTAL_API_KEY to check hashes.',
    scorecardAvailable: 'Available for GitHub URL scans.',
    noScorecard: 'Not available',
    staticRustDescription: 'Detects malware patterns, secrets, zip slip, and spoofing.',
    engineCliFindings: '{count} findings',
    engineNotInstalled: 'Optional',
    noEngine: 'Not available',
    yaraDescriptionShort: '{count} matches for rules/repocheckme.yar.',
    gitleaksDescriptionShort: '{count} potential secret leaks (redacted).',
    semgrepDescriptionShort: '{count} structural code findings.',
    noTextPreview: 'Non-text / binary file ({size}) — preview unavailable.',
    codePreview: 'Code Preview',
    selectionLabel: 'Select {filename}',
    severity: 'Severity',
    scoreReasons: 'Score reasons',
    reportTitle: 'Scan Report',
    reportFile: 'File',
    reportSource: 'Source',
    reportScore: 'Score',
    reportTime: 'Time',
    reportSummary: 'Summary',
    reportCoverage: 'Scan coverage',
    reportComplete: 'Complete',
    reportLimited: 'Limited',
    reportUnknown: 'Unknown (older report)',
    reportCriticalCount: 'critical',
    reportWarningCount: 'warnings',
    reportCleanCount: 'no findings',
    scoreSuffix: 'score',
    aiExplanation: 'AI explanation:',
    reportLink: 'Report link',
    scanningOnServer: 'Scanning on server...',
    serverScanFailed: 'The server could not complete the scan',
    sourceGithub: 'GitHub',
    sourceUpload: 'Local Upload',
    sourceSavedReport: 'Saved Report',
    sourceReport: 'Report',
    sourceNotFound: 'Not found',
    engineClean: '0 findings',
    engineOptional: 'Optional',
    engineError: 'Error',
    engineNotAvailable: 'Not available.',
    engineNoDeps: 'None',
    engineOffline: 'Offline',
    vtNew: 'New',
    vtNotConfigured: 'Not configured',
    vtInfo: 'Info',
    noVulnerableDependencies: '0 vulnerable',
    librariesChecked: '{count} libraries checked in the OSV database.',
    securityScorecardDescription: 'OpenSSF security-practice score ({date}).',
    yaraDescription: '{count} matches for rules/repocheckme.yar.',
    clamFilesDetected: '{count} files detected by clamscan.',
    gitleaksDescription: '{count} potential secret leaks (redacted).',
    semgrepDescription: '{count} structural code findings.',
    notInstalledOnPath: 'Not installed on PATH.',
    apiTitleUpload: 'POST /api/v1/scan/zip — cURL',
    apiTitleGithub: 'POST /api/v1/scan/github — Scan a URL',
    apiTitleLocal: 'Run RepoCheckMe',
    apiCopyComment: '# Summarized response shape; values are examples',
    apiGithubComment: '# Public repositories are downloaded from codeload.github.com (max 25 MB).',
    apiLocalComment: '# open http://127.0.0.1:8000'
  }
};

let appLanguage = 'id';
let activeApiSnippet = 'upload';
try {
  const savedLanguage = localStorage.getItem('repocheckme_language_v1');
  if (savedLanguage === 'id' || savedLanguage === 'en') appLanguage = savedLanguage;
} catch (_) {}

function t(key, values = {}) {
  let text = APP_I18N[appLanguage]?.[key] || APP_I18N.id[key] || key;
  for (const [name, value] of Object.entries(values)) {
    text = text.replaceAll(`{${name}}`, String(value));
  }
  return text;
}

function setLanguage(language) {
  if (language !== 'id' && language !== 'en') return;
  appLanguage = language;
  document.documentElement.lang = language;
  document.title = t('pageTitle');
  try {
    localStorage.setItem('repocheckme_language_v1', language);
  } catch (_) {}

  document.querySelectorAll('[data-i18n]').forEach(el => {
    const text = t(el.dataset.i18n);
    if (el.hasAttribute('data-i18n-html')) el.innerHTML = text;
    else el.textContent = text;
  });
  for (const [datasetKey, attribute] of [
    ['i18nPlaceholder', 'placeholder'],
    ['i18nTitle', 'title'],
    ['i18nAriaLabel', 'aria-label']
  ]) {
    document.querySelectorAll(`[data-${datasetKey.replace(/[A-Z]/g, m => `-${m.toLowerCase()}`)}]`).forEach(el => {
      el.setAttribute(attribute, t(el.dataset[datasetKey]));
    });
  }
  document.querySelectorAll('[data-language]').forEach(button => {
    const active = button.dataset.language === language;
    button.classList.toggle('btn-accent', active);
    button.classList.toggle('btn-secondary', !active);
    button.setAttribute('aria-pressed', String(active));
  });
  const scanningPanel = document.getElementById('scanningPanel');
  if (scanningPanel && !scanningPanel.classList.contains('hidden')) {
    const stepLabel = document.getElementById('scanStepLabel');
    if (stepLabel.textContent === APP_I18N.id.scanningOnServer || stepLabel.textContent === APP_I18N.en.scanningOnServer) {
      stepLabel.textContent = t('scanningOnServer');
    }
  }

  if (currentReport && typeof renderReport === 'function') renderReport(currentReport, true);
  if (typeof renderHistory === 'function') renderHistory();
  if (typeof setApiSnippet === 'function') setApiSnippet(activeApiSnippet);
}

// ---------- PENGATURAN TEMA ----------
let themeTransitionTimer = null;
let modeIconAnimationTimer = null;

function applyTheme({ animate = false, animateIcon = false } = {}) {
  const root = document.documentElement;
  const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches === true;
  const shouldAnimate = animate && !reducedMotion;

  if (themeTransitionTimer) clearTimeout(themeTransitionTimer);
  if (shouldAnimate) {
    root.classList.add('theme-transitioning');
    void root.offsetWidth;
    themeTransitionTimer = setTimeout(() => root.classList.remove('theme-transitioning'), 460);
  } else {
    root.classList.remove('theme-transitioning');
  }

  const modeButton = document.getElementById('modeToggleBtn');
  if (modeButton) {
    if (modeIconAnimationTimer) clearTimeout(modeIconAnimationTimer);
    modeButton.classList.remove('mode-toggle-animate');
    if (animateIcon && shouldAnimate) {
      void modeButton.offsetWidth;
      modeButton.classList.add('mode-toggle-animate');
      modeIconAnimationTimer = setTimeout(() => modeButton.classList.remove('mode-toggle-animate'), 620);
    }
  }

  root.setAttribute('data-mode', themeState.mode);
  root.setAttribute('data-accent', themeState.accent);

  const modeIcon = document.getElementById('modeIcon');
  if (modeIcon) {
    modeIcon.setAttribute('data-lucide', themeState.mode === 'dark' ? 'sun' : 'moon');
  }

  document.querySelectorAll('[data-accent-pick]').forEach(btn => {
    btn.classList.toggle('swatch-active', btn.dataset.accentPick === themeState.accent);
    if (btn.dataset.accentPick === 'zinc') {
      btn.style.background = themeState.mode === 'dark' ? '#e4e4e7' : '#18181b';
    }
  });

  try { localStorage.setItem('repocheckme_theme_v1', JSON.stringify(themeState)); } catch (_) {}

  if (currentReport) {
    renderChart(currentReport.criticalCount, currentReport.warningCount, currentReport.cleanCount);
  }
  lucide.createIcons();
}

// ---------- FUNGSI BANTU UMUM ----------
function showToast(message) {
  const container = document.getElementById('toastContainer');
  const el = document.createElement('div');
  el.className = 'pointer-events-auto px-3.5 py-2 rounded-lg text-xs font-medium shadow-lg transition-all btn-accent';
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transform = 'translateY(6px)';
    setTimeout(() => el.remove(), 200);
  }, 2200);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
}

function copyText(text, successMsg = t('toastCopied')) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => showToast(successMsg)).catch(() => fallbackCopy(text, successMsg));
  } else {
    fallbackCopy(text, successMsg);
  }
}

function fallbackCopy(text, successMsg) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand('copy');
    showToast(successMsg);
  } catch (_) {
    showToast(t('toastCopyFailed'));
  }
  ta.remove();
}

function getVerdict(score) {
  if (score >= 70) return { key: 'DANGEROUS', label: t('verdictDanger'), subtitle: t('verdictDangerDescription'), color: 'danger' };
  if (score >= 20) return { key: 'SUSPICIOUS', label: t('verdictSuspicious'), subtitle: t('verdictSuspiciousDescription'), color: 'warn' };
  return { key: 'SAFE', label: t('verdictNotDetected'), subtitle: t('verdictNotDetectedDescription'), color: 'safe' };
}
