/*
 * RepoCheckMe — Aturan YARA-X bawaan
 * Dijalankan oleh binary `yr` (YARA-X) jika terpasang di PATH.
 * Dirancang agar presisi tinggi dan minim false positive.
 */

rule ReverseShell_Unix_Interactive
{
    meta:
        description = "Indikasi reverse shell interaktif (/bin/sh -i atau nc -e)"
        severity = "critical"
        category = "reverse-shell"
    strings:
        $bash_i = /\/bin\/(ba|z)?sh\s+-i\b/ nocase
        $nc_e = /\bnc(at)?\b[^\r\n]{0,60}-e\s+(\/bin\/(ba|z)?sh|sh|bash|cmd(\.exe)?)\b/ nocase
        $pty_sh = /pty\.spawn\s*\(\s*['"](\/bin\/)?(ba|z)?sh['"]\s*\)/ nocase
        $dup2_fileno = /os\.dup2\s*\([^)\r\n]{0,40}\.fileno\s*\(/ nocase
    condition:
        filesize < 5MB and (any of them)
}

rule Dropper_Download_And_Execute
{
    meta:
        description = "Unduh script dari internet lalu langsung dijalankan"
        severity = "critical"
        category = "dropper"
    strings:
        $pipe_sh = /\b(curl|wget)\b[^\r\n|]{0,120}https?:\/\/[^\r\n|]+\|\s*(sudo\s+)?(sh|bash|zsh|python3?)\b/ nocase
        $ps_iex = /\b(Invoke-Expression|IEX)\b[^\r\n]{0,80}(New-Object|DownloadString|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)/ nocase
    condition:
        filesize < 2MB and (any of them)
}

rule Obfuscated_Dynamic_Execution
{
    meta:
        description = "Eksekusi kode dinamis dari hasil decode/dekompresi"
        severity = "critical"
        category = "obfuscation"
    strings:
        $eval_dec = /(^|[^.\w])(eval|exec)\s*\(\s*(base64|atob|Buffer\.from|codecs\.decode|zlib\.decompress|__import__)\b/ nocase
        $compile_dec = /(^|[^.\w])compile\s*\(\s*(base64|codecs\.decode|zlib\.decompress)\b/ nocase
    condition:
        filesize < 5MB and (any of them)
}

rule CryptoMiner_Signature
{
    meta:
        description = "Referensi miner kripto atau protokol stratum"
        severity = "critical"
        category = "miner"
    strings:
        $xmrig = /\bxmrig\b/ nocase
        $stratum = "stratum+tcp://" nocase
        $coinhive = /\bcoinhive\b/ nocase
        $cryptonight = /\bcryptonight\b/ nocase
        $minerd = /\bminerd\b/ nocase
    condition:
        filesize < 5MB and (any of them)
}

rule Exfiltration_Webhook_Hardcoded
{
    meta:
        description = "Webhook Discord atau bot Telegram dengan format token nyata"
        severity = "critical"
        category = "exfiltration"
    strings:
        $discord = /discord(app)?\.com\/api\/webhooks\/[0-9]{15,22}\/[A-Za-z0-9_-]{50,}/ nocase
        $telegram = /api\.telegram\.org\/bot[0-9]{8,12}:[A-Za-z0-9_-]{30,}/ nocase
    condition:
        filesize < 2MB and (any of them)
}

rule Embedded_PE_Executable
{
    meta:
        description = "Binary Windows PE/EXE terdeteksi"
        severity = "warning"
        category = "binary"
    condition:
        uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x00004550
}

rule Embedded_ELF_Executable
{
    meta:
        description = "Binary Linux ELF terdeteksi"
        severity = "warning"
        category = "binary"
    condition:
        uint32(0) == 0x464c457f
}

rule Ransomware_Delete_Backup
{
    meta:
        description = "Ransomware: menghapus backup atau shadow copy Windows"
        severity = "critical"
        category = "ransomware"
    strings:
        $vss = /\bvssadmin(\.exe)?\s+delete\s+shadows\b/ nocase
        $wmic = /\bwmic(\.exe)?\s+shadowcopy\s+delete\b/ nocase
        $bcd = /\bbcdedit(\.exe)?\b[^\r\n]{0,80}\brecoveryenabled\s+no\b/ nocase
        $wb = /\bwbadmin(\.exe)?\s+delete\s+catalog\b/ nocase
    condition:
        filesize < 5MB and (any of them)
}

rule Ransomware_Note_Text
{
    meta:
        description = "Ransomware: teks pesan tebusan"
        severity = "critical"
        category = "ransomware"
    strings:
        $enc = /\byour files (have been|are|were) encrypted\b/ nocase
        $pay = /\bpay\b[^\r\n]{0,40}\b(bitcoin|btc|monero|xmr)\b[^\r\n]{0,40}\bdecrypt\b/ nocase
    condition:
        filesize < 2MB and (any of them)
}

rule Trojan_Persistence
{
    meta:
        description = "Trojan: membuat persistence autorun/scheduled task"
        severity = "warning"
        category = "persistence"
    strings:
        $sch = /\bschtasks(\.exe)?\s+\/create\b/ nocase
        $run = /CurrentVersion\\+Run\b/ nocase
        $cron = /\bcrontab\s+-\s*$/ nocase
    condition:
        filesize < 5MB and (any of them)
}

rule Trojan_Process_Injection
{
    meta:
        description = "Trojan: API injeksi memori ke proses lain"
        severity = "critical"
        category = "injection"
    strings:
        $a = /\bCreateRemoteThread\b/
        $b = /\bVirtualAllocEx\b/
        $c = /\bWriteProcessMemory\b/
    condition:
        filesize < 5MB and (any of them)
}

rule PowerShell_Hidden_Encoded
{
    meta:
        description = "PowerShell dijalankan tersembunyi atau encoded"
        severity = "critical"
        category = "evasion"
    strings:
        $ps = /\bpowershell(\.exe)?\b[^\r\n]{0,100}(\s-enc\b|\s-encodedcommand\b|\s-w(indowstyle)?\s+hidden\b)/ nocase
    condition:
        filesize < 5MB and $ps
}
