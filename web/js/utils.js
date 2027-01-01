// ---------- PENGATURAN TEMA ----------
function applyTheme() {
  const root = document.documentElement;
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

function copyText(text, successMsg = 'Disalin ke clipboard') {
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
    showToast('Gagal menyalin teks.');
  }
  ta.remove();
}

function getVerdict(score) {
  if (score >= 55) return { key: 'DANGEROUS', label: 'Berbahaya', subtitle: 'Terdeteksi pola malware atau dropper kritis. Jangan ekstrak atau jalankan file ini.', color: 'danger' };
  if (score >= 20) return { key: 'SUSPICIOUS', label: 'Waspada', subtitle: 'Ditemukan pola kode berisiko atau file executable yang perlu ditinjau manual.', color: 'warn' };
  return { key: 'SAFE', label: 'Aman', subtitle: 'Tidak ditemukan indikasi malware atau script mencurigakan pada pemindaian statis.', color: 'safe' };
}
