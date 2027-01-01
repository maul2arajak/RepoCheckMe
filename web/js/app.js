// ---------- INISIALISASI & EVENT LISTENER ----------
document.addEventListener('DOMContentLoaded', () => {
  applyTheme();
  setApiSnippet('upload');
  renderHistory();

  // Theme controls
  document.getElementById('modeToggleBtn').addEventListener('click', () => {
    themeState.mode = themeState.mode === 'light' ? 'dark' : 'light';
    applyTheme();
  });
  document.getElementById('themePopoverBtn').addEventListener('click', () => {
    document.getElementById('mobileThemeBar').classList.toggle('hidden');
  });
  document.querySelectorAll('[data-accent-pick]').forEach(btn => {
    btn.addEventListener('click', () => {
      themeState.accent = btn.dataset.accentPick;
      applyTheme();
    });
  });

  // Tabs
  document.querySelectorAll('.nav-tab').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });
  document.getElementById('brandBtn').addEventListener('click', () => switchTab('scanner'));

  // Dropzone
  const dropzone = document.getElementById('dropzone');
  const fileInput = document.getElementById('fileInput');
  dropzone.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', (e) => {
    if (e.target.files && e.target.files[0]) scanZipFile(e.target.files[0]);
    fileInput.value = '';
  });
  ['dragenter', 'dragover'].forEach(ev => {
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.add('dropzone-active');
    });
  });
  ['dragleave', 'drop'].forEach(ev => {
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.remove('dropzone-active');
    });
  });
  dropzone.addEventListener('drop', (e) => {
    const files = e.dataTransfer && e.dataTransfer.files;
    if (files && files[0]) scanZipFile(files[0]);
  });

  // Demos & GitHub URL
  document.getElementById('demoSafeBtn').addEventListener('click', () => runDemoScan('safe'));
  document.getElementById('demoMalwareBtn').addEventListener('click', () => runDemoScan('malware'));
  document.getElementById('scanUrlBtn').addEventListener('click', () => {
    const url = document.getElementById('githubUrlInput').value.trim();
    if (!url || !url.includes('github.com/')) {
      showToast('Masukkan URL GitHub yang valid (contoh: https://github.com/user/repo)');
      return;
    }
    runServerScan('/api/v1/scan/github', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repo_url: url })
    }, url, 'GitHub');
  });

  // Search & Filters
  document.getElementById('fileSearchInput').addEventListener('input', renderFileList);
  document.querySelectorAll('.filter-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      activeFilter = btn.dataset.filter;
      updateFilterButtons();
      renderFileList();
    });
  });

  // Copy & Export
  document.getElementById('copyHashBtn').addEventListener('click', () => {
    if (currentReport) copyText(currentReport.sha256, 'SHA-256 disalin');
  });
  document.getElementById('exportJsonBtn').addEventListener('click', () => {
    if (!currentReport) return;
    const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${currentReport.filename.replace(/\.zip$/i, '')}-report.json`;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast('Laporan JSON diunduh');
  });

  // API docs
  document.querySelectorAll('.endpoint-card').forEach(card => {
    card.addEventListener('click', () => setApiSnippet(card.dataset.endpoint));
  });
  document.getElementById('copyCodeBtn').addEventListener('click', () => {
    copyText(document.getElementById('apiCodeBlock').textContent, 'Kode disalin');
  });

  // Clear history
  document.getElementById('clearHistoryBtn').addEventListener('click', () => {
    scanHistory = [];
    try { localStorage.removeItem('repocheckme_history_v1'); } catch (_) {}
    renderHistory();
    showToast('Riwayat dihapus');
  });
});
