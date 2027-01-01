// ---------- INISIALISASI & EVENT LISTENER ----------
let themeViewTransitionPending = false;

function toggleThemeMode() {
  const nextMode = themeState.mode === 'light' ? 'dark' : 'light';
  const prefersReducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches === true;

  if (typeof document.startViewTransition !== 'function' || prefersReducedMotion || themeViewTransitionPending) {
    themeState.mode = nextMode;
    applyTheme({ animate: true, animateIcon: true });
    return;
  }

  const buttonRect = document.getElementById('modeToggleBtn').getBoundingClientRect();
  const centerX = buttonRect.left + buttonRect.width / 2;
  const centerY = buttonRect.top + buttonRect.height / 2;
  const farthestX = Math.max(centerX, window.innerWidth - centerX);
  const farthestY = Math.max(centerY, window.innerHeight - centerY);
  const root = document.documentElement;
  root.style.setProperty('--theme-wipe-x', `${centerX}px`);
  root.style.setProperty('--theme-wipe-y', `${centerY}px`);
  root.style.setProperty('--theme-wipe-radius', `${Math.ceil(Math.hypot(farthestX, farthestY) + 2)}px`);

  const transition = document.startViewTransition(() => {
    themeState.mode = nextMode;
    applyTheme();
  });
  themeViewTransitionPending = true;
  const clearTransition = () => {
    root.style.removeProperty('--theme-wipe-x');
    root.style.removeProperty('--theme-wipe-y');
    root.style.removeProperty('--theme-wipe-radius');
    themeViewTransitionPending = false;
  };
  transition.finished.then(clearTransition, clearTransition);
}

function reportDocument(report, wordDocument = false) {
  const files = report.files.map(file => {
    const severityLabel = { critical: t('critical'), warning: t('warning'), clean: t('noFindingsShort') }[file.severity] || file.severity;
    const findings = file.findings.length
      ? file.findings.map(finding => `
        <section class="finding">
          <h4>${escapeHtml(finding.ruleName)} <small>+${escapeHtml(finding.weight)} ${t('scoreSuffix')}</small></h4>
          <p>${escapeHtml(finding.desc)}</p>
          <p>${t('severity')}: ${escapeHtml({ critical: t('critical'), warning: t('warning') }[finding.severity] || finding.severity)}${finding.lineNumber ? ` | ${t('line')} ${escapeHtml(finding.lineNumber)}` : ''}</p>
          <pre>${escapeHtml(finding.snippet)}</pre>
        </section>`).join('')
      : `<p>${t('noFindingsOnFile')}</p>`;
    const preview = file.previewText
      ? `<h4>${t('preview')}</h4><pre>${escapeHtml(file.previewText)}</pre>`
      : '';
    return `<article><h3>${escapeHtml(file.path)} <small>(${escapeHtml(severityLabel)})</small></h3>${findings}${preview}</article>`;
  }).join('');
  const officeNamespace = wordDocument
    ? ' xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word"'
    : '';
  const reasons = (report.reasons || []).map(reason => `<li>${escapeHtml(reason)}</li>`).join('');
  const signature = report.scanCoverage?.clamav_signature;
  const signatureVersion = signature?.database_version
    ? ` ClamAV ${escapeHtml(signature.database_version)}`
    : '';
  const signatureAge = Number.isFinite(signature?.age_hours)
    ? ` (${escapeHtml(signature.age_hours)} ${appLanguage === 'id' ? 'jam' : 'hours'})`
    : '';
  const signatureSummary = signature
    ? `; ${escapeHtml(signature.status === 'fresh' ? t('signatureUpdated') : signature.status === 'stale' ? t('signatureStale') : t('signatureUnknown'))}${signatureVersion}${signatureAge}`
    : '';
  const coverage = report.scanCoverage
    ? `${report.scanCoverage.status === 'complete' ? t('reportComplete') : t('reportLimited')}${(report.scanCoverage.limitations || []).length ? `: ${report.scanCoverage.limitations.map(escapeHtml).join('; ')}` : ''}${signatureSummary}`
    : t('reportUnknown');
  const verdictLabel = {
    SAFE: t('verdictNotDetected'),
    SUSPICIOUS: t('verdictSuspicious'),
    DANGEROUS: t('verdictDanger'),
    INCOMPLETE: t('verdictLimited')
  }[report.verdict.key] || report.verdict.label;
  const source = {
    'Upload Lokal': t('sourceUpload'),
    'Local Upload': t('sourceUpload'),
    'Laporan tersimpan': t('sourceSavedReport'),
    'Saved Report': t('sourceSavedReport'),
    'Laporan': t('sourceReport'),
    'Report': t('sourceReport')
  }[report.source] || report.source;
  return `<!doctype html><html lang="${appLanguage}"${officeNamespace}><head><meta charset="utf-8"><title>RepoCheckMe - ${t('reportTitle')} - ${escapeHtml(report.filename)}</title><style>
    body{font:14px Arial,sans-serif;color:#222;max-width:1000px;margin:32px auto;padding:0 20px}
    h1,h2,h3{color:#111827}header{border-bottom:2px solid #4f46e5;padding-bottom:16px}
    .summary{display:flex;flex-wrap:wrap;gap:18px;margin:16px 0}.finding{border-left:3px solid #d97706;padding:8px 14px;margin:12px 0;background:#fffaf0}
    pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f4f6;padding:10px;font:12px Consolas,monospace}
    article{border-bottom:1px solid #ddd;padding:10px 0;break-inside:avoid}small{font-weight:normal;color:#666}
    @media print{body{max-width:none;margin:0}}
  </style></head><body><header><h1>RepoCheckMe — ${t('reportTitle')}</h1>
    <div class="summary"><span><b>${t('reportFile')}:</b> ${escapeHtml(report.filename)}</span><span><b>${t('reportSource')}:</b> ${escapeHtml(source)}</span>
    <span><b>${t('status')}:</b> ${escapeHtml(verdictLabel)}</span><span><b>${t('reportScore')}:</b> ${escapeHtml(report.riskScore)}/100</span></div>
    <p><b>SHA-256:</b> ${escapeHtml(report.sha256)}</p><p><b>${t('reportTime')}:</b> ${escapeHtml(report.scannedAt)}</p>
    <p><b>${t('reportSummary')}:</b> ${report.totalFiles} ${t('unitsFile')}; ${report.criticalCount} ${t('reportCriticalCount')}; ${report.warningCount} ${t('reportWarningCount')}; ${report.cleanCount} ${t('reportCleanCount')}.</p>
    <p><b>${t('reportCoverage')}:</b> ${coverage}</p>
    ${reasons ? `<h2>${t('scoreReasons')}</h2><ul>${reasons}</ul>` : ''}</header><main>${files}</main></body></html>`;
}

function downloadBlob(content, contentType, filename) {
  const url = URL.createObjectURL(new Blob([content], { type: contentType }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadReport(format) {
  if (!currentReport) return;
  const baseName = currentReport.filename.replace(/\.[^.]+$/, '') || 'repocheckme-report';
  if (format === 'json') {
    downloadBlob(JSON.stringify(currentReport, null, 2), 'application/json;charset=utf-8', `${baseName}-report.json`);
  } else if (format === 'html') {
    downloadBlob(reportDocument(currentReport), 'text/html;charset=utf-8', `${baseName}-report.html`);
  } else if (format === 'word') {
    downloadBlob('\ufeff' + reportDocument(currentReport, true), 'application/msword;charset=utf-8', `${baseName}-report.doc`);
  } else if (format === 'pdf') {
    const printWindow = window.open('', '_blank');
    if (!printWindow) {
      showToast(t('toastPopupBlocked'));
      return;
    }
    printWindow.onload = () => {
      printWindow.focus();
      printWindow.print();
    };
    printWindow.document.open();
    printWindow.document.write(reportDocument(currentReport));
    printWindow.document.close();
    showToast(t('toastChoosePdf'));
    return;
  }
  showToast(t('toastDownloaded', { format: format.toUpperCase() }));
}

async function openHistoryReport(id) {
  try {
    const report = await loadReportSnapshot(id);
    if (!report) {
      showToast(t('toastReportMissing'));
      return;
    }
    showScanningState(false);
    switchTab('scanner');
    renderReport(report);
  } catch (err) {
    showToast(t('toastReportOpenFailed', { error: err.message }));
  }
}

async function deleteHistoryEntries(ids) {
  const idSet = new Set(ids);
  const storedIds = scanHistory
    .filter(item => idSet.has(item.id) && item.reportStored)
    .map(item => item.id);
  const remainingHistory = scanHistory.filter(item => !idSet.has(item.id));
  try {
    localStorage.setItem('repocheckme_history_v1', JSON.stringify(remainingHistory));
  } catch (err) {
    showToast(t('toastHistoryDeleteFailed', { error: err.message }));
    return;
  }
  scanHistory = remainingHistory;
  selectedHistoryIds.clear();
  renderHistory();
  try {
    if (storedIds.length) await deleteReportSnapshots(storedIds);
  } catch (err) {
    showToast(t('toastHistoryDetailsCleanupFailed', { error: err.message }));
    return;
  }
  showToast(ids.length === 1 ? t('toastOneHistoryDeleted') : t('toastManyHistoryDeleted', { count: ids.length }));
}

document.addEventListener('DOMContentLoaded', () => {
  setLanguage(appLanguage);
  applyTheme();
  setApiSnippet('upload');
  renderHistory();
  document.querySelectorAll('[data-language]').forEach(button => {
    button.addEventListener('click', () => setLanguage(button.dataset.language));
  });

  // Theme controls
  document.getElementById('modeToggleBtn').addEventListener('click', () => {
    toggleThemeMode();
  });
  document.getElementById('themePopoverBtn').addEventListener('click', () => {
    document.getElementById('mobileThemeBar').classList.toggle('hidden');
  });
  document.querySelectorAll('[data-accent-pick]').forEach(btn => {
    btn.addEventListener('click', () => {
      themeState.accent = btn.dataset.accentPick;
      applyTheme({ animate: true });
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

  // GitHub URL scan
  document.getElementById('scanUrlBtn').addEventListener('click', () => {
    const url = document.getElementById('githubUrlInput').value.trim();
    if (!url || !url.includes('github.com/')) {
      showToast(t('toastInvalidGithub'));
      return;
    }
    runServerScan('/api/v1/scan/github', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repo_url: url })
    }, url, t('sourceGithub'));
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
    if (currentReport) copyText(currentReport.sha256, t('toastHashCopied'));
  });
  document.getElementById('exportJsonBtn').addEventListener('click', () => {
    downloadReport('json');
  });
  document.getElementById('exportHtmlBtn').addEventListener('click', () => downloadReport('html'));
  document.getElementById('exportWordBtn').addEventListener('click', () => downloadReport('word'));
  document.getElementById('exportPdfBtn').addEventListener('click', () => downloadReport('pdf'));

  // API docs
  document.querySelectorAll('.endpoint-card').forEach(card => {
    card.addEventListener('click', () => setApiSnippet(card.dataset.endpoint));
  });
  document.getElementById('copyCodeBtn').addEventListener('click', () => {
    copyText(document.getElementById('apiCodeBlock').textContent, t('toastCodeCopied'));
  });

  document.getElementById('historyContainer').addEventListener('click', event => {
    const openButton = event.target.closest('[data-history-open]');
    const deleteButton = event.target.closest('[data-history-delete]');
    if (openButton) openHistoryReport(openButton.dataset.historyOpen);
    if (deleteButton && confirm(t('confirmDeleteHistory'))) {
      deleteHistoryEntries([deleteButton.dataset.historyDelete]);
    }
  });
  document.getElementById('historyContainer').addEventListener('change', event => {
    const checkbox = event.target.closest('[data-history-select]');
    if (checkbox) {
      if (checkbox.checked) selectedHistoryIds.add(checkbox.dataset.historySelect);
      else selectedHistoryIds.delete(checkbox.dataset.historySelect);
      updateHistorySelection();
    }
    if (event.target.id === 'selectAllHistory') {
      selectedHistoryIds = event.target.checked ? new Set(scanHistory.map(item => item.id)) : new Set();
      renderHistory();
    }
  });
  document.getElementById('deleteSelectedHistoryBtn').addEventListener('click', () => {
    const ids = [...selectedHistoryIds];
    if (ids.length && confirm(t('confirmDeleteSelected', { count: ids.length }))) deleteHistoryEntries(ids);
  });
  document.getElementById('clearHistoryBtn').addEventListener('click', () => {
    if (scanHistory.length && confirm(t('confirmDeleteAll'))) {
      deleteHistoryEntries(scanHistory.map(item => item.id));
    }
  });
});
