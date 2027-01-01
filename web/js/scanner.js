// ---------- RIWAYAT & FORMAT LAPORAN ----------
const REPORT_DATABASE = 'repocheckme_reports_v1';

function openReportDatabase() {
  return new Promise((resolve, reject) => {
    if (!window.indexedDB) {
      reject(new Error('Penyimpanan laporan tidak didukung browser ini.'));
      return;
    }

    const request = indexedDB.open(REPORT_DATABASE, 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore('reports', { keyPath: 'id' });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Gagal membuka penyimpanan laporan.'));
  });
}

function storeReportSnapshot(report) {
  return openReportDatabase().then(db => new Promise((resolve, reject) => {
    const transaction = db.transaction('reports', 'readwrite');
    transaction.objectStore('reports').put(report);
    transaction.oncomplete = () => {
      db.close();
      resolve();
    };
    transaction.onerror = () => {
      db.close();
      reject(transaction.error || new Error('Gagal menyimpan laporan.'));
    };
    transaction.onabort = () => {
      db.close();
      reject(transaction.error || new Error('Penyimpanan laporan dibatalkan.'));
    };
  }));
}

function loadReportSnapshot(id) {
  return openReportDatabase().then(db => new Promise((resolve, reject) => {
    const transaction = db.transaction('reports', 'readonly');
    const request = transaction.objectStore('reports').get(id);
    let report;
    request.onsuccess = () => { report = request.result; };
    transaction.oncomplete = () => {
      db.close();
      resolve(report || null);
    };
    transaction.onerror = () => {
      db.close();
      reject(transaction.error || new Error('Gagal membaca laporan.'));
    };
  }));
}

function deleteReportSnapshots(ids) {
  return openReportDatabase().then(db => new Promise((resolve, reject) => {
    const transaction = db.transaction('reports', 'readwrite');
    const store = transaction.objectStore('reports');
    ids.forEach(id => store.delete(id));
    transaction.oncomplete = () => {
      db.close();
      resolve();
    };
    transaction.onerror = () => {
      db.close();
      reject(transaction.error || new Error('Gagal menghapus laporan tersimpan.'));
    };
    transaction.onabort = () => {
      db.close();
      reject(transaction.error || new Error('Penghapusan laporan dibatalkan.'));
    };
  }));
}

async function saveHistory(report) {
  let reportStored = false;
  try {
    await storeReportSnapshot(report);
    reportStored = true;
  } catch (err) {
    showToast(t('toastHistoryDetailsMissing', { error: err.message }));
  }

  scanHistory.unshift({
    id: report.id,
    filename: report.filename,
    source: report.source,
    sha256: report.sha256,
    riskScore: report.riskScore,
    verdict: report.verdict.key,
    totalFiles: report.totalFiles,
    criticalCount: report.criticalCount,
    warningCount: report.warningCount,
    scannedAt: report.scannedAt,
    reportStored
  });
  const removed = scanHistory.splice(20);
  const storedIds = removed.filter(item => item.reportStored).map(item => item.id);
  if (storedIds.length) {
    deleteReportSnapshots(storedIds).catch(err => {
      showToast(t('toastHistoryCleanupFailed', { error: err.message }));
    });
  }
  try {
    localStorage.setItem('repocheckme_history_v1', JSON.stringify(scanHistory));
  } catch (err) {
    showToast(t('toastHistorySaveFailed', { error: err.message }));
  }
  renderHistory();
}

function buildReport(filename, source, sizeBytes, sha256, riskScore, files, durationSec, meta = {}) {
  const rank = { critical: 0, warning: 1, clean: 2 };
  files.sort((a, b) => rank[a.severity] - rank[b.severity] || a.path.localeCompare(b.path));
  const scanCoverage = meta.scanCoverage || null;
  const verdict = getVerdict(riskScore);
  if (riskScore < 20 && (
    scanCoverage?.status !== 'complete' ||
    scanCoverage?.clamav_signature?.status !== 'fresh'
  )) {
    verdict.key = 'INCOMPLETE';
    verdict.label = t('verdictLimited');
    verdict.subtitle = t('verdictLimitedDescription');
    verdict.color = 'warn';
  }
  return {
    id: 'scan_' + Math.random().toString(36).slice(2, 10),
    filename,
    source,
    sizeBytes,
    sha256,
    riskScore,
    verdict,
    totalFiles: files.length,
    criticalCount: files.filter(f => f.severity === 'critical').length,
    warningCount: files.filter(f => f.severity === 'warning').length,
    cleanCount: files.filter(f => f.severity === 'clean').length,
    languages: meta.languages || [],
    summary: meta.summary || null,
    engines: meta.engines || null,
    reasons: meta.reasons || [],
    scanCoverage,
    durationSec,
    scannedAt: new Date().toLocaleString(appLanguage === 'id' ? 'id-ID' : 'en-US', { dateStyle: 'medium', timeStyle: 'short' }),
    files
  };
}

// ---------- PEMINDAIAN VIA BACKEND RUST ----------
// Penjelasan AI dan link laporan (jika diaktifkan di server).
function showExtras(d) {
  const el = document.getElementById('verdictSubtitle');
  if (!el) return;
  if (d.ai_summary) {
    currentReport.aiSummary = d.ai_summary;
    el.textContent += ` ${t('aiExplanation')} ${d.ai_summary}`;
  }
  if (d.report_id) {
    currentReport.reportId = d.report_id;
    const a = document.createElement('a');
    a.href = `?report=${d.report_id}`;
    a.textContent = ` ${t('reportLink')}`;
    a.className = 'underline';
    el.appendChild(a);
  }
}

window.addEventListener('load', () => {
  const id = new URLSearchParams(location.search).get('report');
  if (id && /^[0-9a-f]{32}$/.test(id)) runServerScan(`/api/v1/reports/${id}`, {}, t('sourceSavedReport'), t('sourceReport'));
});

async function runServerScan(url, options, label, source) {
  const start = performance.now();
  showScanningState(true, t('scanningOnServer'), 50, label);
  try {
    const res = await fetch(url, options);
    const d = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(d.detail || t('serverScanFailed'));
    const seconds = typeof d.scan_duration_ms === 'number'
      ? (d.scan_duration_ms / 1000).toFixed(2)
      : ((performance.now() - start) / 1000).toFixed(2);
    const report = buildReport(d.filename, source, d.size_bytes, d.sha256, d.risk_score, d.files, seconds, {
      languages: d.languages || [],
      summary: d.summary || null,
      engines: d.engines || null,
      reasons: d.score_reasons || [],
      scanCoverage: d.scan_coverage || null
    });
    showScanningState(false);
    renderReport(report);
    showExtras(d);
    await saveHistory(report);
    showToast(t('toastScanComplete', { filename: report.filename }));
  } catch (err) {
    showScanningState(false);
    showToast(t('toastScanFailed', { error: err.message }));
  }
}

function scanZipFile(file) {
  if (file.size > 25 * 1024 * 1024) return showToast(t('toastMaxUpload'));
  const body = new FormData();
  body.append('file', file);
  runServerScan('/api/v1/scan/zip', { method: 'POST', body }, file.name, t('sourceUpload'));
}
