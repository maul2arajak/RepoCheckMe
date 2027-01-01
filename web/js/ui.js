// ---------- TAMPILAN PROGRES & HASIL ----------
function showScanningState(visible, stepLabel = '', percent = 0, fileName = '') {
  const panel = document.getElementById('scanningPanel');
  if (visible) {
    panel.classList.remove('hidden');
    document.getElementById('resultsPanel').classList.add('hidden');
    document.getElementById('scanStepLabel').textContent = stepLabel;
    document.getElementById('scanPercent').textContent = percent + '%';
    document.getElementById('scanProgressBar').style.width = percent + '%';
    document.getElementById('scanCurrentFile').textContent = fileName;
  } else {
    panel.classList.add('hidden');
  }
}

function localizeSource(source) {
  const sourceLabels = {
    'Upload Lokal': t('sourceUpload'),
    'Local Upload': t('sourceUpload'),
    'Laporan tersimpan': t('sourceSavedReport'),
    'Saved Report': t('sourceSavedReport'),
    'Laporan': t('sourceReport'),
    'Report': t('sourceReport')
  };
  return sourceLabels[source] || source;
}

function renderReport(report, preserveSelection = false) {
  currentReport = report;
  if (!preserveSelection) {
    activeFilter = 'all';
    selectedFilePath = report.files[0] ? report.files[0].path : null;
  } else if (!report.files.some(file => file.path === selectedFilePath)) {
    selectedFilePath = report.files[0] ? report.files[0].path : null;
  }

  document.getElementById('resultsPanel').classList.remove('hidden');

  const signature = report.scanCoverage?.clamav_signature;
  const reportedCoverageStatus = report.scanCoverage?.status || 'unknown';
  const coverageStatus = reportedCoverageStatus === 'complete' && signature?.status !== 'fresh'
    ? 'limited'
    : reportedCoverageStatus;
  if (report.riskScore < 20 && coverageStatus !== 'complete') {
    report.verdict = {
      key: 'INCOMPLETE',
      label: t('verdictLimited'),
      subtitle: t('verdictLimitedDescription'),
      color: 'warn'
    };
  }
  const v = report.verdict;
  const verdictText = {
    SAFE: [t('verdictNotDetected'), t('verdictNotDetectedDescription')],
    SUSPICIOUS: [t('verdictSuspicious'), t('verdictSuspiciousDescription')],
    DANGEROUS: [t('verdictDanger'), t('verdictDangerDescription')],
    INCOMPLETE: [t('verdictLimited'), t('verdictLimitedDescription')]
  }[v.key] || [v.label, v.subtitle];
  const badgeClass = { safe: 'badge-safe', warn: 'badge-warn', danger: 'badge-danger' }[v.color];
  const scoreColor = { safe: 'text-emerald-600', warn: 'text-amber-600', danger: 'text-red-600' }[v.color];

  const badge = document.getElementById('verdictBadge');
  badge.className = `px-2 py-0.5 rounded text-[11px] font-semibold uppercase tracking-wide border ${badgeClass}`;
  badge.textContent = verdictText[0];

  document.getElementById('resultSourceTag').textContent = localizeSource(report.source);
  document.getElementById('resultFileName').textContent = report.filename;
  document.getElementById('verdictSubtitle').textContent = verdictText[1];
  if (report.reasons && report.reasons.length) {
    document.getElementById('verdictSubtitle').textContent += ` ${t('scoreReasons')}: ${report.reasons.join('; ')}.`;
  }
  if (report.aiSummary) {
    document.getElementById('verdictSubtitle').textContent += ` ${t('aiExplanation')} ${report.aiSummary}`;
  }
  if (report.reportId) {
    const link = document.createElement('a');
    link.href = `?report=${encodeURIComponent(report.reportId)}`;
    link.textContent = ` ${t('reportLink')}`;
    link.className = 'underline';
    document.getElementById('verdictSubtitle').appendChild(link);
  }
  const coverageNotice = document.getElementById('scanCoverageNotice');
  coverageNotice.classList.remove('hidden');
  const signatureVersion = signature?.database_version ? ` v${signature.database_version}` : '';
  const signatureAge = Number.isFinite(signature?.age_hours) ? ` (${signature.age_hours} ${appLanguage === 'id' ? 'jam' : 'hours'})` : '';
  const signatureDetails = signature?.status === 'fresh'
    ? ` ${t('signatureFresh')}${signatureVersion} ${t('signatureUpdated')}${signatureAge || (appLanguage === 'id' ? ' baru-baru ini' : ' recently')}.`
    : signature?.status === 'stale'
      ? ` ${t('signatureFresh')}${signatureVersion} ${t('signatureStale')}${signatureAge}.`
      : '';
  if (coverageStatus === 'complete') {
    coverageNotice.textContent = t('coverageComplete') + signatureDetails;
  } else if (coverageStatus === 'limited') {
    const limits = (report.scanCoverage.limitations || []).join(' ');
    const fallback = reportedCoverageStatus === 'complete'
      ? t('coverageLegacySignature')
      : t('coverageLimitedFallback');
    coverageNotice.textContent = `${t('verdictLimitedDescription')} ${limits || fallback}${signatureDetails}`;
  } else {
    coverageNotice.textContent = t('coverageUnknown');
  }
  document.getElementById('resultHash').textContent = report.sha256.slice(0, 14) + '…' + report.sha256.slice(-6);
  document.getElementById('resultSize').textContent = formatBytes(report.sizeBytes);
  document.getElementById('resultDuration').textContent = report.durationSec + 's';

  const scoreEl = document.getElementById('riskScoreValue');
  scoreEl.textContent = report.riskScore;
  scoreEl.className = `text-3xl font-bold font-mono tracking-tight ${scoreColor}`;
  document.getElementById('riskScoreHint').textContent = report.riskScore >= 90
    ? t('riskCritical')
    : report.riskScore >= 70
      ? t('riskHigh')
      : report.riskScore >= 40
        ? t('riskMedium')
        : report.riskScore > 0
          ? t('riskLow')
          : t('noFindings');

  document.getElementById('kpiTotalFiles').textContent = report.totalFiles;
  document.getElementById('kpiCritical').textContent = report.criticalCount;
  document.getElementById('kpiWarning').textContent = report.warningCount;
  document.getElementById('kpiClean').textContent = report.cleanCount;

  renderLanguagePills(report.languages || []);
  renderEnginesPanel(report.engines || null);
  renderChart(report.criticalCount, report.warningCount, report.cleanCount);
  updateFilterButtons();
  renderFileList();
  renderInspector();
  lucide.createIcons();

  if (!preserveSelection) document.getElementById('resultsPanel').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function renderLanguagePills(languages) {
  const el = document.getElementById('languagePills');
  if (!el) return;
  if (!languages.length) {
    el.innerHTML = '';
    el.classList.add('hidden');
    return;
  }
  el.classList.remove('hidden');
  el.innerHTML = languages
    .map(l => `<span class="px-2 py-0.5 rounded-md surface-muted border border-theme text-[11px] font-mono text-sub">${escapeHtml(l.ext)} <strong class="text-main">${l.count}</strong></span>`)
    .join('');
}

function renderEnginesPanel(engines) {
  const panel = document.getElementById('enginesPanel');
  const grid = document.getElementById('enginesGrid');
  const vulnList = document.getElementById('osvVulnList');
  if (!panel || !grid || !vulnList) return;

  if (!engines) {
    panel.classList.add('hidden');
    return;
  }
  panel.classList.remove('hidden');

  const card = (title, badgeText, badgeCls, desc) => `
    <div class="rounded-lg p-3 surface-subtle border border-theme space-y-1">
      <div class="flex items-center justify-between gap-2">
        <span class="text-[11px] font-semibold text-main">${escapeHtml(title)}</span>
        <span class="px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold border ${badgeCls}">${escapeHtml(badgeText)}</span>
      </div>
      <p class="text-[11px] text-sub leading-snug">${escapeHtml(desc)}</p>
    </div>
  `;

  const st = engines.static_rust || {};
  const osv = engines.osv || {};
  const vt = engines.virustotal || {};
  const sc = engines.openssf_scorecard || {};

  const osvBadge = osv.status === 'ok'
    ? (osv.vulnerable_count > 0 ? [`${osv.vulnerable_count} ${t('vulnerableUnit')}`, 'badge-danger'] : [`0 ${t('vulnerableUnit')}`, 'badge-safe'])
    : (osv.status === 'no_deps' ? [t('engineNoDeps'), 'badge-safe'] : [t('engineOffline'), 'badge-warn']);
  const osvDesc = osv.status === 'ok'
    ? t('librariesChecked', { count: osv.checked_count })
    : (osv.message || t('noDependencyData'));

  const vtBadge = vt.status === 'ok'
    ? (vt.malicious > 0 ? [`${vt.malicious}/${vt.total}`, 'badge-danger'] : [`0/${vt.total}`, 'badge-safe'])
    : (vt.status === 'not_found' ? [t('vtNew'), 'badge-safe'] : (vt.status === 'unconfigured' ? [t('vtNotConfigured'), 'badge-warn'] : [t('vtInfo'), 'badge-warn']));
  const vtDesc = vt.status === 'ok'
    ? t('vulnerableVendorSummary', { malicious: vt.malicious, suspicious: vt.suspicious })
    : (vt.message || t('virusTotalKeyHint'));

  const scBadge = sc.status === 'ok' && typeof sc.score === 'number'
    ? [`${sc.score.toFixed(1)}/10`, sc.score >= 7 ? 'badge-safe' : sc.score >= 4 ? 'badge-warn' : 'badge-danger']
    : (sc.status === 'not_applicable' ? ['N/A', 'badge-safe'] : [t('noScorecard'), 'badge-warn']);
  const scDesc = sc.status === 'ok'
    ? t('securityScorecardDescription', { date: sc.date ? sc.date.slice(0, 10) : (appLanguage === 'id' ? 'terbaru' : 'latest') })
    : (sc.message || t('scorecardAvailable'));

  const cliBadge = (eng, countKey) => {
    if (!eng) return [t('noEngine'), 'badge-warn'];
    if (eng.status === 'ok') {
      const n = eng[countKey] || 0;
      return n > 0 ? [t('engineCliFindings', { count: n }), 'badge-danger'] : [t('engineClean'), 'badge-safe'];
    }
    if (eng.status === 'not_installed') return [t('engineNotInstalled'), 'badge-warn'];
    return [t('engineError'), 'badge-warn'];
  };
  const cliDesc = (eng, okText) => {
    if (!eng) return t('engineNotAvailable');
    if (eng.status === 'ok') return okText;
    return eng.message || t('notInstalledOnPath');
  };

  const yx = engines.yara_x;
  const cl = engines.clamav;
  const gl = engines.gitleaks;
  const sg = engines.semgrep;
  const [yxLabel, yxCls] = cliBadge(yx, 'findings_count');
  const [clLabel, clCls] = cliBadge(cl, 'infected_count');
  const [glLabel, glCls] = cliBadge(gl, 'findings_count');
  const [sgLabel, sgCls] = cliBadge(sg, 'findings_count');
  const clamavDesc = cl?.status === 'ok'
    ? (cl.infected_count > 0
      ? `${t('malwareDetected', { count: cl.infected_count })}: ${(cl.infected || []).slice(0, 5).map(d => `${d.path || t('unknownLocation')} (${d.signature || t('unknownSignature')})`).join('; ') || t('pathDetailsUnavailable')}`
      : t('malwareNoMatch'))
    : cliDesc(cl, t('clamFilesDetected', { count: cl?.infected_count || 0 }));

  grid.innerHTML = [
    card('Static Rust', `${st.rules_count || 0} ${t('rulesUnit')}`, 'badge-safe', t('staticRustDescription')),
    card('OSV-Scanner API', osvBadge[0], osvBadge[1], osvDesc),
    card('OpenSSF Scorecard', scBadge[0], scBadge[1], scDesc),
    card('VirusTotal v3', vtBadge[0], vtBadge[1], vtDesc),
    card('YARA-X', yxLabel, yxCls, cliDesc(yx, t('yaraDescriptionShort', { count: yx?.findings_count || 0 }))),
    card('ClamAV', clLabel, clCls, clamavDesc),
    card('Gitleaks', glLabel, glCls, cliDesc(gl, t('gitleaksDescriptionShort', { count: gl?.findings_count || 0 }))),
    card('Semgrep (AST)', sgLabel, sgCls, cliDesc(sg, t('semgrepDescriptionShort', { count: sg?.findings_count || 0 }))),
  ].join('');

  if (osv.status === 'ok' && Array.isArray(osv.vulnerabilities) && osv.vulnerabilities.length > 0) {
    vulnList.classList.remove('hidden');
    vulnList.innerHTML = `<p class="text-[11px] font-semibold text-red-500">${t('vulnerableDependencies')}</p>` +
      osv.vulnerabilities.map(v => `
        <div class="rounded-md px-3 py-2 finding-crit flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <span class="font-mono text-main font-medium">${escapeHtml(v.ecosystem)}: ${escapeHtml(v.package)}@${escapeHtml(v.version)}</span>
          <span class="font-mono text-sub">${escapeHtml((v.ids || []).join(', '))}</span>
        </div>
      `).join('');
  } else {
    vulnList.classList.add('hidden');
    vulnList.innerHTML = '';
  }
}

function renderChart(critical, warning, clean) {
  const ctx = document.getElementById('riskChart').getContext('2d');
  if (riskChartInstance) riskChartInstance.destroy();
  const isDark = themeState.mode === 'dark';
  riskChartInstance = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: [t('critical'), t('warning'), t('noFindingsShort')],
      datasets: [{
        data: [critical, warning, clean],
        backgroundColor: ['#dc2626', '#d97706', '#059669'],
        borderColor: isDark ? '#14161a' : '#ffffff',
        borderWidth: 2
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '70%',
      plugins: {
        legend: {
          position: 'right',
          labels: {
            color: isDark ? '#d4d4d8' : '#52525b',
            font: { family: 'Inter', size: 11 },
            boxWidth: 8,
            boxHeight: 8,
            usePointStyle: true,
            pointStyle: 'circle',
            padding: 8
          }
        }
      }
    }
  });
}

function updateFilterButtons() {
  document.querySelectorAll('.filter-btn').forEach(btn => {
    const isActive = btn.dataset.filter === activeFilter;
    btn.className = isActive
      ? 'filter-btn px-2 py-1 rounded text-[11px] font-medium btn-accent'
      : 'filter-btn px-2 py-1 rounded text-[11px] font-medium surface-muted text-sub';
  });
}

function renderFileList() {
  if (!currentReport) return;
  const q = document.getElementById('fileSearchInput').value.trim().toLowerCase();
  const filtered = currentReport.files.filter(f => {
    const matchFilter = activeFilter === 'all' || f.severity === activeFilter;
    const matchSearch = !q || f.path.toLowerCase().includes(q);
    return matchFilter && matchSearch;
  });

  document.getElementById('filteredCount').textContent = t('filesCount', { count: filtered.length });
  const container = document.getElementById('fileListContainer');

  if (filtered.length === 0) {
    container.innerHTML = `<div class="p-8 text-center text-xs text-muted">${t('filesNoMatch')}</div>`;
    return;
  }

  const dotClass = { critical: 'bg-red-500', warning: 'bg-amber-500', clean: 'bg-emerald-500' };
  const labelMap = {
    critical: `<span class="text-red-500 text-[10px] font-semibold">${t('critical')}</span>`,
    warning: `<span class="text-amber-500 text-[10px] font-semibold">${t('warning')}</span>`,
    clean: `<span class="text-emerald-500 text-[10px] font-semibold">${t('noFindingsShort')}</span>`
  };

  container.innerHTML = filtered.map(f => {
    const isSelected = f.path === selectedFilePath;
    const shortName = f.path.split('/').pop();
    return `
      <button data-path="${escapeHtml(f.path)}" class="file-row w-full text-left px-3.5 py-2.5 flex items-center justify-between gap-3 transition-colors ${isSelected ? 'file-row-active' : ''}">
        <div class="flex items-center gap-2.5 min-w-0">
          <span class="w-1.5 h-1.5 rounded-full shrink-0 ${dotClass[f.severity]}"></span>
          <div class="min-w-0">
            <p class="text-xs font-mono font-medium text-main truncate">${escapeHtml(shortName)}</p>
            <p class="text-[10px] font-mono text-muted truncate">${escapeHtml(f.path)}</p>
          </div>
        </div>
        <div class="text-right shrink-0">
          ${labelMap[f.severity]}
          <p class="text-[10px] font-mono text-muted">${f.findings.length > 0 ? `${f.findings.length} ${t('findingsUnit')}` : formatBytes(f.size)}</p>
        </div>
      </button>
    `;
  }).join('');

  container.querySelectorAll('.file-row').forEach(row => {
    row.addEventListener('click', () => {
      selectedFilePath = row.dataset.path;
      renderFileList();
      renderInspector();
    });
  });
}

function renderInspector() {
  if (!currentReport || !selectedFilePath) return;
  const file = currentReport.files.find(f => f.path === selectedFilePath);
  if (!file) return;

  document.getElementById('inspectorFilePath').textContent = file.path;
  const badge = document.getElementById('inspectorBadge');
  const styles = { critical: 'badge-danger', warning: 'badge-warn', clean: 'badge-safe' };
  const labels = { critical: t('critical'), warning: t('warning'), clean: t('noFindingsShort') };
  badge.className = `shrink-0 px-2 py-0.5 rounded text-[10px] font-semibold border ${styles[file.severity]}`;
  badge.textContent = labels[file.severity];

  const body = document.getElementById('inspectorBody');
  let findingsHtml = '';

  if (file.findings.length === 0) {
    const noFindingMessage = currentReport.scanCoverage?.status === 'complete'
      ? t('noFileFindingsComplete')
      : t('noFileFindingsLimited');
    findingsHtml = `
      <div class="rounded-lg p-3.5 finding-safe flex items-start gap-2.5">
        <i data-lucide="check-circle-2" class="w-4 h-4 text-emerald-500 shrink-0 mt-0.5"></i>
        <p class="text-xs text-sub leading-relaxed">${escapeHtml(noFindingMessage)}</p>
      </div>
    `;
  } else {
    findingsHtml = `<div class="space-y-3">` + file.findings.map(f => {
      const isCrit = f.severity === 'critical';
      const metaChips = [
        f.category ? `<span class="px-1.5 py-0.5 rounded surface-muted border border-theme text-[10px] font-mono text-sub">${escapeHtml(f.category)}</span>` : '',
        f.confidence ? `<span class="px-1.5 py-0.5 rounded surface-muted border border-theme text-[10px] font-mono text-muted">conf: ${escapeHtml(f.confidence)}</span>` : '',
        f.matchCount && f.matchCount > 1 ? `<span class="px-1.5 py-0.5 rounded surface-muted border border-theme text-[10px] font-mono text-main">${f.matchCount} ${t('matches')}</span>` : ''
      ].filter(Boolean).join('');
      return `
        <div class="rounded-lg p-3.5 ${isCrit ? 'finding-crit' : 'finding-warn'} space-y-2">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <span class="text-xs font-semibold ${isCrit ? 'text-red-500' : 'text-amber-500'}">${escapeHtml(f.ruleName)}</span>
            <span class="text-[10px] font-mono text-muted">
              ${f.lineNumber > 0 ? `${t('line')} ${f.lineNumber}` : t('metadata')} • +${f.weight} ${t('score')}
            </span>
          </div>
          ${metaChips ? `<div class="flex flex-wrap gap-1.5">${metaChips}</div>` : ''}
          <p class="text-xs text-sub leading-relaxed">${escapeHtml(f.desc)}</p>
          <pre class="text-[11px] font-mono p-2.5 rounded-md code-surface overflow-x-auto">${escapeHtml(f.snippet)}</pre>
        </div>
      `;
    }).join('') + `</div>`;
  }

  let previewHtml = '';
  if (file.previewText) {
    previewHtml = `
      <div class="space-y-1.5">
        <p class="text-[11px] font-medium text-muted">${t('codePreview')}</p>
        <pre class="text-[11px] font-mono p-3.5 rounded-lg code-surface overflow-x-auto max-h-56 leading-relaxed">${escapeHtml(file.previewText)}</pre>
      </div>
    `;
  } else if (file.size > 0) {
    previewHtml = `<p class="text-xs text-muted">${t('noTextPreview', { size: formatBytes(file.size) })}</p>`;
  }

  body.innerHTML = findingsHtml + previewHtml;
  lucide.createIcons();
}

function renderHistory() {
  document.getElementById('historyBadge').textContent = scanHistory.length;
  updateHistorySelection();
  const container = document.getElementById('historyContainer');
  if (scanHistory.length === 0) {
    container.innerHTML = `
      <div class="p-12 text-center text-muted">
        <p class="text-sm font-medium text-sub">${t('emptyHistory')}</p>
        <p class="text-xs mt-1">${t('emptyHistoryHint')}</p>
      </div>
    `;
    return;
  }

  const badgeStyle = { SAFE: 'badge-safe', SUSPICIOUS: 'badge-warn', DANGEROUS: 'badge-danger', INCOMPLETE: 'badge-warn' };
  const badgeLabel = { SAFE: t('verdictNotDetected'), SUSPICIOUS: t('verdictSuspicious'), DANGEROUS: t('verdictDanger'), INCOMPLETE: t('verdictLimited') };

  container.innerHTML = `
    <div class="overflow-x-auto">
      <table class="w-full text-left text-xs">
        <thead class="surface-subtle text-muted border-b border-theme">
          <tr>
            <th class="px-3 py-2.5 font-medium">
              <input id="selectAllHistory" type="checkbox" aria-label="${t('historySelectAll')}" ${selectedHistoryIds.size === scanHistory.length ? 'checked' : ''}>
            </th>
            <th class="px-4 py-2.5 font-medium">${t('historyFileName')}</th>
            <th class="px-4 py-2.5 font-medium">${t('historySource')}</th>
            <th class="px-4 py-2.5 font-medium">${t('status')}</th>
            <th class="px-4 py-2.5 font-medium text-right">${t('scoreLabel')}</th>
            <th class="px-4 py-2.5 font-medium text-right">${t('findings')}</th>
            <th class="px-4 py-2.5 font-medium text-right">${t('time')}</th>
            <th class="px-4 py-2.5 font-medium text-right">${t('actions')}</th>
          </tr>
        </thead>
        <tbody class="divide-y divider-theme">
          ${scanHistory.map(h => `
            <tr class="transition-colors hover:opacity-90">
              <td class="px-3 py-3">
                <input type="checkbox" data-history-select="${escapeHtml(h.id)}" aria-label="${escapeHtml(t('selectionLabel', { filename: h.filename }))}" ${selectedHistoryIds.has(h.id) ? 'checked' : ''}>
              </td>
              <td class="px-4 py-3 font-mono text-main font-medium max-w-[220px] truncate">${escapeHtml(h.filename)}</td>
              <td class="px-4 py-3 text-sub">${escapeHtml(localizeSource(h.source))}</td>
              <td class="px-4 py-3">
                <span class="px-2 py-0.5 rounded text-[10px] font-semibold border ${badgeStyle[h.verdict]}">${badgeLabel[h.verdict]}</span>
              </td>
              <td class="px-4 py-3 font-mono text-right text-main">${h.riskScore}/100</td>
              <td class="px-4 py-3 font-mono text-right text-sub">${h.criticalCount}K / ${h.warningCount}P</td>
              <td class="px-4 py-3 text-right text-muted whitespace-nowrap">${escapeHtml(h.scannedAt)}</td>
              <td class="px-4 py-3 text-right whitespace-nowrap">
                <button type="button" data-history-open="${escapeHtml(h.id)}" class="px-2 py-1 rounded btn-secondary text-[11px]" ${h.reportStored ? '' : `disabled title="${t('oldReportUnavailable')}"`}>
                  ${h.reportStored ? t('view') : t('unavailable')}
                </button>
                <button type="button" data-history-delete="${escapeHtml(h.id)}" class="ml-1 px-2 py-1 rounded btn-secondary text-[11px]" aria-label="${escapeHtml(t('delete'))} ${escapeHtml(h.filename)}">${t('delete')}</button>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
  const selectAll = container.querySelector('#selectAllHistory');
  selectAll.indeterminate = selectedHistoryIds.size > 0 && selectedHistoryIds.size < scanHistory.length;
}

function updateHistorySelection() {
  selectedHistoryIds = new Set([...selectedHistoryIds].filter(id => scanHistory.some(item => item.id === id)));
  const count = document.getElementById('selectedHistoryCount');
  const button = document.getElementById('deleteSelectedHistoryBtn');
  const selectAll = document.getElementById('selectAllHistory');
  if (count) count.textContent = t('selectedCount', { count: selectedHistoryIds.size });
  if (button) button.disabled = selectedHistoryIds.size === 0;
  if (selectAll) {
    selectAll.checked = scanHistory.length > 0 && selectedHistoryIds.size === scanHistory.length;
    selectAll.indeterminate = selectedHistoryIds.size > 0 && selectedHistoryIds.size < scanHistory.length;
  }
}

// ---------- NAVIGASI TAB & KODE API ----------
function switchTab(tabName) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.add('hidden'));
  document.getElementById(`tab-${tabName}`).classList.remove('hidden');

  document.querySelectorAll('.nav-tab').forEach(btn => {
    const active = btn.dataset.tab === tabName;
    const isHistory = btn.dataset.tab === 'history';
    btn.className = `nav-tab flex-1 text-center sm:flex-none px-2.5 sm:px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${active ? 'nav-tab-active' : 'nav-tab-idle'}${isHistory ? ' inline-flex items-center justify-center gap-1.5' : ''}`;
  });
}

function setApiSnippet(key) {
  const snip = API_SNIPPETS[key];
  if (!snip) return;
  activeApiSnippet = key;
  document.getElementById('codeTitle').textContent = t(snip.titleKey);
  document.getElementById('apiCodeBlock').textContent = snip.code[appLanguage] || snip.code.id;
  document.querySelectorAll('.endpoint-card').forEach(card => {
    card.classList.toggle('endpoint-active', card.dataset.endpoint === key);
  });
}
