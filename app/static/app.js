/* VulnSight — Dashboard JavaScript */
'use strict';

// ── Severity / risk helpers ───────────────────────────────────────────────── //
const SEV_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Informational'];
const SEV_BADGE = {
  Critical:      'badge badge-critical',
  High:          'badge badge-high',
  Medium:        'badge badge-medium',
  Low:           'badge badge-low',
  Informational: 'badge badge-informational',
};
const RISK_BADGE = {
  High:   'badge badge-high',
  Medium: 'badge badge-medium',
  Low:    'badge badge-low',
};

function badge(severity) {
  return `<span class="${SEV_BADGE[severity] || 'badge badge-informational'}">${esc(severity)}</span>`;
}
function riskBadge(risk) {
  return `<span class="${RISK_BADGE[risk] || 'badge badge-informational'}" style="font-size:.67rem">${esc(risk)}</span>`;
}
function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function formatApiError(detail, status) {
  const fallback = `Request failed (${status}).`;
  if (detail == null) return fallback;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    return detail.map(d => d?.msg || d?.message || String(d)).join('; ') || fallback;
  }
  if (typeof detail === 'object') {
    if (detail.detail && detail.detail !== detail) return formatApiError(detail.detail, status);
    const msg = detail.msg || detail.message;
    if (msg) return msg;
    try { return JSON.stringify(detail); } catch { return fallback; }
  }
  return String(detail);
}

// Visible feedback in the main results area. Validation failures and long scans
// previously only changed a small status line, so the page looked stuck/empty.
function showResultNotice(title, message, kind = 'info') {
  if (!resultEl) return;
  resultEl.hidden = false;
  resultEl.innerHTML = `
    <div class="result-notice result-notice-${esc(kind)}">
      <div class="panel-kicker">${esc(kind === 'running' ? 'Assessment in progress' : 'Assessment status')}</div>
      <h2>${esc(title)}</h2>
      <p>${esc(message)}</p>
    </div>`;
  resultEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// After the 10-second UI window, open the dashboard immediately. The request
// is deliberately left running in the background: when it returns, the real
// findings and field selectors replace this shell automatically.
function showDashboardFallback(reason) {
  if (!resultEl) return;
  resultEl.hidden = false;
  resultEl.innerHTML = `
    <div class="result-notice result-notice-warning">
      <div class="panel-kicker">Assessment status</div>
      <h2>Dashboard ready</h2>
      <p>${esc(reason)} The assessment is still running in the background. Findings and field selectors will appear here automatically.</p>
    </div>
    <div class="panel" style="margin-top:12px">
      <p class="muted">Quick checks are passive and safe. After this finishes, use Discover Fields to list JavaScript-created inputs, probe them here, then generate the report.</p>
    </div>`;
  resultEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ── Manual field registry — keyed by M-ID, stores full field descriptor ───── //
// This is session-scoped state tied to the current scan result.
let _manualFieldRegistry = {};   // { 'M001': { field_id, name, route, method, action, input_type, ... } }
let _manualFieldCounter  = 0;

function _nextManualId() {
  _manualFieldCounter += 1;
  return `M${String(_manualFieldCounter).padStart(3, '0')}`;
}

function _resetManualRegistry() {
  _manualFieldRegistry = {};
  _manualFieldCounter  = 0;
}

// ── Scope preview ─────────────────────────────────────────────────────────── //
const urlInput = document.getElementById('url');
const scopeEl  = document.getElementById('scope');

urlInput.addEventListener('input', () => {
  const raw = urlInput.value.trim();
  if (!raw) { scopeEl.textContent = 'Enter a URL to review its hostname and scope.'; return; }
  try {
    const u = new URL(raw);
    if (u.protocol === 'http:' || u.protocol === 'https:') {
      scopeEl.textContent = `Scope: ${u.hostname}  ·  Scheme: ${u.protocol.replace(':', '')}`;
    } else {
      scopeEl.textContent = 'Only HTTP and HTTPS URLs are accepted.';
    }
  } catch { scopeEl.textContent = 'Not a valid URL yet.'; }
});

// ── Form submission ───────────────────────────────────────────────────────── //
const form       = document.getElementById('scan-form');
const submitBtn  = document.getElementById('submit');
const btnLabel   = document.getElementById('btn-label');
const btnSpinner = document.getElementById('btn-spinner');
const statusEl   = document.getElementById('status');
const resultEl   = document.getElementById('result');

const stopBtn    = document.getElementById('stop-btn');
if (stopBtn) {
  stopBtn.addEventListener('click', async () => {
    try {
      await fetch('/api/scans/stop', { method: 'POST' });
      statusEl.textContent = 'Stop requested — current request will finish, then probing will stop.';
    } catch { statusEl.textContent = 'Could not send stop request.'; }
  });
}

// ── Scan progress (bounded synthetic stages while the API request runs) ───── //
const progressEl    = document.getElementById('scan-progress');
const progressBar   = document.getElementById('progress-bar');
const progressLabel = document.getElementById('progress-label');
let progressTimer    = null;
let scanInFlight     = false;
let resultGeneration = 0;
let lastAttemptedUrl = '';
const SCAN_UI_TIMEOUT_MS = 10000;
const SCAN_STAGES = [
  ['Validating target and authorization…', 12],
  ['Fetching baseline response…', 30],
  ['Running passive security checks…', 55],
  ['Discovering injection points…', 75],
  ['Building assessment report…', 92],
];

function startScanProgress() {
  let stage = 0;
  const startedAt = Date.now();
  if (progressEl) progressEl.hidden = false;
  const applyStage = () => {
    const [label, pct] = SCAN_STAGES[Math.min(stage, SCAN_STAGES.length - 1)];
    const elapsed = Math.max(1, Math.round((Date.now() - startedAt) / 1000));
    const remaining = Math.max(0, Math.ceil((SCAN_UI_TIMEOUT_MS - (Date.now() - startedAt)) / 1000));
    const text = stage < SCAN_STAGES.length
      ? label
      : `Still working… ${elapsed}s elapsed · dashboard in ${remaining}s`;
    if (progressLabel) progressLabel.textContent = text;
    if (progressBar) progressBar.style.width = `${pct}%`;
    stage += 1;
  };
  applyStage();
  if (progressTimer) clearInterval(progressTimer);
  progressTimer = setInterval(applyStage, 1400);
}

function stopScanProgress(completed) {
  if (progressTimer) { clearInterval(progressTimer); progressTimer = null; }
  if (!progressEl) return;
  if (completed) {
    if (progressLabel) progressLabel.textContent = 'Assessment complete.';
    if (progressBar) progressBar.style.width = '100%';
  }
  progressEl.hidden = true;
}

// ── Payload library management ────────────────────────────────────────────── //
function selectedCategories(vulnType) {
  const list = document.getElementById(`${vulnType}-category-list`);
  if (!list) return [];
  return [...list.querySelectorAll('input[type="checkbox"]:checked')].map(cb => cb.value);
}

function usageSummaryHTML(usage) {
  const totals = usage?.totals || { used: 0, total: 0 };
  const session = usage?.session || {};
  const sqli = session.sqli || { used: 0, total: 0 };
  const xss = session.xss || { used: 0, total: 0 };
  return `
    <div class="payload-usage" role="status">
      <strong>Payloads used this session:</strong>
      <span class="stat-pill used">${Number(totals.used || 0)} / ${Number(totals.total || 0)} total</span>
      <span class="stat-pill">SQLi ${Number(sqli.used || 0)} / ${Number(sqli.total || 0)}</span>
      <span class="stat-pill">XSS ${Number(xss.used || 0)} / ${Number(xss.total || 0)}</span>
    </div>
  `;
}

function renderPayloadStats(data) {
  const el = document.getElementById('payload-stats');
  if (!el) return;
  const bySource = data.by_source || {};
  const categories = Object.entries(data.by_category || {})
    .sort((a, b) => b[1] - a[1])
    .map(([name, count]) => `<span class="stat-pill">${esc(name)}: <strong>${count}</strong></span>`)
    .join('');
  const reload = data.last_reload_utc
    ? new Date(data.last_reload_utc).toLocaleString()
    : 'not yet loaded';
  el.innerHTML = `
    <div class="payload-totals">
      <span class="stat-pill">Total: <strong>${Number(data.payload_count || data.total || 0)}</strong></span>
      <span class="stat-pill">SQLi: <strong>${Number(data.sqli_total || 0)}</strong></span>
      <span class="stat-pill">XSS: <strong>${Number(data.xss_total || 0)}</strong></span>
      <span class="stat-pill">payload/: <strong>${Number(bySource.payload || 0)}</strong></span>
      <span class="stat-pill">payods/: <strong>${Number(bySource.payods || 0)}</strong></span>
      <span class="stat-pill">PayloadsAllTheThings/: <strong>${Number(bySource.PayloadsAllTheThings || 0)}</strong></span>
    </div>
    ${usageSummaryHTML(data.usage)}
    <div class="payload-stat-categories"><span class="muted">Categories:</span>${categories || '<span class="muted">none</span>'}</div>
    <p class="muted">Last loaded from disk: ${esc(reload)}</p>
  `;
}

function renderCategoryList(vulnType, categories) {
  const list = document.getElementById(`${vulnType}-category-list`);
  if (!list) return;
  if (!categories.length) {
    list.innerHTML = '<span class="muted">No categories loaded.</span>';
    return;
  }
  list.innerHTML = categories.map((name) => `
    <label class="check category-check">
      <input type="checkbox" value="${esc(name)}">
      ${esc(name)}
    </label>
  `).join('');
}

function updateUsageDisplay(data) {
  const strip = document.getElementById('usage-strip');
  if (!strip || !data.payload_usage) return;
  const usage = data.payload_usage.scan || data.payload_usage.session || {};
  const sqli = usage.sqli || { used: 0, total: 0 };
  const xss = usage.xss || { used: 0, total: 0 };
  const vulns = data.vulnerabilities || {};
  strip.innerHTML = `
    <span class="stat-pill used">⚡ Payloads used: ${Number(data.payloads_used || 0)} this test</span>
    <span class="stat-pill">SQLi ${Number(sqli.used || 0)} / ${Number(sqli.total || 0)}</span>
    <span class="stat-pill">XSS ${Number(xss.used || 0)} / ${Number(xss.total || 0)}</span>
    <span class="stat-pill">Vulnerabilities: SQLi ${Number(vulns['SQL Injection'] || 0)} · XSS ${Number(vulns['XSS'] || 0)}</span>
  `;
}

async function loadPayloadLibrary() {
  try {
    const res = await fetch('/api/payloads');
    const data = await res.json();
    if (!res.ok) throw new Error(formatApiError(data.detail, res.status));
    renderPayloadStats(data);
    const byVuln = data.categories_by_vulnerability || {};
    renderCategoryList('sqli', byVuln.sqli || []);
    renderCategoryList('xss', byVuln.xss || []);
  } catch (err) {
    const el = document.getElementById('payload-stats');
    if (el) el.textContent = `Could not load payload statistics: ${err.message}`;
  }
}

const payloadReloadBtn = document.getElementById('payload-reload');
if (payloadReloadBtn) {
  payloadReloadBtn.addEventListener('click', async () => {
    payloadReloadBtn.disabled = true;
    payloadReloadBtn.textContent = 'Reloading…';
    try {
      const res = await fetch('/api/payloads/reload', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(formatApiError(data.detail, res.status));
      await loadPayloadLibrary();
    } catch (err) {
      console.error('Payload reload failed:', err);
    } finally {
      payloadReloadBtn.disabled = false;
      payloadReloadBtn.textContent = '↻ Reload from disk';
    }
  });
}

loadPayloadLibrary();

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (scanInFlight || submitBtn.disabled) return;
  if (!document.getElementById('authorized').checked) {
    const msg = 'Please confirm authorization before running an assessment.';
    statusEl.textContent = msg;
    showResultNotice('Assessment not started', msg, 'error');
    document.getElementById('authorized').focus();
    return;
  }
  const enteredUrl = urlInput.value.trim();
  if (!enteredUrl) {
    const msg = 'Enter a complete HTTP or HTTPS URL.';
    statusEl.textContent = msg;
    showResultNotice('Assessment not started', msg, 'error');
    urlInput.focus();
    return;
  }
  if (!/^https?:\/\//i.test(enteredUrl)) {
    const msg = 'Only complete HTTP or HTTPS URLs are accepted. Include http:// or https://.';
    statusEl.textContent = msg;
    showResultNotice('Assessment not started', msg, 'error');
    urlInput.focus();
    return;
  }
  lastAttemptedUrl = enteredUrl;
  const scanGeneration = ++resultGeneration;
  scanInFlight = true;
  const payload = {
    url:         enteredUrl,
    authorized:  true,
    local_lab:   document.getElementById('local-lab').checked,
    path_checks: document.getElementById('deep-checks')?.checked || false,
    deep_checks: document.getElementById('deep-checks')?.checked || false,
    active_sqli: document.getElementById('active-sqli').checked,
    use_browser: document.getElementById('use-browser')?.checked || false,
    sqli_categories: selectedCategories('sqli'),
    store:       document.getElementById('store-scan')?.checked || false,
  };
  submitBtn.disabled = true;
  btnLabel.textContent = 'Scanning…';
  btnSpinner.hidden = false;
  statusEl.textContent = '';
  _resetManualRegistry();
  let scanSucceeded = false;
  let responseReceived = false;
  let timedOut = false;
  const controller = new AbortController();
  let timeoutId = null;
  startScanProgress();
  showResultNotice(
    'Running assessment',
    `Assessing ${enteredUrl}. Findings and field selectors will appear here automatically.`,
    'running'
  );
  if (stopBtn) stopBtn.hidden = false;

  // Hard UI window: open the dashboard at 10s even on a slow target. The
  // request is NOT aborted and no global stop flag is set, so the assessment
  // can finish safely and replace the dashboard shell with real results.
  timeoutId = setTimeout(() => {
    if (scanSucceeded || responseReceived || scanGeneration !== resultGeneration) return;
    timedOut = true;
    const reason = `Assessment exceeded the ${SCAN_UI_TIMEOUT_MS / 1000}-second window. Dashboard is open; results will appear here when ready.`;
    statusEl.textContent = reason;
    showDashboardFallback(reason);
  }, SCAN_UI_TIMEOUT_MS);

  try {
    const res = await fetch('/api/scans', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    responseReceived = true;
    const data = await res.json();
    if (!res.ok) {
      const msg = formatApiError(data.detail, res.status);
      statusEl.textContent = msg;
      if (scanGeneration === resultGeneration) {
        showResultNotice('Assessment failed', msg, 'error');
      }
      return;
    }
    scanSucceeded = true;
    if (scanGeneration === resultGeneration) {
      renderResult(data);
      refreshHistory();
      loadPayloadLibrary();
    }
  } catch {
    const msg = 'Network error — is the server running?';
    statusEl.textContent = msg;
    if (scanGeneration === resultGeneration) {
      showResultNotice('Assessment failed', msg, 'error');
    }
  } finally {
    if (timeoutId) clearTimeout(timeoutId);
    stopScanProgress(scanSucceeded);
    scanInFlight = false;
    if (stopBtn) stopBtn.hidden = true;
    submitBtn.disabled = false;
    btnLabel.textContent = 'Run assessment';
    btnSpinner.hidden = true;
  }
});

// ── Render result ─────────────────────────────────────────────────────────── //
function renderResult(data) {
  resultEl.hidden = false;
  resultEl.innerHTML = buildResultHTML(data);
  window._sqliProbeConfirmed = false;
  window._xssProbeConfirmed = false;
  _resetManualRegistry();

  const scanErrors = (data.errors || []).filter(Boolean);
  if (scanErrors.length) {
    resultEl.insertAdjacentHTML('afterbegin', `
      <div class="result-notice result-notice-warning">
        <div class="panel-kicker">Assessment warnings</div>
        <h2>Some checks could not complete</h2>
        <p>${esc(scanErrors.join(' '))}</p>
      </div>`);
  }

  // Category filter tabs
  const tabs  = resultEl.querySelectorAll('.filter-tab');
  const cards = resultEl.querySelectorAll('.finding-card');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      tabs.forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      const cat = tab.dataset.cat;
      cards.forEach(card => { card.hidden = cat !== 'All' && card.dataset.cat !== cat; });
      updateVisibleCount(resultEl, cards);
    });
  });

  // Copy URL button
  const copyBtn = resultEl.querySelector('#copy-url-btn');
  if (copyBtn) {
    copyBtn.addEventListener('click', () => {
      navigator.clipboard.writeText(copyBtn.dataset.url).then(() => {
        copyBtn.textContent = '✓ Copied';
        setTimeout(() => { copyBtn.textContent = '⎘ Copy URL'; }, 1800);
      });
    });
  }

  // Wire up the injection-point selector panel
  attachInjectionPanelListeners(data);
  // Wire up the XSS panel
  attachXssPanelListeners(data);
  // Make Auto/Manual field controls functional in both panels.
  attachModeListeners(resultEl);
}

function updateVisibleCount(container, cards) {
  const visible = [...cards].filter(c => !c.hidden).length;
  const el = container.querySelector('.findings-visible-count');
  if (el) el.textContent = `${visible} finding${visible !== 1 ? 's' : ''}`;
}

// ── Result HTML builder ───────────────────────────────────────────────────── //
function buildResultHTML(d) {
  const s        = d.summary   || {};
  const findings = d.findings  || [];
  const errors   = d.errors    || [];
  const points   = d.injection_points || [];
  const scanUrl  = d.scanned_url || d.target || '';

  // TLS strip
  let tlsHTML = '';
  if (d.tls) {
    const cls  = d.tls.used && d.tls.ok ? 'tls-ok' : d.tls.used ? 'tls-warn' : 'tls-none';
    const icon = d.tls.used && d.tls.ok ? '🔒' : d.tls.used ? '⚠️' : '🔓';
    tlsHTML = `<div class="tls-strip ${cls}">${icon} ${esc(d.tls.detail || '')}</div>`;
  }

  // ── Target URL banner ──
  const urlBanner = `
  <div class="url-banner">
    <div class="url-banner-inner">
      <span class="url-label">🎯 Scanned URL</span>
      <code class="url-code">${esc(scanUrl)}</code>
    </div>
    <button class="btn-outline" id="copy-url-btn" data-url="${esc(scanUrl)}">⎘ Copy URL</button>
  </div>`;

  // Summary cards
  const sevCards = SEV_ORDER.map(sev => {
    const n = s[sev] || 0;
    const cls = sev.toLowerCase().replace('informational', 'info');
    return `<div class="sev-card sev-${cls}"><div class="count">${n}</div><div class="label">${esc(sev)}</div></div>`;
  }).join('');

  // Category tabs
  const categories = ['All', ...new Set(findings.map(f => f.category || 'Other'))];
  const tabsHTML   = categories.map((c, i) =>
    `<button class="filter-tab${i === 0 ? ' active' : ''}" data-cat="${esc(c)}">${esc(c)}</button>`
  ).join('');

  // Findings list
  let findingsHTML = findings.length === 0
    ? '<p class="muted" style="padding:12px 0">No findings detected.</p>'
    : `<ul class="findings-list" aria-label="Findings">${findings.map(buildFindingCard).join('')}</ul>`;

  // Errors
  const errorsHTML = errors.length ? `<div style="margin-top:12px">
    <p class="muted" style="font-size:.83rem;margin-bottom:6px">⚠ Incomplete checks:</p>
    ${errors.map(e => `<p style="font-size:.84rem;color:var(--warn);margin-bottom:3px">${esc(e)}</p>`).join('')}
  </div>` : '';

  // Download bar
  const scanId = d.scan_id || '';
  const dlHTML = scanId ? `<div class="download-bar">
    <a class="btn-outline" href="/api/scans/${encodeURIComponent(scanId)}/report.json" download>⬇ JSON report</a>
    <a class="btn-outline" href="/api/scans/${encodeURIComponent(scanId)}/report.html" target="_blank">📄 HTML report</a>
    <a class="btn-outline" href="/static/sqli-cheatsheet.html" target="_blank">📋 SQLi Cheat Sheet</a>
    <a class="btn-outline" href="/static/xss-cheatsheet.html" target="_blank">🛡 XSS Cheat Sheet</a>
  </div>` : '';

  // ── Injection Points panel (with field selector) ──
  const injHTML = buildInjectionPointsPanel(points, scanUrl, scanId, d);

  // ── Auto-probe results (from initial scan with active_sqli=true) ──
  const probeHTML = buildProbeResultsPanel(d.sqli_probe_results || []);

  // ── XSS panel ──
  const xssHTML = buildXssPanel(points, scanUrl, scanId, d);

  const scanUsage = (d.payload_usage || {}).scan || {};
  const scanSqli = scanUsage.sqli || { used: 0, total: 0 };
  const scanXss  = scanUsage.xss  || { used: 0, total: 0 };
  const usageStrip = `
    <div id="usage-strip" class="usage-strip">
      <span class="stat-pill used">⚡ Payloads used in this assessment: ${Number(d.payloads_used || 0)}</span>
      <span class="stat-pill">SQLi ${Number(scanSqli.used || 0)} / ${Number(scanSqli.total || 0)}</span>
      <span class="stat-pill">XSS ${Number(scanXss.used || 0)} / ${Number(scanXss.total || 0)}</span>
      <span class="stat-pill">Vulnerabilities: SQLi ${Number((d.vulnerabilities || {})['SQL Injection'] || 0)} · XSS ${Number((d.vulnerabilities || {})['XSS'] || 0)}</span>
    </div>`;

  return `<div class="panel">
    <h2>Assessment: <span style="color:var(--accent)">${esc(d.hostname || d.target || '')}</span></h2>
    <p class="muted" style="font-size:.82rem;margin-bottom:14px">${esc(d.timestamp_utc || '')}</p>

    ${usageStrip}
    ${urlBanner}
    ${tlsHTML}
    <div class="summary-grid">${sevCards}</div>

    ${injHTML}
    ${probeHTML}

    ${xssHTML}

    <div class="filter-tabs" role="group" aria-label="Filter by category">${tabsHTML}</div>
    <p class="muted" style="font-size:.83rem;margin-bottom:12px">
      <span class="findings-visible-count">${findings.length} finding${findings.length !== 1 ? 's' : ''}</span>
    </p>
    ${findingsHTML}
    ${errorsHTML}
    ${dlHTML}
    <p style="margin-top:16px;font-size:.78rem;color:var(--subtle)">${esc(d.disclaimer || '')}</p>
  </div>`;
}

// ── Injection Points panel — with per-field checkboxes & Test button ─────── //
// CRITICAL: Every checkbox carries data-field-id (the unique F/M ID) so the
// backend receives unambiguous field identifiers, never raw parameter names alone.
function buildInjectionPointsPanel(points, scanUrl, scanId, scanData) {
  const urlParams  = points.filter(p => p.source === 'URL parameter');
  const formFields = points.filter(p => p.source !== 'URL parameter');
  const urlParamCount = urlParams.length;
  const formCount     = formFields.length;

  // Build a row for each detected point — checkbox carries data-field-id
  const makeRow = (p) => {
    const fid    = p.field_id || '';
    const isPost = p.method === 'POST' && p.source !== 'URL parameter';
    // Unique checkbox ID uses the field_id — guaranteed collision-free
    const cbId   = `chk-sqli-${CSS.escape(fid)}`;

    const checkCell = `<td class="inj-check-cell">
      <input type="checkbox" class="inj-field-check"
             data-field-id="${esc(fid)}"
             data-name="${esc(p.name)}"
             data-source="${esc(p.source)}"
             id="${cbId}"
             aria-label="Select ${esc(fid)} (${esc(p.name)}) for SQLi testing"
             ${isPost ? 'title="Will also be tested as a POST form submission"' : ''}>
    </td>`;

    const fidBadge  = `<span class="field-id-badge" title="Unique field ID">${esc(fid)}</span>`;
    const nameCell  = `<code class="inj-name">${esc(p.name)}</code>${isPost ? ' <span class="inj-method method-post" style="font-size:.62rem">POST</span>' : ''}`;
    const methodCls = p.method === 'POST' ? 'method-post' : 'method-get';

    return `<tr class="inj-row" id="sqli-row-${esc(fid)}">
      ${checkCell}
      <td>${fidBadge}</td>
      <td>${riskBadge(p.risk)}</td>
      <td>${nameCell}</td>
      <td class="inj-src">${esc(p.source)}</td>
      <td class="inj-loc"><span class="inj-method ${methodCls}">${esc(p.method)}</span> <span class="muted">${esc(p.location)}</span></td>
      <td class="inj-note">${esc(p.note)}</td>
      ${buildModeCol(fid, 'sqli')}
    </tr>`;
  };

  const tableHTML = points.length ? `
    <div class="table-scroll">
    <table class="inj-table">
      <thead><tr>
        <th style="width:36px"><input type="checkbox" id="inj-select-all" aria-label="Select all" title="Select all"></th>
        <th title="Unique field ID assigned by scanner">Field ID</th>
        <th>Risk</th><th>Parameter / Field</th><th>Source</th><th>Location</th><th>Testing hint</th>
        <th title="Auto: fuzz this field. Manual: hold constant with the value you specify.">Mode</th>
      </tr></thead>
      <tbody>${points.map(makeRow).join('')}</tbody>
    </table>
    </div>` : '';

  const noPointsMsg = !points.length ? `
    <p class="muted" style="font-size:.84rem;padding:8px 0 4px">
      ⚠ No parameters or form fields were automatically detected.<br>
      You can still test by adding fields manually below.
    </p>` : '';

  const countInfo = [
    urlParamCount ? `${urlParamCount} URL param${urlParamCount !== 1 ? 's' : ''}` : '',
    formCount     ? `${formCount} form field${formCount !== 1 ? 's' : ''}` : '',
  ].filter(Boolean).join(' · ');

  const postNote = formCount > 0 ? `
    <p style="font-size:.78rem;color:var(--warn);margin:4px 0 10px;">
      ⚠ POST form fields are tested via actual POST body submission.
    </p>` : '';

  // Manual field addition form — generates M-prefixed unique IDs
  const manualFormHTML = `
    <details class="inj-manual-details" id="sqli-manual-details">
      <summary style="cursor:pointer;font-size:.82rem;color:var(--accent);margin:10px 0 6px">
        ➕ Add Manual Field
      </summary>
      <div class="inj-manual-form" id="sqli-manual-form" style="margin-top:8px;padding:10px;background:var(--surface2,rgba(255,255,255,.04));border-radius:6px;border:1px solid var(--line);min-width:0">
        <div class="inj-manual-grid">
          <div>
            <label style="font-size:.75rem;color:var(--muted);display:block;margin-bottom:3px">Parameter name *</label>
            <input type="text" id="sqli-m-name" class="inj-custom-input" placeholder="e.g. id, search, user" style="width:100%">
          </div>
          <div>
            <label style="font-size:.75rem;color:var(--muted);display:block;margin-bottom:3px">Target route *</label>
            <input type="text" id="sqli-m-route" class="inj-custom-input" placeholder="e.g. /login or full URL" style="width:100%">
          </div>
          <div>
            <label style="font-size:.75rem;color:var(--muted);display:block;margin-bottom:3px">HTTP method</label>
            <select id="sqli-m-method" class="inj-custom-input" style="width:100%">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
            </select>
          </div>
          <div>
            <label style="font-size:.75rem;color:var(--muted);display:block;margin-bottom:3px">Input type</label>
            <select id="sqli-m-type" class="inj-custom-input" style="width:100%">
              <option value="text">text</option>
              <option value="number">number</option>
              <option value="email">email</option>
              <option value="password">password</option>
              <option value="hidden">hidden</option>
              <option value="url-param">url-param</option>
            </select>
          </div>
          <div style="grid-column:1/-1">
            <label style="font-size:.75rem;color:var(--muted);display:block;margin-bottom:3px">Form action URL (optional)</label>
            <input type="text" id="sqli-m-action" class="inj-custom-input" placeholder="Defaults to target route" style="width:100%">
          </div>
        </div>
        <div style="display:flex;gap:8px;align-items:center">
          <button class="btn-outline" id="sqli-add-manual-btn" type="button" style="white-space:nowrap">➕ Add &amp; Select</button>
          <span id="sqli-manual-status" style="font-size:.78rem;color:var(--ok)"></span>
        </div>
      </div>
    </details>`;

  return `<div class="inj-panel" id="inj-selector-panel">
    <div class="inj-panel-head">
      <span class="inj-icon">💉</span>
      <h3>SQL Injection — Field Selector</h3>
      <span class="muted" style="font-size:.8rem;margin-left:auto">${countInfo || 'No fields detected'}</span>
    </div>
    <p class="muted" style="font-size:.83rem;margin:8px 0 10px">
      ✅ Check the parameters you want to test, then click <strong>Test Selected Fields</strong>.
      <strong>Fields are identified by their unique Field ID</strong> — selecting F001 and F003 will test only those exact fields, never F002.
      <a class="inj-cheatlink" href="/static/sqli-cheatsheet.html" target="_blank">Open cheat sheet →</a>
    </p>

    ${noPointsMsg}
    ${tableHTML}
    ${postNote}

    ${manualFormHTML}

    <div class="inj-action-bar" id="inj-action-bar">
      <div class="inj-selection-info" id="inj-sel-info">
        <span id="inj-sel-count">0</span> field(s) selected
        <span id="inj-sel-ids" style="font-size:.72rem;color:var(--muted);margin-left:6px"></span>
      </div>
      <div class="inj-action-btns">
        <button class="btn-outline" id="inj-select-all-btn" type="button">Select All</button>
        <button class="btn-outline" id="inj-clear-btn" type="button">Clear</button>
        <label class="inj-toggle-label" id="inj-time-toggle-wrap" title="Also send SLEEP/WAITFOR payloads to detect blind injection (slower)">
          <input type="checkbox" id="inj-time-based-toggle">
          <span>⏱ Time-based blind</span>
        </label>
        <button class="btn-probe" id="inj-probe-btn" type="button" disabled
                data-scan-id="${esc(scanId || '')}">
          <span id="inj-probe-label">🔬 Test Selected Fields</span>
          <span id="inj-probe-spinner" class="spinner" hidden aria-hidden="true"></span>
        </button>
      </div>
    </div>

    <div id="inj-probe-results-container"></div>
    <p id="inj-probe-status" class="muted" style="font-size:.82rem;margin-top:8px"></p>
  </div>`;
}

// ── Wire up injection panel buttons / checkboxes ──────────────────────────── //
function attachInjectionPanelListeners(scanData) {
  const panel = document.getElementById('inj-selector-panel');
  if (!panel) return;

  // Live collection — includes dynamically added checkboxes
  function getChecks() { return [...panel.querySelectorAll('.inj-field-check')]; }

  const selectAll      = panel.querySelector('#inj-select-all');
  const selCountEl     = panel.querySelector('#inj-sel-count');
  const selIdsEl       = panel.querySelector('#inj-sel-ids');
  const probeBtn       = panel.querySelector('#inj-probe-btn');
  const selectAllBtn   = panel.querySelector('#inj-select-all-btn');
  const clearBtn       = panel.querySelector('#inj-clear-btn');
  const probeStatus    = panel.querySelector('#inj-probe-status');
  const probeContainer = panel.querySelector('#inj-probe-results-container');
  const probeLabel     = panel.querySelector('#inj-probe-label');
  const probeSpinner   = panel.querySelector('#inj-probe-spinner');
  const tbody          = panel.querySelector('.inj-table tbody');

  function updateCount() {
    const checks = getChecks();
    const checked = checks.filter(c => c.checked);
    const n = checked.length;
    selCountEl.textContent = n;
    // Show selected field IDs for transparency
    if (selIdsEl) {
      const ids = checked.map(c => c.dataset.fieldId).filter(Boolean);
      selIdsEl.textContent = ids.length ? `[${ids.join(', ')}]` : '';
    }
    probeBtn.disabled = n === 0;
    if (selectAll) selectAll.indeterminate = n > 0 && n < checks.length;
    if (selectAll) selectAll.checked = n === checks.length && checks.length > 0;
  }

  panel.addEventListener('change', (e) => {
    if (e.target.classList.contains('inj-field-check') || e.target.id === 'inj-select-all') {
      if (e.target.id === 'inj-select-all') {
        getChecks().forEach(cb => { cb.checked = e.target.checked; });
      }
      updateCount();
    }
  });

  if (selectAllBtn) {
    selectAllBtn.addEventListener('click', () => {
      getChecks().forEach(cb => { cb.checked = true; });
      updateCount();
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      getChecks().forEach(cb => { cb.checked = false; });
      if (selectAll) selectAll.checked = false;
      updateCount();
    });
  }

  // ── Manual field addition ──
  const addManualBtn    = panel.querySelector('#sqli-add-manual-btn');
  const manualStatus    = panel.querySelector('#sqli-manual-status');

  if (addManualBtn) {
    addManualBtn.addEventListener('click', () => {
      const name   = panel.querySelector('#sqli-m-name')?.value.trim();
      const route  = panel.querySelector('#sqli-m-route')?.value.trim();
      const method = panel.querySelector('#sqli-m-method')?.value || 'GET';
      const itype  = panel.querySelector('#sqli-m-type')?.value || 'text';
      const action = panel.querySelector('#sqli-m-action')?.value.trim() || route;

      if (!name) { if (manualStatus) { manualStatus.style.color='var(--warn)'; manualStatus.textContent='Parameter name is required.'; } return; }
      if (!route) { if (manualStatus) { manualStatus.style.color='var(--warn)'; manualStatus.textContent='Target route is required.'; } return; }

      // Validate scope: route must share the hostname of the scanned URL
      const scanUrl = scanData.scanned_url || scanData.target || '';
      if (scanUrl) {
        try {
          const scanHost = new URL(scanUrl).hostname;
          if (action && (action.startsWith('http://') || action.startsWith('https://'))) {
            const actionHost = new URL(action).hostname;
            if (actionHost !== scanHost) {
              if (manualStatus) { manualStatus.style.color='var(--warn)'; manualStatus.textContent=`Scope violation: ${actionHost} is outside ${scanHost}.`; }
              return;
            }
          }
        } catch { /* non-fatal */ }
      }

      // Generate a unique M-ID and store in registry
      const fid = _nextManualId();
      const descriptor = { field_id: fid, name, route, method, action: action || route, input_type: itype, source: 'Manual entry' };
      _manualFieldRegistry[fid] = descriptor;

      // Insert a table row with the M-ID on the checkbox
      const cbId = `chk-sqli-${CSS.escape(fid)}`;
      const row = document.createElement('tr');
      row.className = 'inj-row inj-custom-row';
      row.id = `sqli-row-${fid}`;
      row.innerHTML = `
        <td class="inj-check-cell">
          <input type="checkbox" class="inj-field-check" checked
                 data-field-id="${esc(fid)}"
                 data-name="${esc(name)}"
                 data-source="manual"
                 id="${cbId}"
                 aria-label="Select ${esc(fid)} (${esc(name)}) for SQLi testing">
        </td>
        <td><span class="field-id-badge manual-field-badge" title="Manually added field">${esc(fid)}</span></td>
        <td><span class="badge badge-informational" style="font-size:.62rem">Manual</span></td>
        <td><code class="inj-name">${esc(name)}</code> <span style="font-size:.68rem;color:var(--subtle)">user-defined</span></td>
        <td class="inj-src">Manual entry</td>
        <td class="inj-loc"><span class="inj-method ${method === 'POST' ? 'method-post' : 'method-get'}">${esc(method)}</span> <span class="muted">${esc(action || route)}</span></td>
        <td class="inj-note">Manual field: ${esc(name)} via ${esc(method)} to ${esc(action || route)}</td>
      `;

      // Ensure table exists in panel
      let tbl = panel.querySelector('.inj-table');
      if (!tbl) {
        const wrap = document.createElement('div');
        wrap.className = 'table-scroll';
        tbl = document.createElement('table');
        tbl.className = 'inj-table';
        tbl.innerHTML = `<thead><tr>
          <th style="width:36px"><input type="checkbox" id="inj-select-all" aria-label="Select all"></th>
          <th>Field ID</th><th>Risk</th><th>Parameter</th><th>Source</th><th>Location</th><th>Hint</th>
        </tr></thead><tbody></tbody>`;
        wrap.appendChild(tbl);
        panel.querySelector('#sqli-manual-details').before(wrap);
      }
      tbl.querySelector('tbody').appendChild(row);

      // Reset form
      ['sqli-m-name','sqli-m-route','sqli-m-action'].forEach(id => {
        const el = panel.querySelector(`#${id}`); if (el) el.value = '';
      });
      if (manualStatus) { manualStatus.style.color='var(--ok)'; manualStatus.textContent=`✓ Added ${fid}`; }
      updateCount();
    });
  }

  // ── Test Selected Fields button ──
  if (probeBtn) {
    probeBtn.addEventListener('click', async () => {
      // Collect selected field IDs — this is the ONLY thing we send for field identification.
      // Using field IDs (not names) guarantees the backend tests EXACTLY the selected fields.
      const selectedFieldIds = getChecks()
        .filter(c => c.checked)
        .map(c => c.dataset.fieldId)
        .filter(Boolean);

      if (!selectedFieldIds.length) return;

      const scanId = probeBtn.dataset.scanId;
      if (!scanId) {
        probeStatus.textContent = 'Error: scan ID not available. Please re-run the scan.';
        return;
      }

      // Confirm once — remind about authorization scope
      if (!window._sqliProbeConfirmed) {
        const names = getChecks().filter(c => c.checked).map(c => `${c.dataset.fieldId}(${c.dataset.name})`);
        const ok = window.confirm(
          `You are about to send SQL injection test payloads to these fields:\n${names.join(', ')}\n\n` +
          `Only proceed if you own or have explicit written authorization to test this target.\n\n` +
          `Click OK to confirm and proceed.`
        );
        if (!ok) return;
        window._sqliProbeConfirmed = true;
      }

      probeBtn.disabled = true;
      const timeBased = panel.querySelector('#inj-time-based-toggle')?.checked || false;
      probeLabel.textContent = timeBased ? 'Testing (error + timing)…' : 'Testing…';
      probeSpinner.hidden = false;
      probeStatus.textContent = timeBased
        ? `⏱ Time-based probes can take 10–20s — testing fields: [${selectedFieldIds.join(', ')}]…`
        : `🔬 Probing ${selectedFieldIds.length} field(s): [${selectedFieldIds.join(', ')}]…`;
      probeContainer.innerHTML = '';

      // Build manual_fields descriptors from registry for all selected M-IDs.
      // Sending full descriptors lets the backend use the correct route/method/action
      // for each manual field instead of relying on positional name-string fallbacks.
      const selectedManualIds   = selectedFieldIds.filter(id => id.startsWith('M'));
      const selectedManualNames = selectedManualIds.map(id => _manualFieldRegistry[id]?.name || id);
      const manualFieldDescriptors = selectedManualIds
        .map(id => _manualFieldRegistry[id])
        .filter(Boolean)
        .map(d => ({
          field_id:   d.field_id,
          name:       d.name,
          route:      d.route       || '',
          method:     d.method      || 'GET',
          action:     d.action      || d.route || '',
          input_type: d.input_type  || 'text',
        }));

      console.debug('[VulnSight SQLi probe] selected_field_ids:', selectedFieldIds);
      console.debug('[VulnSight SQLi probe] manual_fields sent:', manualFieldDescriptors);

      try {
        const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/sqli-probe`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            authorized: true,
            selected_field_ids: selectedFieldIds,
            selected_params: selectedManualNames,   // positional fallback for M-IDs
            manual_fields: manualFieldDescriptors,  // full descriptors (preferred)
            manual_values: collectManualValues(panel),
            local_lab: document.getElementById('local-lab')?.checked || false,
            time_based: timeBased,
            categories: selectedCategories('sqli'),
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          probeStatus.textContent = `Probe failed: ${formatApiError(data.detail, res.status)}`;
          return;
        }
        probeStatus.textContent = `✓ Tested fields: [${(data.probed_field_ids || []).join(', ')}]`;
        let html = '';
        // Per-payload expandable view (new)
        const perPayload = buildPerPayloadResults(data.results || [], false, false);
        if (perPayload) html += `<h4 style="font-size:.85rem;margin:10px 0 6px">🔬 Error-Based Results</h4>${perPayload}`;
        if (data.time_based_results && data.time_based_results.length) {
          const tbPerPayload = buildPerPayloadResults(data.time_based_results, false, true);
          if (tbPerPayload) html += `<h4 style="font-size:.85rem;margin:14px 0 6px">⏱ Time-Based Results</h4>${tbPerPayload}`;
        }
        // Fallback to flat table if no per-payload data
        if (!html) {
          html = buildProbeResultsPanel(data.results || [], 'Error-Based Probe Results', '🔬');
          if (data.time_based_results && data.time_based_results.length) {
            html += buildProbeResultsPanel(data.time_based_results, 'Time-Based Blind Probe Results', '⏱', true);
          }
        }
        probeContainer.innerHTML = html;
        updateUsageDisplay(data);
        loadPayloadLibrary();
        probeContainer.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      } catch (err) {
        probeStatus.textContent = `Network error: ${err.message}`;
      } finally {
        probeBtn.disabled = false;
        probeLabel.textContent = '🔬 Test Selected Fields';
        probeSpinner.hidden = true;
      }
    });
  }

  updateCount();
}

// ── Active probe results panel ────────────────────────────────────────────── //
function buildProbeResultsPanel(probes, title, icon, isTimeBased) {
  title = title || 'Active Probe Results';
  icon  = icon  || '🔬';
  if (!probes || !probes.length) return '';

  const STATUS_ICON = {
    triggered:      '🔴',
    suspicious:     '🟡',
    'no-change':    '⚪',
    skipped:        '🔵',
    'not-selected': '⬜',
    error:          '⚠️',
  };
  const STATUS_LABEL = {
    triggered:      isTimeBased ? 'Delay Confirmed' : 'SQL Error Triggered',
    suspicious:     'Suspicious Delay',
    'no-change':    'No change',
    skipped:        'Skipped (POST form)',
    'not-selected': 'Not selected',
    error:          'Request error',
  };

  const rows = probes.map(p => {
    const statusIcon  = STATUS_ICON[p.status]  || '❓';
    const label = STATUS_LABEL[p.status] || esc(p.status || '');
    const fid   = p.point ? esc(p.point.field_id || '—') : '—';
    const name  = p.point ? esc(p.point.name) : '—';
    const src   = p.point ? esc(p.point.source || '') : '';
    const payload = esc(p.payload || '—');
    const detail  = esc(p.detail  || '');
    const isTriggered = p.status === 'triggered';
    const isSuspicious = p.status === 'suspicious';
    let rowStyle = '';
    if (isTriggered)  rowStyle = ' style="background:rgba(200,30,74,.06);border-left:3px solid var(--sev-critical)"';
    if (isSuspicious) rowStyle = ' style="background:rgba(180,83,9,.07);border-left:3px solid var(--warn)"';

    // Timing column (time-based mode)
    let timingCell = '';
    if (isTimeBased && p.timing) {
      timingCell = `<td style="font-size:.75rem;white-space:nowrap;color:${
        isTriggered ? 'var(--sev-critical)' : isSuspicious ? 'var(--warn)' : 'var(--muted)'
      }">+${p.timing.delta_ms}ms</td>`;
    } else if (isTimeBased) {
      timingCell = '<td class="muted">—</td>';
    }

    return `<tr${rowStyle}>
      <td style="font-size:.85rem;white-space:nowrap">${statusIcon} <strong>${label}</strong></td>
      <td><span class="field-id-badge" style="font-size:.68rem">${fid}</span> <code class="inj-name">${name}</code> <span class="muted" style="font-size:.72rem">${src}</span></td>
      <td><code style="font-size:.75rem;color:${isTriggered ? 'var(--sev-high)' : isSuspicious ? 'var(--warn)' : 'var(--accent)'}">${payload}</code></td>
      <td class="inj-note">${detail}</td>
      ${timingCell}
    </tr>`;
  }).join('');

  const triggered  = probes.filter(p => p.status === 'triggered').length;
  const suspicious = probes.filter(p => p.status === 'suspicious').length;
  const tested     = probes.filter(p => ['triggered','suspicious','no-change'].includes(p.status)).length;
  const skipped    = probes.filter(p => p.status === 'skipped' || p.status === 'not-selected').length;

  let headerStyle = 'color:var(--ok)';
  let summary = `<span style="color:var(--ok)">✓ ${isTimeBased ? 'No timing anomalies detected' : 'No SQL errors triggered by probes'}</span>`;
  if (triggered > 0) {
    headerStyle = 'color:var(--sev-critical)';
    summary = `<strong style="color:var(--sev-critical)">⚠ ${triggered} ${isTimeBased ? 'timing delay(s) confirmed' : 'SQL error(s) triggered'}</strong>`;
  } else if (suspicious > 0) {
    headerStyle = 'color:var(--warn)';
    summary = `<span style="color:var(--warn)">🟡 ${suspicious} suspicious delay(s) — retest manually</span>`;
  }

  const metaLine = isTimeBased
    ? `Tested: ${tested} · Skipped: ${skipped} · Thresholds: triggered ≥1800ms, suspicious ≥800ms`
    : `Tested: ${tested} · Skipped (form/unselected): ${skipped}`;

  const timingHeader = isTimeBased ? '<th>Delta</th>' : '';

  const footerNote = isTimeBased
    ? 'Timing anomalies can be affected by network latency — confirm with repeated tests'
    : 'Safe payloads only · Triggered = new SQL error vs baseline';

  return `<div class="inj-panel" style="margin-top:14px;border-color:${
    triggered > 0 ? 'rgba(200,30,74,.35)' : suspicious > 0 ? 'rgba(180,83,9,.35)' : 'var(--line)'
  }">
    <div class="inj-panel-head">
      <span class="inj-icon">${icon}</span>
      <h3 style="${headerStyle}">${esc(title)}</h3>
      <span style="margin-left:auto;font-size:.8rem">${summary}</span>
    </div>
    <p class="muted" style="font-size:.8rem;margin:6px 0 12px">
      ${metaLine} · ${footerNote}
      <a class="inj-cheatlink" href="/static/sqli-cheatsheet.html" target="_blank">Open cheat sheet →</a>
    </p>
    <div class="table-scroll">
      <table class="inj-table">
        <thead><tr><th>Result</th><th>Field ID / Param</th><th>Payload</th><th>Detail</th>${timingHeader}</tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  </div>`;
}

// ── XSS Panel — field selector & canary probe ─────────────────────────────── //
function buildXssPanel(points, scanUrl, scanId, scanData) {
  const urlParams  = points.filter(p => p.source === 'URL parameter');
  const formFields = points.filter(p => p.source !== 'URL parameter');
  const urlParamCount = urlParams.length;
  const formCount     = formFields.length;

  const makeRow = (p) => {
    const fid    = p.field_id || '';
    const isPost = p.method === 'POST' && p.source !== 'URL parameter';
    const cbId   = `chk-xss-${CSS.escape(fid)}`;

    const checkCell = `<td class="inj-check-cell">
      <input type="checkbox" class="xss-field-check"
             data-field-id="${esc(fid)}"
             data-name="${esc(p.name)}"
             data-source="${esc(p.source)}"
             id="${cbId}"
             aria-label="Select ${esc(fid)} (${esc(p.name)}) for XSS testing"
             ${isPost ? 'title="POST form fields are tested as GET params — use Burp for precise POST XSS"' : ''}>
    </td>`;
    const fidBadge  = `<span class="field-id-badge" title="Unique field ID">${esc(fid)}</span>`;
    const nameCell  = `<code class="inj-name">${esc(p.name)}</code>${isPost ? ' <span class="inj-method method-post" style="font-size:.62rem">POST→GET</span>' : ''}`;
    const methodCls = p.method === 'POST' ? 'method-post' : 'method-get';

    return `<tr class="inj-row" id="xss-row-${esc(fid)}">
      ${checkCell}
      <td>${fidBadge}</td>
      <td>${riskBadge(p.risk)}</td>
      <td>${nameCell}</td>
      <td class="inj-src">${esc(p.source)}</td>
      <td class="inj-loc"><span class="inj-method ${methodCls}">${esc(p.method)}</span> <span class="muted">${esc(p.location)}</span></td>
      <td class="inj-note">${esc(p.note)}</td>
    </tr>`;
  };

  const tableHTML = points.length ? `
    <div class="table-scroll">
    <table class="inj-table">
      <thead><tr>
        <th style="width:36px"><input type="checkbox" id="xss-select-all" aria-label="Select all" title="Select all"></th>
        <th title="Unique field ID">Field ID</th>
        <th>Risk</th><th>Parameter / Field</th><th>Source</th><th>Location</th><th>Testing hint</th>
      </tr></thead>
      <tbody>${points.map(makeRow).join('')}</tbody>
    </table>
    </div>` : '';

  const noPointsMsg = !points.length ? `
    <p class="muted" style="font-size:.84rem;padding:8px 0 4px">
      ⚠ No parameters detected automatically. Add fields manually below to test.
    </p>` : '';

  const countInfo = [
    urlParamCount ? `${urlParamCount} URL param${urlParamCount !== 1 ? 's' : ''}` : '',
    formCount     ? `${formCount} form field${formCount !== 1 ? 's' : ''}` : '',
  ].filter(Boolean).join(' · ');

  const postNote = formCount > 0 ? `
    <p style="font-size:.78rem;color:var(--warn);margin:4px 0 10px;">
      ⚠ POST form fields are tested as GET parameters — this is a best-effort probe.
      For accurate POST testing use a proxy tool (Burp Suite / OWASP ZAP).
    </p>` : '';

  // Manual field addition form for XSS panel
  const manualFormHTML = `
    <details class="inj-manual-details" id="xss-manual-details">
      <summary style="cursor:pointer;font-size:.82rem;color:var(--accent);margin:10px 0 6px">
        ➕ Add Manual Field
      </summary>
      <div class="inj-manual-form" id="xss-manual-form" style="margin-top:8px;padding:10px;background:var(--surface2,rgba(255,255,255,.04));border-radius:6px;border:1px solid var(--line);min-width:0">
        <div class="inj-manual-grid">
          <div>
            <label style="font-size:.75rem;color:var(--muted);display:block;margin-bottom:3px">Parameter name *</label>
            <input type="text" id="xss-m-name" class="inj-custom-input" placeholder="e.g. q, search, msg" style="width:100%">
          </div>
          <div>
            <label style="font-size:.75rem;color:var(--muted);display:block;margin-bottom:3px">Target route *</label>
            <input type="text" id="xss-m-route" class="inj-custom-input" placeholder="e.g. /search or full URL" style="width:100%">
          </div>
          <div>
            <label style="font-size:.75rem;color:var(--muted);display:block;margin-bottom:3px">HTTP method</label>
            <select id="xss-m-method" class="inj-custom-input" style="width:100%">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
            </select>
          </div>
          <div>
            <label style="font-size:.75rem;color:var(--muted);display:block;margin-bottom:3px">Input type</label>
            <select id="xss-m-type" class="inj-custom-input" style="width:100%">
              <option value="text">text</option>
              <option value="number">number</option>
              <option value="email">email</option>
              <option value="search">search</option>
              <option value="url-param">url-param</option>
            </select>
          </div>
          <div style="grid-column:1/-1">
            <label style="font-size:.75rem;color:var(--muted);display:block;margin-bottom:3px">Form action URL (optional)</label>
            <input type="text" id="xss-m-action" class="inj-custom-input" placeholder="Defaults to target route" style="width:100%">
          </div>
        </div>
        <div style="display:flex;gap:8px;align-items:center">
          <button class="btn-outline" id="xss-add-manual-btn" type="button" style="white-space:nowrap">➕ Add &amp; Select</button>
          <span id="xss-manual-status" style="font-size:.78rem;color:var(--ok)"></span>
        </div>
      </div>
    </details>`;

  return `<div class="inj-panel xss-panel" id="xss-selector-panel">
    <div class="inj-panel-head">
      <span class="inj-icon">🛡</span>
      <h3>XSS — Reflection Probe</h3>
      <span class="muted" style="font-size:.8rem;margin-left:auto">${countInfo || 'No fields detected'}</span>
    </div>
    <p class="muted" style="font-size:.83rem;margin:8px 0 10px">
      ✅ Select parameters to test for reflected XSS using safe canary payloads.
      Fields are uniquely identified by Field ID.
      <a class="inj-cheatlink" href="/static/xss-cheatsheet.html" target="_blank">Open XSS cheat sheet →</a>
    </p>

    ${noPointsMsg}
    ${tableHTML}
    ${postNote}

    ${manualFormHTML}

    <div class="inj-action-bar" id="xss-action-bar">
      <div class="inj-selection-info" id="xss-sel-info">
        <span id="xss-sel-count">0</span> field(s) selected
        <span id="xss-sel-ids" style="font-size:.72rem;color:var(--muted);margin-left:6px"></span>
      </div>
      <div class="inj-action-btns">
        <button class="btn-outline" id="xss-select-all-btn" type="button">Select All</button>
        <button class="btn-outline" id="xss-clear-btn" type="button">Clear</button>
        <button class="btn-probe xss-probe-btn" id="xss-probe-btn" type="button" disabled
                data-scan-id="${esc(scanId || '')}">
          <span id="xss-probe-label">🛡 Test for XSS</span>
          <span id="xss-probe-spinner" class="spinner" hidden aria-hidden="true"></span>
        </button>
      </div>
    </div>

    <div id="xss-probe-results-container"></div>
    <p id="xss-probe-status" class="muted" style="font-size:.82rem;margin-top:8px"></p>
  </div>`;
}

function attachXssPanelListeners(scanData) {
  const panel = document.getElementById('xss-selector-panel');
  if (!panel) return;

  function getChecks() { return [...panel.querySelectorAll('.xss-field-check')]; }

  const selectAll      = panel.querySelector('#xss-select-all');
  const selCountEl     = panel.querySelector('#xss-sel-count');
  const selIdsEl       = panel.querySelector('#xss-sel-ids');
  const probeBtn       = panel.querySelector('#xss-probe-btn');
  const selectAllBtn   = panel.querySelector('#xss-select-all-btn');
  const clearBtn       = panel.querySelector('#xss-clear-btn');
  const probeStatus    = panel.querySelector('#xss-probe-status');
  const probeContainer = panel.querySelector('#xss-probe-results-container');
  const probeLabel     = panel.querySelector('#xss-probe-label');
  const probeSpinner   = panel.querySelector('#xss-probe-spinner');

  function updateCount() {
    const checks = getChecks();
    const checked = checks.filter(c => c.checked);
    const n = checked.length;
    selCountEl.textContent = n;
    if (selIdsEl) {
      const ids = checked.map(c => c.dataset.fieldId).filter(Boolean);
      selIdsEl.textContent = ids.length ? `[${ids.join(', ')}]` : '';
    }
    probeBtn.disabled = n === 0;
    if (selectAll) selectAll.indeterminate = n > 0 && n < checks.length;
    if (selectAll) selectAll.checked = n === checks.length && checks.length > 0;
  }

  panel.addEventListener('change', (e) => {
    if (e.target.classList.contains('xss-field-check') || e.target.id === 'xss-select-all') {
      if (e.target.id === 'xss-select-all') {
        getChecks().forEach(cb => { cb.checked = e.target.checked; });
      }
      updateCount();
    }
  });

  if (selectAllBtn) selectAllBtn.addEventListener('click', () => { getChecks().forEach(cb => { cb.checked = true; }); updateCount(); });
  if (clearBtn) clearBtn.addEventListener('click', () => { getChecks().forEach(cb => { cb.checked = false; }); if (selectAll) selectAll.checked = false; updateCount(); });

  // ── XSS Manual field addition ──
  const addManualBtn = panel.querySelector('#xss-add-manual-btn');
  const manualStatus = panel.querySelector('#xss-manual-status');

  if (addManualBtn) {
    addManualBtn.addEventListener('click', () => {
      const name   = panel.querySelector('#xss-m-name')?.value.trim();
      const route  = panel.querySelector('#xss-m-route')?.value.trim();
      const method = panel.querySelector('#xss-m-method')?.value || 'GET';
      const itype  = panel.querySelector('#xss-m-type')?.value || 'text';
      const action = panel.querySelector('#xss-m-action')?.value.trim() || route;

      if (!name) { if (manualStatus) { manualStatus.style.color='var(--warn)'; manualStatus.textContent='Parameter name is required.'; } return; }
      if (!route) { if (manualStatus) { manualStatus.style.color='var(--warn)'; manualStatus.textContent='Target route is required.'; } return; }

      // Scope validation
      const scanUrl = scanData.scanned_url || scanData.target || '';
      if (scanUrl) {
        try {
          const scanHost = new URL(scanUrl).hostname;
          if (action && (action.startsWith('http://') || action.startsWith('https://'))) {
            const actionHost = new URL(action).hostname;
            if (actionHost !== scanHost) {
              if (manualStatus) { manualStatus.style.color='var(--warn)'; manualStatus.textContent=`Scope violation: ${actionHost} is outside ${scanHost}.`; }
              return;
            }
          }
        } catch { /* non-fatal */ }
      }

      const fid = _nextManualId();
      _manualFieldRegistry[fid] = { field_id: fid, name, route, method, action: action || route, input_type: itype, source: 'Manual entry' };

      const cbId = `chk-xss-${CSS.escape(fid)}`;
      const row = document.createElement('tr');
      row.className = 'inj-row inj-custom-row';
      row.id = `xss-row-${fid}`;
      row.innerHTML = `
        <td class="inj-check-cell">
          <input type="checkbox" class="xss-field-check" checked
                 data-field-id="${esc(fid)}"
                 data-name="${esc(name)}"
                 data-source="manual"
                 id="${cbId}"
                 aria-label="Select ${esc(fid)} (${esc(name)}) for XSS testing">
        </td>
        <td><span class="field-id-badge manual-field-badge" title="Manually added">${esc(fid)}</span></td>
        <td><span class="badge badge-informational" style="font-size:.62rem">Manual</span></td>
        <td><code class="inj-name">${esc(name)}</code> <span style="font-size:.68rem;color:var(--subtle)">user-defined</span></td>
        <td class="inj-src">Manual entry</td>
        <td class="inj-loc"><span class="inj-method ${method === 'POST' ? 'method-post' : 'method-get'}">${esc(method)}</span> <span class="muted">${esc(action || route)}</span></td>
        <td class="inj-note">Manual field: ${esc(name)} via ${esc(method)} to ${esc(action || route)}</td>
      `;

      let tbl = panel.querySelector('.inj-table');
      if (!tbl) {
        const wrap = document.createElement('div');
        wrap.className = 'table-scroll';
        tbl = document.createElement('table');
        tbl.className = 'inj-table';
        tbl.innerHTML = `<thead><tr>
          <th style="width:36px"><input type="checkbox" id="xss-select-all" aria-label="Select all"></th>
          <th>Field ID</th><th>Risk</th><th>Parameter</th><th>Source</th><th>Location</th><th>Hint</th>
        </tr></thead><tbody></tbody>`;
        wrap.appendChild(tbl);
        panel.querySelector('#xss-manual-details').before(wrap);
      }
      tbl.querySelector('tbody').appendChild(row);

      ['xss-m-name','xss-m-route','xss-m-action'].forEach(id => {
        const el = panel.querySelector(`#${id}`); if (el) el.value = '';
      });
      if (manualStatus) { manualStatus.style.color='var(--ok)'; manualStatus.textContent=`✓ Added ${fid}`; }
      updateCount();
    });
  }

  if (probeBtn) {
    probeBtn.addEventListener('click', async () => {
      // Collect selected field IDs — unique identifiers only
      const selectedFieldIds = getChecks()
        .filter(c => c.checked)
        .map(c => c.dataset.fieldId)
        .filter(Boolean);

      if (!selectedFieldIds.length) return;

      const scanId = probeBtn.dataset.scanId;
      if (!scanId) { probeStatus.textContent = 'Error: scan ID not available. Please re-run the scan.'; return; }

      if (!window._xssProbeConfirmed) {
        const names = getChecks().filter(c => c.checked).map(c => `${c.dataset.fieldId}(${c.dataset.name})`);
        const ok = window.confirm(
          `You are about to send XSS canary payloads to these fields:\n${names.join(', ')}\n\n` +
          `Only proceed if you own or have explicit written authorization to test this target.\n\n` +
          `Click OK to confirm and proceed.`
        );
        if (!ok) return;
        window._xssProbeConfirmed = true;
      }

      probeBtn.disabled = true;
      probeLabel.textContent = 'Testing for XSS…';
      probeSpinner.hidden = false;
      probeStatus.textContent = `🛡 Probing ${selectedFieldIds.length} field(s): [${selectedFieldIds.join(', ')}]…`;
      probeContainer.innerHTML = '';

      const selectedManualIds   = selectedFieldIds.filter(id => id.startsWith('M'));
      const selectedManualNames = selectedManualIds.map(id => _manualFieldRegistry[id]?.name || id);
      const manualFieldDescriptors = selectedManualIds
        .map(id => _manualFieldRegistry[id])
        .filter(Boolean)
        .map(d => ({
          field_id:   d.field_id,
          name:       d.name,
          route:      d.route       || '',
          method:     d.method      || 'GET',
          action:     d.action      || d.route || '',
          input_type: d.input_type  || 'text',
        }));

      console.debug('[VulnSight XSS probe] selected_field_ids:', selectedFieldIds);
      console.debug('[VulnSight XSS probe] manual_fields sent:', manualFieldDescriptors);

      try {
        const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/xss-probe`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            authorized: true,
            selected_field_ids: selectedFieldIds,
            selected_params: selectedManualNames,   // positional fallback
            manual_fields: manualFieldDescriptors,  // full descriptors (preferred)
            manual_values: collectManualValues(panel),
            local_lab: document.getElementById('local-lab')?.checked || false,
            categories: selectedCategories('xss'),
          }),
        });
        const data = await res.json();
        if (!res.ok) { probeStatus.textContent = `Probe failed: ${formatApiError(data.detail, res.status)}`; return; }
        probeStatus.textContent = `✓ Tested fields: [${(data.probed_field_ids || []).join(', ')}]`;
        const xssPerPayload = buildPerPayloadResults(data.results || [], true, false);
        probeContainer.innerHTML = xssPerPayload || buildXssProbeResultsPanel(data.results || []);
        updateUsageDisplay(data);
        loadPayloadLibrary();
        probeContainer.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      } catch (err) {
        probeStatus.textContent = `Network error: ${err.message}`;
      } finally {
        probeBtn.disabled = false;
        probeLabel.textContent = '🛡 Test for XSS';
        probeSpinner.hidden = true;
      }
    });
  }

  updateCount();
}

function buildXssProbeResultsPanel(probes) {
  if (!probes || !probes.length) return '';

  const STATUS_ICON = {
    reflected:      '🔴',
    encoded:        '🟢',
    'no-reflection':'⚪',
    skipped:        '🔵',
    'not-selected': '⬜',
    error:          '⚠️',
  };
  const STATUS_LABEL = {
    reflected:      'Reflected (Unescaped!)',
    encoded:        'Reflected (Safely Encoded)',
    'no-reflection':'No reflection',
    skipped:        'Skipped (POST form)',
    'not-selected': 'Not selected',
    error:          'Request error',
  };

  const rows = probes.map(p => {
    const statusIcon = STATUS_ICON[p.status] || '❓';
    const label   = STATUS_LABEL[p.status] || esc(p.status || '');
    const fid     = p.point ? esc(p.point.field_id || '—') : '—';
    const name    = p.point ? esc(p.point.name) : '—';
    const src     = p.point ? esc(p.point.source || '') : '';
    const payload = esc(p.payload || '—');
    const detail  = esc(p.detail || '');
    const isReflected = p.status === 'reflected';
    const isEncoded   = p.status === 'encoded';
    let rowStyle = '';
    if (isReflected) rowStyle = ' style="background:rgba(200,30,74,.06);border-left:3px solid var(--sev-critical)"';
    if (isEncoded)   rowStyle = ' style="background:rgba(21,128,61,.05);border-left:3px solid var(--ok)"';

    return `<tr${rowStyle}>
      <td style="font-size:.85rem;white-space:nowrap">${statusIcon} <strong>${label}</strong></td>
      <td><span class="field-id-badge" style="font-size:.68rem">${fid}</span> <code class="inj-name">${name}</code> <span class="muted" style="font-size:.72rem">${src}</span></td>
      <td><code style="font-size:.75rem;color:${isReflected ? 'var(--sev-high)' : isEncoded ? 'var(--ok)' : 'var(--accent)'}">${payload}</code></td>
      <td class="inj-note">${detail}</td>
    </tr>`;
  }).join('');

  const reflected  = probes.filter(p => p.status === 'reflected').length;
  const encoded    = probes.filter(p => p.status === 'encoded').length;
  const tested     = probes.filter(p => ['reflected','encoded','no-reflection'].includes(p.status)).length;
  const skipped    = probes.filter(p => p.status === 'skipped' || p.status === 'not-selected').length;

  let headerStyle = 'color:var(--ok)';
  let summary = `<span style="color:var(--ok)">✓ No unescaped reflection detected</span>`;
  if (reflected > 0) {
    headerStyle = 'color:var(--sev-critical)';
    summary = `<strong style="color:var(--sev-critical)">⚠ ${reflected} unescaped reflection(s) — potential XSS</strong>`;
  } else if (encoded > 0) {
    summary = `<span style="color:var(--ok)">✓ Canary reflected but properly HTML-encoded (${encoded} param${encoded !== 1 ? 's' : ''})</span>`;
  }

  return `<div class="inj-panel xss-panel" style="margin-top:14px;border-color:${
    reflected > 0 ? 'rgba(200,30,74,.35)' : 'var(--line)'
  }">
    <div class="inj-panel-head">
      <span class="inj-icon">🛡</span>
      <h3 style="${headerStyle}">XSS Reflection Probe Results</h3>
      <span style="margin-left:auto;font-size:.8rem">${summary}</span>
    </div>
    <p class="muted" style="font-size:.8rem;margin:6px 0 12px">
      Tested: ${tested} · Skipped: ${skipped} · Safe canary payloads only · Reflected = unescaped verbatim echo
      <a class="inj-cheatlink" href="/static/xss-cheatsheet.html" target="_blank">Open XSS cheat sheet →</a>
    </p>
    <div class="table-scroll">
      <table class="inj-table">
        <thead><tr><th>Result</th><th>Field ID / Param</th><th>Payload</th><th>Detail</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  </div>`;
}

// ── Finding cards ─────────────────────────────────────────────────────────── //
function buildFindingCard(f) {
  const cat = f.category || 'Other';
  return `<li class="finding-card" data-cat="${esc(cat)}">
    <details>
      <summary class="finding-header">
        ${badge(f.severity)}
        <span class="title">${esc(f.title)}</span>
        <span class="cat-pill">${esc(cat)}</span>
        <span class="finding-chevron" aria-hidden="true">›</span>
      </summary>
      <div class="finding-body">
        ${fieldHTML('Rationale', f.rationale)}
        ${fieldHTML('Evidence', f.evidence, true)}
        ${fieldHTML('Impact', f.impact)}
        ${fieldHTML('Remediation', f.remediation)}
        ${fieldHTML('Confidence', f.confidence)}
        ${fieldHTML('Limitations', f.limitations)}
      </div>
    </details>
  </li>`;
}

function fieldHTML(label, value, isCode = false) {
  if (!value) return '';
  const inner = isCode
    ? `<div class="evidence-box">${esc(value)}</div>`
    : `<p class="field-value">${esc(value)}</p>`;
  return `<div class="finding-field"><div class="field-label">${esc(label)}</div>${inner}</div>`;
}

// ── History ───────────────────────────────────────────────────────────────── //
async function refreshHistory() {
  try {
    const res = await fetch('/api/scans');
    if (!res.ok) return;
    const scans = await res.json();
    const histEl = document.getElementById('history');
    if (!histEl) return;
    if (!scans.length) {
      histEl.innerHTML = '<p class="muted empty-state">No stored assessments yet. Quick assessments stay in this browser session unless you choose Save to history.</p>';
      updateClearHistoryState();
      return;
    }
    histEl.innerHTML = scans.map(item =>
      `<a class="history-item" href="#" data-id="${esc(item.scan_id)}">
        <div class="history-host"><span class="host-icon" aria-hidden="true"></span><span>${esc(item.hostname)}</span></div>
        <small>${esc(item.timestamp_utc)}</small>
      </a>`
    ).join('');
    attachHistoryListeners();
    updateClearHistoryState();
  } catch { /* non-fatal */ }
}

function attachHistoryListeners() {
  document.querySelectorAll('.history-item[data-id]').forEach(link => {
    link.addEventListener('click', async (e) => {
      e.preventDefault();
      const historyGeneration = ++resultGeneration;
      try {
        const res = await fetch(`/api/scans/${encodeURIComponent(link.dataset.id)}`);
        if (!res.ok || historyGeneration !== resultGeneration) return;
        const data = await res.json();
        if (historyGeneration !== resultGeneration) return;
        renderResult(data);
        const selector = document.getElementById('inj-selector-panel');
        (selector || resultEl).scrollIntoView({ behavior: 'smooth', block: 'start' });
      } catch { /* non-fatal */ }
    });
  });
}

function updateClearHistoryState() {
  const btn = document.getElementById('clear-history');
  const histEl = document.getElementById('history');
  if (!btn || !histEl) return;
  btn.disabled = !histEl.querySelector('.history-item');
}

const clearHistoryBtn = document.getElementById('clear-history');
if (clearHistoryBtn) {
  clearHistoryBtn.addEventListener('click', async () => {
    if (!document.getElementById('history')?.querySelector('.history-item')) return;
    const phrase = window.prompt(
      'Type CLEAR to permanently delete all stored assessments, field selectors and reports:'
    );
    if (phrase !== 'CLEAR') return;
    try {
      const res = await fetch('/api/scans', { method: 'DELETE' });
      if (!res.ok) return;
      document.getElementById('history').innerHTML =
        '<p class="muted empty-state">No stored assessments yet. Quick assessments stay in this browser session unless you choose Save to history.</p>';
      resultEl.hidden = true;
      resultEl.innerHTML = '';
      updateClearHistoryState();
    } catch { /* non-fatal */ }
  });
}

attachHistoryListeners();
updateClearHistoryState();

// Browsers restore checkbox state on reload. Keep the quick assessment fast
// by clearing the heavy/deferred options on every fresh page load.
['deep-checks', 'active-sqli', 'local-lab', 'store-scan', 'use-browser'].forEach((id) => {
  const el = document.getElementById(id);
  if (el) el.checked = false;
});

// ═══════════════════════════════════════════════════════════════════════════
// NEW FEATURES: Crawler panel, Manual/Auto mode, Per-payload results
// ═══════════════════════════════════════════════════════════════════════════

// ── Manual values registry (field_id → literal value for Manual-mode fields) ─ //
const _manualValueRegistry = {};  // {field_id: string}

// ── Crawl-only button ──────────────────────────────────────────────────────── //
const crawlBtn     = document.getElementById('crawl-btn');
const crawlLabel   = document.getElementById('crawl-label');
const crawlSpinner = document.getElementById('crawl-spinner');
const crawlPanel   = document.getElementById('crawl-result-panel');
const crawlBody    = document.getElementById('crawl-result-body');
const crawlMeta    = document.getElementById('crawl-result-meta');
const crawlTitle   = document.getElementById('crawl-result-title');

if (crawlBtn) {
  crawlBtn.addEventListener('click', async () => {
    if (!document.getElementById('authorized').checked) {
      statusEl.textContent = 'Please confirm authorization before discovering fields.';
      return;
    }
    const url = urlInput.value.trim();
    if (!url) { statusEl.textContent = 'Enter a URL first.'; return; }

    crawlBtn.disabled = true;
    crawlLabel.textContent = 'Discovering…';
    crawlSpinner.hidden = false;
    statusEl.textContent = '';
    crawlPanel.hidden = true;

    try {
      const res = await fetch('/api/crawl', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url,
          authorized: true,
          local_lab: document.getElementById('local-lab')?.checked || false,
          timeout_ms: 15000,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        statusEl.textContent = formatApiError(data.detail, res.status);
        return;
      }
      renderCrawlPanel(data);
    } catch (err) {
      statusEl.textContent = 'Crawl error — is the server running and Playwright installed?';
    } finally {
      crawlBtn.disabled = false;
      crawlLabel.textContent = '🔍 Discover Fields';
      crawlSpinner.hidden = true;
    }
  });
}

// ── Crawl panel renderer ──────────────────────────────────────────────────── //
function renderCrawlPanel(data) {
  crawlTitle.textContent = `Discovered Fields — ${esc(data.page_title || data.final_url || data.url)}`;
  crawlMeta.textContent = `${data.field_count} field${data.field_count !== 1 ? 's' : ''} found · ${esc(data.final_url || data.url)}`;

  const fields = data.fields || [];
  const hints  = data.api_hints || [];

  let html = '';

  if (fields.length === 0) {
    html += '<p class="muted" style="margin:10px 0">No input fields found on this page.</p>';
  } else {
    html += `
    <div class="table-scroll" style="margin-top:10px">
      <table class="inj-table">
        <thead>
          <tr>
            <th>Field ID</th><th>Name</th><th>Type</th><th>Source</th>
            <th>Method → Action</th><th>Hidden</th><th>Default Value</th>
          </tr>
        </thead>
        <tbody>`;
    fields.forEach(f => {
      html += `<tr>
        <td><span class="inj-field-id">${esc(f.field_id || '')}</span></td>
        <td><code class="inj-name">${esc(f.name || '')}</code></td>
        <td><span class="option-tag">${esc(f.input_type || '')}</span></td>
        <td>${esc(f.source || '')}</td>
        <td style="font-size:.78rem">${esc((f.method || 'GET') + ' → ' + (f.location || '').slice(0,60))}</td>
        <td>${f.hidden ? '🔒' : '—'}</td>
        <td style="font-size:.78rem;color:var(--muted)">${esc((f.default_value || '').slice(0,30))}</td>
      </tr>`;
    });
    html += '</tbody></table></div>';
  }

  if (hints.length > 0) {
    html += `<details class="api-hints-section" style="margin-top:14px">
      <summary style="cursor:pointer;font-weight:600;font-size:.85rem">
        🔗 ${hints.length} API endpoint${hints.length !== 1 ? 's' : ''} detected in page JS
      </summary>
      <ul class="api-hints-list" style="margin-top:8px">
        ${hints.map(h => `<li>${esc(h)}</li>`).join('')}
      </ul>
    </details>`;
  }

  if ((data.errors || []).length > 0) {
    html += `<div class="scan-errors" style="margin-top:10px;font-size:.8rem;color:var(--muted)">
      ⚠️ ${data.errors.map(esc).join('; ')}
    </div>`;
  }

  // Discovery is read-only; make the next step (selectable probe fields) obvious.
  html += `<div style="margin-top:14px">
    <button class="btn-probe" id="crawl-to-scan-btn" type="button">
      ▶ Run quick assessment with browser field discovery to enable probing
    </button>
  </div>`;

  crawlBody.innerHTML = html;
  const toScan = document.getElementById('crawl-to-scan-btn');
  if (toScan) {
    toScan.addEventListener('click', () => {
      if (!document.getElementById('authorized').checked) {
        statusEl.textContent = 'Please confirm authorization before running an assessment.';
        return;
      }
      // Use the same browser renderer that discovered these fields so the
      // assessment returns matching field IDs for the dashboard selectors.
      const browserToggle = document.getElementById('use-browser');
      if (browserToggle) browserToggle.checked = true;
      submitBtn.click();
    });
  }
  crawlPanel.hidden = false;
  crawlPanel.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ── Mode column builder (Auto / Manual radio + literal input) ─────────────── //
function buildModeCol(fieldId, rowIndex) {
  const autoId   = `mode-auto-${CSS.escape(fieldId)}-${rowIndex}`;
  const manualId = `mode-man-${CSS.escape(fieldId)}-${rowIndex}`;
  const inputId  = `manual-val-${CSS.escape(fieldId)}-${rowIndex}`;
  const wrapId   = `manual-wrap-${CSS.escape(fieldId)}-${rowIndex}`;
  return `
  <td class="mode-col" data-field-id="${esc(fieldId)}">
    <div class="mode-toggle">
      <input type="radio" name="mode-${CSS.escape(fieldId)}-${rowIndex}" id="${autoId}" value="auto" checked>
      <label for="${autoId}">Auto</label>
      <input type="radio" name="mode-${CSS.escape(fieldId)}-${rowIndex}" id="${manualId}" value="manual">
      <label for="${manualId}">Manual</label>
    </div>
    <div class="manual-value-wrap" id="${wrapId}">
      <input class="manual-value-input" id="${inputId}" type="text"
             placeholder="Literal value…" data-field-id="${esc(fieldId)}"
             title="This exact value will be sent for '${esc(fieldId)}' in every probe request">
    </div>
  </td>`;
}

// Wire mode toggles in a container: show/hide the manual value input
function attachModeListeners(container) {
  container.querySelectorAll('.mode-toggle input[type="radio"]').forEach(radio => {
    radio.addEventListener('change', () => {
      const fieldId = radio.closest('.mode-col').dataset.fieldId;
      // Find the wrap that belongs to the same mode-col
      const modeCol = radio.closest('.mode-col');
      const wrap = modeCol.querySelector('.manual-value-wrap');
      if (!wrap) return;
      const isManual = radio.value === 'manual' && radio.checked;
      wrap.classList.toggle('visible', isManual);
      if (!isManual) {
        // Clear registry when switching back to auto
        delete _manualValueRegistry[fieldId];
      }
    });
  });
  // Keep registry in sync as user types
  container.querySelectorAll('.manual-value-input').forEach(input => {
    input.addEventListener('input', () => {
      const fid = input.dataset.fieldId;
      if (fid) _manualValueRegistry[fid] = input.value;
    });
  });
}

// Collect manual_values dict from a panel container
function collectManualValues(container) {
  const vals = {};
  container.querySelectorAll('.manual-value-input').forEach(inp => {
    const fid = inp.dataset.fieldId;
    const modeCol = inp.closest('.mode-col');
    if (!modeCol) return;
    const manualRadio = modeCol.querySelector('input[value="manual"]');
    if (manualRadio && manualRadio.checked && inp.value.trim()) {
      vals[fid] = inp.value.trim();
    }
  });
  return vals;
}

// ── Per-payload expandable results ────────────────────────────────────────── //
// Groups a flat list of probe results by field_id and builds:
//   • One summary row per field (with expand toggle)
//   • A sub-table of every payload tried for that field
// Groups with a signal (reflection / triggered error / timing anomaly) are
// expanded automatically so the payload that worked is visible immediately.
let _payloadViewSeq = 0;

function buildPerPayloadResults(probes, isXss = false, isTimeBased = false) {
  if (!probes || probes.length === 0) return '';

  const STATUS_ICON = {
    'triggered':    '🔴',
    'reflected':    '🔴',
    'suspicious':   '🟡',
    'no-change':    '⚪',
    'no-reflection':'⚪',
    'encoded':      '🟢',
    'skipped':      '🔵',
    'not-selected': '⬜',
    'error':        '⚠️',
  };
  const WORKED_STATUSES = new Set(['triggered', 'reflected', 'suspicious', 'requires-verification']);
  const viewPrefix = `${isXss ? 'xss' : isTimeBased ? 'time' : 'sqli'}-${++_payloadViewSeq}`;

  // Group by field_id
  const groups = {};
  const groupOrder = [];
  probes.forEach(r => {
    const fid = r.point?.field_id || '?';
    if (!groups[fid]) { groups[fid] = []; groupOrder.push(fid); }
    groups[fid].push(r);
  });

  let html = `
  <div class="payload-results-container" data-payload-view="${viewPrefix}">
    <div class="payload-view-toolbar">
      <span class="muted">${groupOrder.length} field${groupOrder.length !== 1 ? 's' : ''} · expand a field to see every payload tried</span>
      <span class="payload-view-actions">
        <button type="button" class="btn-outline" onclick="toggleAllPayloadTables(this.closest('.payload-results-container'), true)">Expand all</button>
        <button type="button" class="btn-outline" onclick="toggleAllPayloadTables(this.closest('.payload-results-container'), false)">Collapse all</button>
      </span>
    </div>`;

  groupOrder.forEach((fid, gi) => {
    const rows = groups[fid];
    const point = rows.find(r => r.point)?.point || {};
    const name = point.name || fid;
    const worstStatus = rows.reduce((best, r) => {
      const priority = { triggered:0, reflected:0, suspicious:1, error:2, 'no-change':3, 'no-reflection':3, encoded:3, skipped:4, 'not-selected':5 };
      return (priority[r.status] ?? 9) < (priority[best] ?? 9) ? r.status : best;
    }, 'not-selected');
    const icon = STATUS_ICON[worstStatus] || '⚪';
    const totalProbed = rows.filter(r => !['not-selected','skipped'].includes(r.status)).length;
    const worked = rows.find(r => WORKED_STATUSES.has(r.status));
    const openByDefault = Boolean(worked);
    const wrapId   = `payload-wrap-${viewPrefix}-${gi}`;

    html += `
    <div class="payload-group${openByDefault ? ' open' : ''}">
      <div class="payload-summary">
        <span aria-hidden="true">${icon}</span>
        <strong>${esc(fid)}</strong>
        <code class="inj-name">${esc(name)}</code>
        <span class="muted">${totalProbed} probe${totalProbed !== 1 ? 's' : ''}</span>
        ${worked ? `<span class="worked-badge">✅ Payload worked</span><code class="worked-payload">${esc(worked.payload || '—')}</code>` : ''}
        <button type="button" class="payload-row-toggle" aria-expanded="${openByDefault}" aria-controls="${wrapId}" onclick="togglePayloadTable('${wrapId}', this)">
          <span class="payload-toggle-arrow${openByDefault ? ' open' : ''}">▶</span> Details
        </button>
      </div>
      <div class="payload-subtable-wrap${openByDefault ? ' open' : ''}" id="${wrapId}">
        <table class="payload-subtable">
          <thead>
            <tr>
              <th>Status</th>
              <th>Payload</th>
              <th>Detail</th>
              <th>Request</th>
              ${isTimeBased ? '<th>Timing</th>' : '<th>HTTP</th>'}
              <th>Detection</th>
            </tr>
          </thead>
          <tbody>`;

    rows.forEach(r => {
      const st = r.status || '';
      const isWorked = WORKED_STATUSES.has(st);
      const rowClass = isWorked ? ' class="payload-worked"' : '';
      const timingCell = isTimeBased
        ? `<td class="payload-snippet">${r.timing ? `Δ ${r.timing.delta_ms?.toFixed(0)}ms` : '—'}</td>`
        : `<td class="payload-snippet">${r.response_status ?? '—'}</td>`;
      const f = r.finding || {};
      const detection = [
        f.technique,
        f.confidence ? `Confidence: ${f.confidence}` : '',
        f.status ? `Status: ${f.status}` : '',
        (f.baseline_status !== undefined && f.test_status !== undefined)
          ? `Baseline ${f.baseline_status} → test ${f.test_status}` : '',
      ].filter(Boolean).map(v => esc(String(v))).join(' · ');
      const verification = f.manual_verification
        ? `<span class="payload-verify">Verify: ${esc(f.manual_verification)}</span>` : '';
      html += `<tr${rowClass}>
        <td>${STATUS_ICON[st] || '⚪'} ${esc(st)}${isWorked ? '<span class="worked-badge">Worked</span>' : ''}</td>
        <td class="payload-code">${esc(r.payload || '—')}</td>
        <td>${esc(r.detail || '')}</td>
        <td class="payload-request">${esc((r.request_summary || '').slice(0, 100))}</td>
        ${timingCell}
        <td class="payload-finding">${detection || '—'}${verification}</td>
      </tr>`;
    });

    html += `</tbody></table></div></div>`;
  });

  html += '</div>';
  return html;
}

function togglePayloadTable(wrapId, toggle) {
  const wrap = document.getElementById(wrapId);
  if (!wrap) return;
  const isOpen = wrap.classList.toggle('open');
  wrap.closest('.payload-group')?.classList.toggle('open', isOpen);
  if (typeof toggle === 'string') toggle = document.getElementById(toggle);
  if (toggle) {
    toggle.setAttribute('aria-expanded', String(isOpen));
    const arrow = toggle.querySelector('.payload-toggle-arrow');
    if (arrow) arrow.classList.toggle('open', isOpen);
  }
}

function toggleAllPayloadTables(container, open) {
  if (!container) return;
  container.querySelectorAll('.payload-subtable-wrap').forEach(wrap => {
    wrap.classList.toggle('open', open);
    wrap.closest('.payload-group')?.classList.toggle('open', open);
    const btn = wrap.closest('.payload-group')?.querySelector('.payload-row-toggle');
    if (btn) btn.setAttribute('aria-expanded', String(open));
    const arrow = btn?.querySelector('.payload-toggle-arrow');
    if (arrow) arrow.classList.toggle('open', open);
  });
}

// ── Patch existing probe result panels to use per-payload layout ────────────
// Override buildProbeResultsPanel to also add per-payload expandable rows
const _origBuildProbeResultsPanel = typeof buildProbeResultsPanel === 'function' ? buildProbeResultsPanel : null;

// ── Patch existing sqli + xss probe buttons to include manual_values ─────── //
// We monkey-patch by wrapping the existing attachInjectionPanelListeners
// and attachXssPanelListeners post-calls via MutationObserver on result.
(function patchProbeButtons() {
  // After renderResult fires, we want to intercept the "Test Selected Fields"
  // button in BOTH panels and inject manual_values into the fetch payload.
  // We do this via event delegation on #result.
  const resultEl2 = document.getElementById('result');
  if (!resultEl2) return;

  resultEl2.addEventListener('click', (e) => {
    // We DON'T intercept here — instead we patch at wiring time below.
    // The attachInjectionPanelListeners / attachXssPanelListeners are called
    // from renderResult. We override the probe buttons after they're wired.
  });
})();

// Store a reference so we can patch after renderResult is called
const _origRenderResult = typeof renderResult === 'function' ? renderResult : null;
