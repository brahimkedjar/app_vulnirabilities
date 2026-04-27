const state = {
  activeSeverity: "ALL",
  findings: [],
  jobId: null,
  jobStatus: "idle",
  pollHandle: null,
  timerHandle: null,
  scanStartedAt: null,
  target: "",
  sseSource: null,
  scopeDoc: null,       // loaded scope JSON object
  scopeValid: false,
};

const WEB_LIMITS = {
  depth: { min: 0, max: 5, defaultValue: 2, label: "depth" },
  timeout: { min: 0, max: 30, defaultValue: 10, label: "timeout", allowInfinite: true },
  requestDelay: { min: 0, max: 5, defaultValue: 0, label: "request delay" },
  maxPages: { min: 0, max: 100, defaultValue: 50, label: "maximum pages", allowInfinite: true },
};

const els = {
  // scope upload
  scopePill:      document.getElementById("scope-pill"),
  scopeDropZone:  document.getElementById("scope-drop-zone"),
  scopeFileInput: document.getElementById("scope-file-input"),
  scopeInfo:      document.getElementById("scope-info"),
  scopeClearBtn:  document.getElementById("scope-clear-btn"),
  // pipeline progress
  pipelinePanel:  document.getElementById("pipeline-panel"),
  pipelinePct:    document.getElementById("pipeline-pct"),
  pipelineBar:    document.getElementById("pipeline-bar"),
  pipelineEvents: document.getElementById("pipeline-events"),
  // scan form
  scanForm: document.getElementById("scan-form"),
  targetInput: document.getElementById("target-input"),
  targetKind: document.getElementById("target-kind"),
  minSeverity: document.getElementById("min-severity"),
  languageInput: document.getElementById("language-input"),
  depthInput: document.getElementById("depth-input"),
  timeoutInput: document.getElementById("timeout-input"),
  allowedHostsInput: document.getElementById("allowed-hosts-input"),
  userAgentInput: document.getElementById("user-agent-input"),
  requestDelayInput: document.getElementById("request-delay-input"),
  maxPagesInput: document.getElementById("max-pages-input"),
  requestHeadersInput: document.getElementById("request-headers-input"),
  cookiesInput: document.getElementById("cookies-input"),
  toggleActive: document.getElementById("toggle-active"),
  toggleTaint: document.getElementById("toggle-taint"),
  toggleSecrets: document.getElementById("toggle-secrets"),
  toggleDeps: document.getElementById("toggle-deps"),
  excludeInput: document.getElementById("exclude-input"),
  scanButton: document.getElementById("scan-button"),
  healthIndicator: document.getElementById("health-indicator"),
  jobPill: document.getElementById("job-pill"),
  statusTarget: document.getElementById("status-target"),
  statusJobId: document.getElementById("status-job-id"),
  statusStarted: document.getElementById("status-started"),
  statusCompleted: document.getElementById("status-completed"),
  statusElapsed: document.getElementById("status-elapsed"),
  statusMessage: document.getElementById("status-message"),
  progressBar: document.getElementById("progress-bar"),
  metricTotal: document.getElementById("metric-total"),
  metricCritical: document.getElementById("metric-critical"),
  metricHigh: document.getElementById("metric-high"),
  metricMedium: document.getElementById("metric-medium"),
  metricLow: document.getElementById("metric-low"),
  categoryBreakdown: document.getElementById("category-breakdown"),
  findingsList: document.getElementById("findings-list"),
  emptyState: document.getElementById("empty-state"),
  searchInput: document.getElementById("search-input"),
  severityFilters: document.getElementById("severity-filters"),
  exportHtml: document.getElementById("export-html"),
  exportJson: document.getElementById("export-json"),
  exportSarif: document.getElementById("export-sarif"),
  exportText: document.getElementById("export-text"),
  findingTemplate: document.getElementById("finding-template"),
};

document.addEventListener("DOMContentLoaded", () => {
  injectToastContainer();
  wireEvents();
  wireScopeUpload();
  updateTargetKind();
  loadHealth();
  renderSummary(null);
  renderFindings();
});

// Toast notification
function injectToastContainer() {
  if (document.getElementById("toast-container")) {
    return;
  }
  const el = document.createElement("div");
  el.id = "toast-container";
  document.body.appendChild(el);
}

function showToast(message, kind = "error") {
  const container = document.getElementById("toast-container");
  const toast = document.createElement("div");
  toast.className = `toast toast-${kind}`;
  toast.innerHTML = `<span>${escapeHtml(message)}</span><button type="button" class="toast-close" aria-label="Dismiss notification">x</button>`;
  toast.querySelector(".toast-close").addEventListener("click", () => {
    toast.remove();
  });
  container.appendChild(toast);
  setTimeout(() => toast.classList.add("toast-visible"), 10);
  if (kind !== "error") {
    setTimeout(() => {
      toast.classList.remove("toast-visible");
      setTimeout(() => toast.remove(), 400);
    }, 4000);
  }
}

function wireEvents() {
  els.targetInput.addEventListener("input", updateTargetKind);
  els.scanForm.addEventListener("submit", handleScanSubmit);
  els.searchInput.addEventListener("input", renderFindings);
  els.severityFilters.addEventListener("click", handleSeverityFilter);
}

async function loadHealth() {
  try {
    const response = await fetch("/api/health");
    if (!response.ok) {
      throw new Error("Health endpoint unavailable");
    }
    const payload = await response.json();
    els.healthIndicator.textContent = `Ready - v${payload.version}`;
  } catch (error) {
    els.healthIndicator.textContent = "Server offline";
  }
}

function updateTargetKind() {
  const target = els.targetInput.value.trim();
  let label = "Awaiting target";
  if (/^https?:\/\//i.test(target)) {
    label = "URL target";
  } else if (target) {
    label = "Path target";
  }
  els.targetKind.textContent = label;
}

async function handleScanSubmit(event) {
  event.preventDefault();

  const target = els.targetInput.value.trim();
  if (!target) {
    setStatus("failed", "Target is required.");
    showToast("Target is required.", "error");
    return;
  }

  const isUrlTarget = /^https?:\/\//i.test(target);
  const normalized = normalizeScanInputs(isUrlTarget);
  const payload = {
    target,
    options: {
      min_severity: nullableString(els.minSeverity.value),
      language: nullableString(els.languageInput.value),
      depth: normalized.depth,
      timeout: normalized.timeout,
      allowed_hosts: parseCommaList(els.allowedHostsInput.value),
      user_agent: nullableString(els.userAgentInput.value),
      request_delay: normalized.requestDelay,
      max_pages: normalized.maxPages,
      request_headers: parseKeyValueLines(els.requestHeadersInput.value, ":"),
      cookies: parseKeyValueLines(els.cookiesInput.value, "="),
      active_scan: els.toggleActive.checked,
      enable_taint: els.toggleTaint.checked,
      enable_secrets: els.toggleSecrets.checked,
      enable_dependencies: els.toggleDeps.checked,
      exclude: parseExcludes(els.excludeInput.value),
    },
  };

  state.target = target;
  state.jobId = null;
  state.findings = [];
  state.scanStartedAt = Date.now();
  els.statusTarget.textContent = target;
  els.statusJobId.textContent = "-";
  els.statusStarted.textContent = "-";
  els.statusCompleted.textContent = "-";
  syncElapsedDisplay();
  setScanButtonBusy("Launching... 0s");
  startScanTimer();
  renderFindings();
  renderSummary(null);
  setExportLinks(null);
  setStatus("queued", "Sending scan request to the scanner.");
  if (normalized.warnings.length) {
    showToast(`Web scan limits applied: ${normalized.warnings.join(", ")}.`, "info");
  }

  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });
    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.error || "Failed to start scan.");
    }
    state.jobId = body.job_id;
    updateJobPanel(body);
    beginPolling(body.job_id);
  } catch (error) {
    setStatus("failed", error.message || "Failed to start scan.");
    showToast(error.message || "Failed to start scan.", "error");
    finishScanUi();
  }
}

function beginPolling(jobId) {
  if (state.pollHandle) {
    clearInterval(state.pollHandle);
  }
  // Start SSE stream for real-time pipeline events
  startSseStream(jobId);
  // Keep polling as a fallback for job completion
  fetchJob(jobId);
  state.pollHandle = setInterval(() => fetchJob(jobId), 1500);
}

// ── SSE pipeline progress ─────────────────────────────────────────────────────

function startSseStream(jobId) {
  closeSseStream();
  if (!window.EventSource) return; // SSE not supported

  if (els.pipelinePanel) els.pipelinePanel.hidden = false;
  if (els.pipelineEvents) els.pipelineEvents.innerHTML = "";

  const es = new EventSource(`/api/scan/stream/${encodeURIComponent(jobId)}`);
  state.sseSource = es;

  es.onmessage = (e) => {
    let event;
    try { event = JSON.parse(e.data); } catch { return; }
    handleSseEvent(event);
  };
  es.onerror = () => { closeSseStream(); };
}

function closeSseStream() {
  if (state.sseSource) {
    state.sseSource.close();
    state.sseSource = null;
  }
}

function handleSseEvent(event) {
  const pct = event.percent || 0;
  if (els.pipelineBar) els.pipelineBar.style.width = `${pct}%`;
  if (els.pipelinePct) els.pipelinePct.textContent = `${pct}%`;

  if (event.type === "done" || event.type === "complete") {
    closeSseStream();
    return;
  }
  if (event.type === "error") {
    appendPipelineEvent("error", event.message || "Error");
    return;
  }
  if (event.type === "phase_start") {
    appendPipelineEvent("phase", event.message || event.tool);
    return;
  }
  if (event.type === "finding" && event.finding) {
    const f = event.finding;
    appendPipelineEvent("finding",
      `[${(f.severity || "INFO").toUpperCase()}] ${f.name || f.id || "Finding"}`);
    return;
  }
  if (event.message) {
    appendPipelineEvent("progress", `[${pct}%] ${event.message}`);
  }
}

function appendPipelineEvent(kind, text) {
  if (!els.pipelineEvents) return;
  const row = document.createElement("div");
  row.className = `pipeline-event pipeline-event-${kind}`;
  row.textContent = text;
  els.pipelineEvents.appendChild(row);
  els.pipelineEvents.scrollTop = els.pipelineEvents.scrollHeight;
}

async function fetchJob(jobId) {
  try {
    const response = await fetch(`/api/jobs/${jobId}`);
    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || "Unable to fetch job state.");
    }

    updateJobPanel(payload);

    if (payload.status === "completed" || payload.status === "failed") {
      finishScanUi();
    }
  } catch (error) {
    setStatus("failed", error.message || "Polling failed.");
    showToast(error.message || "Polling failed.", "error");
    finishScanUi();
  }
}

function updateJobPanel(job) {
  els.statusTarget.textContent = job.target || "Unknown target";
  els.statusJobId.textContent = job.job_id || "-";
  els.statusStarted.textContent = formatDate(job.started_at);
  els.statusCompleted.textContent = formatDate(job.completed_at);
  syncElapsedDisplay(job);

  if (job.status === "queued") {
    setStatus("queued", `Scan queued. Elapsed ${els.statusElapsed.textContent}. Waiting for a worker.`);
  } else if (job.status === "running") {
    setStatus("running", `Scan in progress. Elapsed ${els.statusElapsed.textContent}. Results will appear when the job completes.`);
  } else if (job.status === "failed") {
    setStatus("failed", job.error || "Scan failed.");
    showToast(job.error || "Scan failed.", "error");
  } else if (job.status === "completed") {
    setStatus("completed", `Scan completed successfully in ${els.statusElapsed.textContent}.`);
    const result = job.result || { findings: [], summary: null };
    state.findings = Array.isArray(result.findings) ? result.findings : [];
    renderSummary(result.summary || null);
    renderFindings();
    setExportLinks(job.job_id);
    showToast(`Scan completed successfully in ${els.statusElapsed.textContent}.`, "info");
  }
}

function setStatus(kind, message) {
  const labelByKind = {
    idle: "Idle",
    queued: "Queued",
    running: "Running",
    completed: "Completed",
    failed: "Failed",
  };
  const classByKind = {
    idle: "pill pill-muted",
    queued: "pill pill-muted",
    running: "pill pill-running",
    completed: "pill pill-completed",
    failed: "pill pill-failed",
  };
  const widthByKind = {
    idle: "0%",
    queued: "22%",
    running: "68%",
    completed: "100%",
    failed: "100%",
  };

  state.jobStatus = kind;
  els.jobPill.className = classByKind[kind] || "pill pill-muted";
  els.jobPill.textContent = labelByKind[kind] || "Idle";
  els.statusMessage.textContent = message;
  els.progressBar.classList.toggle("running", kind === "running");
  els.progressBar.style.width = widthByKind[kind] || "0%";
  refreshScanButton();
}

function startScanTimer() {
  stopScanTimer();
  refreshScanButton();
  state.timerHandle = window.setInterval(() => {
    syncElapsedDisplay();
    refreshScanButton();
    if (state.jobStatus === "queued") {
      els.statusMessage.textContent = `Scan queued. Elapsed ${els.statusElapsed.textContent}. Waiting for a worker.`;
    } else if (state.jobStatus === "running") {
      els.statusMessage.textContent = `Scan in progress. Elapsed ${els.statusElapsed.textContent}. Results will appear when the job completes.`;
    }
  }, 1000);
}

function stopScanTimer() {
  if (state.timerHandle) {
    clearInterval(state.timerHandle);
    state.timerHandle = null;
  }
}

function finishScanUi() {
  if (state.pollHandle) {
    clearInterval(state.pollHandle);
    state.pollHandle = null;
  }
  stopScanTimer();
  closeSseStream();
  setScanButtonIdle();
}

// ── Scope upload ──────────────────────────────────────────────────────────────

function wireScopeUpload() {
  if (!els.scopeDropZone) return;

  els.scopeDropZone.addEventListener("click", () => els.scopeFileInput && els.scopeFileInput.click());
  els.scopeDropZone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") els.scopeFileInput && els.scopeFileInput.click();
  });
  els.scopeDropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    els.scopeDropZone.classList.add("drop-hover");
  });
  els.scopeDropZone.addEventListener("dragleave", () => {
    els.scopeDropZone.classList.remove("drop-hover");
  });
  els.scopeDropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    els.scopeDropZone.classList.remove("drop-hover");
    const file = e.dataTransfer && e.dataTransfer.files[0];
    if (file) loadScopeFile(file);
  });
  if (els.scopeFileInput) {
    els.scopeFileInput.addEventListener("change", () => {
      const file = els.scopeFileInput.files[0];
      if (file) loadScopeFile(file);
    });
  }
  if (els.scopeClearBtn) {
    els.scopeClearBtn.addEventListener("click", clearScope);
  }
}

function loadScopeFile(file) {
  const reader = new FileReader();
  reader.onload = async (e) => {
    let parsed;
    try { parsed = JSON.parse(e.target.result); }
    catch { showToast("Scope file is not valid JSON.", "error"); return; }
    await validateScopeDoc(parsed);
  };
  reader.readAsText(file);
}

async function validateScopeDoc(doc) {
  try {
    const resp = await fetch("/api/scope/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scope: doc }),
    });
    const body = await resp.json();
    if (body.valid) {
      state.scopeDoc   = doc;
      state.scopeValid = true;
      renderScopeInfo(body.summary);
      showToast("Scope document loaded and validated.", "info");
    } else {
      state.scopeDoc   = null;
      state.scopeValid = false;
      clearScopeDisplay();
      showToast(`Scope invalid: ${body.error || "unknown error"}`, "error");
    }
  } catch (err) {
    showToast("Failed to validate scope: " + err.message, "error");
  }
}

function renderScopeInfo(summary) {
  if (!els.scopeInfo || !els.scopePill) return;
  els.scopePill.textContent = "Loaded";
  els.scopePill.className   = "pill pill-completed";
  els.scopeInfo.hidden      = false;
  els.scopeInfo.innerHTML   = `<pre class="scope-summary">${escapeHtml(summary || "")}</pre>`;
  if (els.scopeClearBtn) els.scopeClearBtn.hidden = false;
}

function clearScope() {
  state.scopeDoc   = null;
  state.scopeValid = false;
  clearScopeDisplay();
  if (els.scopeFileInput) els.scopeFileInput.value = "";
}

function clearScopeDisplay() {
  if (!els.scopePill) return;
  els.scopePill.textContent = "Not loaded";
  els.scopePill.className   = "pill pill-muted";
  if (els.scopeInfo)    { els.scopeInfo.hidden = true; els.scopeInfo.innerHTML = ""; }
  if (els.scopeClearBtn) els.scopeClearBtn.hidden = true;
}

function setScanButtonBusy(label) {
  els.scanButton.disabled = true;
  els.scanButton.classList.add("is-running");
  els.scanButton.innerHTML = `<span class="button-spinner" aria-hidden="true"></span><span>${escapeHtml(label)}</span>`;
}

function setScanButtonIdle() {
  els.scanButton.disabled = false;
  els.scanButton.classList.remove("is-running");
  els.scanButton.textContent = "Start Scan";
}

function refreshScanButton() {
  if (!els.scanButton.disabled) {
    return;
  }
  if (state.jobStatus !== "queued" && state.jobStatus !== "running") {
    return;
  }
  const label = state.jobStatus === "running" ? "Scanning..." : "Queued...";
  const elapsed = els.statusElapsed.textContent && els.statusElapsed.textContent !== "-" ? els.statusElapsed.textContent : "0s";
  setScanButtonBusy(`${label} ${elapsed}`);
}

function syncElapsedDisplay(job) {
  if (job && job.started_at) {
    const startedAt = new Date(job.started_at).getTime();
    if (!Number.isNaN(startedAt)) {
      state.scanStartedAt = startedAt;
    }
  }

  if (!state.scanStartedAt) {
    els.statusElapsed.textContent = "-";
    return;
  }

  let completedAt = null;
  if (job && job.completed_at) {
    completedAt = new Date(job.completed_at).getTime();
    if (Number.isNaN(completedAt)) {
      completedAt = null;
    }
  }

  const elapsedMs = Math.max(0, (completedAt || Date.now()) - state.scanStartedAt);
  els.statusElapsed.textContent = formatDuration(elapsedMs);
}

function formatDuration(milliseconds) {
  const totalSeconds = Math.max(0, Math.floor(milliseconds / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (!minutes) {
    return `${seconds}s`;
  }
  return `${minutes}m ${String(seconds).padStart(2, "0")}s`;
}

function renderSummary(summary) {
  const bySeverity = (summary && summary.by_severity) || {};
  els.metricTotal.textContent = String((summary && summary.total) || 0);
  els.metricCritical.textContent = String(bySeverity.CRITICAL || 0);
  els.metricHigh.textContent = String(bySeverity.HIGH || 0);
  els.metricMedium.textContent = String(bySeverity.MEDIUM || 0);
  els.metricLow.textContent = String(bySeverity.LOW || 0);

  els.categoryBreakdown.innerHTML = "";
  const byCategory = (summary && summary.by_category) || {};
  const entries = Object.entries(byCategory).sort((a, b) => b[1] - a[1]);

  if (!entries.length) {
    const empty = document.createElement("p");
    empty.className = "helper-copy";
    empty.textContent = "No category breakdown available yet.";
    els.categoryBreakdown.appendChild(empty);
    return;
  }

  const total = summary.total || 1;
  entries.slice(0, 8).forEach(([category, count]) => {
    const row = document.createElement("section");
    row.className = "stack-row";
    const pct = Math.max((count / total) * 100, 4);
    row.innerHTML = `
      <header>
        <strong>${escapeHtml(category)}</strong>
        <span>${count}</span>
      </header>
      <div class="stack-bar"><span style="width:${pct}%"></span></div>
    `;
    els.categoryBreakdown.appendChild(row);
  });
}

function renderFindings() {
  const query = els.searchInput.value.trim().toLowerCase();
  const findings = state.findings.filter((finding) => passesSeverityFilter(finding) && passesSearchFilter(finding, query));

  els.findingsList.innerHTML = "";
  els.emptyState.hidden = findings.length > 0;
  if (!findings.length) {
    return;
  }

  findings.forEach((finding) => {
    const fragment = els.findingTemplate.content.cloneNode(true);
    const card = fragment.querySelector(".finding-card");
    const severity = String(finding.severity || "INFO").toUpperCase();
    const location = formatLocation(finding);
    const refs = Array.isArray(finding.references) ? finding.references : [];

    fragment.querySelector(".severity-badge").textContent = severity;
    fragment.querySelector(".severity-badge").classList.add(`severity-${severity.toLowerCase()}`);
    fragment.querySelector(".source-badge").textContent = String(finding.source || "unknown");
    fragment.querySelector(".finding-id").textContent = String(finding.id || "UNKNOWN");
    fragment.querySelector(".finding-location").textContent = location;
    fragment.querySelector(".finding-name").textContent = String(finding.name || "Unnamed finding");
    fragment.querySelector(".finding-description").textContent = String(finding.description || "");
    fragment.querySelector(".finding-category").textContent = String(finding.category || "UNKNOWN");
    fragment.querySelector(".finding-confidence").textContent = String(finding.confidence || "UNKNOWN");
    fragment.querySelector(".finding-snippet").textContent = String(finding.code_snippet || "No code snippet available.");
    fragment.querySelector(".finding-fix").textContent = String(finding.fix || "No fix guidance available.");

    const refsWrap = fragment.querySelector(".finding-refs");
    if (refs.length) {
      refs.slice(0, 4).forEach((ref) => {
        const link = document.createElement("a");
        link.href = ref;
        link.target = "_blank";
        link.rel = "noreferrer";
        link.textContent = ref.replace(/^https?:\/\//, "");
        refsWrap.appendChild(link);
      });
    } else {
      const empty = document.createElement("span");
      empty.className = "helper-copy";
      empty.textContent = "No references";
      refsWrap.appendChild(empty);
    }

    if (severity === "CRITICAL") {
      card.style.borderColor = "rgba(134, 27, 27, 0.24)";
    }
    els.findingsList.appendChild(fragment);
  });
}

function passesSeverityFilter(finding) {
  if (state.activeSeverity === "ALL") {
    return true;
  }
  return String(finding.severity || "").toUpperCase() === state.activeSeverity;
}

function passesSearchFilter(finding, query) {
  if (!query) {
    return true;
  }
  const haystack = [
    finding.id,
    finding.name,
    finding.category,
    finding.file,
    finding.description,
    finding.fix,
    finding.source,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return haystack.includes(query);
}

function handleSeverityFilter(event) {
  const button = event.target.closest(".filter-chip");
  if (!button) {
    return;
  }
  state.activeSeverity = button.dataset.severity || "ALL";
  [...els.severityFilters.querySelectorAll(".filter-chip")].forEach((chip) => {
    chip.classList.toggle("active", chip === button);
  });
  renderFindings();
}

function setExportLinks(jobId) {
  const configs = [
    [els.exportHtml, "html"],
    [els.exportJson, "json"],
    [els.exportSarif, "sarif"],
    [els.exportText, "text"],
  ];

  configs.forEach(([anchor, format]) => {
    if (!jobId) {
      anchor.href = "#";
      anchor.classList.add("disabled-link");
      return;
    }
    anchor.href = `/api/jobs/${jobId}/report?format=${format}`;
    anchor.classList.remove("disabled-link");
  });
}

function parseExcludes(raw) {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function parseCommaList(raw) {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function normalizeScanInputs(isUrlTarget) {
  const warnings = [];
  const depth = normalizeNumberField(els.depthInput, WEB_LIMITS.depth, warnings, isUrlTarget);
  const timeout = normalizeNumberField(els.timeoutInput, WEB_LIMITS.timeout, warnings, isUrlTarget);
  const requestDelay = normalizeNumberField(els.requestDelayInput, WEB_LIMITS.requestDelay, warnings, isUrlTarget);
  const maxPages = normalizeNumberField(els.maxPagesInput, WEB_LIMITS.maxPages, warnings, isUrlTarget);
  return { depth, timeout, requestDelay, maxPages, warnings };
}

function normalizeNumberField(input, config, warnings, applyClamp) {
  const rawValue = Number(input.value);
  let value = Number.isFinite(rawValue) ? rawValue : config.defaultValue;
  if (config.allowInfinite && value === 0) {
    input.value = "0";
    return 0;
  }
  if (applyClamp) {
    if (config.allowInfinite && value > config.max) {
      warnings.push(`${config.label} set to infinite`);
      input.value = "0";
      return 0;
    }
    const clamped = Math.min(config.max, Math.max(config.min, value));
    if (clamped !== value) {
      warnings.push(`${config.label} capped at ${clamped}`);
    }
    value = clamped;
  } else {
    value = Math.max(config.min, value);
  }
  input.value = String(value);
  return value;
}

function parseKeyValueLines(raw, separator) {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .reduce((acc, line) => {
      const index = line.indexOf(separator);
      if (index <= 0) {
        return acc;
      }
      const key = line.slice(0, index).trim();
      const value = line.slice(index + separator.length).trim();
      if (key) {
        acc[key] = value;
      }
      return acc;
    }, {});
}

function nullableString(value) {
  const text = String(value || "").trim();
  return text || null;
}

function formatDate(value) {
  if (!value) {
    return "-";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString();
}

function formatLocation(finding) {
  const file = String(finding.file || "unknown");
  const line = finding.line;
  const column = finding.column;
  if (line && column) {
    return `${file}:${line}:${column}`;
  }
  if (line) {
    return `${file}:${line}`;
  }
  return file;
}

function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}
