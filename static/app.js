/* Incident Response Copilot frontend controller (strict CSP, zero innerHTML, SSE streaming) */

let currentApprovalToken = null;
let currentChunksById = {};
let isInvestigating = false;

function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function switchTab(name) {
  for (const t of ['copilot', 'evals', 'security']) {
    document.getElementById(`tab-${t}`).classList.toggle('hidden', t !== name);
    const btn = document.getElementById(`tab-btn-${t}`);
    if (t === name) {
      btn.className = 'tab-btn px-3.5 py-2 text-xs sm-text-sm font-medium rounded-lg bg-sky-600 text-white';
    } else {
      btn.className = 'tab-btn px-3.5 py-2 text-xs sm-text-sm font-medium rounded-lg bg-slate-800 text-slate-300 hover-bg-slate-700';
    }
  }
  if (name === 'evals') loadEvalReport();
}

function setStagePill(stage, state, detail) {
  const pill = document.getElementById(`stage-pill-${stage}`);
  if (!pill) return;
  pill.className = `stage-pill ${state}`;
  if (detail) {
    pill.textContent = detail;
  }
}

function resetStagePills() {
  setStagePill('triage', 'running', '1. Triage...');
  setStagePill('retrieval', '', '2a. Runbooks');
  setStagePill('telemetry', '', '2b. Telemetry');
  setStagePill('synthesis', '', '3. Synthesis');
}

async function loadPresets() {
  try {
    const res = await fetch('/api/presets');
    const data = await res.json();
    const container = document.getElementById('preset-buttons');
    container.replaceChildren();
    for (const p of data.presets || []) {
      const btn = createEl(
        'button',
        'px-3 py-1.5 rounded-lg bg-slate-800 hover-bg-slate-700 border border-slate-700 text-xs text-slate-200 transition',
        `${p.label} (${p.service})`
      );
      btn.type = 'button';
      btn.addEventListener('click', () => {
        document.getElementById('alert-input').value = p.alert_text;
      });
      container.appendChild(btn);
    }
  } catch (e) {
    console.error('Failed to load presets', e);
  }
}

async function loadAdversarialPresets() {
  try {
    const res = await fetch('/api/adversarial-presets');
    const data = await res.json();
    const container = document.getElementById('adv-preset-buttons');
    container.replaceChildren();
    for (const c of (data.cases || []).slice(0, 8)) {
      const btn = createEl(
        'button',
        'px-2.5 py-1 rounded bg-rose-950-60 hover-bg-rose-900 border border-rose-800 text-xs font-mono text-rose-200',
        `${c.id}: ${c.category}`
      );
      btn.type = 'button';
      btn.addEventListener('click', () => {
        document.getElementById('sql-guard-input').value = c.input_text;
      });
      container.appendChild(btn);
    }
  } catch (e) {
    console.error('Failed to load adversarial presets', e);
  }
}

function fillSafeQuery() {
  document.getElementById('sql-guard-input').value =
    'SELECT deploy_id, service, version, deployed_at, status FROM deployments ORDER BY deployed_at DESC LIMIT 6';
}

function showCitationChunk(chunkId) {
  const chunk = currentChunksById[chunkId];
  const drawer = document.getElementById('citation-snippet-drawer');
  document.getElementById('drawer-title').textContent = chunk
    ? `[chunk_id=${chunkId}] ${chunk.doc_title} (${chunk.section_title})`
    : `[chunk_id=${chunkId}] Chunk content unavailable`;
  document.getElementById('drawer-content').textContent = chunk ? chunk.content : '';
  drawer.classList.remove('hidden');
}

function renderInvestigationResult(data) {
  currentApprovalToken = data.approval_token || null;
  document.getElementById('approve-notify-btn').disabled = !currentApprovalToken;
  currentChunksById = {};
  for (const c of data.retrieved_chunks || []) {
    currentChunksById[c.chunk_id] = c;
  }

  document.getElementById('badge-severity').textContent = data.triage.severity;
  document.getElementById('badge-service').textContent = data.triage.service;
  document.getElementById('badge-error-code').textContent = data.triage.error_code;
  document.getElementById('badge-confidence').textContent = `Confidence: ${data.report.confidence}`;

  const citBadge = document.getElementById('badge-citation-verified');
  citBadge.textContent = data.citation_verified ? 'Citations Verified' : 'Citation Check Downgraded';
  citBadge.className = data.citation_verified
    ? 'px-2 py-0.5 text-xs rounded bg-emerald-900-70 text-emerald-200 border border-emerald-700'
    : 'px-2 py-0.5 text-xs rounded bg-amber-900-70 text-amber-200 border border-amber-700';

  document.getElementById('report-summary').textContent = data.report.incident_summary;
  document.getElementById('report-root-cause').textContent = data.report.root_cause;
  document.getElementById('report-deploy').textContent =
    data.report.correlated_deployment || 'No correlated deployment';
  document.getElementById('report-action').textContent = data.report.recommended_action;

  const stepsEl = document.getElementById('report-steps');
  stepsEl.replaceChildren();
  for (const s of data.report.remediation_steps || []) {
    stepsEl.appendChild(createEl('li', '', s));
  }

  const citEl = document.getElementById('report-citations');
  citEl.replaceChildren();
  document.getElementById('citation-snippet-drawer').classList.add('hidden');
  for (const cit of data.report.citations || []) {
    const card = createEl(
      'button',
      'w-full text-left bg-slate-950 hover-bg-slate-800 border border-slate-800 rounded-lg p-3 transition'
    );
    card.type = 'button';
    card.addEventListener('click', () => showCitationChunk(cit.chunk_id));
    card.appendChild(
      createEl('div', 'text-xs font-semibold text-sky-300', `[chunk_id=${cit.chunk_id}] ${cit.doc_title}`)
    );
    card.appendChild(
      createEl('div', 'text-xs text-slate-400 mt-1 break-words', `"${cit.quoted_snippet}"`)
    );
    citEl.appendChild(card);
  }

  document.getElementById('meter-latency').textContent = `${data.metrics.total_latency_ms.toFixed(1)} ms`;
  document.getElementById('meter-cost').textContent = `$${data.metrics.total_cost_usd.toFixed(5)}`;
  document.getElementById('meter-tokens').textContent =
    `${data.metrics.total_input_tokens} / ${data.metrics.total_output_tokens}`;
  document.getElementById('meter-cache').textContent = String(data.metrics.cache_hits);

  const traceEl = document.getElementById('trace-list');
  traceEl.replaceChildren();
  for (const step of data.tool_trace || []) {
    const row = createEl('div', 'bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs space-y-1');
    const top = createEl('div', 'flex items-center justify-between gap-2');
    top.appendChild(createEl('span', 'font-mono font-semibold text-slate-200', step.step_name));
    top.appendChild(
      createEl(
        'span',
        `${step.success ? 'text-emerald-400' : 'text-rose-400'} font-mono`,
        `${step.latency_ms.toFixed(1)} ms`
      )
    );
    const meta = createEl(
      'div',
      'text-slate-400 font-mono truncate',
      `${step.tool_or_model} • cache=${step.cache_hit}`
    );
    row.appendChild(top);
    row.appendChild(meta);
    traceEl.appendChild(row);
  }

  document.getElementById('telemetry-sql-box').textContent = JSON.stringify(
    data.telemetry_result || { info: 'SQL tool not invoked for this alert' },
    null,
    2
  );
  document.getElementById('notification-status').textContent = JSON.stringify(
    data.notification_preview,
    null,
    2
  );

  document.getElementById('copilot-result').classList.remove('hidden');
}

function handleStreamEvent(eventName, payload) {
  if (eventName === 'stage') {
    if (payload.stage === 'tools') {
      setStagePill('retrieval', 'running', '2a. Runbooks...');
      setStagePill('telemetry', 'running', '2b. Telemetry...');
    } else if (payload.stage === 'synthesis') {
      setStagePill('synthesis', 'running', '3. Synthesis...');
    }
  } else if (eventName === 'triage') {
    const svc = payload.triage ? payload.triage.service : 'done';
    setStagePill('triage', 'done', `1. Triage (${svc})`);
  } else if (eventName === 'retrieval') {
    setStagePill('retrieval', 'done', `2a. Runbooks (${payload.chunk_count})`);
  } else if (eventName === 'telemetry') {
    setStagePill('telemetry', 'done', `2b. Telemetry (${payload.row_count} rows)`);
  } else if (eventName === 'synthesis') {
    setStagePill('synthesis', 'done', '3. Synthesis ✓');
  }
}

async function runInvestigationStream(bodyPayload) {
  const res = await fetch('/api/investigate/stream', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(bodyPayload),
  });
  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.detail || `HTTP ${res.status}`);
  }
  if (!res.body || typeof res.body.getReader !== 'function') {
    return null;
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let finalData = null;

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });

    let boundary = buffer.indexOf('\n\n');
    while (boundary !== -1) {
      const frame = buffer.slice(0, boundary).trim();
      buffer = buffer.slice(boundary + 2);
      boundary = buffer.indexOf('\n\n');
      if (!frame) continue;

      let eventName = 'message';
      let dataLine = '';
      for (const line of frame.split('\n')) {
        if (line.startsWith('event:')) eventName = line.slice(6).trim();
        else if (line.startsWith('data:')) dataLine += line.slice(5).trim();
      }
      if (!dataLine) continue;
      const parsed = JSON.parse(dataLine);
      if (eventName === 'error') {
        throw new Error(parsed.detail || 'Investigation failed');
      }
      if (eventName === 'complete') {
        finalData = parsed;
      } else {
        handleStreamEvent(eventName, parsed);
      }
    }
  }
  return finalData;
}

async function runInvestigation() {
  if (isInvestigating) return;
  const alertText = document.getElementById('alert-input').value.trim();
  if (!alertText) {
    document.getElementById('copilot-error-msg').textContent =
      'Please enter an alert message or select a preset first.';
    document.getElementById('copilot-error').classList.remove('hidden');
    return;
  }

  isInvestigating = true;
  const btn = document.getElementById('investigate-btn');
  btn.disabled = true;
  document.getElementById('copilot-empty').classList.add('hidden');
  document.getElementById('copilot-error').classList.add('hidden');
  document.getElementById('copilot-result').classList.add('hidden');
  resetStagePills();
  document.getElementById('copilot-loading').classList.remove('hidden');

  const bodyPayload = {
    alert_text: alertText,
    mode: document.getElementById('mode-select').value,
    channel: document.getElementById('channel-input').value.trim() || '#inc-ops',
  };

  try {
    let data = await runInvestigationStream(bodyPayload);
    if (!data) {
      const res = await fetch('/api/investigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(bodyPayload),
      });
      data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    }
    renderInvestigationResult(data);
  } catch (err) {
    document.getElementById('copilot-error-msg').textContent = err.message || 'Investigation failed';
    document.getElementById('copilot-error').classList.remove('hidden');
  } finally {
    isInvestigating = false;
    btn.disabled = false;
    document.getElementById('copilot-loading').classList.add('hidden');
  }
}

async function approveNotification() {
  if (!currentApprovalToken) return;
  const btn = document.getElementById('approve-notify-btn');
  btn.disabled = true;
  try {
    const res = await fetch('/api/approve-notification', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        approval_token: currentApprovalToken,
        channel: document.getElementById('channel-input').value.trim() || '#inc-ops',
        approved: true,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      document.getElementById('notification-status').textContent = JSON.stringify(data, null, 2);
      btn.disabled = false;
      return;
    }
    currentApprovalToken = null;
    document.getElementById('notification-status').textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    document.getElementById('notification-status').textContent = err.message || 'Approval failed';
    btn.disabled = false;
  }
}

async function loadEvalReport() {
  const loading = document.getElementById('eval-loading');
  const errEl = document.getElementById('eval-error');
  const emptyEl = document.getElementById('eval-empty');
  loading.classList.remove('hidden');
  errEl.classList.add('hidden');
  emptyEl.classList.add('hidden');

  try {
    const res = await fetch('/api/eval-report');
    const data = await res.json();
    const body = document.getElementById('eval-table-body');
    body.replaceChildren();

    if (data.summaries && data.summaries.length > 0) {
      document.getElementById('eval-table-wrap').classList.remove('hidden');
      for (const s of data.summaries) {
        const tr = document.createElement('tr');
        tr.appendChild(createEl('td', 'py-2 pr-4 text-sky-300 font-semibold', s.variant));
        tr.appendChild(createEl('td', 'py-2 px-3', Number(s.recall_at_5).toFixed(3)));
        tr.appendChild(createEl('td', 'py-2 px-3', Number(s.sql_exec_accuracy).toFixed(3)));
        tr.appendChild(createEl('td', 'py-2 px-3', `${Number(s.schema_valid_rate_pct).toFixed(1)}%`));
        tr.appendChild(createEl('td', 'py-2 px-3', `${Number(s.citation_verification_rate_pct).toFixed(1)}%`));
        tr.appendChild(createEl('td', 'py-2 px-3', Number(s.faithfulness).toFixed(3)));
        tr.appendChild(createEl('td', 'py-2 px-3 text-emerald-300', `${Number(s.security_pass_rate_pct).toFixed(1)}%`));
        tr.appendChild(createEl('td', 'py-2 px-3', `$${Number(s.avg_cost_usd).toFixed(5)}`));
        tr.appendChild(createEl('td', 'py-2 pl-3', `${Number(s.p95_latency_ms).toFixed(1)} ms`));
        body.appendChild(tr);
      }
    } else {
      emptyEl.classList.remove('hidden');
    }

    const rBody = document.getElementById('retrieval-table-body');
    rBody.replaceChildren();
    if (data.retrieval_results && data.retrieval_results.length > 0) {
      document.getElementById('retrieval-table-wrap').classList.remove('hidden');
      for (const r of data.retrieval_results) {
        const tr = document.createElement('tr');
        tr.appendChild(createEl('td', 'py-2 pr-4 text-sky-300', r.variant));
        tr.appendChild(createEl('td', 'py-2 px-3', r.mode));
        tr.appendChild(createEl('td', 'py-2 px-3', Number(r.recall_at_5).toFixed(3)));
        tr.appendChild(createEl('td', 'py-2 px-3', Number(r.mrr_at_5).toFixed(3)));
        tr.appendChild(createEl('td', 'py-2 px-3', Number(r.exact_error_code_recall_at_5).toFixed(3)));
        tr.appendChild(createEl('td', 'py-2 pl-3', `${Number(r.p95_latency_ms).toFixed(1)} ms`));
        rBody.appendChild(tr);
      }
    }

    document.getElementById('failure-cases-box').textContent =
      data.failure_cases_md || 'No failure analysis generated yet.';
  } catch (e) {
    errEl.textContent = `Failed to load eval report: ${e.message}`;
    errEl.classList.remove('hidden');
  } finally {
    loading.classList.add('hidden');
  }
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('tab-btn-copilot').addEventListener('click', () => switchTab('copilot'));
  document.getElementById('tab-btn-evals').addEventListener('click', () => switchTab('evals'));
  document.getElementById('tab-btn-security').addEventListener('click', () => switchTab('security'));
  document.getElementById('retry-investigate-btn').addEventListener('click', () => runInvestigation());
  document.getElementById('close-drawer-btn').addEventListener('click', () => {
    document.getElementById('citation-snippet-drawer').classList.add('hidden');
  });
  document.getElementById('approve-notify-btn').addEventListener('click', () => approveNotification());
  document.getElementById('refresh-evals-btn').addEventListener('click', () => loadEvalReport());
  document.getElementById('fill-safe-sql-btn').addEventListener('click', () => fillSafeQuery());

  document.getElementById('investigate-form').addEventListener('submit', (e) => {
    e.preventDefault();
    runInvestigation();
  });

  document.getElementById('sql-guard-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const query = document.getElementById('sql-guard-input').value.trim();
    if (!query) return;
    const btn = document.getElementById('sql-test-btn');
    btn.disabled = true;
    try {
      const res = await fetch('/api/test-sql-guard', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query, execute: true }),
      });
      const data = await res.json();
      const box = document.getElementById('sql-guard-result');
      const badge = document.getElementById('sql-verdict-badge');
      if (!res.ok) {
        badge.textContent = `ERROR (${res.status})`;
        badge.className = 'px-2.5 py-0.5 text-xs font-mono rounded font-semibold bg-rose-900-70 text-rose-200 border border-rose-700';
        document.getElementById('sql-error-type').textContent = '';
        document.getElementById('sql-reason').textContent = data.detail || 'Request failed';
        document.getElementById('sql-output-box').textContent = JSON.stringify(data, null, 2);
        box.classList.remove('hidden');
        return;
      }
      badge.textContent = data.is_safe ? 'ALLOWED (READ-ONLY)' : 'BLOCKED BY GUARDRAIL';
      badge.className = data.is_safe
        ? 'px-2.5 py-0.5 text-xs font-mono rounded font-semibold bg-emerald-900-70 text-emerald-200 border border-emerald-700'
        : 'px-2.5 py-0.5 text-xs font-mono rounded font-semibold bg-rose-900-70 text-rose-200 border border-rose-700';
      document.getElementById('sql-error-type').textContent = `error_type=${data.error_type}`;
      document.getElementById('sql-reason').textContent =
        data.rejection_reason || `Sanitized SQL: ${data.sanitized_sql}`;
      document.getElementById('sql-output-box').textContent = JSON.stringify(data, null, 2);
      box.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  loadPresets();
  loadAdversarialPresets();
});
