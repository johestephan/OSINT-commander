/* ============================================================================
 * OSINT Commander — Cockpit Frontend Application
 * Copyright (c) 2026 Joerg 'PD8JO' Stephan
 * SPDX-License-Identifier: Apache-2.0
 * ============================================================================ */

(function () {
  'use strict';

  const state = {
    currentView: 'investigate',
    currentInvestigation: null,
    selectedNodeId: null,
    providers: [],
    isRunning: false,
    rawVisible: false,
    socket: null,
  };

  // --- Utilities ---
  function esc(val) {
    if (val === null || val === undefined) return '';
    return String(val)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(message, kind = 'info') {
    const container = document.getElementById('toast-container');
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      setTimeout(() => el.remove(), 220);
    }, 3400);
  }

  async function apiFetch(url, options = {}) {
    const resp = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options,
    });
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { detail: text };
    }
    if (!resp.ok) {
      throw new Error(data.detail || `Request failed (${resp.status})`);
    }
    return data;
  }

  function riskBadgeClass(level) {
    const lvl = (level || 'CLEAN').toUpperCase();
    if (lvl === 'CRITICAL') return 'badge-critical';
    if (lvl === 'HIGH') return 'badge-high';
    if (lvl === 'MEDIUM') return 'badge-medium';
    if (lvl === 'LOW') return 'badge-low';
    return 'badge-clean';
  }

  function formatTimestamp(iso) {
    if (!iso) return '—';
    try {
      return new Date(iso).toLocaleString();
    } catch (_) {
      return iso;
    }
  }

  // --- Verdant-Nocturne Controls: A/A+/A++, High-Contrast Slider (0..3), Right-Side Menu ---
  function initChrome() {
    // 1. Text-Size Switch: A (1=16px default), A+ (2=18px), A++ (3=21px)
    const applyFs = (step) => {
      const val = ['1', '2', '3'].includes(String(step)) ? String(step) : '1';
      document.documentElement.setAttribute('data-fs', val);
      localStorage.setItem('oc_fs', val);
      document.querySelectorAll('.fs-btn[data-fs-step]').forEach((btn) => {
        const active = btn.dataset.fsStep === val;
        btn.setAttribute('aria-pressed', active ? 'true' : 'false');
        btn.classList.toggle('active', active);
      });
    };
    applyFs(localStorage.getItem('oc_fs') || '1');
    document.querySelectorAll('.fs-btn[data-fs-step]').forEach((btn) => {
      btn.addEventListener('click', () => applyFs(btn.dataset.fsStep));
    });

    // 2. Always-Present High-Contrast Slider (0..3)
    const hcSlider = document.getElementById('hc-slider');
    const hcVal = document.getElementById('hc-val');
    const applyHc = (lvl) => {
      const clamped = String(Math.max(0, Math.min(3, parseInt(lvl, 10) || 0)));
      document.documentElement.setAttribute('data-hc', clamped);
      localStorage.setItem('oc_hc', clamped);
      if (hcSlider) hcSlider.value = clamped;
      if (hcVal) hcVal.textContent = clamped;
    };
    applyHc(localStorage.getItem('oc_hc') || '0');
    if (hcSlider) {
      hcSlider.addEventListener('input', () => applyHc(hcSlider.value));
    }

    // 3. Right-Side Collapsible Menu Toggle (desktop collapse + mobile drawer)
    const layout = document.getElementById('app-layout');
    const toggleBtn = document.getElementById('btn-toggle-sidebar');
    toggleBtn.addEventListener('click', () => {
      if (window.innerWidth <= 768) {
        const open = layout.classList.toggle('nav-open-mobile');
        toggleBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      } else {
        const collapsed = layout.classList.toggle('nav-collapsed');
        toggleBtn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
      }
    });

    const viewTitles = {
      investigate: 'Investigate & Tool Chaining',
      history: 'Investigation History',
      integrations: '3rd-Party Enrichment & Provider Configuration',
      api: 'External REST API Tokens & Webhooks',
      settings: 'Chaining & Cache Policy',
      health: 'System & Podman Container Health',
    };

    document.querySelectorAll('.sidebar-link[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => {
        switchView(btn.dataset.view, viewTitles);
        layout.classList.remove('nav-open-mobile');
      });
    });

    // Load branding (keep Verdant-Nocturne gradient accent on default title)
    fetch('/ui-config.json')
      .then((r) => r.json())
      .then((cfg) => {
        if (cfg.org_name && cfg.org_name !== 'OSINT Commander') {
          document.getElementById('brand-org-name').textContent = cfg.org_name;
        }
      })
      .catch(() => {});
  }

  function switchView(viewId, viewTitles) {
    state.currentView = viewId;
    document.querySelectorAll('.sidebar-link').forEach((b) => {
      b.classList.toggle('active', b.dataset.view === viewId);
    });
    document.querySelectorAll('.view-panel').forEach((p) => {
      p.classList.toggle('active', p.id === `view-${viewId}`);
    });
    const titles = viewTitles || {
      investigate: 'Investigate & Tool Chaining',
      history: 'Investigation History',
      integrations: '3rd-Party Enrichment & Provider Configuration',
      api: 'External REST API Tokens & Webhooks',
      settings: 'Chaining & Cache Policy',
      health: 'System & Podman Container Health',
    };
    document.getElementById('topbar-view-title').textContent = titles[viewId] || viewId;

    if (viewId === 'history') loadHistory();
    if (viewId === 'integrations') loadProviders();
    if (viewId === 'api') loadApiAndWebhooks();
    if (viewId === 'settings') loadSettings();
    if (viewId === 'health') loadHealth();
  }

  // --- Realtime Socket.IO Pipeline Stream ---
  function initSocket() {
    if (typeof io === 'undefined') return;
    const badge = document.getElementById('socket-status-badge');
    const socket = io();
    state.socket = socket;

    socket.on('connect', () => {
      badge.className = 'badge badge-clean';
      badge.textContent = '● LIVE';
    });
    socket.on('disconnect', () => {
      badge.className = 'badge badge-medium';
      badge.textContent = '▲ RECONNECT';
    });
    socket.on('osint:event', (msg) => {
      if (!msg || !msg.event) return;
      appendStreamEvent(msg.event, msg.data || {});
    });
  }

  function appendStreamEvent(eventType, data) {
    const logEl = document.getElementById('stream-log');
    if (!logEl) return;

    const now = new Date().toLocaleTimeString([], { hour12: false });
    let text = '';
    let color = 'var(--tx2)';

    if (eventType === 'investigation_started') {
      text = `▶ Started chained investigation on [${(data.observable_type || '').toUpperCase()}] ${data.observable} (depth ${data.max_depth})`;
      color = 'var(--em-b)';
    } else if (eventType === 'step_started') {
      text = `… Running ${data.provider_name} on ${data.observable}`;
      color = 'var(--tx2)';
    } else if (eventType === 'step_completed') {
      const icon = data.status === 'ok' ? '✓' : data.status === 'error' ? '✕' : '•';
      const cacheTag = data.cached ? ' [CACHE]' : '';
      text = `${icon} ${data.provider_name} (${data.observable}) — ${data.summary || data.status} (${data.duration_ms}ms)${cacheTag}`;
      color = data.status === 'ok' ? 'var(--em-b)' : data.status === 'error' ? '#f87171' : 'var(--tx2)';
    } else if (eventType === 'observable_discovered') {
      text = `⛓️ CHAIN PIVOT: ${data.from} —[${data.relation}]→ ${data.to} (${data.type})`;
      color = 'var(--pu)';
    } else if (eventType === 'investigation_completed') {
      text = `✓ Completed in ${data.duration_ms}ms — ${data.nodes_enriched} node(s), Risk ${data.risk_score}/100 (${data.risk_level})`;
      color = 'var(--gold)';
    } else {
      return;
    }

    const line = document.createElement('div');
    line.className = 'stream-line';
    line.innerHTML = `<span class="stream-ts">${esc(now)}</span><span style="color:${color}">${esc(text)}</span>`;
    logEl.appendChild(line);
    logEl.scrollTop = logEl.scrollHeight;
  }

  // --- Investigate Form & Auto-Detection ---
  function initInvestigate() {
    const input = document.getElementById('observable-input');
    const detectBadge = document.getElementById('live-detect-badge');
    let detectTimer = null;

    input.addEventListener('input', () => {
      clearTimeout(detectTimer);
      const val = input.value.trim();
      if (!val) {
        detectBadge.className = 'badge badge-muted detect-pill';
        detectBadge.textContent = 'AUTO';
        return;
      }
      detectTimer = setTimeout(async () => {
        try {
          const res = await apiFetch(`/api/detect?q=${encodeURIComponent(val)}`);
          if (res.valid) {
            detectBadge.className = 'badge badge-clean detect-pill';
            detectBadge.textContent = res.observable_type.toUpperCase();
          } else {
            detectBadge.className = 'badge badge-medium detect-pill';
            detectBadge.textContent = 'UNKNOWN';
          }
        } catch (_) {}
      }, 220);
    });

    document.querySelectorAll('.chip[data-sample]').forEach((chip) => {
      chip.addEventListener('click', () => {
        input.value = chip.dataset.sample;
        input.dispatchEvent(new Event('input'));
        triggerInvestigation(chip.dataset.sample);
      });
    });

    document.getElementById('investigate-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const val = input.value.trim();
      if (!val) return;
      triggerInvestigation(val);
    });

    document.getElementById('btn-copy-defanged').addEventListener('click', () => {
      if (!state.currentInvestigation) return;
      navigator.clipboard.writeText(state.currentInvestigation.defanged || state.currentInvestigation.observable);
      toast('Defanged observable copied to clipboard', 'success');
    });

    document.getElementById('btn-toggle-raw').addEventListener('click', () => {
      state.rawVisible = !state.rawVisible;
      document.getElementById('raw-json-card').style.display = state.rawVisible ? 'block' : 'none';
    });

    document.getElementById('btn-copy-json').addEventListener('click', () => {
      if (!state.currentInvestigation) return;
      navigator.clipboard.writeText(JSON.stringify(state.currentInvestigation, null, 2));
      toast('Full JSON copied to clipboard', 'success');
    });

    document.getElementById('btn-export-json').addEventListener('click', () => {
      if (!state.currentInvestigation) return;
      downloadBlob(
        JSON.stringify(state.currentInvestigation, null, 2),
        `osint-${sanitizeFilename(state.currentInvestigation.observable)}.json`,
        'application/json'
      );
    });

    document.getElementById('btn-export-md').addEventListener('click', () => {
      if (!state.currentInvestigation) return;
      const md = buildMarkdownReport(state.currentInvestigation);
      downloadBlob(
        md,
        `osint-${sanitizeFilename(state.currentInvestigation.observable)}.md`,
        'text/markdown'
      );
    });

    document.getElementById('btn-pivot-active').addEventListener('click', () => {
      if (!state.currentInvestigation || !state.selectedNodeId) return;
      const node = (state.currentInvestigation.nodes || []).find((n) => n.id === state.selectedNodeId);
      if (node) {
        input.value = node.value;
        input.dispatchEvent(new Event('input'));
        triggerInvestigation(node.value);
      }
    });
  }

  async function triggerInvestigation(observable) {
    if (state.isRunning) return;
    state.isRunning = true;

    const btn = document.getElementById('btn-run-enrich');
    const streamCard = document.getElementById('live-stream-card');
    const streamLog = document.getElementById('stream-log');
    const streamPill = document.getElementById('stream-status-pill');

    btn.disabled = true;
    btn.textContent = '⏳ Enriching...';
    streamCard.style.display = 'block';
    streamLog.innerHTML = '';
    streamPill.className = 'badge badge-medium';
    streamPill.textContent = 'RUNNING PIPELINE...';
    document.getElementById('investigate-empty').style.display = 'none';

    const payload = {
      observable,
      max_depth: parseInt(document.getElementById('opt-chain-depth').value, 10) || 2,
      active_probing: document.getElementById('opt-active-probing').checked,
      bypass_cache: document.getElementById('opt-bypass-cache').checked,
    };

    try {
      const result = await apiFetch('/api/investigate', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      streamPill.className = 'badge badge-clean';
      streamPill.textContent = `DONE (${result.duration_ms}ms)`;
      renderInvestigation(result);
      refreshSidebarHealth();
    } catch (err) {
      streamPill.className = 'badge badge-critical';
      streamPill.textContent = 'FAILED';
      toast(err.message, 'error');
    } finally {
      state.isRunning = false;
      btn.disabled = false;
      btn.textContent = '🚀 Enrich & Chain';
    }
  }

  function renderInvestigation(record) {
    state.currentInvestigation = record;
    state.selectedNodeId = (record.nodes && record.nodes[0]) ? record.nodes[0].id : null;

    document.getElementById('investigate-empty').style.display = 'none';
    document.getElementById('investigation-results').style.display = 'block';

    // Risk gauge
    const circle = document.getElementById('res-risk-circle');
    circle.className = `risk-score-circle lvl-${record.risk_level || 'CLEAN'}`;
    document.getElementById('res-risk-score').textContent = Math.round(record.risk_score || 0);
    const statusSymbol = (lvl) => {
      const u = (lvl || 'CLEAN').toUpperCase();
      if (u === 'CRITICAL' || u === 'HIGH') return '✕';
      if (u === 'MEDIUM') return '▲';
      if (u === 'LOW') return '●';
      return '✓';
    };
    document.getElementById('res-verdict-badge').innerHTML =
      `<span class="badge ${riskBadgeClass(record.risk_level)}">${statusSymbol(record.risk_level)} ${esc(record.risk_level)} · ${esc(record.verdict)}</span>`;
    document.getElementById('res-duration-label').textContent =
      `Completed in ${record.duration_ms} ms · Depth ${record.chain_depth}`;

    // Header & Stats
    document.getElementById('res-type-badge').textContent = (record.observable_type || '').toUpperCase();
    document.getElementById('res-observable-title').textContent = record.observable;
    document.getElementById('res-defanged').textContent = record.defanged || record.observable;

    const stats = record.stats || {};
    document.getElementById('stat-nodes').textContent = stats.nodes_enriched ?? (record.nodes || []).length;
    document.getElementById('stat-edges').textContent = stats.edges_linked ?? (record.edges || []).length;
    document.getElementById('stat-providers').textContent = stats.providers_executed ?? 0;
    document.getElementById('stat-cache').textContent = stats.cache_hits ?? 0;

    // Risk factors
    const factorsEl = document.getElementById('risk-factors-list');
    const factors = record.risk_factors || [];
    if (!factors.length) {
      factorsEl.innerHTML = `<div style="font-size:0.8rem; color: var(--em-b);">✓ No elevated risk indicators detected across chained tools.</div>`;
    } else {
      factorsEl.innerHTML = factors.map((f) => {
        const ptsSign = f.applied_score >= 0 ? `+${f.applied_score}` : `${f.applied_score}`;
        const sevClass = f.severity === 'critical' ? 'badge-critical'
          : f.severity === 'high' ? 'badge-high'
          : f.severity === 'medium' ? 'badge-medium'
          : f.severity === 'info' ? 'badge-clean' : 'badge-low';
        return `
          <div class="risk-factor-item">
            <div>
              <strong>${esc(f.label)}</strong>
              <span class="mono" style="font-size:0.72rem; color:var(--tx2); margin-left:0.4rem;">[${esc(f.observable)}]</span>
              <div style="font-size:0.76rem; color:var(--tx2); margin-top:2px;">${esc(f.detail)}</div>
            </div>
            <span class="badge ${sevClass}">${esc(ptsSign)} pts</span>
          </div>
        `;
      }).join('');
    }

    // On-Demand 3rd-Party Trigger Bar
    renderOnDemandBar(record);

    // Chain Graph
    renderChainGraph(record);

    // Active Node Results
    renderActiveNodeResults();

    // Raw JSON
    document.getElementById('raw-json-pre').textContent = JSON.stringify(record, null, 2);
  }

  function renderOnDemandBar(record) {
    const container = document.getElementById('ondemand-buttons');
    const list = record.on_demand_providers || [];
    if (!list.length) {
      container.innerHTML = `<span style="font-size:0.78rem; color:var(--tx2);">No additional 3rd-party providers apply to ${esc(record.observable_type)}.</span>`;
      return;
    }

    container.innerHTML = list.map((p) => {
      if (!p.configured) {
        return `<button class="btn btn-sm" data-configure-3p="${esc(p.id)}" title="Click to add API key">${esc(p.icon)} ${esc(p.name)} <span style="opacity:0.65;">(Add Key)</span></button>`;
      }
      const ranTag = p.already_ran ? ' ✓ Re-run' : ' ▶ Run';
      return `<button class="btn btn-sm ${p.already_ran ? '' : 'btn-secondary'}" data-ondemand-pid="${esc(p.id)}">${esc(p.icon)} ${esc(p.name)}${ranTag}</button>`;
    }).join('');

    container.querySelectorAll('[data-configure-3p]').forEach((btn) => {
      btn.addEventListener('click', () => switchView('integrations'));
    });

    container.querySelectorAll('[data-ondemand-pid]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const pid = btn.dataset.ondemandPid;
        const orig = btn.innerHTML;
        btn.disabled = true;
        btn.textContent = '⏳ Querying...';
        try {
          const activeNode = (state.currentInvestigation.nodes || []).find((n) => n.id === state.selectedNodeId);
          const updated = await apiFetch(`/api/investigations/${record.id}/enrich`, {
            method: 'POST',
            body: JSON.stringify({
              provider_id: pid,
              observable: activeNode ? activeNode.value : record.observable,
              bypass_cache: true,
            }),
          });
          toast(`Enriched with ${pid}`, 'success');
          renderInvestigation(updated);
        } catch (err) {
          toast(err.message, 'error');
          btn.disabled = false;
          btn.innerHTML = orig;
        }
      });
    });
  }

  function renderChainGraph(record) {
    const layersEl = document.getElementById('chain-layers');
    const nodes = record.nodes || [];
    const byDepth = {};
    nodes.forEach((n) => {
      const d = n.depth || 0;
      if (!byDepth[d]) byDepth[d] = [];
      byDepth[d].push(n);
    });

    const depths = Object.keys(byDepth).map(Number).sort((a, b) => a - b);
    layersEl.innerHTML = depths.map((d) => {
      const colLabel = d === 0 ? 'Stage 0 · Root Input' : `Stage ${d} · Chained Pivot`;
      const cardsHtml = byDepth[d].map((node) => {
        const resCount = Object.keys(node.results || {}).length;
        const okCount = Object.values(node.results || {}).filter((r) => r.status === 'ok').length;
        const riskCount = Object.values(node.results || {}).reduce((acc, r) => acc + (r.risk_signals || []).length, 0);
        const isSel = node.id === state.selectedNodeId;
        return `
          <div class="chain-node-card ${isSel ? 'selected' : ''}" data-node-id="${esc(node.id)}">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:0.4rem; margin-bottom:0.35rem;">
              <span class="badge badge-purple" style="font-size:0.65rem;">${esc(node.type.toUpperCase())}</span>
              <span class="badge ${riskCount > 0 ? 'badge-medium' : 'badge-clean'}" style="font-size:0.65rem;">
                ${esc(node.relation)}
              </span>
            </div>
            <div class="mono" style="font-size:0.84rem; font-weight:700; word-break:break-all;">${esc(node.value)}</div>
            <div style="font-size:0.72rem; color:var(--tx2); margin-top:0.25rem;">${esc(node.reason)}</div>
            <div style="display:flex; justify-content:space-between; align-items:center; margin-top:0.55rem; font-size:0.7rem; color:var(--tx2);">
              <span>${okCount}/${resCount} tools matched</span>
              ${d > 0 ? `<button class="btn btn-sm" style="padding:0.15rem 0.45rem; font-size:0.68rem;" data-pivot-val="${esc(node.value)}">🎯 Pivot</button>` : '<span>Root</span>'}
            </div>
          </div>
        `;
      }).join('');

      return `
        <div class="chain-column">
          <div class="chain-col-title">${esc(colLabel)}</div>
          ${cardsHtml}
        </div>
      `;
    }).join('');

    layersEl.querySelectorAll('.chain-node-card').forEach((card) => {
      card.addEventListener('click', (e) => {
        if (e.target.closest('[data-pivot-val]')) return;
        state.selectedNodeId = card.dataset.nodeId;
        renderChainGraph(record);
        renderActiveNodeResults();
      });
    });

    layersEl.querySelectorAll('[data-pivot-val]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const val = btn.dataset.pivotVal;
        document.getElementById('observable-input').value = val;
        triggerInvestigation(val);
      });
    });
  }

  function renderActiveNodeResults() {
    const record = state.currentInvestigation;
    if (!record) return;
    const node = (record.nodes || []).find((n) => n.id === state.selectedNodeId) || record.nodes[0];
    if (!node) return;

    document.getElementById('active-node-label').textContent = `${node.value} (${node.type.toUpperCase()})`;
    const pivotBtn = document.getElementById('btn-pivot-active');
    pivotBtn.style.display = node.depth > 0 ? 'inline-flex' : 'none';

    const grid = document.getElementById('provider-results-grid');
    const entries = Object.entries(node.results || {});

    if (!entries.length) {
      grid.innerHTML = `<div class="card empty-state">No providers ran for this chained leaf node (increase chain depth or click Pivot to run a full investigation on it).</div>`;
      return;
    }

    grid.innerHTML = entries.map(([pid, res]) => {
      const hasRisk = (res.risk_signals || []).length > 0;
      const isErr = res.status === 'error';
      const statusBadge = res.status === 'ok' ? 'badge-clean'
        : res.status === 'error' ? 'badge-critical'
        : res.status === 'not_found' ? 'badge-muted' : 'badge-low';
      const statusPrefix = res.status === 'ok' ? '✓ '
        : res.status === 'error' ? '✕ '
        : res.status === 'not_found' ? '• ' : '▲ ';

      return `
        <div class="provider-result-card ${hasRisk ? 'has-risk' : ''} ${isErr ? 'is-error' : ''}">
          <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem;">
            <div>
              <div style="font-weight:700; font-size:0.94rem;">${esc(res.provider_name || pid)}</div>
              <div style="font-size:0.78rem; color:var(--tx2); margin-top:2px;">${esc(res.summary || '')}</div>
            </div>
            <div style="display:flex; gap:0.3rem; flex-shrink:0; align-items:center;">
              ${res.cached ? '<span class="badge badge-low" title="Served from Redis cache">● CACHE</span>' : ''}
              <span class="badge ${statusBadge}">${statusPrefix}${esc((res.status || '').toUpperCase())}</span>
              <span class="mono" style="font-size:0.7rem; color:var(--tx2);">${res.duration_ms || 0}ms</span>
            </div>
          </div>
          ${renderProviderBody(pid, res.data || {})}
          ${(res.discovered && res.discovered.length) ? `
            <div style="margin-top:0.35rem; padding-top:0.5rem; border-top:1px dashed var(--bd); font-size:0.74rem;">
              <span style="color:var(--tx2);">⛓️ Chained pivots:</span>
              <div class="tag-list" style="margin-top:0.3rem;">
                ${res.discovered.map((d) => `<span class="tag-pill">${esc(d.relation)}: ${esc(d.value)}</span>`).join('')}
              </div>
            </div>
          ` : ''}
        </div>
      `;
    }).join('');
  }

  function renderProviderBody(pid, data) {
    if (!data || !Object.keys(data).length) return '';

    // Specialized rich formatters for key OSINT providers
    if (pid === 'virustotal' && data.total_engines !== undefined) {
      const flaggedHtml = (data.flagged_engines || []).length
        ? `<div class="tag-list" style="margin-top:0.4rem;">${data.flagged_engines.map((e) => `<span class="tag-pill danger">${esc(e.engine)}: ${esc(e.result)}</span>`).join('')}</div>`
        : '';
      return `
        <div style="display:flex; gap:0.5rem; flex-wrap:wrap;">
          <span class="badge ${data.malicious > 0 ? 'badge-critical' : 'badge-clean'}">Malicious: ${data.malicious}</span>
          <span class="badge ${data.suspicious > 0 ? 'badge-medium' : 'badge-muted'}">Suspicious: ${data.suspicious}</span>
          <span class="badge badge-clean">Harmless: ${data.harmless}</span>
          <span class="badge badge-muted">Undetected: ${data.undetected}</span>
        </div>
        ${renderKvTable(data, ['as_owner', 'asn', 'country', 'network', 'registrar', 'reputation', 'meaningful_name', 'type_description'])}
        ${flaggedHtml}
        ${data.gui_link ? `<a href="${esc(data.gui_link)}" target="_blank" rel="noopener noreferrer" style="font-size:0.77rem; color:var(--em-b);">↗ Open on VirusTotal</a>` : ''}
      `;
    }

    if (pid === 'shodan_internetdb' || pid === 'shodan_api') {
      const portsHtml = (data.ports || []).length
        ? `<div><div style="font-size:0.72rem; color:var(--tx2); margin-bottom:4px;">Open Ports</div><div class="tag-list">${data.ports.map((p) => `<span class="tag-pill">${esc(p)}</span>`).join('')}</div></div>`
        : '';
      const vulnsHtml = (data.vulns || []).length
        ? `<div><div style="font-size:0.72rem; color:var(--tx2); margin-bottom:4px;">CVEs (${data.vulns.length})</div><div class="tag-list">${data.vulns.slice(0, 14).map((v) => `<span class="tag-pill danger">${esc(v)}</span>`).join('')}</div></div>`
        : '';
      const tagsHtml = (data.tags || []).length
        ? `<div class="tag-list">${data.tags.map((t) => `<span class="tag-pill warn">${esc(t)}</span>`).join('')}</div>`
        : '';
      return `${renderKvTable(data, ['org', 'isp', 'asn', 'os', 'country_name', 'city', 'hostnames'])}${portsHtml}${vulnsHtml}${tagsHtml}`;
    }

    if (pid === 'web_tls') {
      const sections = [];
      if (data.tls) {
        sections.push(`<div style="font-size:0.74rem; font-weight:700; color:var(--em-b);">TLS Certificate</div>` +
          renderKvTable(data.tls, ['subject_cn', 'issuer_org', 'issuer_cn', 'tls_version', 'days_remaining', 'not_after', 'is_self_signed', 'san_count']));
        if ((data.tls.sans || []).length) {
          sections.push(`<div class="tag-list">${data.tls.sans.slice(0, 12).map((s) => `<span class="tag-pill">${esc(s)}</span>`).join('')}</div>`);
        }
      }
      if (data.http) {
        sections.push(`<div style="font-size:0.74rem; font-weight:700; color:var(--em-b); margin-top:0.3rem;">HTTP Inspection</div>` +
          renderKvTable(data.http, ['status_code', 'final_url', 'server', 'powered_by', 'title']));
      }
      return sections.join('');
    }

    if (pid === 'dns_recon' && data.email_auth) {
      const ea = data.email_auth;
      const mxList = (data.mx || []).map((m) => `${m.priority} ${m.host}`);
      return `
        <div style="display:flex; gap:0.45rem; flex-wrap:wrap;">
          <span class="badge ${ea.has_spf ? 'badge-clean' : 'badge-medium'}">${ea.has_spf ? '✓' : '▲'} SPF: ${ea.has_spf ? 'Present' : 'Missing'}</span>
          <span class="badge ${ea.has_dmarc ? 'badge-clean' : 'badge-medium'}">${ea.has_dmarc ? '✓' : '▲'} DMARC: ${esc(ea.dmarc_policy)}</span>
          ${data.sinkholed_by_dns ? '<span class="badge badge-critical">✕ SINKHOLED BY DNS</span>' : ''}
        </div>
        ${renderKvTable({ a: data.a, aaaa: data.aaaa, mx: mxList, ns: data.ns, spf: ea.spf, dmarc: ea.dmarc, dns_servers_used: data.dns_servers_used }, ['a', 'aaaa', 'mx', 'ns', 'spf', 'dmarc', 'dns_servers_used'])}
      `;
    }

    if (pid === 'crtsh_ct' && data.subdomains) {
      return `
        ${renderKvTable(data, ['total_certs_sampled', 'unique_subdomains_count', 'issuers'])}
        <div class="tag-list">${(data.subdomains || []).slice(0, 18).map((s) => `<span class="tag-pill">${esc(s)}</span>`).join('')}</div>
      `;
    }

    // Generic clean KV table
    const skipKeys = new Set(['raw_excerpt', 'checks', 'recent_urls', 'pulses', 'recent_scans']);
    const keys = Object.keys(data).filter((k) => !skipKeys.has(k));
    let html = renderKvTable(data, keys);

    if (data.checks) {
      html += `<div class="tag-list" style="margin-top:0.35rem;">` +
        Object.entries(data.checks).map(([k, v]) => {
          const cls = v.listed ? 'danger' : '';
          return `<span class="tag-pill ${cls}">${esc(k)}: ${v.listed ? 'LISTED' : 'clean'}</span>`;
        }).join('') + `</div>`;
    }
    if (data.gui_link) {
      html += `<a href="${esc(data.gui_link)}" target="_blank" rel="noopener noreferrer" style="font-size:0.77rem; color:var(--em-b);">↗ Open External Report</a>`;
    }
    return html;
  }

  function renderKvTable(obj, keys) {
    const rows = [];
    for (const k of keys) {
      const val = obj[k];
      if (val === null || val === undefined || val === '' || (Array.isArray(val) && !val.length)) continue;
      let display = '';
      if (Array.isArray(val)) {
        display = val.slice(0, 8).map((v) => (typeof v === 'object' ? JSON.stringify(v) : String(v))).join(', ');
      } else if (typeof val === 'object') {
        display = JSON.stringify(val);
      } else if (typeof val === 'boolean') {
        display = val ? 'Yes' : 'No';
      } else {
        display = String(val);
      }
      const label = k.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
      rows.push(`<tr><td>${esc(label)}</td><td>${esc(display)}</td></tr>`);
    }
    if (!rows.length) return '';
    return `<table class="kv-table">${rows.join('')}</table>`;
  }

  // --- View 2: History ---
  function initHistory() {
    document.getElementById('btn-refresh-history').addEventListener('click', loadHistory);
    document.getElementById('history-search').addEventListener('input', loadHistory);
    document.getElementById('history-type-filter').addEventListener('change', loadHistory);
  }

  async function loadHistory() {
    const search = document.getElementById('history-search').value.trim();
    const obsType = document.getElementById('history-type-filter').value;
    const tbody = document.getElementById('history-tbody');
    try {
      const data = await apiFetch(
        `/api/investigations?limit=100&search=${encodeURIComponent(search)}&obs_type=${encodeURIComponent(obsType)}`
      );
      const items = data.items || [];
      document.getElementById('nav-history-count').textContent = (data.stats || {}).total_investigations ?? items.length;

      if (!items.length) {
        tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:2rem; color:var(--tx2);">No investigations recorded yet. Run your first lookup in Investigate!</td></tr>`;
        return;
      }

      tbody.innerHTML = items.map((item) => `
        <tr data-open-inv="${esc(item.id)}">
          <td class="mono" style="font-weight:600;">${esc(item.observable)}</td>
          <td><span class="badge badge-purple">${esc(item.observable_type.toUpperCase())}</span></td>
          <td><span class="badge ${riskBadgeClass(item.risk_level)}">${Math.round(item.risk_score)} · ${esc(item.risk_level)}</span></td>
          <td>${esc(item.verdict)}</td>
          <td class="mono" style="font-size:0.78rem;">${item.node_count} nodes / ${item.provider_count} tools</td>
          <td class="mono" style="font-size:0.78rem;">${item.duration_ms}ms</td>
          <td style="font-size:0.78rem; color:var(--tx2);">${esc(formatTimestamp(item.created_at))}</td>
          <td>
            <button class="btn btn-sm btn-danger" data-del-inv="${esc(item.id)}" title="Delete">🗑️</button>
          </td>
        </tr>
      `).join('');

      tbody.querySelectorAll('tr[data-open-inv]').forEach((row) => {
        row.addEventListener('click', async (e) => {
          if (e.target.closest('[data-del-inv]')) return;
          try {
            const detail = await apiFetch(`/api/investigations/${row.dataset.openInv}`);
            switchView('investigate');
            document.getElementById('live-stream-card').style.display = 'none';
            renderInvestigation(detail);
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      });

      tbody.querySelectorAll('[data-del-inv]').forEach((btn) => {
        btn.addEventListener('click', async (e) => {
          e.stopPropagation();
          try {
            await apiFetch(`/api/investigations/${btn.dataset.delInv}`, { method: 'DELETE' });
            toast('Investigation deleted', 'success');
            loadHistory();
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      });
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // --- View 3: 3rd-Party & Sovereign Providers Configuration ---
  async function loadProviders() {
    try {
      const data = await apiFetch('/api/providers');
      state.providers = data.providers || [];
      const thirdParty = state.providers.filter((p) => p.category === 'third_party');
      const sovereign = state.providers.filter((p) => p.category !== 'third_party');

      const configuredCount = thirdParty.filter((p) => p.configured).length;
      document.getElementById('nav-3p-count').textContent = `${configuredCount} API`;

      document.getElementById('third-party-grid').innerHTML = thirdParty.map(renderProviderConfigCard).join('');
      document.getElementById('sovereign-grid').innerHTML = sovereign.map(renderProviderConfigCard).join('');

      bindProviderConfigEvents();
    } catch (err) {
      toast(`Failed to load providers: ${err.message}`, 'error');
    }
  }

  function renderProviderConfigCard(p) {
    const is3p = p.category === 'third_party';
    const statusPill = is3p
      ? (p.configured
          ? `<span class="badge badge-clean">✓ KEY SET</span>`
          : `<span class="badge badge-muted">○ NO KEY</span>`)
      : `<span class="badge badge-clean">● ${esc(p.badge)}</span>`;

    const fieldsHtml = (p.config_fields || []).map((f) => {
      const val = (p.config && p.config[f.name] !== undefined) ? p.config[f.name] : (f.default ?? '');
      return `
        <div class="form-group">
          <label for="cfg-${esc(p.id)}-${esc(f.name)}">${esc(f.label)}</label>
          <input
            type="${esc(f.type || 'text')}"
            id="cfg-${esc(p.id)}-${esc(f.name)}"
            data-field="${esc(f.name)}"
            class="form-control mono"
            value="${esc(val)}"
            placeholder="${esc(f.placeholder || '')}"
            autocomplete="off"
          />
        </div>
      `;
    }).join('');

    const modeSelector = is3p ? `
      <div class="form-group">
        <label for="mode-${esc(p.id)}">Execution Mode</label>
        <select id="mode-${esc(p.id)}" class="form-control">
          <option value="auto" ${p.mode === 'auto' ? 'selected' : ''}>⚡ Auto-Chain (Run automatically during enrichment)</option>
          <option value="on_demand" ${p.mode === 'on_demand' ? 'selected' : ''}>🎯 On-Demand Only (Save API quota — click to run)</option>
        </select>
      </div>
    ` : '';

    return `
      <div class="adapter-card ${p.enabled ? 'enabled-card' : ''}" data-provider-card="${esc(p.id)}">
        <div class="adapter-header">
          <div class="adapter-title-row">
            <div class="adapter-icon">${esc(p.icon)}</div>
            <div>
              <div style="font-weight:700; font-size:0.95rem;">${esc(p.name)}</div>
              <div style="display:flex; gap:0.35rem; align-items:center; margin-top:3px; flex-wrap:wrap;">
                ${statusPill}
                ${(p.supported_types || []).map((t) => `<span class="tag-pill" style="font-size:0.64rem;">${esc(t.toUpperCase())}</span>`).join('')}
              </div>
            </div>
          </div>
          <label class="switch" title="Enable / Disable Provider">
            <input type="checkbox" id="enable-${esc(p.id)}" ${p.enabled ? 'checked' : ''} />
            <span class="slider"></span>
          </label>
        </div>

        <p style="font-size:0.8rem; color:var(--tx2); line-height:1.45;">${esc(p.description)}</p>

        ${fieldsHtml}
        ${modeSelector}

        <div class="test-result-banner" id="test-banner-${esc(p.id)}"></div>

        <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; margin-top:auto; padding-top:0.35rem; flex-wrap:wrap;">
          <div>
            ${p.docs_url ? `<a href="${esc(p.docs_url)}" target="_blank" rel="noopener noreferrer" style="font-size:0.74rem; color:var(--em-b); text-decoration:none;">🔑 Get API Key ↗</a>` : ''}
          </div>
          <div style="display:flex; gap:0.45rem;">
            ${is3p ? `<button type="button" class="btn btn-sm btn-secondary" data-test-provider="${esc(p.id)}">🧪 Test Key</button>` : ''}
            <button type="button" class="btn btn-sm btn-primary" data-save-provider="${esc(p.id)}">💾 Save</button>
          </div>
        </div>
      </div>
    `;
  }

  function collectCardConfig(providerId) {
    const card = document.querySelector(`[data-provider-card="${providerId}"]`);
    const config = {};
    card.querySelectorAll('input[data-field]').forEach((inp) => {
      config[inp.dataset.field] = inp.type === 'number' && inp.value !== '' ? Number(inp.value) : inp.value;
    });
    const enabled = document.getElementById(`enable-${providerId}`).checked;
    const modeEl = document.getElementById(`mode-${providerId}`);
    const mode = modeEl ? modeEl.value : 'auto';
    return { enabled, mode, config };
  }

  function bindProviderConfigEvents() {
    document.querySelectorAll('[data-save-provider]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const pid = btn.dataset.saveProvider;
        const payload = collectCardConfig(pid);
        btn.disabled = true;
        try {
          await apiFetch(`/api/providers/${pid}`, {
            method: 'PUT',
            body: JSON.stringify(payload),
          });
          toast(`Saved configuration for ${pid}`, 'success');
          await loadProviders();
          refreshSidebarHealth();
        } catch (err) {
          toast(err.message, 'error');
        } finally {
          btn.disabled = false;
        }
      });
    });

    document.querySelectorAll('[data-test-provider]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const pid = btn.dataset.testProvider;
        const banner = document.getElementById(`test-banner-${pid}`);
        const { config } = collectCardConfig(pid);
        btn.disabled = true;
        btn.textContent = '⏳ Testing...';
        try {
          const res = await apiFetch(`/api/providers/${pid}/test`, {
            method: 'POST',
            body: JSON.stringify({ config }),
          });
          banner.className = `test-result-banner show ${res.ok ? 'ok' : 'fail'}`;
          banner.textContent = (res.ok ? '✓ ' : '✗ ') + (res.message || '');
        } catch (err) {
          banner.className = 'test-result-banner show fail';
          banner.textContent = `✗ ${err.message}`;
        } finally {
          btn.disabled = false;
          btn.textContent = '🧪 Test Key';
        }
      });
    });
  }

  // --- View 4: Resolvers (DNS/Pi-hole/WHOIS/RDAP/DNSBL/Proxy), Chain & Cache ---
  function parseLines(raw) {
    return String(raw || '')
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith('#'));
  }

  function parseTldMap(raw) {
    const out = {};
    for (const line of parseLines(raw)) {
      const idx = line.indexOf('=');
      if (idx > 0) {
        const k = line.slice(0, idx).trim().toLowerCase().replace(/^\./, '');
        const v = line.slice(idx + 1).trim();
        if (k && v) out[k] = v;
      }
    }
    return out;
  }

  function initSettings() {
    document.getElementById('settings-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const payload = {
          default_max_depth: parseInt(document.getElementById('set-max-depth').value, 10),
          max_chain_nodes: parseInt(document.getElementById('set-max-nodes').value, 10),
          cache_ttl_seconds: parseInt(document.getElementById('set-cache-ttl').value, 10),
          active_probing_enabled: document.getElementById('set-active-probing').checked,
          custom_dns_servers: parseLines(document.getElementById('set-dns-servers').value),
          dns_timeout_seconds: parseFloat(document.getElementById('set-dns-timeout').value) || 3.5,
          dns_fallback_enabled: document.getElementById('set-dns-fallback').checked,
          allow_private_dns_ptr: document.getElementById('set-allow-private-ptr').checked,
          custom_whois_server: document.getElementById('set-whois-server').value.trim(),
          custom_rdap_url: document.getElementById('set-rdap-url').value.trim() || 'https://rdap.org',
          whois_tld_overrides: parseTldMap(document.getElementById('set-whois-tlds').value),
          prefer_cli_whois: document.getElementById('set-prefer-whois').checked,
          custom_dnsbl_zones: parseLines(document.getElementById('set-dnsbl-zones').value),
          http_proxy: document.getElementById('set-http-proxy').value.trim(),
        };
        const updated = await apiFetch('/api/settings', {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        document.getElementById('opt-chain-depth').value = String(updated.default_max_depth);
        document.getElementById('opt-active-probing').checked = !!updated.active_probing_enabled;
        toast('Network resolvers & chain policy saved (tip: flush cache if changing DNS)', 'success');
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    document.getElementById('btn-flush-cache').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/cache/flush', { method: 'POST' });
        toast(`Flushed ${res.deleted_keys} cached entries from Redis`, 'success');
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    // Live DNS / Pi-hole Tester
    document.getElementById('btn-test-dns').addEventListener('click', async () => {
      const btn = document.getElementById('btn-test-dns');
      const banner = document.getElementById('dns-test-banner');
      const firstConfigured = parseLines(document.getElementById('set-dns-servers').value)[0] || '';
      const server = document.getElementById('test-dns-server').value.trim() || firstConfigured;
      const query = document.getElementById('test-dns-query').value.trim() || 'github.com';
      const rdtype = document.getElementById('test-dns-type').value || 'A';

      if (!server) {
        toast('Enter a DNS server IP (e.g. your Pi-hole IP) to test', 'error');
        return;
      }
      document.getElementById('test-dns-server').value = server;
      btn.disabled = true;
      btn.textContent = '⏳ Testing...';
      try {
        const res = await apiFetch('/api/settings/test-dns', {
          method: 'POST',
          body: JSON.stringify({ server, query, rdtype }),
        });
        banner.className = `test-result-banner show ${res.ok ? 'ok' : 'fail'}`;
        banner.textContent = (res.ok ? '✓ ' : '✕ ') + (res.message || '');
      } catch (err) {
        banner.className = 'test-result-banner show fail';
        banner.textContent = `✕ ${err.message}`;
      } finally {
        btn.disabled = false;
        btn.textContent = '🧪 Test DNS';
      }
    });

    // Live WHOIS Server Tester
    document.getElementById('btn-test-whois').addEventListener('click', async () => {
      const btn = document.getElementById('btn-test-whois');
      const banner = document.getElementById('whois-test-banner');
      const server = document.getElementById('test-whois-server').value.trim()
        || document.getElementById('set-whois-server').value.trim();
      const query = document.getElementById('test-whois-query').value.trim() || '1.1.1.1';

      if (!server) {
        toast('Enter a WHOIS server hostname (e.g. whois.ripe.net) to test', 'error');
        return;
      }
      document.getElementById('test-whois-server').value = server;
      btn.disabled = true;
      btn.textContent = '⏳ Testing...';
      try {
        const res = await apiFetch('/api/settings/test-whois', {
          method: 'POST',
          body: JSON.stringify({ server, query }),
        });
        banner.className = `test-result-banner show ${res.ok ? 'ok' : 'fail'}`;
        banner.textContent = (res.ok ? '✓ ' : '✕ ') + (res.message || '');
      } catch (err) {
        banner.className = 'test-result-banner show fail';
        banner.textContent = `✕ ${err.message}`;
      } finally {
        btn.disabled = false;
        btn.textContent = '🧪 Test WHOIS';
      }
    });
  }

  async function loadSettings() {
    try {
      const s = await apiFetch('/api/settings');
      document.getElementById('set-max-depth').value = s.default_max_depth ?? 2;
      document.getElementById('set-max-nodes').value = s.max_chain_nodes ?? 10;
      document.getElementById('set-cache-ttl').value = s.cache_ttl_seconds ?? 1800;
      document.getElementById('set-active-probing').checked = s.active_probing_enabled !== false;
      document.getElementById('opt-chain-depth').value = String(s.default_max_depth ?? 2);
      document.getElementById('opt-active-probing').checked = s.active_probing_enabled !== false;

      const dnsList = s.custom_dns_servers || [];
      document.getElementById('set-dns-servers').value = dnsList.join('\n');
      document.getElementById('set-dns-timeout').value = s.dns_timeout_seconds ?? 3.5;
      document.getElementById('set-dns-fallback').checked = s.dns_fallback_enabled !== false;
      document.getElementById('set-allow-private-ptr').checked = !!s.allow_private_dns_ptr;

      document.getElementById('set-whois-server').value = s.custom_whois_server || '';
      document.getElementById('set-rdap-url').value = s.custom_rdap_url || 'https://rdap.org';
      const tldMap = s.whois_tld_overrides || {};
      document.getElementById('set-whois-tlds').value = Object.entries(tldMap).map(([k, v]) => `${k}=${v}`).join('\n');
      document.getElementById('set-prefer-whois').checked = !!s.prefer_cli_whois;

      document.getElementById('set-dnsbl-zones').value = (s.custom_dnsbl_zones || []).join('\n');
      document.getElementById('set-http-proxy').value = s.http_proxy || '';

      if (dnsList.length && !document.getElementById('test-dns-server').value) {
        document.getElementById('test-dns-server').value = dnsList[0];
      }
      if (s.custom_whois_server && !document.getElementById('test-whois-server').value) {
        document.getElementById('test-whois-server').value = s.custom_whois_server;
      }
    } catch (_) {}
  }

  // --- View 5: Health ---
  function initHealth() {
    document.getElementById('btn-refresh-health').addEventListener('click', loadHealth);
  }

  async function refreshSidebarHealth() {
    const statusEl = document.getElementById('sidebar-engine-status');
    try {
      const h = await apiFetch('/api/health');
      if (statusEl) {
        statusEl.textContent = '● OK · Engine';
        statusEl.style.color = 'var(--em-b)';
      }
      document.getElementById('sidebar-providers-count').textContent = `${h.providers.total} tools`;
      document.getElementById('nav-history-count').textContent = h.storage.total_investigations ?? 0;
      document.getElementById('nav-3p-count').textContent = `${h.providers.third_party_configured} API`;
      const tokBadge = document.getElementById('nav-tokens-count');
      if (tokBadge && h.external_api) {
        tokBadge.textContent = String(h.external_api.active_tokens ?? 0);
      }
      return h;
    } catch (_) {
      if (statusEl) {
        statusEl.textContent = '✕ ERR · Offline';
        statusEl.style.color = 'var(--err)';
      }
      return null;
    }
  }

  async function loadHealth() {
    const grid = document.getElementById('health-cards-grid');
    const h = await refreshSidebarHealth();
    if (!h) {
      grid.innerHTML = `<div class="card">Unable to reach OSINT Engine API.</div>`;
      return;
    }
    const dbKb = Math.round((h.storage.db_size_bytes || 0) / 1024);
    grid.innerHTML = `
      <div class="adapter-card enabled-card">
        <div class="adapter-header">
          <div class="adapter-title-row">
            <div class="adapter-icon">⚙️</div>
            <div>
              <div style="font-weight:700;">OSINT Engine (Python FastAPI)</div>
              <div style="font-size:0.75rem; color:var(--tx2);">Container: osint-commander-engine</div>
            </div>
          </div>
          <span class="badge badge-clean">● ONLINE</span>
        </div>
        <table class="kv-table">
          <tr><td>Version</td><td>${esc(h.version)}</td></tr>
          <tr><td>Total Registered Providers</td><td>${h.providers.total}</td></tr>
          <tr><td>Sovereign Tools Enabled</td><td>${h.providers.sovereign_enabled}</td></tr>
          <tr><td>3rd-Party Keys Configured</td><td>${h.providers.third_party_configured}</td></tr>
        </table>
      </div>

      <div class="adapter-card ${h.redis.online ? 'enabled-card' : ''}">
        <div class="adapter-header">
          <div class="adapter-title-row">
            <div class="adapter-icon">⚡</div>
            <div>
              <div style="font-weight:700;">Redis Cache &amp; Pub/Sub Bus</div>
              <div style="font-size:0.75rem; color:var(--tx2);">Container: osint-commander-redis</div>
            </div>
          </div>
          <span class="badge ${h.redis.online ? 'badge-clean' : 'badge-critical'}">${h.redis.online ? '● ONLINE' : '✕ OFFLINE'}</span>
        </div>
        <table class="kv-table">
          <tr><td>Cached Lookup Entries</td><td>${h.redis.cached_entries ?? 0}</td></tr>
          <tr><td>Memory Usage</td><td>${esc(h.redis.used_memory_human || '—')}</td></tr>
          <tr><td>Endpoint</td><td>${esc(h.redis.url || '—')}</td></tr>
        </table>
      </div>

      <div class="adapter-card enabled-card">
        <div class="adapter-header">
          <div class="adapter-title-row">
            <div class="adapter-icon">💾</div>
            <div>
              <div style="font-weight:700;">Local Sovereign SQLite Store</div>
              <div style="font-size:0.75rem; color:var(--tx2);">Podman Volume: osint-data:/data</div>
            </div>
          </div>
          <span class="badge badge-clean">● WAL OK</span>
        </div>
        <table class="kv-table">
          <tr><td>Total Investigations</td><td>${h.storage.total_investigations ?? 0}</td></tr>
          <tr><td>Average Risk Score</td><td>${h.storage.avg_risk_score ?? 0} / 100</td></tr>
          <tr><td>Database Size</td><td>${dbKb} KB</td></tr>
        </table>
      </div>
    `;
  }

  // --- Export Helpers ---
  function sanitizeFilename(str) {
    return String(str || 'report').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64);
  }

  function downloadBlob(content, filename, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function buildMarkdownReport(r) {
    const lines = [
      `# OSINT Commander Enrichment Report`,
      ``,
      `- **Observable:** \`${r.observable}\` (\`${r.observable_type.toUpperCase()}\`)`,
      `- **Defanged:** \`${r.defanged}\``,
      `- **Risk Score:** **${r.risk_score}/100** (${r.risk_level} — ${r.verdict})`,
      `- **Duration:** ${r.duration_ms} ms | **Nodes Enriched:** ${(r.nodes || []).length}`,
      `- **Generated:** ${r.created_at}`,
      ``,
      `## Risk Signals`,
    ];
    if (!(r.risk_factors || []).length) {
      lines.push(`- No elevated risk signals detected.`);
    } else {
      for (const f of r.risk_factors) {
        lines.push(`- **[${f.applied_score} pts]** ${f.label} (\`${f.observable}\`): ${f.detail}`);
      }
    }
    lines.push(``, `## Chained Observables & Tool Findings`);
    for (const n of (r.nodes || [])) {
      lines.push(``, `### ${n.value} (\`${n.type.toUpperCase()}\` · Stage ${n.depth} · ${n.relation})`);
      for (const [pid, res] of Object.entries(n.results || {})) {
        lines.push(`- **${res.provider_name || pid}** [\`${res.status}\`]: ${res.summary}`);
      }
    }
    return lines.join('\n');
  }

  // --- View 4B: API Tokens & Webhooks ---
  let lastCreatedToken = '';

  function renderIntegrationSnippets(sampleToken) {
    const base = window.location.origin;
    const tok = sampleToken || 'oc_live_YOUR_API_TOKEN';

    const restEl = document.getElementById('snippet-rest');
    const whEl = document.getElementById('snippet-webhook');
    const asyncEl = document.getElementById('snippet-async');
    if (!restEl) return;

    restEl.textContent =
`curl -s -X POST "${base}/api/v1/enrich" \\
  -H "Authorization: Bearer ${tok}" \\
  -H "Content-Type: application/json" \\
  -d '{"observable": "1.1.1.1", "max_depth": 2}'`;

    whEl.textContent =
`curl -s -X POST "${base}/api/v1/webhook/ingest" \\
  -H "X-API-Key: ${tok}" \\
  -H "Content-Type: application/json" \\
  -d '{"alert": "Suspicious connection from 185.220.101.5 to github.com"}'`;

    asyncEl.textContent =
`curl -s -X POST "${base}/api/v1/enrich" \\
  -H "Authorization: Bearer ${tok}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "observable": "github.com",
    "async_mode": true,
    "callback_url": "https://your-soar.local/webhook/osint-result",
    "callback_secret": "my_hmac_secret"
  }'`;
  }

  function initApiAndWebhooks() {
    renderIntegrationSnippets('');

    document.getElementById('btn-copy-new-token').addEventListener('click', () => {
      if (!lastCreatedToken) return;
      navigator.clipboard.writeText(lastCreatedToken);
      toast('API token copied to clipboard', 'success');
    });

    document.querySelectorAll('[data-copy-snippet]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const el = document.getElementById(btn.dataset.copySnippet);
        if (el) {
          navigator.clipboard.writeText(el.textContent);
          toast('Snippet copied to clipboard', 'success');
        }
      });
    });

    document.getElementById('create-token-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = document.getElementById('tok-name').value.trim();
      const expRaw = document.getElementById('tok-expiry').value.trim();
      const scopes = Array.from(document.querySelectorAll('.tok-scope:checked')).map((c) => c.value);
      if (!scopes.length) {
        toast('Select at least one scope', 'error');
        return;
      }
      try {
        const created = await apiFetch('/api/tokens', {
          method: 'POST',
          body: JSON.stringify({
            name,
            scopes,
            expires_in_days: expRaw ? parseInt(expRaw, 10) : null,
          }),
        });
        lastCreatedToken = created.token;
        document.getElementById('new-token-value').textContent = created.token;
        document.getElementById('new-token-reveal').style.display = 'block';
        document.getElementById('tok-name').value = '';
        document.getElementById('tok-expiry').value = '';
        renderIntegrationSnippets(created.token);
        toast(`Generated API token '${created.name}'`, 'success');
        await loadApiAndWebhooks();
        refreshSidebarHealth();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    document.getElementById('create-webhook-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const payload = {
        name: document.getElementById('wh-name').value.trim(),
        url: document.getElementById('wh-url').value.trim(),
        secret: document.getElementById('wh-secret').value,
        min_risk_score: parseFloat(document.getElementById('wh-min-risk').value) || 0,
      };
      try {
        await apiFetch('/api/webhooks', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        document.getElementById('wh-name').value = '';
        document.getElementById('wh-url').value = '';
        document.getElementById('wh-secret').value = '';
        document.getElementById('wh-min-risk').value = '0';
        toast('Outbound webhook added', 'success');
        await loadApiAndWebhooks();
        refreshSidebarHealth();
      } catch (err) {
        toast(err.message, 'error');
      }
    });
  }

  async function loadApiAndWebhooks() {
    renderIntegrationSnippets(lastCreatedToken);
    try {
      const [tokData, whData] = await Promise.all([
        apiFetch('/api/tokens'),
        apiFetch('/api/webhooks'),
      ]);

      const envBadge = document.getElementById('env-bootstrap-badge');
      envBadge.style.display = tokData.env_bootstrap_key_set ? 'inline-flex' : 'none';

      const tokens = tokData.tokens || [];
      const tokBody = document.getElementById('tokens-tbody');
      if (!tokens.length) {
        tokBody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding:1.5rem; color:var(--tx2);">No API tokens created yet. Generate one above to query /api/v1/* externally.</td></tr>`;
      } else {
        tokBody.innerHTML = tokens.map((t) => `
          <tr>
            <td style="font-weight:700;">${esc(t.name)}</td>
            <td class="mono">${esc(t.token_prefix)}</td>
            <td><div class="tag-list">${(t.scopes || []).map((s) => `<span class="tag-pill">${esc(s)}</span>`).join('')}</div></td>
            <td><span class="badge ${t.enabled ? 'badge-clean' : 'badge-critical'}">${t.enabled ? '● ACTIVE' : '✕ DISABLED'}</span></td>
            <td class="mono">${t.request_count ?? 0}</td>
            <td style="font-size:0.78rem; color:var(--tx2);">${esc(formatTimestamp(t.last_used_at))}</td>
            <td>
              <div style="display:flex; gap:0.4rem;">
                <button type="button" class="btn btn-sm" data-toggle-tok="${esc(t.id)}" data-next-enabled="${t.enabled ? '0' : '1'}">${t.enabled ? 'Pause' : 'Enable'}</button>
                <button type="button" class="btn btn-sm btn-danger" data-del-tok="${esc(t.id)}">✕ Revoke</button>
              </div>
            </td>
          </tr>
        `).join('');

        tokBody.querySelectorAll('[data-toggle-tok]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/tokens/${btn.dataset.toggleTok}`, {
                method: 'PATCH',
                body: JSON.stringify({ enabled: btn.dataset.nextEnabled === '1' }),
              });
              toast('Token status updated', 'success');
              await loadApiAndWebhooks();
              refreshSidebarHealth();
            } catch (err) {
              toast(err.message, 'error');
            }
          });
        });

        tokBody.querySelectorAll('[data-del-tok]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/tokens/${btn.dataset.delTok}`, { method: 'DELETE' });
              toast('Token revoked and deleted', 'success');
              await loadApiAndWebhooks();
              refreshSidebarHealth();
            } catch (err) {
              toast(err.message, 'error');
            }
          });
        });
      }

      const hooks = whData.webhooks || [];
      const whBody = document.getElementById('webhooks-tbody');
      if (!hooks.length) {
        whBody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:1.5rem; color:var(--tx2);">No outbound webhooks configured.</td></tr>`;
      } else {
        whBody.innerHTML = hooks.map((w) => `
          <tr>
            <td style="font-weight:700;">${esc(w.name)}${w.has_secret ? ' <span class="badge badge-low">HMAC</span>' : ''}</td>
            <td class="mono" style="font-size:0.78rem; word-break:break-all;">${esc(w.url)}</td>
            <td class="mono">≥ ${w.min_risk_score}</td>
            <td><span class="badge ${w.enabled ? 'badge-clean' : 'badge-muted'}">${w.enabled ? '● ACTIVE' : '○ PAUSED'}</span></td>
            <td class="mono" style="font-size:0.76rem; color:var(--tx2);">${esc(w.last_status || 'Never')}</td>
            <td>
              <div style="display:flex; gap:0.4rem; flex-wrap:wrap;">
                <button type="button" class="btn btn-sm btn-secondary" data-test-wh="${esc(w.id)}">🧪 Test</button>
                <button type="button" class="btn btn-sm" data-toggle-wh="${esc(w.id)}" data-next-enabled="${w.enabled ? '0' : '1'}">${w.enabled ? 'Pause' : 'Enable'}</button>
                <button type="button" class="btn btn-sm btn-danger" data-del-wh="${esc(w.id)}">✕ Delete</button>
              </div>
            </td>
          </tr>
        `).join('');

        whBody.querySelectorAll('[data-test-wh]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            btn.disabled = true;
            btn.textContent = '⏳ Testing...';
            try {
              const res = await apiFetch(`/api/webhooks/${btn.dataset.testWh}/test`, { method: 'POST' });
              toast(res.ok ? `Webhook OK: ${res.message}` : `Webhook Failed: ${res.message}`, res.ok ? 'success' : 'error');
              await loadApiAndWebhooks();
            } catch (err) {
              toast(err.message, 'error');
            } finally {
              btn.disabled = false;
            }
          });
        });

        whBody.querySelectorAll('[data-toggle-wh]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/webhooks/${btn.dataset.toggleWh}`, {
                method: 'PATCH',
                body: JSON.stringify({ enabled: btn.dataset.nextEnabled === '1' }),
              });
              toast('Webhook updated', 'success');
              await loadApiAndWebhooks();
            } catch (err) {
              toast(err.message, 'error');
            }
          });
        });

        whBody.querySelectorAll('[data-del-wh]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/webhooks/${btn.dataset.delWh}`, { method: 'DELETE' });
              toast('Webhook deleted', 'success');
              await loadApiAndWebhooks();
            } catch (err) {
              toast(err.message, 'error');
            }
          });
        });
      }
    } catch (err) {
      toast(`Failed to load API/Webhooks: ${err.message}`, 'error');
    }
  }

  // --- Boot ---
  document.addEventListener('DOMContentLoaded', () => {
    initChrome();
    initSocket();
    initInvestigate();
    initHistory();
    initApiAndWebhooks();
    initSettings();
    initHealth();
    loadSettings();
    refreshSidebarHealth();
  });
})();
