/* GPT 2FA Porter Frontend */
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

let currentFilter = 'all';
let selectedIds = new Set();
let visibleRowIds = [];
let lastCheckedId = null;
let currentRows = [];

let activeSessionData = null;
let activeLogsAccountId = null;
let activeLogsTimer = null;
let activeMaterialData = null;
let activeMaterialAccountId = '';
let materialTotpTimer = null;

let lastOverview = null;
let lastCounts = {};
let lastObservedAnyActive = false;
let lastLoadedVersion = -1;
let sseReloadTimer = null;
let sse = null;
let toastTimer = null;
let reloadTimer = null;

function esc(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function toast(msg, ms = 2600) {
  const el = $('#toast');
  if (!el) return;
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, ms);
}

function toastQueued(res, key, startMsg, queueLabel) {
  const appended = res?.[key]?.appended;
  toast(appended ? `已追加 ${appended} 个任务到${queueLabel}队列` : startMsg);
}

async function copyText(text, okMsg = '已复制到剪贴板') {
  const val = String(text ?? '');
  if (!val) {
    toast('没有可复制的内容');
    return false;
  }
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(val);
      toast(okMsg);
      return true;
    } catch {}
  }
  const container = document.querySelector('dialog[open]') || document.body;
  const ta = document.createElement('textarea');
  ta.value = val;
  ta.setAttribute('readonly', '');
  ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;pointer-events:none;';
  container.appendChild(ta);
  ta.focus({ preventScroll: true });
  ta.select();
  ta.setSelectionRange(0, val.length);
  let ok = false;
  try { ok = document.execCommand('copy'); } catch {}
  ta.remove();
  toast(ok ? okMsg : '浏览器拦截了复制，请手动 Ctrl+C');
  return ok;
}

async function api(url, opts = {}) {
  const resp = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  if (resp.status === 401) {
    window.location.href = '/login';
    throw new Error('登录已过期，正在跳转登录页...');
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.ok === false) throw new Error(data.error || `HTTP ${resp.status}`);
  return data;
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', { hour12: false });
}

function fmtPlusUntil(val) {
  if (!val) return '';
  const raw = String(val).trim();
  const norm = raw.includes('T') ? raw : `${raw.replace(' ', 'T')}+08:00`;
  const d = new Date(norm);
  if (Number.isNaN(d.getTime())) return `Plus 至 ${raw.slice(0, 16)}`;
  const days = Math.ceil((d.getTime() - Date.now()) / 86400000);
  const dateStr = d.toLocaleDateString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' }).replace(/\//g, '-');
  return days > 0 ? `Plus 至 ${dateStr} (剩 ${days} 天)` : `Plus 至 ${dateStr} (已到期)`;
}

function fmtCountdown(iso) {
  if (!iso) return '';
  const ms = new Date(iso).getTime() - Date.now();
  if (Number.isNaN(ms)) return '';
  if (ms <= 0) return 'Session 已过期';
  const days = Math.floor(ms / 86400000);
  if (days >= 1) return `Session 剩 ${days} 天`;
  const hours = Math.max(1, Math.ceil(ms / 3600000));
  return `Session 剩 ${hours} 小时`;
}

function isPlusAccount(acc) {
  return String(acc.plan_type || '').toLowerCase().includes('plus');
}

function isIgnorableLine(s) {
  if (!s || s.startsWith('#')) return true;
  if ((s.startsWith('===') && s.endsWith('===')) || (s.startsWith('---') && s.endsWith('---'))) return true;
  return ['登录教程', '使用说明', '卡密内容', '注意事项', '发货内容'].some((p) => s.startsWith(p));
}

function parseImportLines(text) {
  return String(text || '').split(/\r?\n/).map((l) => l.trim()).filter((l) => !isIgnorableLine(l));
}

function updateImportCounter() {
  const lines = parseImportLines($('#importText').value);
  const valid = lines.filter((l) => {
    for (const sep of ['----', '====', '|']) {
      if (!l.includes(sep)) continue;
      const parts = l.split(sep);
      if (parts.length >= 3 && parts[0].trim().includes('@')) return true;
    }
    return false;
  });
  $('#importLiveCount').textContent = lines.length ? `已识别 ${valid.length} 行账号` : '粘贴即自动识别';
  $('#btnImport').disabled = valid.length === 0;
  $('#btnImportAndRun').disabled = valid.length === 0;
  $('#btnClearImport').hidden = !$('#importText').value.trim();
}

// ---------------- Filter Switching & Toolbar UI ----------------

function setFilter(flt) {
  currentFilter = flt;
  selectedIds.clear();
  lastCheckedId = null;
  $$('[data-filter]').forEach((el) => {
    el.classList.toggle('active', el.dataset.filter === flt);
  });
  updateSelectionUI();
  loadAccounts().catch((e) => toast(e.message));
}

$$('[data-filter]').forEach((btn) => {
  btn.addEventListener('click', () => setFilter(btn.dataset.filter));
});

function syncPipelineButtons(ov) {
  const bActive = Boolean(ov?.batch?.active);
  const rbActive = Boolean(ov?.rebind?.active);
  const hasSel = selectedIds.size > 0;
  if ($('#btnRunRebind')) $('#btnRunRebind').disabled = !hasSel && rbActive;
  if ($('#btnRunLogin')) $('#btnRunLogin').disabled = !hasSel && bActive;
  if ($('#btnRunRefresh')) $('#btnRunRefresh').disabled = !hasSel && bActive;
}

function updateSelectionUI() {
  const n = selectedIds.size;
  $('#btnDeleteSelected').hidden = n === 0;
  $('#btnDeleteSelected').textContent = `删除已选 (${n})`;
  if ($('#selectionToolbar')) $('#selectionToolbar').hidden = n === 0;
  if ($('#selCountBadge')) $('#selCountBadge').textContent = String(n);

  if ($('#btnRunRebind')) $('#btnRunRebind').textContent = n ? `🔐 换 2FA 已选 (${n})` : '🔐 批量换 2FA';
  if ($('#btnRunLogin')) $('#btnRunLogin').textContent = n ? `⚡ 拿 Session 已选 (${n})` : '⚡ 批量拿 Session';
  if ($('#btnRunRefresh')) $('#btnRunRefresh').textContent = n ? `1s 刷 Cookie (${n})` : '1s 刷 Cookie';

  if ($('#btnImportAndRun')) {
    const impSessOnly = Boolean($('#chkImportSessionOnly')?.checked);
    $('#btnImportAndRun').textContent = impSessOnly ? '导入并仅拿 Session' : '导入并一键换2FA拿Session';
  }

  if ($('#btnQuickCopyExport')) {
    const onlyUnexp = Boolean($('#chkExpOnlyUnexported')?.checked);
    const onlyReb = Boolean($('#chkExpOnlyRebound')?.checked);
    const matchingRows = currentRows.filter(
      (r) => (!onlyUnexp || Number(r.export_count || 0) === 0) && (!onlyReb || Boolean(r.rebound_at)),
    );
    const takeLimit = Math.max(0, Number($('#expTakeLimit')?.value) || 0);
    if (n > 0) {
      $('#btnQuickCopyExport').innerHTML = `⚡ 复制已选并出库 (<span>${n}</span>)`;
    } else if (takeLimit > 0) {
      const willCopy = Math.min(takeLimit, matchingRows.length);
      $('#btnQuickCopyExport').innerHTML = `⚡ 复制前 ${willCopy} 个并出库`;
    } else {
      $('#btnQuickCopyExport').innerHTML = `⚡ 复制当前筛选 (<span>${matchingRows.length}</span>)`;
    }
  }

  const labels = {
    all: '全部账号全量视图；未勾行时点批量按钮按当前列表执行，勾选行时仅执行或追加已勾选项。',
    unrebound: '仅显示尚未换绑 2FA 的账号；点「🔐 批量换 2FA」后会自动清对话、全登出并重登测明套餐。',
    rebound: '已完成 2FA 换绑的账号列表（未导出的排在最上方）。',
    rebound_no_session: '已完成 2FA 换绑但尚未拿到 Session 的账号；点「⚡ 批量拿 Session」即可补测 Plus / Free 套餐。',
    success: '已有 Session 凭证的账号，支持 1 秒极速 Cookie 刷新。',
    no_session: '尚未获取 Session 的账号，点「⚡ 批量拿 Session」并发获取。',
    plus: '已识别为 Plus 的账号（未导出、已换 2FA 自动置顶）；右侧勾选「仅已换 2FA + 仅未导出」即可一键只导合格 Plus。',
    free: '已识别为 Free 的账号（未导出、已换 2FA 自动置顶）；右侧勾选「仅已换 2FA + 仅未导出」即可一键只导合格 Free。',
    unexported: '尚未导出过的账号（导出次数 = 0），一键复制后自动 +1 防重发。',
    failed: '上一次执行失败的账号；可直接点「🔐 批量换 2FA」或「⚡ 批量拿 Session」重试。',
  };
  $('#stageSelectionHint').textContent = n
    ? `已勾选 ${n} 个账号：上方批量按钮与下方快捷工具栏均只作用于这 ${n} 个账号。`
    : (labels[currentFilter] || '');

  syncPipelineButtons(lastOverview);
}

// ---------------- Overview & SSE Rendering ----------------

function listActiveRunners(ov) {
  const b = ov.batch || {};
  const rb = ov.rebind || {};
  const active = [];
  if (rb.active) active.push({ kind: 'rebind', label: '换2FA', obj: rb });
  if (b.active) active.push({ kind: 'batch', label: b.mode === 'refresh' ? '刷Cookie' : '拿Session', obj: b });
  return active;
}

function pickLastCompletedRunner(ov) {
  const b = ov.batch || {};
  const rb = ov.rebind || {};
  if (rb.total > 0 && rb.status !== 'idle') return { kind: 'rebind', label: '上次换2FA', obj: rb };
  if (b.total > 0 && b.status !== 'idle') return { kind: 'batch', label: '上次获取', obj: b };
  return null;
}

function renderOverview(ov) {
  lastOverview = ov;
  const c = ov.counts || {};
  lastCounts = c;
  const b = ov.batch || {};
  const rb = ov.rebind || {};
  const anyActive = Boolean(b.active || rb.active);

  const textMap = {
    '#cntAll': c.total ?? 0,
    '#cntUnrebound': c.unrebound ?? 0,
    '#cntRebound': c.rebound ?? 0,
    '#cntSession': c.success ?? 0,
    '#cntSessionPill': c.success ?? 0,
    '#cntReboundNoSess': c.rebound_no_session ?? 0,
    '#cntFree': c.free ?? 0,
    '#cntPlus': c.plus ?? 0,
    '#cntReboundPlus': c.rebound_plus ?? 0,
    '#cntUnexpPlus': c.unexported_plus ?? 0,
    '#cntReboundFree': c.rebound_free ?? 0,
    '#cntUnexpFree': c.unexported_free ?? 0,
    '#cntReboundUnexp': c.rebound_unexported ?? 0,
    '#cntUnexported': c.unexported ?? 0,
    '#cntFailed': c.failed ?? 0,
  };
  Object.entries(textMap).forEach(([sel, val]) => {
    const el = $(sel);
    if (el) el.textContent = val;
  });
  $('#pillFailed')?.classList.toggle('has-err', (c.failed ?? 0) > 0);
  $('#pillReboundNoSess')?.classList.toggle('has-warn', (c.rebound_no_session ?? 0) > 0);

  const readyPlus = c.rebound_unexported_plus ?? 0;
  if ($('#cntPlusUnexpBadge')) {
    $('#cntPlusUnexpBadge').textContent = readyPlus > 0 ? `已换未导 ${readyPlus}` : '暂无可导';
    $('#cntPlusUnexpBadge').style.opacity = readyPlus > 0 ? '1' : '0.55';
  }
  const readyFree = c.rebound_unexported_free ?? 0;
  if ($('#cntFreeUnexpBadge')) {
    $('#cntFreeUnexpBadge').textContent = readyFree > 0 ? `已换未导 ${readyFree}` : '暂无可导';
    $('#cntFreeUnexpBadge').style.opacity = readyFree > 0 ? '1' : '0.55';
  }

  const pr = ov.protocol || {};
  const pEl = $('#protocolBadge');
  pEl.innerHTML = `<span class="dot"></span>${pr.available ? `协议栈: ${esc(pr.engine)}` : '协议栈不可用'}`;
  pEl.className = `pill ${pr.available ? 'good' : 'warn'}`;
  pEl.title = pr.reason || '';

  if (lastObservedAnyActive && !anyActive) {
    toast('批次任务已完成', 3000);
  }
  lastObservedAnyActive = anyActive;
  $('#btnStopAny').hidden = !anyActive;

  const activeRunners = listActiveRunners(ov);
  const badge = $('#runnerBadge');
  const pWrap = $('#runnerProgressWrap');
  if (activeRunners.length > 0) {
    const sumComp = activeRunners.reduce((s, r) => s + Number(r.obj.completed || 0), 0);
    const sumTot = activeRunners.reduce((s, r) => s + Number(r.obj.total || 0), 0);
    const sumSucc = activeRunners.reduce((s, r) => s + Number(r.obj.succeeded || 0), 0);
    const sumSkip = activeRunners.reduce((s, r) => s + Number(r.obj.skipped || 0), 0);
    const sumFail = activeRunners.reduce((s, r) => s + Number(r.obj.failed || 0), 0);
    const pct = sumTot ? Math.round((sumComp / sumTot) * 100) : 0;
    badge.innerHTML = `<span class="dot"></span>${activeRunners.map((r) => `${esc(r.label)} ${r.obj.completed}/${r.obj.total}`).join(' · ')}`;
    badge.className = 'pill warn';
    pWrap.hidden = false;
    $('#runnerProgressBar').style.width = `${pct}%`;
    if (activeRunners.length === 1) {
      const r = activeRunners[0];
      const o = r.obj;
      const skipStr = o.skipped ? ` · 跳过 ${o.skipped}` : '';
      const extraMsg = o.message ? ` · ${esc(o.message)}` : '';
      $('#runnerProgressText').innerHTML = `<span>[${esc(r.label)}] 进度 ${o.completed} / ${o.total} (${pct}%)${extraMsg}</span><span>成功 ${o.succeeded ?? 0}${skipStr} · 失败 ${o.failed ?? 0}</span>`;
    } else {
      const leftStr = activeRunners
        .map((r) => `[${esc(r.label)}] ${r.obj.completed}/${r.obj.total}${r.obj.message ? ` (${esc(r.obj.message)})` : ''}`)
        .join(' · ');
      const skipStr = sumSkip ? ` · 跳过 ${sumSkip}` : '';
      $('#runnerProgressText').innerHTML = `<span>${leftStr}</span><span>并行 ${activeRunners.length} 线 · 成功 ${sumSucc}${skipStr} · 失败 ${sumFail}</span>`;
    }
    document.title = `[${activeRunners.map((r) => `${r.obj.completed}/${r.obj.total}`).join(' + ')}] GPT 2FA Porter`;
  } else {
    const last = pickLastCompletedRunner(ov);
    if (last) {
      const o = last.obj;
      const pct = o.total ? Math.round((o.completed / o.total) * 100) : 0;
      badge.innerHTML = `<span class="dot"></span>${esc(last.label)} ${o.succeeded}/${o.total}`;
      badge.className = `pill ${o.succeeded ? 'good' : ''}`;
      pWrap.hidden = false;
      $('#runnerProgressBar').style.width = `${pct}%`;
      const skipStr = o.skipped ? ` · 跳过 ${o.skipped}` : '';
      const extraMsg = o.message ? ` · ${esc(o.message)}` : '';
      $('#runnerProgressText').innerHTML = `<span>[${esc(last.label)}] 进度 ${o.completed} / ${o.total} (${pct}%)${extraMsg}</span><span>成功 ${o.succeeded ?? 0}${skipStr} · 失败 ${o.failed ?? 0}</span>`;
    } else {
      badge.innerHTML = '<span class="dot"></span>空闲';
      badge.className = 'pill';
      pWrap.hidden = true;
    }
    document.title = 'GPT 2FA Porter · 账密换绑 2FA · Session · 导出台';
  }

  const proxies = Array.isArray(ov.proxies) ? ov.proxies : [];
  const pBadge = $('#proxyHealthBadge');
  if (pBadge) {
    const healthy = proxies.filter((p) => p.healthy).length;
    pBadge.innerHTML = `<span class="dot"></span>${proxies.length ? `代理池 ${healthy}/${proxies.length} 健康` : '直连模式（未配代理）'}`;
    pBadge.className = `pill ${proxies.length ? (healthy ? 'good' : 'bad') : 'muted'}`;
  }
  const grid = $('#proxyNodesGrid');
  if (grid) {
    grid.innerHTML = proxies.length
      ? proxies.map((p) => `
        <div class="proxy-node">
          <div class="proxy-node-head">
            <span>${esc(p.proxy)}</span>
            <span class="pill ${p.healthy ? 'good' : 'bad'}"><span class="dot"></span>${p.healthy ? '健康' : `冷却 ${p.cooldown_remaining}s`}</span>
          </div>
          <div class="muted">成功 ${p.successes} · 失败 ${p.failures}${p.latency_ms ? ` · ${p.latency_ms}ms` : ''}${p.last_error ? ` · ${esc(p.last_error.slice(0, 48))}` : ''}</div>
        </div>
      `).join('')
      : '<div class="muted">尚未配置代理，当前直连本机网络</div>';
  }

  updateSelectionUI();
}

// ---------------- Account Table Rendering ----------------

function statusPill(acc) {
  if (acc.status === 'pending' && acc.rebound_at && !acc.has_session) {
    return '<span class="pill good"><span class="dot"></span>已换绑</span>';
  }
  const map = {
    success: ['good', acc.has_session ? '已获取' : '成功'],
    running: ['warn', '执行中'],
    queued: ['warn', '排队中'],
    retry_wait: ['warn', '重试等待'],
    failed: ['bad', '失败'],
    pending: ['', '待处理'],
  };
  const [cls, label] = map[acc.status] || ['', acc.status || '待处理'];
  return `<span class="pill ${cls}"><span class="dot"></span>${esc(label)}</span>`;
}

function statusSubline(acc) {
  if (acc.status === 'failed') {
    const raw = acc.message || acc.stage || '执行失败';
    return `<div class="sub-msg" style="color:#f87171" title="${esc(raw)}">${esc(raw.length > 42 ? `${raw.slice(0, 42)}…` : raw)}</div>`;
  }
  if (['running', 'queued', 'retry_wait'].includes(acc.status)) {
    const txt = acc.stage || acc.message || '';
    return txt ? `<div class="sub-msg" title="${esc(acc.message || txt)}">${esc(txt)}</div>` : '';
  }
  if (acc.status === 'pending' && acc.rebound_at && !acc.has_session) {
    const raw = acc.message && acc.message.includes('(') ? acc.message : '已换 2FA · 点获取可补测套餐';
    return `<div class="sub-msg" title="${esc(acc.message || '2FA 已换绑并全设备登出')}">${esc(raw)}</div>`;
  }
  if (acc.status === 'success' && acc.has_session) {
    return `<div class="sub-msg">${esc(acc.message || 'Session 可用')}</div>`;
  }
  const fb = acc.message || acc.stage || '';
  return fb ? `<div class="sub-msg" title="${esc(fb)}">${esc(fb.length > 38 ? `${fb.slice(0, 38)}…` : fb)}</div>` : '';
}

function renderPlanCell(acc) {
  const rawPlan = String(acc.plan_type || '').trim();
  const lp = rawPlan.toLowerCase();
  const plan = lp.includes('plus') ? 'plus' : lp.includes('pro') ? 'pro' : lp.includes('team') ? 'team' : lp.includes('free') ? 'free' : lp;
  const cd = fmtCountdown(acc.expires);

  let badge = '<span class="muted">—</span>';
  if (plan === 'plus') {
    badge = `<span class="plan-pill plus" title="${esc(rawPlan)}">PLUS</span>`;
  } else if (plan) {
    badge = `<span class="plan-pill ${esc(plan)}" title="${esc(rawPlan)}">${esc(plan.toUpperCase())}</span>`;
  }
  return `
    ${badge}
    ${acc.plus_active_until ? `<div class="sub-msg nowrap-sub" style="color:#86efac" title="${esc(acc.plus_active_until)}">${esc(fmtPlusUntil(acc.plus_active_until))}</div>` : ''}
    ${cd ? `<div class="sub-msg nowrap-sub" title="${esc(fmtTime(acc.expires))}">${esc(cd)}</div>` : ''}
  `;
}

async function loadAccounts() {
  const q = $('#searchInput').value.trim();
  const params = new URLSearchParams({ filter: currentFilter });
  if (q) params.set('q', q);
  const data = await api(`/api/accounts?${params.toString()}`);
  const rows = data.accounts || [];
  currentRows = rows;
  visibleRowIds = rows.map((r) => r.id);
  const tbody = $('#accountsBody');

  if (!rows.length) {
    const emptyMsg = currentFilter === 'all'
      ? '暂无账号，点击上方「+ 导入账号」开始。'
      : '当前筛选下没有匹配的账号。';
    tbody.innerHTML = `<tr><td colspan="6" class="empty">${emptyMsg}</td></tr>`;
    $('#checkAll').checked = false;
    updateSelectionUI();
    return;
  }

  tbody.innerHTML = rows.map((acc) => {
    const isRunning = ['running', 'queued', 'retry_wait'].includes(acc.status);
    const primaryBtn = isRunning
      ? ''
      : `<button class="btn sm ${acc.has_session ? '' : 'primary'}" data-run-one="${esc(acc.id)}">${acc.status === 'failed' ? '重试' : acc.has_session ? '重登' : '获取'}</button>`;
    return `
      <tr class="${selectedIds.has(acc.id) ? 'row-selected' : ''}">
        <td><input type="checkbox" class="row-check" data-id="${esc(acc.id)}" ${selectedIds.has(acc.id) ? 'checked' : ''}></td>
        <td>
          <div class="email-line">
            <span class="email-link" data-logs="${esc(acc.id)}" title="${esc(acc.email)}（点击查看日志）">${esc(acc.email)}</span>
            <button class="btn ghost xs" style="flex-shrink:0" data-copy-email="${esc(acc.email)}" title="复制邮箱">复制</button>
          </div>
          <div class="badge-strip">
            ${acc.rebound_at ? `<span class="mini-badge" style="background:rgba(34,197,94,.16);color:#86efac;border-color:rgba(34,197,94,.35)" title="换绑时间: ${esc(fmtTime(acc.rebound_at))}">已换2FA</span>` : '<span class="mini-badge" style="opacity:.6">未换2FA</span>'}
            ${acc.export_count > 0 ? `<span class="mini-badge" style="background:rgba(59,130,246,.16);color:#93c5fd;border-color:rgba(59,130,246,.35)" title="最近导出: ${esc(fmtTime(acc.exported_at))}">已导 ×${acc.export_count}</span>` : '<span class="mini-badge" style="opacity:.5">未导出</span>'}
            ${acc.note ? `<span class="mini-badge note-badge" data-edit-note="${esc(acc.id)}" title="点击修改出货备注">📝 ${esc(acc.note)}</span>` : `<span class="mini-badge note-badge empty-note" data-edit-note="${esc(acc.id)}" title="添加出货备注">+备注</span>`}
          </div>
        </td>
        <td>${renderPlanCell(acc)}</td>
        <td>${statusPill(acc)}${statusSubline(acc)}</td>
        <td class="muted nowrap-sub">${esc(fmtTime(acc.updated_at))}</td>
        <td>
          <div class="row-actions-nowrap">
            ${primaryBtn}
            ${!isRunning && acc.has_cookie ? `<button class="btn sm good" data-refresh-one="${esc(acc.id)}" title="使用已保存 Cookie 1秒极速刷新 Session 和套餐">1s刷新</button>` : ''}
            ${!isRunning ? `<button class="btn sm amber" data-rebind-one="${esc(acc.id)}" title="纯协议换绑 2FA（清对话 + 全登出 + 自动重拿 Session）">换2FA</button>` : ''}
            ${acc.has_session ? `<button class="btn sm primary" data-view-session="${esc(acc.id)}" title="查看完整 Session / accessToken / Cookie">Session</button>` : ''}
            <button class="btn sm" data-copy-3part="${esc(acc.id)}" title="一键复制 账密2FA（不计导出次数）">账密</button>
            <button class="btn sm" data-material="${esc(acc.id)}" title="查看原始素材与实时 6 位 2FA 验证码">素材/2FA</button>
            <button class="btn sm" data-logs="${esc(acc.id)}" title="查看该账号实时运行日志">日志</button>
            <button class="btn sm ghost" data-row-menu="${esc(acc.id)}" title="更多单号操作（刷新套餐 / 清对话 / 踢设备 / 导出状态 / 删除）">⋯</button>
          </div>
        </td>
      </tr>
    `;
  }).join('');

  $('#checkAll').checked = visibleRowIds.length > 0 && visibleRowIds.every((id) => selectedIds.has(id));
  updateSelectionUI();
}

function scheduleReload() {
  clearTimeout(reloadTimer);
  reloadTimer = setTimeout(() => {
    api('/api/overview').then(renderOverview).catch(() => {});
    loadAccounts().catch(() => {});
  }, 160);
}

// ---------------- Import & Workbench Batch Handlers ----------------

function openImportModal() {
  $('#importModal').showModal();
  setTimeout(() => $('#importText')?.focus(), 40);
}
$('#btnOpenImportModal')?.addEventListener('click', openImportModal);
$('#importModal')?.addEventListener('click', (e) => {
  if (e.target === $('#importModal')) $('#importModal').close();
});
$('#importText').addEventListener('input', updateImportCounter);
$('#btnClearImport').addEventListener('click', () => { $('#importText').value = ''; updateImportCounter(); });
$('#chkImportSessionOnly')?.addEventListener('change', updateSelectionUI);

async function doImport(autoRun) {
  const text = $('#importText').value;
  const sessionOnly = Boolean($('#chkImportSessionOnly')?.checked);
  const res = await api('/api/accounts/import', { method: 'POST', body: JSON.stringify({ text }) });
  $('#importHint').textContent = `新增 ${res.inserted} · 更新 ${res.updated}${res.invalid ? ` · 无效 ${res.invalid}` : ''}`;
  $('#importText').value = '';
  updateImportCounter();
  if ($('#importModal')?.open) $('#importModal').close();

  if (autoRun && res.parsed > 0) {
    const conc = Number($('#barConc')?.value) || 3;
    const retry = Number($('#barRetry')?.value ?? 2);
    if (sessionOnly) {
      const r = await api('/api/batch/start', {
        method: 'POST',
        body: JSON.stringify({ account_ids: res.imported_ids || [], mode: 'login', concurrency: conc, retry_limit: retry, append: true }),
      });
      toastQueued(r, 'batch', `已导入 ${res.parsed} 个账号，开始仅拿 Session`, '登录');
    } else {
      const r = await api('/api/rebind/start', {
        method: 'POST',
        body: JSON.stringify({ account_ids: res.imported_ids || [], scope: 'unrebound', only_unrebound: true, concurrency: conc, retry_limit: retry, append: true }),
      });
      toastQueued(r, 'rebind', `已导入 ${res.parsed} 个账号，开始一键换2FA并拿Session`, '换2FA');
    }
  } else {
    toast(`已导入 ${res.parsed} 个账号（新增 ${res.inserted} · 更新 ${res.updated}）`);
  }
  scheduleReload();
}
$('#btnImport').addEventListener('click', () => doImport(false).catch((e) => toast(e.message)));
$('#btnImportAndRun').addEventListener('click', () => doImport(true).catch((e) => toast(e.message)));

$('#btnRunRebind').addEventListener('click', async () => {
  try {
    const ids = selectedIds.size ? Array.from(selectedIds) : [];
    const onlyUnrebound = Boolean($('#chkOnlyUnrebound')?.checked);
    const conc = Number($('#barConc')?.value) || 3;
    const retry = Number($('#barRetry')?.value ?? 2);
    const r = await api('/api/rebind/start', {
      method: 'POST',
      body: JSON.stringify({
        account_ids: ids,
        scope: currentFilter,
        only_unrebound: ids.length ? false : onlyUnrebound,
        concurrency: conc,
        retry_limit: retry,
        append: ids.length > 0,
      }),
    });
    toastQueued(r, 'rebind', `已启动换 2FA 流水线（${conc} 并发）`, '换2FA');
  } catch (e) { toast(e.message); }
});

$('#btnRunLogin').addEventListener('click', async () => {
  try {
    const ids = selectedIds.size ? Array.from(selectedIds) : [];
    const conc = Number($('#barConc')?.value) || 3;
    const retry = Number($('#barRetry')?.value ?? 2);
    const r = await api('/api/batch/start', {
      method: 'POST',
      body: JSON.stringify({
        account_ids: ids,
        scope: currentFilter,
        mode: 'login',
        concurrency: conc,
        retry_limit: retry,
        append: ids.length > 0,
      }),
    });
    toastQueued(r, 'batch', `已启动拿 Session（${conc} 并发）`, '登录');
  } catch (e) { toast(e.message); }
});

$('#btnRunRefresh').addEventListener('click', async () => {
  try {
    const ids = selectedIds.size ? Array.from(selectedIds) : [];
    const conc = Math.max(1, Number($('#barConc')?.value) || 5);
    const r = await api('/api/batch/start', {
      method: 'POST',
      body: JSON.stringify({
        account_ids: ids,
        scope: currentFilter,
        mode: 'refresh',
        concurrency: conc,
        append: ids.length > 0,
      }),
    });
    toastQueued(r, 'batch', '已启动 1s 极速 Cookie 刷新', '刷Cookie');
  } catch (e) { toast(e.message); }
});

// ---------------- Export Controls ----------------

$('#expTakeLimit')?.addEventListener('input', updateSelectionUI);
$('#chkExpOnlyUnexported')?.addEventListener('change', updateSelectionUI);
$('#chkExpOnlyRebound')?.addEventListener('change', updateSelectionUI);
$$('.exp-limit-preset').forEach((btn) => {
  btn.addEventListener('click', () => {
    if ($('#expTakeLimit')) $('#expTakeLimit').value = btn.dataset.limit || '0';
    updateSelectionUI();
  });
});

$('#btnQuickCopyExport').addEventListener('click', async () => {
  try {
    const ids = selectedIds.size ? Array.from(selectedIds) : [];
    const onlyUnexp = Boolean($('#chkExpOnlyUnexported')?.checked);
    const onlyReb = Boolean($('#chkExpOnlyRebound')?.checked);
    const takeLimit = ids.length ? 0 : Math.max(0, Number($('#expTakeLimit')?.value) || 0);
    const note = $('#expShipNote')?.value.trim() || null;
    const fmt = currentFilter === 'plus' ? 'plus_accounts' : currentFilter === 'free' ? 'free_accounts' : 'accounts_2fa';
    const res = await api('/api/export', {
      method: 'POST',
      body: JSON.stringify({
        format: fmt,
        filter: currentFilter,
        account_ids: ids,
        only_unexported: ids.length === 0 ? onlyUnexp : false,
        only_rebound: ids.length === 0 ? onlyReb : false,
        limit: takeLimit,
        mark_exported: false,
        as_json: true,
      }),
    });
    if (!res.count || !String(res.text || '').trim()) {
      return toast('当前筛选下没有符合条件的可复制账号');
    }
    const ok = await copyText(res.text, `✅ 已复制 ${res.count} 个账密 2FA（并标记已导出 +1）`);
    if (ok && res.account_ids?.length) {
      const markBody = { account_ids: res.account_ids, exported: true };
      if (note) markBody.note = note;
      await api('/api/accounts/mark-exported', { method: 'POST', body: JSON.stringify(markBody) });
      selectedIds.clear();
      scheduleReload();
    }
  } catch (e) { toast(e.message); }
});

$('#btnOpenExportModal').addEventListener('click', () => {
  const fmtMap = { plus: 'plus_accounts', free: 'free_accounts', rebound: 'rebound_accounts' };
  const fmt = fmtMap[currentFilter] || 'accounts_2fa';
  openExportModal(
    fmt,
    Boolean($('#chkExpOnlyUnexported')?.checked),
    Boolean($('#chkExpOnlyRebound')?.checked),
  );
});

$('#btnExportCsv').addEventListener('click', async () => {
  const resp = await fetch('/api/export', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      format: 'csv',
      filter: currentFilter,
      account_ids: Array.from(selectedIds),
    }),
  });
  if (!resp.ok) return toast('导出 CSV 失败');
  const blob = await resp.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'gpt-2fa-porter-ledger.csv';
  a.click();
  URL.revokeObjectURL(a.href);
  toast('已开始下载对账单 CSV');
});

// ---------------- Checked Selection Toolbar & Batch Ops ----------------

async function runAccountsBatchOps(ids, action, label) {
  if (!ids.length) return;
  try {
    toast(`正在执行${label} (${ids.length} 个)…`);
    const res = await api('/api/accounts/ops', {
      method: 'POST',
      body: JSON.stringify({ account_ids: ids, action, concurrency: 3 }),
    });
    toast(`${label}完成：成功 ${res.succeeded} · 失败 ${res.failed}`);
    scheduleReload();
  } catch (e) { toast(e.message); }
}

$('#btnSelClear')?.addEventListener('click', () => {
  selectedIds.clear();
  lastCheckedId = null;
  $$('.row-check').forEach((cb) => { cb.checked = false; cb.closest('tr')?.classList.remove('row-selected'); });
  if ($('#checkAll')) $('#checkAll').checked = false;
  updateSelectionUI();
});
$('#btnSelLogin')?.addEventListener('click', async () => {
  try {
    const ids = Array.from(selectedIds);
    const r = await api('/api/batch/start', { method: 'POST', body: JSON.stringify({ account_ids: ids, mode: 'login', concurrency: 3, retry_limit: 2, append: true }) });
    toastQueued(r, 'batch', `已启动重登拿 Session (${ids.length} 个)`, '登录');
  } catch (e) { toast(e.message); }
});
$('#btnSelRefresh')?.addEventListener('click', async () => {
  try {
    const ids = Array.from(selectedIds);
    const r = await api('/api/batch/start', { method: 'POST', body: JSON.stringify({ account_ids: ids, mode: 'refresh', concurrency: 5, append: true }) });
    toastQueued(r, 'batch', `已启动 1s 刷 Cookie (${ids.length} 个)`, '刷Cookie');
  } catch (e) { toast(e.message); }
});
$('#btnSelRebind')?.addEventListener('click', async () => {
  try {
    const ids = Array.from(selectedIds);
    const r = await api('/api/rebind/start', { method: 'POST', body: JSON.stringify({ account_ids: ids, only_unrebound: false, concurrency: 2, append: true }) });
    toastQueued(r, 'rebind', `已启动批量换 2FA (+重登，${ids.length} 个)`, '换2FA');
  } catch (e) { toast(e.message); }
});
$('#btnSelSyncPlan')?.addEventListener('click', () => runAccountsBatchOps(Array.from(selectedIds), 'plan', '刷新套餐'));
$('#btnSelClearChats')?.addEventListener('click', () => {
  if (confirm(`确定清空已选 ${selectedIds.size} 个账号的全部 ChatGPT 对话记录？`)) {
    runAccountsBatchOps(Array.from(selectedIds), 'clear_conversations', '清空对话');
  }
});
$('#btnSelLogoutAll')?.addEventListener('click', () => {
  if (confirm(`确定踢出已选 ${selectedIds.size} 个账号的全部设备（旧 Session 将作废清理）？`)) {
    runAccountsBatchOps(Array.from(selectedIds), 'logout_all', '全设备登出');
  }
});
$('#btnSelMarkExp')?.addEventListener('click', async () => {
  try {
    await api('/api/accounts/mark-exported', { method: 'POST', body: JSON.stringify({ account_ids: Array.from(selectedIds), exported: true }) });
    toast(`已标记 ${selectedIds.size} 个为已导出`);
    scheduleReload();
  } catch (e) { toast(e.message); }
});
$('#btnSelMarkUnexp')?.addEventListener('click', async () => {
  try {
    await api('/api/accounts/mark-exported', { method: 'POST', body: JSON.stringify({ account_ids: Array.from(selectedIds), exported: false }) });
    toast(`已重置 ${selectedIds.size} 个为未导出`);
    scheduleReload();
  } catch (e) { toast(e.message); }
});
$('#btnSelExport')?.addEventListener('click', () => openExportModal('accounts_2fa', false, false));

$('#btnStopAny').addEventListener('click', async () => {
  try {
    await Promise.all([
      api('/api/batch/stop', { method: 'POST', body: '{}' }).catch(() => {}),
      api('/api/rebind/stop', { method: 'POST', body: '{}' }).catch(() => {}),
    ]);
    toast('已发送停止指令');
  } catch (e) { toast(e.message); }
});

$('#btnDeleteSelected').addEventListener('click', async () => {
  if (!selectedIds.size) return;
  if (!confirm(`确定删除已勾选的 ${selectedIds.size} 个账号？`)) return;
  try {
    const res = await api('/api/accounts/delete', { method: 'POST', body: JSON.stringify({ account_ids: Array.from(selectedIds) }) });
    selectedIds.clear();
    toast(`已删除 ${res.deleted} 个账号`);
    await loadAccounts();
  } catch (e) { toast(e.message); }
});

$('#searchInput').addEventListener('input', () => {
  clearTimeout(reloadTimer);
  reloadTimer = setTimeout(() => loadAccounts().catch(() => {}), 220);
});

$('#checkAll').addEventListener('change', (e) => {
  const checked = e.target.checked;
  for (const id of visibleRowIds) {
    if (checked) selectedIds.add(id);
    else selectedIds.delete(id);
  }
  $$('.row-check').forEach((cb) => {
    cb.checked = checked;
    cb.closest('tr')?.classList.toggle('row-selected', checked);
  });
  updateSelectionUI();
});

async function copyAccount3Part(id) {
  const mat = await api(`/api/accounts/${encodeURIComponent(id)}/material`);
  await copyText(mat.line_3part, '已复制 账密2FA（不计导出次数）');
}

async function triggerSingleRefresh(id) {
  const r = await api('/api/batch/start', {
    method: 'POST',
    body: JSON.stringify({ account_ids: [id], mode: 'refresh', concurrency: 1, append: true }),
  });
  toastQueued(r, 'batch', '已启动 1s 刷 Cookie', '刷Cookie');
}

// ---------------- Table Row Clicks & Floating Menu ----------------

$('#accountsBody').addEventListener('click', async (e) => {
  const cb = e.target.closest('.row-check');
  if (cb) {
    const id = cb.dataset.id;
    if (e.shiftKey && lastCheckedId && visibleRowIds.includes(lastCheckedId) && visibleRowIds.includes(id)) {
      const a = visibleRowIds.indexOf(lastCheckedId);
      const b = visibleRowIds.indexOf(id);
      const [lo, hi] = a < b ? [a, b] : [b, a];
      for (let i = lo; i <= hi; i += 1) {
        if (cb.checked) selectedIds.add(visibleRowIds[i]);
        else selectedIds.delete(visibleRowIds[i]);
      }
      $$('.row-check').forEach((box) => {
        const chk = selectedIds.has(box.dataset.id);
        box.checked = chk;
        box.closest('tr')?.classList.toggle('row-selected', chk);
      });
    } else {
      if (cb.checked) selectedIds.add(id);
      else selectedIds.delete(id);
      cb.closest('tr')?.classList.toggle('row-selected', cb.checked);
    }
    lastCheckedId = id;
    $('#checkAll').checked = visibleRowIds.length > 0 && visibleRowIds.every((x) => selectedIds.has(x));
    updateSelectionUI();
    return;
  }

  const copyEmail = e.target.closest('[data-copy-email]');
  if (copyEmail) { copyText(copyEmail.dataset.copyEmail, '已复制邮箱'); return; }

  const editNote = e.target.closest('[data-edit-note]');
  if (editNote) {
    const id = editNote.dataset.editNote;
    const row = currentRows.find((r) => r.id === id);
    const next = prompt('请输入出货/客户备注（留空清除）：', row?.note || '');
    if (next === null) return;
    try {
      await api(`/api/accounts/${encodeURIComponent(id)}/note`, { method: 'POST', body: JSON.stringify({ note: next.trim() }) });
      toast(next.trim() ? '出货备注已保存' : '已清除备注');
      await loadAccounts();
    } catch (err) { toast(err.message); }
    return;
  }

  const runOne = e.target.closest('[data-run-one]');
  if (runOne) {
    try {
      const r = await api('/api/batch/start', { method: 'POST', body: JSON.stringify({ account_ids: [runOne.dataset.runOne], mode: 'login', concurrency: 1, retry_limit: 2, append: true }) });
      toastQueued(r, 'batch', '已启动获取 Session', '登录');
    } catch (err) { toast(err.message); }
    return;
  }

  const rebindOne = e.target.closest('[data-rebind-one]');
  if (rebindOne) {
    try {
      const r = await api('/api/rebind/start', { method: 'POST', body: JSON.stringify({ account_ids: [rebindOne.dataset.rebindOne], only_unrebound: false, concurrency: 1, append: true }) });
      toastQueued(r, 'rebind', '已启动换绑 2FA 并重拿 Session', '换2FA');
    } catch (err) { toast(err.message); }
    return;
  }

  const viewSess = e.target.closest('[data-view-session]');
  if (viewSess) {
    try {
      activeSessionData = await api(`/api/accounts/${encodeURIComponent(viewSess.dataset.viewSession)}/session`);
      $('#sessionModalTitle').textContent = `Session · ${activeSessionData.email}`;
      $('#sessionMetaStrip').innerHTML = `
        <div><span>套餐</span><b>${esc((activeSessionData.plan_type || '—').toUpperCase())}</b></div>
        <div><span>Session 到期</span><b>${esc(fmtTime(activeSessionData.expires))}</b></div>
        <div><span>获取时间</span><b>${esc(fmtTime(activeSessionData.fetched_at))}</b></div>
        <div><span>session-token</span><b>${activeSessionData.session_token ? '已保存（可1s刷新）' : '未捕获'}</b></div>
      `;
      $('#sessionJsonPre').textContent = JSON.stringify(activeSessionData.session || activeSessionData, null, 2);
      $('#sessionModal').showModal();
    } catch (err) { toast(err.message); }
    return;
  }

  const copy3PartBtn = e.target.closest('[data-copy-3part]');
  if (copy3PartBtn) {
    copyAccount3Part(copy3PartBtn.dataset.copy3part).catch((err) => toast(err.message));
    return;
  }

  const refreshOne = e.target.closest('[data-refresh-one]');
  if (refreshOne) {
    triggerSingleRefresh(refreshOne.dataset.refreshOne).catch((err) => toast(err.message));
    return;
  }

  const matBtn = e.target.closest('[data-material]');
  if (matBtn) { openMaterialModal(matBtn.dataset.material); return; }

  const logBtn = e.target.closest('[data-logs]');
  if (logBtn) { openLogsModal(logBtn.dataset.logs); return; }

  const menuBtn = e.target.closest('[data-row-menu]');
  if (menuBtn) {
    e.stopPropagation();
    const id = menuBtn.dataset.rowMenu;
    const acc = currentRows.find((r) => r.id === id);
    if (acc) openRowMenu(acc, menuBtn);
  }
});

let activeRowMenuId = null;

function closeRowMenu() {
  activeRowMenuId = null;
  const menu = $('#rowActionMenu');
  if (menu) {
    menu.hidden = true;
    menu.innerHTML = '';
  }
}

function openRowMenu(acc, anchorEl) {
  const menu = $('#rowActionMenu');
  if (!menu) return;
  if (activeRowMenuId === acc.id && !menu.hidden) {
    closeRowMenu();
    return;
  }
  activeRowMenuId = acc.id;
  const isRunning = ['running', 'queued', 'retry_wait'].includes(acc.status);
  menu.innerHTML = `
    <button class="row-menu-item" data-menu-act="copy3part"><span>📋 复制账密 2FA</span><small>不计次数</small></button>
    <button class="row-menu-item" data-menu-act="login" ${isRunning ? 'disabled' : ''}><span>🔄 重登拿 Session</span></button>
    <button class="row-menu-item" data-menu-act="refresh" ${isRunning || !acc.has_cookie ? 'disabled' : ''}><span>⚡ 1s 刷 Cookie</span>${!acc.has_cookie ? '<small>无Cookie</small>' : ''}</button>
    <button class="row-menu-item" data-menu-act="rebind" ${isRunning ? 'disabled' : ''}><span>🔐 换绑 2FA</span><small>全登出+重拿</small></button>
    <div class="row-menu-sep"></div>
    <button class="row-menu-item" data-menu-act="ops_plan" ${!acc.has_session ? 'disabled' : ''}><span>🔎 刷新套餐 / 到期</span></button>
    <button class="row-menu-item" data-menu-act="ops_clear" ${!acc.has_session ? 'disabled' : ''}><span>🧹 清空 ChatGPT 对话</span></button>
    <button class="row-menu-item" data-menu-act="ops_logout" ${!acc.has_session ? 'disabled' : ''}><span>🚪 踢出全部设备</span></button>
    <div class="row-menu-sep"></div>
    <button class="row-menu-item" data-menu-act="note"><span>📝 ${acc.note ? '修改出货备注' : '添加出货备注'}</span></button>
    <button class="row-menu-item" data-menu-act="toggle_export"><span>${acc.export_count > 0 ? '↩️ 标为未导出' : '✅ 标为已导出 (+1)'}</span></button>
    <button class="row-menu-item" data-menu-act="logs"><span>📜 查看运行日志</span></button>
    <button class="row-menu-item danger" data-menu-act="del"><span>🗑️ 删除此账号</span></button>
  `;
  menu.hidden = false;
  const rect = anchorEl.getBoundingClientRect();
  const mw = menu.offsetWidth || 205;
  const mh = menu.offsetHeight || 340;
  const left = Math.max(8, Math.min(rect.right - mw, window.innerWidth - mw - 8));
  const openUp = rect.bottom + mh + 10 > window.innerHeight && rect.top > mh;
  const top = openUp ? Math.max(8, rect.top - mh - 6) : Math.min(rect.bottom + 6, window.innerHeight - mh - 8);
  menu.style.left = `${left}px`;
  menu.style.top = `${top}px`;
}

$('#rowActionMenu')?.addEventListener('click', async (e) => {
  const item = e.target.closest('[data-menu-act]');
  if (!item || item.disabled || !activeRowMenuId) return;
  const act = item.dataset.menuAct;
  const id = activeRowMenuId;
  const acc = currentRows.find((r) => r.id === id);
  closeRowMenu();

  try {
    if (act === 'copy3part') {
      await copyAccount3Part(id);
    } else if (act === 'login') {
      const r = await api('/api/batch/start', { method: 'POST', body: JSON.stringify({ account_ids: [id], mode: 'login', concurrency: 1, retry_limit: 2, append: true }) });
      toastQueued(r, 'batch', '已启动重登获取 Session', '登录');
    } else if (act === 'refresh') {
      await triggerSingleRefresh(id);
    } else if (act === 'rebind') {
      const r = await api('/api/rebind/start', { method: 'POST', body: JSON.stringify({ account_ids: [id], only_unrebound: false, concurrency: 1, append: true }) });
      toastQueued(r, 'rebind', '已启动换绑 2FA 并重拿 Session', '换2FA');
    } else if (act === 'ops_plan') {
      await runAccountsBatchOps([id], 'plan', '刷新套餐');
    } else if (act === 'ops_clear') {
      if (confirm(`确定清空 ${acc?.email || '该账号'} 的所有对话记录？`)) {
        await runAccountsBatchOps([id], 'clear_conversations', '清空对话');
      }
    } else if (act === 'ops_logout') {
      if (confirm(`确定踢出 ${acc?.email || '该账号'} 的全部设备登录态（会清理当前 Session）？`)) {
        await runAccountsBatchOps([id], 'logout_all', '全设备登出');
      }
    } else if (act === 'note') {
      const next = prompt('请输入出货/客户备注（留空清除）：', acc?.note || '');
      if (next === null) return;
      await api(`/api/accounts/${encodeURIComponent(id)}/note`, { method: 'POST', body: JSON.stringify({ note: next.trim() }) });
      toast(next.trim() ? '出货备注已保存' : '已清除备注');
      await loadAccounts();
    } else if (act === 'toggle_export') {
      const makeExp = !((acc?.export_count || 0) > 0);
      await api('/api/accounts/mark-exported', { method: 'POST', body: JSON.stringify({ account_ids: [id], exported: makeExp }) });
      toast(makeExp ? '已标为已导出 (+1)' : '已重置为未导出');
      scheduleReload();
    } else if (act === 'logs') {
      openLogsModal(id);
    } else if (act === 'del') {
      if (confirm(`确定删除账号 ${acc?.email || ''}？`)) {
        await api(`/api/accounts/${encodeURIComponent(id)}`, { method: 'DELETE' });
        selectedIds.delete(id);
        toast('已删除');
        await loadAccounts();
      }
    }
  } catch (err) { toast(err.message); }
});

document.addEventListener('click', (e) => {
  if (!e.target.closest('#rowActionMenu') && !e.target.closest('[data-row-menu]')) closeRowMenu();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeRowMenu();
});
window.addEventListener('scroll', closeRowMenu, { passive: true });
$('.table-wrap')?.addEventListener('scroll', closeRowMenu, { passive: true });

// ---------------- Pure-Text Copy & Export Modal ----------------

let exportPreviewIds = [];
function openExportModal(defaultFmt = 'accounts_2fa', onlyUnexported = true, onlyRebound = true) {
  $('#exportModalFormat').value = defaultFmt;
  $('#exportModalOnlyUnexported').checked = Boolean(onlyUnexported);
  if ($('#exportModalOnlyRebound')) $('#exportModalOnlyRebound').checked = Boolean(onlyRebound);
  if ($('#exportModalLimit')) $('#exportModalLimit').value = $('#expTakeLimit')?.value || '0';
  if ($('#exportModalNote')) $('#exportModalNote').value = $('#expShipNote')?.value || '';
  $('#exportModal').showModal();
  refreshExportPreview().catch((e) => toast(e.message));
}

async function refreshExportPreview() {
  const fmt = $('#exportModalFormat').value;
  const onlyUnexported = $('#exportModalOnlyUnexported').checked;
  const onlyRebound = Boolean($('#exportModalOnlyRebound')?.checked);
  const limit = selectedIds.size ? 0 : Math.max(0, Number($('#exportModalLimit')?.value) || 0);
  const data = await api('/api/export', {
    method: 'POST',
    body: JSON.stringify({
      format: fmt,
      filter: currentFilter,
      account_ids: selectedIds.size ? Array.from(selectedIds) : [],
      only_unexported: onlyUnexported,
      only_rebound: onlyRebound,
      limit,
      mark_exported: false,
      as_json: true,
    }),
  });
  exportPreviewIds = data.account_ids || [];
  $('#exportModalCount').textContent = `共 ${data.count || 0} 条${selectedIds.size ? ' (已选)' : limit > 0 ? ` (限前 ${limit})` : ''}`;
  $('#exportModalText').value = data.text || '';
}

$('#exportModalFormat').addEventListener('change', () => refreshExportPreview().catch((e) => toast(e.message)));
$('#exportModalOnlyUnexported').addEventListener('change', () => refreshExportPreview().catch((e) => toast(e.message)));
$('#exportModalOnlyRebound')?.addEventListener('change', () => refreshExportPreview().catch((e) => toast(e.message)));
$('#exportModalLimit')?.addEventListener('input', () => refreshExportPreview().catch((e) => toast(e.message)));

$('#btnExportModalCopyMark').addEventListener('click', async () => {
  const txt = $('#exportModalText').value;
  if (!txt.trim()) return toast('没有可复制的内容');
  const note = $('#exportModalNote')?.value.trim() || null;
  const ok = await copyText(txt, `已复制 ${exportPreviewIds.length} 条并标记已导出 (+1)`);
  if (ok && exportPreviewIds.length) {
    const body = { account_ids: exportPreviewIds, exported: true };
    if (note) body.note = note;
    await api('/api/accounts/mark-exported', { method: 'POST', body: JSON.stringify(body) }).catch(() => {});
    scheduleReload();
    await refreshExportPreview().catch(() => {});
  }
});
$('#btnExportModalCopyOnly').addEventListener('click', () => {
  const txt = $('#exportModalText').value;
  if (!txt.trim()) return toast('没有可复制的内容');
  copyText(txt, `已复制 ${exportPreviewIds.length} 条（不计次数）`);
});
$('#btnExportModalDownload').addEventListener('click', async () => {
  const fmt = $('#exportModalFormat').value;
  const onlyUnexported = $('#exportModalOnlyUnexported').checked;
  const onlyRebound = Boolean($('#exportModalOnlyRebound')?.checked);
  const limit = selectedIds.size ? 0 : Math.max(0, Number($('#exportModalLimit')?.value) || 0);
  const note = $('#exportModalNote')?.value.trim() || null;
  const body = {
    format: fmt,
    filter: currentFilter,
    account_ids: selectedIds.size ? Array.from(selectedIds) : [],
    only_unexported: onlyUnexported,
    only_rebound: onlyRebound,
    limit,
    mark_exported: true,
  };
  if (note) body.note = note;
  const resp = await fetch('/api/export', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!resp.ok) return toast('导出失败');
  const blob = await resp.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = fmt === 'json' ? 'chatgpt-sessions.json' : `gpt-${fmt}.txt`;
  a.click();
  URL.revokeObjectURL(a.href);
  toast('已下载并标记已导出 (+1)');
  scheduleReload();
  await refreshExportPreview().catch(() => {});
});

// ---------------- Session, Material/2FA, Logs Modals ----------------

$('#btnCopyAccess').addEventListener('click', () => activeSessionData && copyText(activeSessionData.accessToken, '已复制 accessToken'));
$('#btnCopyCookie').addEventListener('click', () => activeSessionData && copyText(activeSessionData.session_token, '已复制 session-token Cookie'));
$('#btnCopyJson').addEventListener('click', () => activeSessionData && copyText(JSON.stringify(activeSessionData.session || activeSessionData, null, 2), '已复制完整 JSON'));

function renderMaterialTotp() {
  if (!activeMaterialData) return;
  const rem = 30 - (Math.floor(Date.now() / 1000) % 30);
  $('#matTotpCode').textContent = activeMaterialData.totp_code || '------';
  $('#matTotpCountdown').textContent = `剩余 ${rem}s`;
  $('#matTotpCountdown').className = `pill ${rem <= 5 ? 'bad' : rem <= 10 ? 'warn' : 'good'}`;
  $('#matTotpBar').style.width = `${Math.round((rem / 30) * 100)}%`;
  if (rem === 30 && activeMaterialAccountId && $('#materialModal').open) {
    refreshMaterialData(activeMaterialAccountId).catch(() => {});
  }
}

async function refreshMaterialData(accountId) {
  const data = await api(`/api/accounts/${encodeURIComponent(accountId)}/material`);
  activeMaterialData = data;
  $('#materialModalTitle').textContent = `原始素材 & 实时 2FA · ${data.email}`;
  $('#matRawPre').textContent = data.raw_material || data.line_3part || '';
  const urlBtn = $('#btnOpenExtraUrl');
  if (data.extra_url) { urlBtn.href = data.extra_url; urlBtn.hidden = false; }
  else { urlBtn.hidden = true; }
  renderMaterialTotp();
}

function openMaterialModal(accountId) {
  activeMaterialAccountId = accountId;
  $('#materialModal').showModal();
  refreshMaterialData(accountId).catch((e) => toast(e.message));
  clearInterval(materialTotpTimer);
  materialTotpTimer = setInterval(renderMaterialTotp, 1000);
}
function closeMaterialModal() {
  clearInterval(materialTotpTimer);
  materialTotpTimer = null;
  $('#materialModal').close();
}
$('#btnCloseMaterial').addEventListener('click', closeMaterialModal);
$('#materialModal').addEventListener('click', (e) => { if (e.target === $('#materialModal')) closeMaterialModal(); });
$('#btnCopyTotpCode').addEventListener('click', () => copyText(activeMaterialData?.totp_code || '', '已复制 6 位 2FA 验证码'));
$('#btnCopy3Part').addEventListener('click', () => copyText(activeMaterialData?.line_3part || '', '已复制 账密2FA'));
$('#btnCopyRawMat').addEventListener('click', () => copyText(activeMaterialData?.raw_material || '', '已复制原始完整素材'));
$('#btnCopyMatEmail').addEventListener('click', () => copyText(activeMaterialData?.email || '', '已复制邮箱'));
$('#btnCopyMatPass').addEventListener('click', () => copyText(activeMaterialData?.password || '', '已复制密码'));
$('#btnCopyMatSecret').addEventListener('click', () => copyText(activeMaterialData?.totp_secret || '', '已复制 2FA 密钥'));

function classifyLog(line) {
  const l = String(line || '').toLowerCase();
  if (l.includes('[error]') || l.includes('失败') || l.includes('异常')) return 'err';
  if (l.includes('[warning]') || l.includes('重试') || l.includes('timeout')) return 'warn';
  if (l.includes('成功') || l.includes('已获取') || l.includes('✅')) return 'ok';
  return '';
}

async function fetchAccountLogs(accountId, silent = false) {
  const data = await api(`/api/accounts/${encodeURIComponent(accountId)}/logs`);
  $('#logsModalTitle').textContent = `运行日志 · ${data.email}`;
  const lines = (data.logs || []).map((l) => `[${fmtTime(l.created_at)}] [${l.level}] ${l.message}`);
  const box = $('#logsPre');
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  box.dataset.raw = lines.join('\n');
  box.innerHTML = lines.length
    ? lines.map((line) => `<span class="log-line ${classifyLog(line)}">${esc(line)}</span>`).join('')
    : '<span class="muted">暂无运行日志</span>';
  if (!silent || atBottom) box.scrollTop = box.scrollHeight;
}

function openLogsModal(accountId) {
  activeLogsAccountId = accountId;
  $('#logsModal').showModal();
  fetchAccountLogs(accountId).catch((e) => toast(e.message));
  clearInterval(activeLogsTimer);
  activeLogsTimer = setInterval(() => {
    if ($('#logsAutoFollow').checked && $('#logsModal').open && activeLogsAccountId) {
      fetchAccountLogs(activeLogsAccountId, true).catch(() => {});
    }
  }, 2000);
}
$('#btnCloseLogs').addEventListener('click', () => { clearInterval(activeLogsTimer); $('#logsModal').close(); });
$('#logsModal').addEventListener('close', () => clearInterval(activeLogsTimer));
$('#btnCopyLogs').addEventListener('click', () => copyText($('#logsPre').dataset.raw || '', '已复制全部日志'));

// ---------------- Tabs, Settings, Proxy Chain, API Docs ----------------

$$('.tab').forEach((btn) => btn.addEventListener('click', () => {
  $$('.tab').forEach((t) => t.classList.remove('active'));
  $$('.tab-panel').forEach((p) => p.classList.remove('active'));
  btn.classList.add('active');
  $(`#tab-${btn.dataset.tab}`).classList.add('active');
  if (btn.dataset.tab === 'settings') loadSettings().catch((e) => toast(e.message));
}));

async function loadSettings() {
  const [{ settings }, { chain }] = await Promise.all([api('/api/settings'), api('/api/proxy-chain')]);
  $('#cfgLocale').value = settings.browser_locale || '';
  $('#cfgUA').value = settings.fingerprint_ua || '';
  $('#cfgSentinelSv').value = settings.sentinel_sv || '';
  $('#cfgPowAttempts').value = settings.sentinel_max_pow_attempts || 500000;
  $('#cfgMaxConc').value = settings.max_concurrency || 5;
  $('#cfgRetry').value = settings.default_retry_limit ?? 2;
  $('#cfgTimeout').value = settings.request_timeout || 30;
  $('#cfgProxyPool').value = settings.proxy_pool || '';
  $('#cfgApiToken').placeholder = settings.api_token_configured ? '已配置（留空保持不变）' : '留空不校验 Bearer Token';
  if ($('#cfgWebuiPassword')) {
    $('#cfgWebuiPassword').placeholder = settings.webui_password_configured ? '已配置（留空保持不变）' : '留空仅本机免密访问';
  }
  renderChain(chain);
}

function renderChain(ch) {
  $('#chainFirstHop').value = ch.first_hop || '';
  $('#chainBasePort').value = ch.base_port || 31200;
  $('#chainUpstreams').value = (ch.upstreams || []).join('\n');
  $('#chainBadge').innerHTML = `<span class="dot"></span>${ch.running ? `运行中 · ${ch.active_count} 端口` : '未启用'}`;
  $('#chainBadge').className = `pill ${ch.running ? 'good' : 'muted'}`;
  $('#btnStopChain').hidden = !ch.running;
  $('#chainHint').textContent = ch.running && ch.local_proxies?.length
    ? `本地监听: ${ch.local_proxies[0]} ~ ${ch.local_proxies[ch.local_proxies.length - 1]}`
    : (ch.error || '');
}

$('#btnSaveSettings').addEventListener('click', async () => {
  try {
    const payload = {
      browser_locale: $('#cfgLocale').value,
      fingerprint_ua: $('#cfgUA').value,
      sentinel_sv: $('#cfgSentinelSv').value,
      sentinel_max_pow_attempts: Number($('#cfgPowAttempts').value) || 500000,
      max_concurrency: Number($('#cfgMaxConc').value) || 5,
      default_retry_limit: Number($('#cfgRetry').value) || 0,
      request_timeout: Number($('#cfgTimeout').value) || 30,
      proxy_pool: $('#cfgProxyPool').value,
    };
    const tok = $('#cfgApiToken').value.trim();
    if (tok) payload.api_token = tok;
    const wpwd = $('#cfgWebuiPassword')?.value.trim();
    if (wpwd) payload.webui_password = wpwd;
    await api('/api/settings', { method: 'POST', body: JSON.stringify(payload) });
    $('#cfgApiToken').value = '';
    if ($('#cfgWebuiPassword')) $('#cfgWebuiPassword').value = '';
    $('#settingsHint').textContent = '配置已保存';
    toast('配置已保存');
  } catch (e) { toast(e.message); }
});

$('#btnProbeProxies').addEventListener('click', async () => {
  const btn = $('#btnProbeProxies');
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = '并发探活中...';
  try {
    const res = await api('/api/proxies/probe', { method: 'POST', body: '{}' });
    toast(`探活完成：${res.healthy}/${res.total} 条代理可用（CF 脏出口已自动冷却）`);
    $('#settingsHint').textContent = `探活结果：${res.healthy}/${res.total} 可用`;
    api('/api/overview').then(renderOverview).catch(() => {});
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; btn.textContent = orig; }
});

$('#btnStartChain').addEventListener('click', async () => {
  try {
    const res = await api('/api/proxy-chain', {
      method: 'POST',
      body: JSON.stringify({
        enabled: true,
        first_hop: $('#chainFirstHop').value.trim(),
        base_port: Number($('#chainBasePort').value) || 31200,
        upstreams: $('#chainUpstreams').value,
        apply_to_pool: true,
      }),
    });
    renderChain(res.chain);
    await loadSettings();
    toast(`链式代理已启动：${res.chain.active_count} 个端口`);
  } catch (e) { toast(e.message); }
});
$('#btnStopChain').addEventListener('click', async () => {
  try {
    const res = await api('/api/proxy-chain', { method: 'POST', body: JSON.stringify({ enabled: false }) });
    renderChain(res.chain);
    toast('链式代理已停止');
  } catch (e) { toast(e.message); }
});

function initApiDocs() {
  const base = window.location.origin;
  $('#apiCurl1').textContent = `curl -X POST ${base}/api/v1/fetch \\\n  -H "Content-Type: application/json" \\\n  -d '{"line": "alice@example.com----YourPassword----JBSWY3DPEHPK3PXP"}'`;
  $('#apiCurl2').textContent = `curl -X POST ${base}/api/v1/refresh \\\n  -H "Content-Type: application/json" \\\n  -d '{"email": "alice@example.com"}'`;
  $('#apiCurl3').textContent = `curl ${base}/api/v1/session/alice@example.com`;
  $('#apiCurl4').textContent = `curl -X POST ${base}/api/v1/rebind-2fa \\\n  -H "Content-Type: application/json" \\\n  -d '{"email": "alice@example.com"}'`;
  $('#apiCurl5').textContent = `curl -X POST ${base}/api/v1/ops \\\n  -H "Content-Type: application/json" \\\n  -d '{"email": "alice@example.com", "action": "plan"}'`;
}
$$('[data-copy-target]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const pre = document.getElementById(btn.dataset.copyTarget);
    if (pre) copyText(pre.textContent, '已复制 curl 命令');
  });
});

document.addEventListener('keydown', (e) => {
  if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName)) {
    e.preventDefault();
    $('#searchInput')?.focus();
  }
});

// ---------------- SSE Connection ----------------

function connectSSE() {
  if (sse) sse.close();
  sse = new EventSource('/api/events');
  sse.addEventListener('open', () => {
    $('#sseBadge').innerHTML = '<span class="dot"></span>实时连接';
    $('#sseBadge').className = 'pill good';
  });
  sse.addEventListener('status', (e) => {
    try {
      const ov = JSON.parse(e.data);
      renderOverview(ov);
      const ver = ov.version ?? -1;
      if (ver !== lastLoadedVersion && $('#rowActionMenu')?.hidden !== false) {
        lastLoadedVersion = ver;
        clearTimeout(sseReloadTimer);
        sseReloadTimer = setTimeout(() => {
          loadAccounts().catch(() => {});
        }, 200);
      }
    } catch {}
  });
  sse.addEventListener('error', () => {
    $('#sseBadge').innerHTML = '<span class="dot"></span>重连中';
    $('#sseBadge').className = 'pill warn';
  });
}

// ---------------- Boot ----------------
initApiDocs();
api('/api/overview').then(renderOverview).catch(() => {});
loadAccounts().catch(() => {});
connectSSE();
