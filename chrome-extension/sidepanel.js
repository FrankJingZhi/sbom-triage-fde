/* Day 19–20：侧边栏主逻辑（MV3 严格 CSP：无内联脚本、无内联事件；渲染统一 textContent）。
 *
 * Day 20 新增：跨页面工单字段悬停高亮联动。
 *   协议：SBOM_HIGHLIGHT_FIELD {type,fieldKey,ticketId,action,label,seq} /
 *         SBOM_CLEAR_HIGHLIGHT {type,seq}；自增 seq + 40ms 防抖 + 同字段去重。
 *   清理出口：离开字段 / 离开工单列表 / 离开整个侧边栏 / window.blur /
 *   visibilitychange / 切换工单 / 切换筛选 / 退出登录 / 刷新列表。
 *
 * 后端契约唯一事实源：
 *   POST /api/auth/login  body {username, password}
 *        -> {access_token, token_type, user:{username, tenant_id, role, allowed_classifications}}
 *   GET  /api/tickets?action=&approval_source=   Authorization: Bearer <token>
 *        -> {items:[{id, tenant_id, cve_id, pkg_name, installed_version, action,
 *                    target_version, rationale, approval_source, approved_by, created_at}], total}
 *   严禁向 /api/tickets 传 tenant_id 等权限参数（后端 reject_forged_scope_params 一律 403）。
 */
'use strict';

const DEFAULT_BASE_URL = 'http://127.0.0.1:8000';
const STORAGE_KEY_BASE = 'sbom_fde_base_url';
const STORAGE_KEY_SESSION = 'sbom_fde_session';
const LEGACY_ORIGIN_RE = /^http:\/\/(127\.0\.0\.1|localhost):8090(\/|$)/;

/* 内置演示账号（与 backend/app/auth.py _DEMO_USERS 严格一致，仅本地演示） */
const DEMO_ACCOUNTS = {
  dev_team_a: { username: 'dev_team_a', password: 'dev123456' },
  sec_auditor: { username: 'sec_auditor', password: 'sec123456' }
};

const ACTION_META = {
  upgrade: { label: '版本升级', cls: 'badge-act-upgrade' },
  exempt_vex: { label: 'VEX 豁免', cls: 'badge-act-exempt' },
  mitigate: { label: '缓解措施', cls: 'badge-act-mitigate' }
};
const SOURCE_META = {
  auto_approved: { label: '自动放行', cls: 'badge-src-auto' },
  human_approved: { label: '人工审批', cls: 'badge-src-human' }
};
const ROLE_LABELS = { dev_team_a: '研发团队', sec_auditor: '安全审计' };

/* Day 20：悬停联动 5 字段（键名与 GET /api/tickets 扁平字段严格一致，单一事实源） */
const HIGHLIGHT_FIELD_META = {
  cve_id: { label: 'CVE 编号' },
  pkg_name: { label: '受影响组件' },
  action: { label: '处置动作' },
  target_version: { label: '目标修复版本' },
  rationale: { label: '处置说明' }
};
const HIGHLIGHT_DEBOUNCE_MS = 40;

const state = {
  baseUrl: DEFAULT_BASE_URL,
  session: null,          /* {access_token, username, role, tenant_id} */
  tickets: [],
  loadingTickets: false,
  loggingIn: false,
  backfillingId: null,    /* 正在回填的工单 id（同一时刻仅允许一个） */
  backfillReceipts: {}    /* 工单 id -> {ok, filledFields, missingFields, message} */
};

const $ = (id) => document.getElementById(id);

/* ---------- 基础 UI 工具（全部 textContent，杜绝 innerHTML） ---------- */
function showError(message) {
  const el = $('sp-error-banner');
  el.textContent = message;
  el.hidden = !message;
}
function showNotice(message) {
  const el = $('sp-notice-banner');
  el.textContent = message;
  el.hidden = !message;
}
function setInlineStatus(id, message, isErr) {
  const el = $(id);
  el.textContent = message || '';
  el.classList.toggle('err', Boolean(isErr));
}

/* ---------- 会话持久化 ---------- */
async function persistSession(session) {
  await chrome.storage.local.set({ [STORAGE_KEY_SESSION]: session });
}
async function clearSessionStorage() {
  await chrome.storage.local.remove(STORAGE_KEY_SESSION);
}
function applySession(session) {
  state.session = session;
  const loggedIn = Boolean(session && session.access_token);
  $('sp-login-section').hidden = loggedIn;
  $('sp-session-section').hidden = !loggedIn;
  if (loggedIn) {
    const roleLabel = ROLE_LABELS[session.role] || session.role || '未知角色';
    $('sp-identity-badge').textContent =
      `${session.username} ｜ ${roleLabel}（${session.role}）｜ 租户 ${session.tenant_id}`;
  } else {
    $('sp-identity-badge').textContent = '未登录';
  }
}
function clearTickets() {
  forceClearHighlight(); /* Day 20：清空列表（退出登录/401）强制清除高亮 */
  state.tickets = [];
  state.backfillingId = null;
  state.backfillReceipts = {};
  renderTickets();
}

/* ---------- 后端请求 ---------- */
function apiUrl(path) {
  return state.baseUrl.replace(/\/+$/, '') + path;
}
async function readErrorDetail(resp) {
  try {
    const body = await resp.json();
    if (body && typeof body.detail === 'string') return body.detail;
    if (body && body.detail != null) return JSON.stringify(body.detail);
  } catch (_e) { /* 非 JSON 错误体，保留状态码描述 */ }
  return '';
}

async function login(username, password) {
  if (state.loggingIn) return;
  state.loggingIn = true;
  $('sp-login-submit').disabled = true;
  setInlineStatus('sp-login-status', '登录中……', false);
  showError('');
  showNotice('');
  try {
    const resp = await fetch(apiUrl('/api/auth/login'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    if (!resp.ok) {
      const detail = await readErrorDetail(resp);
      if (resp.status === 401) {
        setInlineStatus('sp-login-status', detail || '账号或密码错误', true);
      } else {
        setInlineStatus('sp-login-status', `登录失败（HTTP ${resp.status}）`, true);
        showError(`登录接口异常：HTTP ${resp.status}${detail ? ' ｜ ' + detail : ''}`);
      }
      return;
    }
    const data = await resp.json();
    const user = data.user || {};
    const session = {
      access_token: data.access_token,
      username: user.username,
      role: user.role,
      tenant_id: user.tenant_id
    };
    await persistSession(session);
    applySession(session);
    setInlineStatus('sp-login-status', '', false);
    $('sp-login-password').value = '';
    await fetchTickets();
  } catch (err) {
    setInlineStatus('sp-login-status', '', false);
    showError(`无法连接后端 ${state.baseUrl}：${err.message}。请确认后端已启动（npm run dev:backend）。`);
  } finally {
    state.loggingIn = false;
    $('sp-login-submit').disabled = false;
  }
}

async function handleUnauthorized() {
  await clearSessionStorage();
  applySession(null);
  clearTickets();
  showNotice('登录已过期，请重新登录');
}

async function fetchTickets() {
  if (!state.session || !state.session.access_token || state.loadingTickets) return;
  forceClearHighlight(); /* Day 20：刷新列表 / 切换筛选条件强制清除高亮 */
  state.loadingTickets = true;
  $('sp-refresh').disabled = true;
  setInlineStatus('sp-ticket-status', '加载中……', false);
  showError('');
  showNotice('');
  try {
    const params = new URLSearchParams();
    const action = $('sp-filter-action').value;
    const source = $('sp-filter-source').value;
    if (action) params.set('action', action);
    if (source) params.set('approval_source', source);
    const qs = params.toString();
    const resp = await fetch(apiUrl('/api/tickets' + (qs ? '?' + qs : '')), {
      headers: { Authorization: 'Bearer ' + state.session.access_token }
    });
    if (resp.status === 401) {
      await handleUnauthorized();
      setInlineStatus('sp-ticket-status', '', false);
      return;
    }
    if (!resp.ok) {
      const detail = await readErrorDetail(resp);
      showError(`工单接口返回 HTTP ${resp.status}${detail ? ' ｜ ' + detail : ''}`);
      setInlineStatus('sp-ticket-status', '', false);
      return;
    }
    const data = await resp.json();
    state.tickets = Array.isArray(data.items) ? data.items : [];
    renderTickets(typeof data.total === 'number' ? data.total : state.tickets.length);
    setInlineStatus('sp-ticket-status', '', false);
  } catch (err) {
    showError(`无法连接后端 ${state.baseUrl}：${err.message}。请确认后端已启动且 Base URL 正确。`);
    setInlineStatus('sp-ticket-status', '', false);
  } finally {
    state.loadingTickets = false;
    $('sp-refresh').disabled = false;
  }
}

/* ---------- 工单渲染 ---------- */
function makeBadge(text, cls) {
  const span = document.createElement('span');
  span.className = 'badge ' + cls;
  span.textContent = text;
  return span;
}
function formatTime(raw) {
  if (!raw) return '—';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return String(raw);
  return d.toLocaleString('zh-CN', { hour12: false });
}
function addField(dl, label, value, highlightTicket, fieldKey) {
  const dt = document.createElement('dt');
  dt.textContent = label;
  const dd = document.createElement('dd');
  dd.textContent = value == null || value === '' ? '—' : String(value);
  if (highlightTicket && fieldKey) {
    /* Day 20：整行（dt+dd）包进联动区域，悬停即高亮靶场对应控件 */
    const zone = makeHighlightZone(highlightTicket, fieldKey, 'field-row-zone');
    zone.appendChild(dt);
    zone.appendChild(dd);
    dl.appendChild(zone);
    return;
  }
  dl.appendChild(dt);
  dl.appendChild(dd);
}
function renderTicketCard(t) {
  const card = document.createElement('article');
  card.className = 'ticket-card';

  const head = document.createElement('div');
  head.className = 'ticket-head';
  /* Day 20：cve_id 联动区域 */
  const cveZone = makeHighlightZone(t, 'cve_id', 'ticket-cve-zone');
  const cve = document.createElement('span');
  cve.className = 'ticket-cve';
  cve.textContent = t.cve_id || '（无 CVE 编号）';
  cveZone.appendChild(cve);
  head.appendChild(cveZone);

  const badges = document.createElement('div');
  badges.className = 'badges';
  const src = SOURCE_META[t.approval_source];
  badges.appendChild(makeBadge(
    src ? src.label : (t.approval_source || '未知来源'),
    src ? src.cls : 'badge-src-unknown'
  ));
  /* Day 20：action 联动区域（仅包裹处置动作徽章，来源徽章不联动） */
  const actZone = makeHighlightZone(t, 'action', 'ticket-action-zone');
  const act = ACTION_META[t.action];
  actZone.appendChild(makeBadge(
    act ? act.label : (t.action || '未知动作'),
    act ? act.cls : 'badge-act-unknown'
  ));
  badges.appendChild(actZone);
  head.appendChild(badges);
  card.appendChild(head);

  /* Day 20：pkg_name 联动区域（installed_version 不在 5 字段内，仅作展示） */
  const pkgZone = makeHighlightZone(t, 'pkg_name', 'ticket-pkg-zone');
  const pkg = document.createElement('div');
  pkg.className = 'ticket-pkg';
  pkg.textContent = t.pkg_name || '—';
  const ver = document.createElement('span');
  ver.className = 'ver';
  ver.textContent = ' @ ' + (t.installed_version || '未知版本');
  pkg.appendChild(ver);
  pkgZone.appendChild(pkg);
  card.appendChild(pkgZone);

  const dl = document.createElement('dl');
  dl.className = 'ticket-fields';
  addField(dl, '目标版本', t.target_version, t, 'target_version');
  addField(dl, '审批来源', t.approval_source);
  addField(dl, '审批人', t.approved_by);
  addField(dl, '租户', t.tenant_id);
  addField(dl, '创建时间', formatTime(t.created_at));
  card.appendChild(dl);

  /* Day 20：rationale 联动区域（靶场侧按激活动作映射到可见文本域） */
  const rationaleZone = makeHighlightZone(t, 'rationale', 'ticket-rationale-zone');
  const rationale = document.createElement('div');
  rationale.className = 'ticket-rationale';
  rationale.textContent = t.rationale || '—（暂无处置说明）';
  rationaleZone.appendChild(rationale);
  card.appendChild(rationaleZone);

  const foot = document.createElement('div');
  foot.className = 'ticket-foot';
  const backfill = document.createElement('button');
  backfill.type = 'button';
  backfill.className = 'btn btn-backfill';
  backfill.disabled = state.backfillingId !== null;
  backfill.textContent = state.backfillingId === t.id ? '回填中……' : '一键回填到当前页';
  backfill.addEventListener('click', () => backfillTicket(t));
  foot.appendChild(backfill);
  card.appendChild(foot);

  const receipt = state.backfillReceipts[t.id];
  if (receipt) {
    const status = document.createElement('div');
    status.className = 'backfill-status ' + (receipt.ok ? 'ok' : 'err');
    status.setAttribute('role', 'status');
    status.textContent = receipt.message;
    card.appendChild(status);
  }

  return card;
}
function renderTickets(total) {
  const list = $('sp-ticket-list');
  list.textContent = '';
  const n = typeof total === 'number' ? total : state.tickets.length;
  $('sp-ticket-count').textContent = `共 ${n} 条`;
  $('sp-ticket-empty').hidden = state.tickets.length > 0;
  state.tickets.forEach((t) => list.appendChild(renderTicketCard(t)));
}

/* ---------- Day 19：一键回填（sendMessage + executeScript 兜底） ---------- */
async function queryActiveTab() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    return tabs && tabs[0] ? tabs[0] : null;
  } catch (_e) {
    return null;
  }
}

function sendTabMessage(tabId, message) {
  return new Promise((resolve) => {
    try {
      chrome.tabs.sendMessage(tabId, message, (response) => {
        const lastError = chrome.runtime.lastError; /* 消化“接收端不存在” */
        resolve({ response, error: lastError ? lastError.message : null });
      });
    } catch (err) {
      resolve({ response: null, error: err.message });
    }
  });
}

async function ensureContentScript(tab) {
  const ping = await sendTabMessage(tab.id, { type: 'PING_LEGACY_PORTAL' });
  /* 必须确认回填能力（backfill:true）：旧版 Day 18 脚本也能答 PING，
   * 但对 SBOM_BACKFILL_TICKET 关闭端口（message port closed），需强制升级注入。 */
  if (ping.response && ping.response.ok && ping.response.backfill === true) return true;
  if (!chrome.scripting || !chrome.scripting.executeScript) return false;
  try {
    await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] });
  } catch (_e) {
    return false;
  }
  const retry = await sendTabMessage(tab.id, { type: 'PING_LEGACY_PORTAL' });
  return Boolean(retry.response && retry.response.ok && retry.response.backfill === true);
}

async function backfillTicket(ticket) {
  if (state.backfillingId !== null) return;
  forceClearHighlight(); /* Day 20：回填前清除悬停高亮 */
  state.backfillingId = ticket.id;
  renderTickets();
  showError('');
  showNotice('');
  let receipt = null;
  try {
    const tab = await queryActiveTab();
    if (!tab || !tab.id || !tab.url || !LEGACY_ORIGIN_RE.test(tab.url)) {
      receipt = { ok: false, filledFields: [], missingFields: [], message: '当前标签页不是老旧漏洞平台（localhost/127.0.0.1:8090），请先打开靶场页面' };
    } else if (!(await ensureContentScript(tab))) {
      receipt = { ok: false, filledFields: [], missingFields: [], message: '无法注入内容脚本：请确认已打开 http://127.0.0.1:8090/ 且扩展拥有 scripting 权限，然后重试' };
    } else {
      let sent = await sendTabMessage(tab.id, { type: 'SBOM_BACKFILL_TICKET', payload: ticket });
      /* 端口被旧监听器关闭 / 无结构化回执：强制重新注入后再试一次 */
      if (sent.error || !sent.response || typeof sent.response.ok !== 'boolean') {
        try {
          await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] });
          sent = await sendTabMessage(tab.id, { type: 'SBOM_BACKFILL_TICKET', payload: ticket });
        } catch (_e) { /* 保留首次错误 */ }
      }
      if (sent.error || !sent.response || typeof sent.response.ok !== 'boolean') {
        receipt = {
          ok: false, filledFields: [], missingFields: [],
          message: '回填通道无响应：' + (sent.error || '内容脚本未返回结构化回执') +
            '。请刷新靶场标签页（F5）后重试；若仍失败，请在 chrome://extensions 重新加载扩展。',
        };
      } else {
        receipt = sent.response;
      }
    }
  } catch (err) {
    receipt = { ok: false, filledFields: [], missingFields: [], message: '回填失败：' + err.message };
  } finally {
    state.backfillReceipts[ticket.id] = receipt;
    state.backfillingId = null;
    renderTickets();
  }
}

/* ---------- Day 20：跨页面字段悬停高亮联动 ---------- */
const highlightState = {
  seq: 0,                 /* 自增序号：content script 依据 lastSeq 丢弃过期消息 */
  timer: null,            /* 40ms 防抖定时器 */
  pending: null,          /* 待发送 payload（null 表示无待发送高亮） */
  lastSentKey: null,      /* 最近已发送的 "ticketId:fieldKey"，重复字段去重 */
  activeKey: null,        /* 当前悬停中的 "ticketId:fieldKey" */
  unavailableNoticed: false
};

function highlightKeyOf(ticketId, fieldKey) {
  return String(ticketId) + ':' + fieldKey;
}
function cancelPendingHighlight() {
  if (highlightState.timer !== null) {
    clearTimeout(highlightState.timer);
    highlightState.timer = null;
  }
  highlightState.pending = null;
}
/* 温和提示（可选）：当前标签页不可联动时只在状态栏提示一次，不刷屏、不抛错 */
function noteHighlightUnavailable() {
  if (highlightState.unavailableNoticed) return;
  highlightState.unavailableNoticed = true;
  setInlineStatus('sp-highlight-status', '当前标签页暂不支持高亮联动（请打开老旧平台页面）', false);
}
function clearHighlightUnavailableNote() {
  highlightState.unavailableNoticed = false;
  setInlineStatus('sp-highlight-status', '', false);
}

/* 发送前查询当前窗口活跃 Tab；受限页面（chrome:// 等）/非靶场页静默降级 */
async function sendHighlightMessage(message) {
  let tab = null;
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    tab = tabs && tabs[0] ? tabs[0] : null;
  } catch (_e) {
    tab = null;
  }
  if (!tab || !tab.id || !tab.url || !LEGACY_ORIGIN_RE.test(tab.url)) {
    noteHighlightUnavailable();
    return null;
  }
  /* sendTabMessage 内部已消化 chrome.runtime.lastError（含 Receiving end does not exist） */
  const sent = await sendTabMessage(tab.id, message);
  if (sent.error) {
    noteHighlightUnavailable();
    return null;
  }
  clearHighlightUnavailableNote();
  return sent.response;
}

function flushHighlight() {
  highlightState.timer = null;
  const payload = highlightState.pending;
  highlightState.pending = null;
  if (!payload) return;
  const key = highlightKeyOf(payload.ticketId, payload.fieldKey);
  if (highlightState.lastSentKey === key) return; /* 重复字段去重 */
  highlightState.lastSentKey = key;
  sendHighlightMessage({
    type: 'SBOM_HIGHLIGHT_FIELD',
    fieldKey: payload.fieldKey,
    ticketId: payload.ticketId,
    action: payload.action,
    label: payload.label,
    seq: ++highlightState.seq
  }).catch(() => { /* 静默降级，控制台零 Uncaught Error */ });
}

/* pointerenter：40ms 防抖后发送；快速扫过只保留最后一个字段 */
function requestHighlight(ticket, fieldKey) {
  const meta = HIGHLIGHT_FIELD_META[fieldKey];
  if (!meta || !ticket) return;
  const key = highlightKeyOf(ticket.id, fieldKey);
  highlightState.activeKey = key;
  if (highlightState.lastSentKey === key && !highlightState.pending) return; /* 重复字段去重 */
  cancelPendingHighlight();
  highlightState.pending = { ticketId: ticket.id, fieldKey, action: ticket.action, label: meta.label };
  highlightState.timer = setTimeout(flushHighlight, HIGHLIGHT_DEBOUNCE_MS);
}

/* 全出口强制清除：任何离开/失焦/切换场景都发 SBOM_CLEAR_HIGHLIGHT */
function forceClearHighlight() {
  cancelPendingHighlight();
  highlightState.activeKey = null;
  highlightState.lastSentKey = null;
  sendHighlightMessage({ type: 'SBOM_CLEAR_HIGHLIGHT', seq: ++highlightState.seq })
    .catch(() => { /* 静默降级 */ });
}

/* 字段区域工厂：data-highlight-field 标注 + 细微悬停反馈 + enter/leave 绑定 */
function makeHighlightZone(ticket, fieldKey, className) {
  const zone = document.createElement('div');
  zone.className = 'hl-zone' + (className ? ' ' + className : '');
  zone.setAttribute('data-highlight-field', fieldKey);
  zone.setAttribute('data-ticket-id', String(ticket.id));
  zone.addEventListener('pointerenter', () => requestHighlight(ticket, fieldKey));
  zone.addEventListener('pointerleave', () => {
    /* 仅当离开的是当前激活字段时清除，避免快速扫过时的旧 leave 误清新字段 */
    if (highlightState.activeKey === highlightKeyOf(ticket.id, fieldKey)) {
      forceClearHighlight();
    }
  });
  return zone;
}

/* ---------- 当前标签页检测（PING_LEGACY_PORTAL） ---------- */
let detectSeq = 0;
function setDetect(connected, text) {
  $('sp-detect-dot').className = 'dot ' + (connected ? 'dot-on' : 'dot-off');
  $('sp-detect-text').textContent = text;
}
function pingTab(tabId) {
  return new Promise((resolve) => {
    try {
      chrome.tabs.sendMessage(tabId, { type: 'PING_LEGACY_PORTAL' }, (response) => {
        /* 读取 lastError 消化“接收端不存在”等异常，避免未捕获错误 */
        const lastError = chrome.runtime.lastError;
        if (lastError || !response || response.ok !== true) {
          resolve(null);
        } else {
          resolve(response);
        }
      });
    } catch (_e) {
      resolve(null);
    }
  });
}
async function detectCurrentTab() {
  const seq = ++detectSeq;
  let tab = null;
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    tab = tabs && tabs[0];
  } catch (_e) {
    tab = null;
  }
  if (seq !== detectSeq) return; /* 已有更新的检测，丢弃本次结果 */
  if (!tab || !tab.id || !tab.url || !LEGACY_ORIGIN_RE.test(tab.url)) {
    setDetect(false, '当前非目标平台页面');
    return;
  }
  const resp = await pingTab(tab.id);
  if (seq !== detectSeq) return;
  if (resp && resp.ok) {
    setDetect(true, '已连接到老旧漏洞平台');
  } else {
    setDetect(false, '当前非目标平台页面');
  }
}

/* ---------- 事件绑定与初始化 ---------- */
function bindEvents() {
  $('sp-login-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const username = $('sp-login-username').value.trim();
    const password = $('sp-login-password').value;
    if (!username || !password) {
      setInlineStatus('sp-login-status', '请输入账号和密码', true);
      return;
    }
    login(username, password);
  });
  $('sp-quick-dev').addEventListener('click', () => {
    $('sp-login-username').value = DEMO_ACCOUNTS.dev_team_a.username;
    $('sp-login-password').value = DEMO_ACCOUNTS.dev_team_a.password;
    setInlineStatus('sp-login-status', '已填充 dev_team_a 演示账号', false);
  });
  $('sp-quick-sec').addEventListener('click', () => {
    $('sp-login-username').value = DEMO_ACCOUNTS.sec_auditor.username;
    $('sp-login-password').value = DEMO_ACCOUNTS.sec_auditor.password;
    setInlineStatus('sp-login-status', '已填充 sec_auditor 演示账号', false);
  });
  $('sp-logout').addEventListener('click', async () => {
    /* 退出：清空 chrome.storage.local（含 Base URL 配置）与内存工单列表 */
    try { await chrome.storage.local.clear(); } catch (_e) { /* 忽略存储异常 */ }
    state.baseUrl = DEFAULT_BASE_URL;
    $('sp-base-url').value = DEFAULT_BASE_URL;
    applySession(null);
    clearTickets();
    $('sp-login-username').value = '';
    $('sp-login-password').value = '';
    showNotice('');
    showError('');
    setInlineStatus('sp-login-status', '已退出登录', false);
  });
  $('sp-base-save').addEventListener('click', async () => {
    const raw = $('sp-base-url').value.trim().replace(/\/+$/, '');
    let parsed = null;
    try { parsed = new URL(raw); } catch (_e) { parsed = null; }
    if (!parsed || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:')) {
      showError('Base URL 不合法：请输入 http(s):// 开头的完整地址');
      return;
    }
    state.baseUrl = raw;
    $('sp-base-url').value = raw;
    try { await chrome.storage.local.set({ [STORAGE_KEY_BASE]: raw }); } catch (_e) { /* 忽略 */ }
    showError('');
    if (state.session) await fetchTickets();
  });
  $('sp-refresh').addEventListener('click', () => fetchTickets());
  $('sp-filter-action').addEventListener('change', () => fetchTickets());
  $('sp-filter-source').addEventListener('change', () => fetchTickets());
  $('sp-detect-retry').addEventListener('click', () => detectCurrentTab());

  /* Day 20 全出口清理兜底：
   * 鼠标离开工单列表 / 整个侧边栏 document.documentElement、
   * 窗口失焦（blur）/ 页面隐藏（visibilitychange）、切换标签页。 */
  $('sp-ticket-list').addEventListener('pointerleave', () => forceClearHighlight());
  document.documentElement.addEventListener('pointerleave', () => forceClearHighlight());
  window.addEventListener('blur', () => forceClearHighlight());
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) forceClearHighlight();
  });

  chrome.tabs.onActivated.addListener(() => {
    forceClearHighlight(); /* Day 20：切换标签页清除旧页面高亮 */
    detectCurrentTab();
  });
  chrome.tabs.onUpdated.addListener((_tabId, changeInfo) => {
    if (changeInfo.status === 'complete' || changeInfo.url) {
      forceClearHighlight(); /* Day 20：页面跳转/刷新清除高亮 */
      detectCurrentTab();
    }
  });
}

async function init() {
  bindEvents();
  try {
    const stored = await chrome.storage.local.get([STORAGE_KEY_BASE, STORAGE_KEY_SESSION]);
    if (typeof stored[STORAGE_KEY_BASE] === 'string' && stored[STORAGE_KEY_BASE]) {
      state.baseUrl = stored[STORAGE_KEY_BASE];
    }
    const session = stored[STORAGE_KEY_SESSION];
    if (session && session.access_token) {
      applySession(session);
    } else {
      applySession(null);
    }
  } catch (_e) {
    applySession(null);
  }
  $('sp-base-url').value = state.baseUrl;
  renderTickets(0);
  detectCurrentTab();
  if (state.session) fetchTickets();
}

document.addEventListener('DOMContentLoaded', init);
