#!/usr/bin/env node
/** Day 19 前端验收：F5 强刷无缝续接 + 心跳超时停轮询 + 租户隔离 localStorage。
 *
 * 用法（仓库根目录，需先 npm --prefix frontend run build）：
 *   node scripts/verify_day19_frontend.mjs
 *
 * 用本地 mock API（8098）+ 静态 dist（8097）+ headless Chrome CDP 验证：
 *   B1 登录 dev_team_a -> 上传 202 -> localStorage[sbom_active_batch_task:tenant_a] 写入；
 *   B2 进度 50% 时 F5 强刷 -> 抽屉自动展开、进度条恢复、轮询续接；
 *   B3 终态 COMPLETED -> 停轮询 + 清 localStorage + 列表刷新信号；
 *   B4 is_stale=true -> 停轮询 + 琥珀告警（最后心跳/卡住秒数）+「清除并重新上传」清缓存；
 *   B5 切换 sec_auditor -> tenant_a 记录不串单（tenant_sec 无活跃任务）。
 */
import { spawn } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DIST = path.join(ROOT, 'frontend', 'dist');
const API_PORT = 8098;
const WEB_PORT = 8097;
const CDP_PORT = 9224;
const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

const USERS = {
  dev_team_a: { password: 'dev123456', user: { username: 'dev_team_a', tenant_id: 'tenant_a', role: 'dev_team_a', allowed_classifications: ['public', 'internal_dev'] } },
  sec_auditor: { password: 'sec123456', user: { username: 'sec_auditor', tenant_id: 'tenant_sec', role: 'sec_auditor', allowed_classifications: ['public', 'internal_dev', 'internal_0day'] } },
};

// mock 任务状态机：由测试脚本通过 /__control 切换
let taskMode = 'running'; // running | stale | completed
let pollCount = 0;
let uploadCount = 0;
const TASK_ID = 'day19-mock-task-0001';

function isoAgo(sec) { return new Date(Date.now() - sec * 1000).toISOString(); }

function progressPayload() {
  const base = {
    task_id: TASK_ID, tenant_id: 'tenant_a', filename: 'trivy-demo.json',
    stage: 'triaging', stage_label: '正在进行 AI 深度研判与版本校验',
    percent: 50, total: 10, processed: 5, dev_only_skipped: 1, failed_count: 0, errors: [],
    updated_at: taskMode === 'stale' ? isoAgo(200) : isoAgo(1),
  };
  if (taskMode === 'completed') return { ...base, status: 'COMPLETED', stage: 'completed', stage_label: '批量研判完成', percent: 100, processed: 10 };
  if (taskMode === 'stale') return { ...base, status: 'RUNNING' };
  return { ...base, status: 'RUNNING' };
}

function startApi() {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const send = (code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': '*' }); res.end(JSON.stringify(obj)); };
      if (req.method === 'OPTIONS') { res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': '*', 'Access-Control-Allow-Headers': '*' }); res.end(); return; }
      const url = req.url.split('?')[0];
      if (url === '/__control') {
        let body = ''; for await (const c of req) body += c;
        const j = JSON.parse(body || '{}'); if (j.mode) taskMode = j.mode; if (j.reset) { pollCount = 0; uploadCount = 0; }
        send(200, { ok: true, taskMode, pollCount, uploadCount }); return;
      }
      if (url === '/__stats') { send(200, { taskMode, pollCount, uploadCount }); return; }
      if (url === '/api/auth/login' && req.method === 'POST') {
        let body = ''; for await (const c of req) body += c;
        const { username, password } = JSON.parse(body);
        const u = USERS[username];
        if (!u || u.password !== password) { send(401, { detail: '账号或密码错误' }); return; }
        send(200, { access_token: 'mock-jwt-' + username, token_type: 'bearer', user: u.user }); return;
      }
      if (url === '/api/auth/me') {
        const auth = req.headers.authorization || '';
        const name = auth.replace('Bearer mock-jwt-', '');
        if (USERS[name]) send(200, USERS[name].user); else send(401, { detail: 'invalid' }); return;
      }
      if (url === '/api/triage/upload' && req.method === 'POST') {
        uploadCount += 1; taskMode = 'running';
        send(202, { task_id: TASK_ID, status: 'QUEUED', stage: 'queued', poll_url: '/api/triage/tasks/' + TASK_ID }); return;
      }
      if (url.startsWith('/api/triage/tasks/')) {
        pollCount += 1;
        const p = progressPayload();
        const stale = taskMode === 'stale';
        send(200, {
          task_id: TASK_ID, batch_id: null, status: p.status, celery_status: 'STARTED',
          progress: p, result: null, error: null,
          is_stale: stale, stale_seconds: stale ? 200 : 1,
          stale_reason: stale ? 'Worker 超过 90s 无心跳更新，疑似中断' : null,
        }); return;
      }
      if (url === '/api/vulns') { send(200, { items: [], total: 0, scope_counts: { runtime_direct: 0, runtime_transitive: 0, dev_only: 0 } }); return; }
      if (url === '/api/hitl/approvals') { send(200, { items: [], total: 0 }); return; }
      if (url === '/api/tickets') { send(200, { items: [], total: 0 }); return; }
      send(404, { detail: 'not found' });
    });
    server.listen(API_PORT, '127.0.0.1', () => resolve(server));
  });
}

function startWeb() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let url = req.url.split('?')[0]; if (url === '/') url = '/index.html';
      const fp = path.join(DIST, url);
      if (!fp.startsWith(DIST) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) {
        const idx = path.join(DIST, 'index.html');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); fs.createReadStream(idx).pipe(res); return;
      }
      const ext = path.extname(fp);
      const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.mjs': 'text/javascript', '.woff2': 'font/woff2' }[ext] || 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': mime }); fs.createReadStream(fp).pipe(res);
    });
    server.listen(WEB_PORT, '127.0.0.1', () => resolve(server));
  });
}

async function waitCdp() {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`); if (r.ok) return; } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error('CDP not ready');
}

class Cdp {
  constructor(ws) { this.ws = ws; this.id = 0; this.pending = new Map();
    ws.addEventListener('message', (ev) => { const m = JSON.parse(ev.data); if (m.id && this.pending.has(m.id)) { const { resolve, reject } = this.pending.get(m.id); this.pending.delete(m.id); m.error ? reject(new Error(JSON.stringify(m.error))) : resolve(m.result); } });
  }
  static async connect(url) { const ws = new WebSocket(url); await new Promise((res, rej) => { ws.addEventListener('open', res, { once: true }); ws.addEventListener('error', rej, { once: true }); }); return new Cdp(ws); }
  send(method, params = {}) { const id = ++this.id; return new Promise((resolve, reject) => { this.pending.set(id, { resolve, reject }); this.ws.send(JSON.stringify({ id, method, params })); }); }
  async eval(expression) { const r = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails)); return r.result.value; }
  close() { this.ws.close(); }
}

const results = [];
function check(name, ok, detail = '') { results.push({ name, ok }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  — ' + detail : ''}`); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function control(mode, reset = false) {
  await fetch(`http://127.0.0.1:${API_PORT}/__control`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode, reset }) });
}
async function stats() { return (await fetch(`http://127.0.0.1:${API_PORT}/__stats`)).json(); }

async function login(cdp, username, password) {
  await cdp.eval(`(() => {
    const setVal = (el, v) => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); };
    setVal(document.getElementById('login-username'), ${JSON.stringify(username)});
    setVal(document.getElementById('login-password'), ${JSON.stringify(password)});
    document.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    return true;
  })()`);
  for (let i = 0; i < 40; i++) { if (await cdp.eval(`!!document.querySelector('h1') && document.body.textContent.includes('研判工作台') && !document.getElementById('login-username')`)) return; await sleep(150); }
  throw new Error('login timeout');
}

async function main() {
  if (!fs.existsSync(path.join(DIST, 'index.html'))) throw new Error('请先 npm --prefix frontend run build');
  // 将 API base 注入 dist（构建默认 127.0.0.1:8000，替换为 mock 8098）
  const assetsDir = path.join(DIST, 'assets');
  const jsFile = fs.readdirSync(assetsDir).find((f) => f.endsWith('.js'));
  const jsPath = path.join(assetsDir, jsFile);
  const original = fs.readFileSync(jsPath, 'utf8');
  const patched = original.replaceAll('http://127.0.0.1:8000', `http://127.0.0.1:${API_PORT}`);
  fs.writeFileSync(jsPath, patched, 'utf8');

  const api = await startApi();
  const web = await startWeb();
  const userDataDir = fs.mkdtempSync('/tmp/day19-fe-chrome-');
  const chrome = spawn(CHROME, ['--headless=new', '--no-first-run', '--disable-gpu', '--disable-extensions', `--remote-debugging-port=${CDP_PORT}`, `--user-data-dir=${userDataDir}`, `http://127.0.0.1:${WEB_PORT}/`], { stdio: 'ignore' });
  let cdp;
  try {
    await waitCdp();
    const targets = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json`)).json();
    const page = targets.find((t) => t.type === 'page');
    cdp = await Cdp.connect(page.webSocketDebuggerUrl);
    await cdp.send('Page.enable'); await cdp.send('Runtime.enable');
    await sleep(1200);

    // B1 登录 + 上传
    await login(cdp, 'dev_team_a', 'dev123456');
    check('B1 登录成功进入工作台', await cdp.eval(`document.body.textContent.includes('批量上传')`));
    // 打开批量抽屉
    await cdp.eval(`[...document.querySelectorAll('button')].find(b => b.textContent.includes('批量上传')).click()`);
    await sleep(300);
    // 构造 File 并触发上传（直接调用 React 上传按钮前，用 DataTransfer 设置 input）
    await cdp.eval(`(() => {
      const input = document.querySelector('input[type=file]');
      const dt = new DataTransfer();
      dt.items.add(new File(['{"Results":[]}'], 'trivy-demo.json', { type: 'application/json' }));
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
      return true;
    })()`);
    await sleep(200);
    await cdp.eval(`[...document.querySelectorAll('button')].find(b => b.textContent.includes('上传并开始批量研判')).click()`);
    await sleep(1500);
    const stored = await cdp.eval(`localStorage.getItem('sbom_active_batch_task:tenant_a')`);
    check('B1 202 后 localStorage 按租户写入', !!stored && JSON.parse(stored).taskId === TASK_ID && JSON.parse(stored).tenantId === 'tenant_a', stored);
    check('B1 进度条展示 50%', await cdp.eval(`document.body.textContent.includes('50%')`));
    const s1 = await stats();
    check('B1 轮询已拉起', s1.pollCount >= 2, 'pollCount=' + s1.pollCount);

    // B2 F5 强刷续接
    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${WEB_PORT}/` });
    await sleep(2000);
    const afterRefresh = await cdp.eval(`(() => ({
      hasProgress: document.body.textContent.includes('50%') || document.body.textContent.includes('task '),
      drawerOpen: !!document.querySelector('input[type=file]'),
      stored: localStorage.getItem('sbom_active_batch_task:tenant_a'),
      body: document.body.textContent.slice(0, 200),
    }))()`);
    check('B2 F5 后抽屉自动展开', afterRefresh.drawerOpen, JSON.stringify(afterRefresh).slice(0, 160));
    check('B2 F5 后进度条恢复', afterRefresh.hasProgress);
    const s2 = await stats();
    check('B2 F5 后轮询续接', s2.pollCount > s1.pollCount, `before=${s1.pollCount} after=${s2.pollCount}`);

    // B3 终态停轮询 + 清缓存
    await control('completed');
    await sleep(1800);
    const s3 = await stats();
    await sleep(1500);
    const s4 = await stats();
    check('B3 终态后停止轮询', s4.pollCount === s3.pollCount, `pollCount stable=${s4.pollCount}`);
    check('B3 终态清除 localStorage', await cdp.eval(`localStorage.getItem('sbom_active_batch_task:tenant_a') === null`));
    check('B3 终态展示已完成', await cdp.eval(`document.body.textContent.includes('已完成') || document.body.textContent.includes('100%')`));

    // B4 心跳超时：重新上传 -> stale
    await control('running', true);
    await cdp.eval(`(() => {
      const input = document.querySelector('input[type=file]');
      const dt = new DataTransfer(); dt.items.add(new File(['{"Results":[]}'], 'trivy-demo.json', { type: 'application/json' }));
      input.files = dt.files; input.dispatchEvent(new Event('change', { bubbles: true }));
      [...document.querySelectorAll('button')].find(b => b.textContent.includes('上传并开始批量研判')).click();
      return true;
    })()`);
    await sleep(1200);
    await control('stale');
    await sleep(1800);
    const staleUi = await cdp.eval(`(() => ({
      alert: document.body.textContent.includes('心跳超时'),
      reason: document.body.textContent.includes('90s') || document.body.textContent.includes('疑似中断'),
      seconds: document.body.textContent.includes('已卡住'),
      heartbeat: document.body.textContent.includes('最后心跳'),
      clearBtn: [...document.querySelectorAll('button')].some(b => b.textContent.includes('清除并重新上传')),
    }))()`);
    check('B4 stale 琥珀告警展示', staleUi.alert && staleUi.reason && staleUi.seconds && staleUi.heartbeat, JSON.stringify(staleUi));
    check('B4 清除并重新上传按钮存在', staleUi.clearBtn);
    const s5 = await stats(); await sleep(1500); const s6 = await stats();
    check('B4 stale 后停止轮询', s6.pollCount === s5.pollCount, `stable=${s6.pollCount}`);
    await cdp.eval(`[...document.querySelectorAll('button')].find(b => b.textContent.includes('清除并重新上传')).click()`);
    await sleep(300);
    check('B4 点击清除后 localStorage 清空', await cdp.eval(`localStorage.getItem('sbom_active_batch_task:tenant_a') === null`));

    // B5 切换账号不串单：先给 tenant_a 写活跃任务，再切 sec_auditor
    await control('running', true);
    await cdp.eval(`localStorage.setItem('sbom_active_batch_task:tenant_a', JSON.stringify({ taskId: 'tenant-a-task', tenantId: 'tenant_a', filename: 'a.json', savedAt: new Date().toISOString() }))`);
    await cdp.eval(`[...document.querySelectorAll('button')].find(b => b.textContent.includes('切换账号') || b.textContent.includes('退出登录')).click()`);
    await sleep(500);
    await login(cdp, 'sec_auditor', 'sec123456');
    await sleep(800);
    check('B5 sec_auditor 无 tenant_a 串单抽屉', await cdp.eval(`!document.querySelector('input[type=file]') && localStorage.getItem('sbom_active_batch_task:tenant_sec') === null`));
    check('B5 tenant_a 记录仍隔离保留', await cdp.eval(`localStorage.getItem('sbom_active_batch_task:tenant_a') !== null`));
  } finally {
    fs.writeFileSync(jsPath, original, 'utf8'); // 还原 dist
    if (cdp) cdp.close();
    chrome.kill('SIGTERM');
    api.close(); web.close();
    setTimeout(() => { try { fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {} }, 1500);
  }
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (failed.length) { console.log('FAILED:', failed.map((f) => f.name).join(', ')); process.exit(1); }
  console.log('Day 19 frontend resume/stale verification: ALL PASS');
}

main().catch((err) => { console.error(err); process.exit(1); });
