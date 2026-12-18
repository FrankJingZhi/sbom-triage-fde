#!/usr/bin/env node
/** Day 20 真实浏览器验收：跨页面工单字段悬停高亮联动（含刻意破坏与零残留检查）。
 *
 * 用法（仓库根目录）：
 *   node scripts/verify_day20_dom.mjs
 *
 * 依赖：本机 Google Chrome（headless + CDP，Node 22+ 内置 WebSocket）。
 * 流程：
 *   1. 起本地静态服务（8099）托管 mock-legacy-vuln-portal（随机 ID 机制原样保留）；
 *   2. 注入 chrome stub + content.js，校验 PING 能力标记（backfill/highlight）；
 *   3. 5 字段逐一高亮：类名/徽章/至多 1 个高亮框/零行内样式残留/视口外平滑滚动；
 *   4. seq 乱序丢弃、隐藏（exempt_vex 禁用目标版本/行级 display:none）与不存在字段
 *      安全返回 field_hidden / field_not_found，绝不抛 TypeError；
 *   5. beforeunload / pagehide / 重注入幂等 / 无表单页面降级；
 *   6. Day 19 回填回归（upgrade 提交成功），确认高亮改造未破坏既有功能。
 */
import { spawn } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORTAL = path.join(ROOT, 'mock-legacy-vuln-portal');
const CONTENT_JS = fs.readFileSync(path.join(ROOT, 'chrome-extension', 'content.js'), 'utf8');
const PORT = 8099;
const CDP_PORT = 9224;
const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

function startStatic() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = req.url === '/' ? '/index.html' : req.url.split('?')[0];
      const fp = path.join(PORTAL, url);
      if (!fp.startsWith(PORTAL) || !fs.existsSync(fp)) { res.writeHead(404); res.end('nf'); return; }
      res.writeHead(200, { 'Content-Type': MIME[path.extname(fp)] || 'application/octet-stream' });
      fs.createReadStream(fp).pipe(res);
    });
    server.listen(PORT, '127.0.0.1', () => resolve(server));
  });
}

async function waitCdp() {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`);
      if (r.ok) return await r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error('CDP not ready');
}

class Cdp {
  constructor(ws) { this.ws = ws; this.id = 0; this.pending = new Map();
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
      }
    });
  }
  static async connect(url) {
    const ws = new WebSocket(url);
    await new Promise((res, rej) => { ws.addEventListener('open', res, { once: true }); ws.addEventListener('error', rej, { once: true }); });
    return new Cdp(ws);
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const r = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error('page eval: ' + JSON.stringify(r.exceptionDetails));
    return r.result.value;
  }
  close() { this.ws.close(); }
}

const results = [];
function check(name, ok, detail = '') {
  results.push({ name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  — ' + detail : ''}`);
}

const TICKET = { id: 7, cve_id: 'CVE-2021-44228', pkg_name: 'log4j-core', installed_version: '2.14.1', action: 'upgrade', target_version: '2.17.1', rationale: '依据官方安全公告升级至修复版本，消除远程代码执行风险。', approval_source: 'human_approved', approved_by: 'sec_auditor' };
const FIELD_KEYS = ['cve_id', 'pkg_name', 'action', 'target_version', 'rationale'];
const LABELS = { cve_id: 'CVE 编号', pkg_name: '受影响组件', action: '处置动作', target_version: '目标修复版本', rationale: '处置说明' };

/* 页面内工具：按可见 label 文本找控件（与插件同口径，测试侧也不依赖随机 id） */
const PAGE_HELPERS = `
  window.__byLabel = (re) => {
    const rows = [...document.querySelectorAll('#legacy-backfill-form tbody tr')];
    const row = rows.find(r => re.test(r.querySelector('label')?.textContent || ''));
    return row ? row.querySelector('input, select, textarea') : null;
  };
  window.__rowOf = (re) => {
    const rows = [...document.querySelectorAll('#legacy-backfill-form tbody tr')];
    return rows.find(r => re.test(r.querySelector('label')?.textContent || '')) || null;
  };
  window.__hlCount = () => document.querySelectorAll('.sbom-fde-field-highlight').length;
  window.__badgeCount = () => document.querySelectorAll('[data-sbom-fde-badge="true"]').length;
  window.__send = (msg) => new Promise((resolve) => window.__msgHandler(msg, {}, resolve));
  window.__hl = (fieldKey, seq, action = 'upgrade') => window.__send({
    type: 'SBOM_HIGHLIGHT_FIELD', fieldKey, ticketId: 7, action, label: ${JSON.stringify(LABELS)}[fieldKey] || fieldKey, seq
  });
`;

async function main() {
  const server = await startStatic();
  const userDataDir = fs.mkdtempSync('/tmp/day20-chrome-');
  const chrome = spawn(CHROME, [
    '--headless=new', '--no-first-run', '--no-default-browser-check',
    '--disable-gpu', '--disable-extensions', '--disable-background-networking',
    `--remote-debugging-port=${CDP_PORT}`, `--user-data-dir=${userDataDir}`,
    `http://127.0.0.1:${PORT}/`,
  ], { stdio: 'ignore' });

  let cdp;
  try {
    await waitCdp();
    const targets = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json`)).json();
    const page = targets.find((t) => t.type === 'page' && t.url.includes(String(PORT))) || targets.find((t) => t.type === 'page');
    cdp = await Cdp.connect(page.webSocketDebuggerUrl);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 800, height: 480, deviceScaleFactor: 1, mobile: false });
    for (let i = 0; i < 40; i++) {
      const ready = await cdp.eval(`document.querySelectorAll('#legacy-backfill-form input, #legacy-backfill-form select, #legacy-backfill-form textarea').length`);
      if (ready >= 5) break;
      await new Promise((r) => setTimeout(r, 150));
    }

    // --- B1：注入 chrome stub + content.js，PING 能力标记 ---
    await cdp.eval(`(() => {
      window.__sbomFdeContentLoaded = false;
      window.chrome = {
        runtime: {
          onMessage: { addListener(fn) { window.__msgHandler = fn; }, removeListener() {} },
          lastError: null,
        },
        tabs: { sendMessage() {} },
      };
      return true;
    })()`);
    await cdp.eval(CONTENT_JS);
    await cdp.eval(PAGE_HELPERS);
    const ping = await cdp.eval(`window.__send({ type: 'PING_LEGACY_PORTAL' })`);
    check('B1 content.js 注入成功', await cdp.eval(`typeof window.__msgHandler === 'function'`));
    check('B1 PING backfill:true 保留（Day 19 兼容）', ping && ping.ok === true && ping.backfill === true);
    check('B1 PING highlight:true 新增（Day 20 能力）', ping && ping.highlight === true && ping.version === 20, JSON.stringify(ping));

    // --- B2：5 字段逐一高亮（类名/徽章/唯一性/零行内残留） ---
    const labelRes = { cve_id: '/CVE|漏洞编号/', pkg_name: '/组件|包名/', action: '/处置动作|处理动作/', target_version: '/目标.*版本|修复版本/', rationale: '/理由|依据|缓解/' };
    for (const key of FIELD_KEYS) {
      const r = await cdp.eval(`(async () => {
        const el = window.__byLabel(${labelRes[key]});
        const before = el.getAttribute('style');
        const resp = await window.__hl('${key}', ${FIELD_KEYS.indexOf(key) + 1});
        const badge = document.querySelector('[data-sbom-fde-badge="true"]');
        return {
          ok: resp.ok === true,
          hasClass: el.classList.contains('sbom-fde-field-highlight'),
          hlCount: window.__hlCount(),
          badgeCount: window.__badgeCount(),
          badgeText: badge ? badge.textContent : '',
          styleUntouched: el.getAttribute('style') === before,
          styleId: !!document.getElementById('sbom-fde-highlight-style'),
        };
      })()`);
      check(`B2 ${key} 高亮 ok + 类名命中`, r.ok && r.hasClass, JSON.stringify(r));
      check(`B2 ${key} 至多 1 个高亮框 + 1 个徽章`, r.hlCount === 1 && r.badgeCount === 1);
      check(`B2 ${key} 徽章含中文名「${LABELS[key]}」`, r.badgeText.includes(LABELS[key]), r.badgeText);
      check(`B2 ${key} 零行内样式残留 + 样式表幂等 id`, r.styleUntouched && r.styleId);
    }
    const styleCount = await cdp.eval(`document.querySelectorAll('#sbom-fde-highlight-style').length`);
    check('B2 样式表防重复注入（5 次高亮后仍只有 1 份）', styleCount === 1);

    // --- B3：清除出口（SBOM_CLEAR_HIGHLIGHT）零残留 ---
    const cleared = await cdp.eval(`(async () => {
      const resp = await window.__send({ type: 'SBOM_CLEAR_HIGHLIGHT', seq: 100 });
      return { ok: resp.ok === true, hlCount: window.__hlCount(), badgeCount: window.__badgeCount() };
    })()`);
    check('B3 CLEAR 后高亮类与徽章全部销毁', cleared.ok && cleared.hlCount === 0 && cleared.badgeCount === 0, JSON.stringify(cleared));

    // --- B4：seq 乱序丢弃（刻意破坏） ---
    const seqFlow = await cdp.eval(`(async () => {
      const r1 = await window.__hl('cve_id', 1000);
      const r2 = await window.__hl('pkg_name', 999);           // 过期高亮 → 丢弃
      const cve = window.__byLabel(/CVE|漏洞编号/);
      const pkg = window.__byLabel(/组件|包名/);
      const cveStill = cve.classList.contains('sbom-fde-field-highlight');   // 即时快照
      const pkgNever = !pkg.classList.contains('sbom-fde-field-highlight');
      const staleClear = await window.__send({ type: 'SBOM_CLEAR_HIGHLIGHT', seq: 998 }); // 过期清除 → 不得误清
      const afterStale = window.__hlCount();                                // 即时快照
      const freshClear = await window.__send({ type: 'SBOM_CLEAR_HIGHLIGHT', seq: 1001 });
      return {
        r1ok: r1.ok === true, staleReason: r2.reason, cveStill, pkgNever,
        staleClearOk: staleClear.ok === true && staleClear.stale === true,
        afterStale, freshClearOk: freshClear.ok === true, afterFresh: window.__hlCount(),
      };
    })()`);
    check('B4 过期高亮 seq 被丢弃（stale_seq）', seqFlow.r1ok && seqFlow.staleReason === 'stale_seq' && seqFlow.pkgNever, JSON.stringify(seqFlow));
    check('B4 过期高亮不影响当前高亮元素', seqFlow.cveStill === true);
    check('B4 过期 CLEAR 不误清（stale:true）', seqFlow.staleClearOk && seqFlow.afterStale === 1);
    check('B4 新 seq CLEAR 正常清除', seqFlow.freshClearOk && seqFlow.afterFresh === 0);

    // --- B5：隐藏字段安全降级（刻意破坏：exempt_vex 禁用目标版本 / 行级隐藏） ---
    const hidden = await cdp.eval(`(async () => {
      const sel = window.__byLabel(/处置动作|处理动作/);
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(sel, 'exempt_vex');
      sel.dispatchEvent(new Event('input', { bubbles: true }));
      sel.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise(r => setTimeout(r, 50));
      const target = window.__byLabel(/目标.*版本|修复版本/);
      const disabled = target.disabled;
      const resp = await window.__hl('target_version', 1100, 'exempt_vex');
      const row = window.__rowOf(/CVE|漏洞编号/);
      row.style.display = 'none';                               // 刻意破坏：整行隐藏
      const resp2 = await window.__hl('cve_id', 1101);
      row.style.display = '';
      const resp3 = await window.__hl('cve_id', 1102);           // 恢复后可再次高亮
      return { disabled, resp, resp2, resp3ok: resp3.ok === true, hlCount: window.__hlCount() };
    })()`);
    check('B5 exempt_vex 禁用目标版本 → field_hidden（不抛错）', hidden.disabled === true && hidden.resp.ok === false && hidden.resp.reason === 'field_hidden', JSON.stringify(hidden.resp));
    check('B5 行级 display:none → field_hidden（不抛错）', hidden.resp2.ok === false && hidden.resp2.reason === 'field_hidden', JSON.stringify(hidden.resp2));
    check('B5 恢复可见后可再次高亮', hidden.resp3ok && hidden.hlCount === 1);

    // --- B6：不存在字段 / 未知键安全降级 ---
    const notFound = await cdp.eval(`(async () => {
      const row = window.__rowOf(/目标.*版本|修复版本/);
      const input = row.querySelector('input');
      const anchor = input.nextSibling;
      const cell = input.parentNode;
      input.remove();                                           // 刻意破坏：移除控件
      const resp = await window.__hl('target_version', 1200);
      const unknown = await window.__hl('no_such_field', 1201);
      cell.insertBefore(input, anchor);                         // 精确还原同一节点（保留事件绑定）
      return { resp, unknown };
    })()`);
    check('B6 控件不存在 → field_not_found（不抛 TypeError）', notFound.resp.ok === false && notFound.resp.reason === 'field_not_found', JSON.stringify(notFound.resp));
    check('B6 未知字段键 → field_not_found', notFound.unknown.ok === false && notFound.unknown.reason === 'field_not_found');

    // --- B7：视口外平滑滚动 / 视口内不滚动 ---
    const scroll = await cdp.eval(`(async () => {
      window.__scrollCalls = [];
      const orig = Element.prototype.scrollIntoView;
      Element.prototype.scrollIntoView = function (opts) {
        if (opts && opts.behavior === 'smooth') window.__scrollCalls.push(opts); // 只记录插件调用
        return orig.call(this, opts);
      };
      const area = window.__byLabel(/理由|依据|缓解/);
      /* 刻意构造：页面本身不够高，在页面顶部注入 2000px 占位，
       * 把表单整体推到视口之外（scrollY=0 时文本域 top > innerHeight） */
      const spacer = document.createElement('div');
      spacer.id = 'day20-test-spacer';
      spacer.style.height = '2000px';
      const portal = document.getElementById('portal-page');
      portal.insertBefore(spacer, portal.firstChild);
      window.scrollTo({ top: 0, behavior: 'instant' });
      await new Promise(r => requestAnimationFrame(() => setTimeout(r, 60)));
      const r1 = area.getBoundingClientRect();
      const offscreen = r1.top >= window.innerHeight || r1.bottom <= 0;
      const resp = await window.__hl('rationale', 1300);
      await new Promise(r => setTimeout(r, 600));              // 等平滑滚动结束
      const r2 = area.getBoundingClientRect();
      const centered = r2.top >= 0 && r2.bottom <= window.innerHeight;
      const callsAfterFirst = window.__scrollCalls.length;
      await window.__hl('rationale', 1301);                      // 已在视口内 → 不应再滚动
      const callsAfterSecond = window.__scrollCalls.length;
      Element.prototype.scrollIntoView = orig;
      await window.__send({ type: 'SBOM_CLEAR_HIGHLIGHT', seq: 1302 });
      spacer.remove();
      window.scrollTo({ top: 0, behavior: 'instant' });
      return { offscreen, ok: resp.ok === true, centered, callsAfterFirst, callsAfterSecond,
        lastOpts: window.__scrollCalls[0] };
    })()`);
    check('B7 视口外元素触发 smooth/center/nearest 滚动', scroll.offscreen && scroll.ok && scroll.callsAfterFirst === 1
      && scroll.lastOpts && scroll.lastOpts.behavior === 'smooth' && scroll.lastOpts.block === 'center' && scroll.lastOpts.inline === 'nearest', JSON.stringify(scroll.lastOpts));
    check('B7 滚动后元素进入视口（居中展示）', scroll.centered);
    check('B7 视口内元素不再重复滚动（防抖动）', scroll.callsAfterSecond === scroll.callsAfterFirst);

    // --- B8：beforeunload / pagehide 兜底清理 ---
    const lifecycle = await cdp.eval(`(async () => {
      await window.__hl('cve_id', 1400);
      const before = window.__hlCount();
      window.dispatchEvent(new Event('pagehide'));
      const afterPagehide = window.__hlCount() + window.__badgeCount();
      await window.__hl('pkg_name', 1401);
      window.dispatchEvent(new Event('beforeunload'));
      const afterBeforeunload = window.__hlCount() + window.__badgeCount();
      return { before, afterPagehide, afterBeforeunload };
    })()`);
    check('B8 pagehide 清理高亮与徽章', lifecycle.before === 1 && lifecycle.afterPagehide === 0, JSON.stringify(lifecycle));
    check('B8 beforeunload 清理高亮与徽章', lifecycle.afterBeforeunload === 0);

    // --- B9：重注入幂等（旧监听器移除 / 残留清理 / 样式表不重复） ---
    await cdp.eval(`(async () => { await window.__hl('action', 1500); })()`);
    await cdp.eval(`(() => {
      window.__removed = [];
      window.chrome.runtime.onMessage.removeListener = (fn) => { window.__removed.push(fn); };
      return true;
    })()`);
    await cdp.eval(CONTENT_JS);
    await cdp.eval(PAGE_HELPERS);
    const reinject = await cdp.eval(`(async () => {
      const resp = await window.__hl('cve_id', 1501);
      return {
        removedOld: window.__removed.length >= 1,
        ok: resp.ok === true, hlCount: window.__hlCount(),
        styleCount: document.querySelectorAll('#sbom-fde-highlight-style').length,
        version: window.__sbomFdeContentLoaded,
      };
    })()`);
    check('B9 重注入移除旧监听器', reinject.removedOld);
    check('B9 重注入后高亮正常且无残留叠加', reinject.ok && reinject.hlCount === 1 && reinject.styleCount === 1 && reinject.version === 20, JSON.stringify(reinject));

    // --- B10：无表单页面降级（刻意破坏） ---
    const noForm = await cdp.eval(`(async () => {
      const form = document.getElementById('legacy-backfill-form');
      const parent = form.parentNode;
      const next = form.nextSibling;
      form.remove();
      const resp = await window.__hl('cve_id', 1600);
      const clear = await window.__send({ type: 'SBOM_CLEAR_HIGHLIGHT', seq: 1601 });
      parent.insertBefore(form, next);
      return { resp, clearOk: clear.ok === true };
    })()`);
    check('B10 无表单页面高亮安全返回 field_not_found', noForm.resp.ok === false && noForm.resp.reason === 'field_not_found', JSON.stringify(noForm.resp));
    check('B10 无表单页面 CLEAR 不抛错', noForm.clearOk);

    // --- B11：Day 19 回填回归（高亮改造未破坏既有功能） ---
    const backfill = await cdp.eval(`(async () => {
      const resp = await new Promise((resolve) => window.__msgHandler({ type: 'SBOM_BACKFILL_TICKET', payload: ${JSON.stringify(TICKET)} }, {}, resolve));
      const form = document.getElementById('legacy-backfill-form');
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      return { ok: resp.ok, filled: resp.filledFields, status: document.getElementById('legacy-submit-status').textContent };
    })()`);
    check('B11 Day 19 回填 upgrade 5/5 成功', backfill.ok === true && backfill.filled.length === 5, JSON.stringify(backfill.filled));
    check('B11 回填后提交成功（formState 事件驱动）', /提交成功/.test(backfill.status), backfill.status);
  } finally {
    if (cdp) cdp.close();
    chrome.kill('SIGTERM');
    server.close();
    setTimeout(() => { try { fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {} }, 1500);
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (failed.length) { console.log('FAILED:', failed.map((f) => f.name).join(', ')); process.exit(1); }
  console.log('Day 20 hover-highlight verification: ALL PASS');
}

main().catch((err) => { console.error(err); process.exit(1); });
