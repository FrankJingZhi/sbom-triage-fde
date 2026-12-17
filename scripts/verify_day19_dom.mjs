#!/usr/bin/env node
/** Day 19 真实浏览器验收：老旧靶场受控校验 + 无语义 DOM 自动回填（三类动作）。
 *
 * 用法（仓库根目录）：
 *   node scripts/verify_day19_dom.mjs
 *
 * 依赖：本机 Google Chrome（headless + CDP，Node 22+ 内置 WebSocket）。
 * 流程：
 *   1. 起本地静态服务（8099）托管 mock-legacy-vuln-portal；
 *   2. headless Chrome 打开靶场，校验随机 id/name、直改 value 提交失败、派发事件后通过；
 *   3. 注入 chrome stub + content.js，对 upgrade/exempt_vex/mitigate 三类工单回填并提交，
 *      校验结构化回执与底部回执卡片；
 *   4. 输出 PASS/FAIL 汇总，退出码 0/1。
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
const CDP_PORT = 9223;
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

const TICKETS = {
  upgrade: { id: 1, cve_id: 'CVE-2021-44228', pkg_name: 'log4j-core', installed_version: '2.14.1', action: 'upgrade', target_version: '2.17.1', rationale: '依据官方安全公告升级至修复版本，消除远程代码执行风险。', approval_source: 'human_approved', approved_by: 'sec_auditor' },
  exempt_vex: { id: 2, cve_id: 'CVE-2022-25881', pkg_name: 'http-cache-semantics', installed_version: '4.1.0', action: 'exempt_vex', target_version: '4.1.1', rationale: '生产运行态不可达该缓存解析路径，VEX 豁免依据已归档。', approval_source: 'auto_approved', approved_by: 'system' },
  mitigate: { id: 3, cve_id: 'CVE-2021-44906', pkg_name: 'minimist', installed_version: '1.2.5', action: 'mitigate', target_version: '1.2.6', rationale: '临时以 WAF 规则拦截原型污染载荷，并限制不可信输入解析。', approval_source: 'human_approved', approved_by: 'dev_team_a' },
};

async function main() {
  const server = await startStatic();
  const userDataDir = fs.mkdtempSync('/tmp/day19-chrome-');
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
    // 等待 DOMContentLoaded 脚本执行
    for (let i = 0; i < 40; i++) {
      const ready = await cdp.eval(`document.querySelectorAll('#legacy-backfill-form input, #legacy-backfill-form select, #legacy-backfill-form textarea').length`);
      if (ready >= 5) break;
      await new Promise((r) => setTimeout(r, 150));
    }

    // --- A1：随机 id/name，且无语义固定 id ---
    const ids = await cdp.eval(`(() => {
      const els = [...document.querySelectorAll('#legacy-backfill-form input, #legacy-backfill-form select, #legacy-backfill-form textarea')];
      return els.map(e => ({ id: e.id, name: e.name, tag: e.tagName }));
    })()`);
    check('A1 控件数量=5', ids.length === 5, JSON.stringify(ids.map(i => i.id)));
    check('A1 id/name 均为 fld_ 随机且一致', ids.every(x => /^fld_[0-9a-f]{16}$/.test(x.id) && x.id === x.name));
    check('A1 无语义固定 id', await cdp.eval(`!document.getElementById('cve_id') && !document.getElementById('pkg_name') && !document.querySelector('[data-field]')`));

    // --- A2：直改 el.value 提交失败；派发完整事件后通过 ---
    const directFail = await cdp.eval(`(() => {
      const form = document.getElementById('legacy-backfill-form');
      const rows = [...form.querySelectorAll('tbody tr')];
      const byLabel = (re) => rows.find(r => re.test(r.querySelector('label')?.textContent || ''));
      const setVal = (row, v) => { const el = row.querySelector('input,select,textarea'); el.value = v; };
      setVal(byLabel(/CVE/), 'CVE-2021-44228');
      setVal(byLabel(/组件/), 'lodash');
      setVal(byLabel(/处置动作/), 'upgrade');
      setVal(byLabel(/目标/), '4.17.21');
      setVal(byLabel(/理由|依据/), '这是一段足够长度的研判依据说明文字。');
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      return document.getElementById('legacy-submit-status').textContent;
    })()`);
    check('A2 直改 value 提交被拦截', /提交失败/.test(directFail), directFail);

    const eventPass = await cdp.eval(`(() => {
      const form = document.getElementById('legacy-backfill-form');
      const rows = [...form.querySelectorAll('tbody tr')];
      const byLabel = (re) => rows.find(r => re.test(r.querySelector('label')?.textContent || ''));
      const fill = (row, v) => {
        const el = row.querySelector('input,select,textarea');
        const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
        Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v);
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
        el.dispatchEvent(new Event('blur', { bubbles: true }));
      };
      fill(byLabel(/处置动作/), 'upgrade');
      fill(byLabel(/CVE/), 'CVE-2021-44228');
      fill(byLabel(/组件/), 'lodash');
      fill(byLabel(/目标/), '4.17.21');
      fill(byLabel(/理由|依据/), '这是一段足够长度的研判依据说明文字。');
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      return {
        status: document.getElementById('legacy-submit-status').textContent,
        receipts: document.querySelectorAll('.receipt-card').length,
        ledger: document.querySelectorAll('#legacy-ledger-body tr[data-ledger-seq]').length,
      };
    })()`);
    check('A2 派发事件后提交成功', /提交成功/.test(eventPass.status), eventPass.status);
    check('A2 回执卡片+台账各 1 条', eventPass.receipts === 1 && eventPass.ledger === 1, JSON.stringify(eventPass));

    // --- A3：注入 chrome stub + content.js，三类动作回填 ---
    await cdp.eval(`(() => {
      window.__sbomFdeContentLoaded = false;
      window.__lastReceipt = null;
      window.chrome = {
        runtime: {
          onMessage: { addListener(fn) { window.__msgHandler = fn; } },
          lastError: null,
        },
        tabs: { sendMessage() {} },
      };
      return true;
    })()`);
    await cdp.eval(CONTENT_JS);
    check('A3 content.js 注入成功', await cdp.eval(`typeof window.__msgHandler === 'function'`));

    for (const action of ['upgrade', 'exempt_vex', 'mitigate']) {
      const ticket = TICKETS[action];
      // 回填后、提交前检查目标版本禁用态（提交成功会 resetForm 重新启用）
      const receipt = await cdp.eval(`(async () => {
        const handler = window.__msgHandler;
        const resp = await new Promise((resolve) => {
          const keep = handler({ type: 'SBOM_BACKFILL_TICKET', payload: ${JSON.stringify(ticket)} }, {}, resolve);
          if (keep !== true) { /* sync fallback */ }
        });
        window.__lastReceipt = resp;
        const form0 = document.getElementById('legacy-backfill-form');
        const targetBefore = [...form0.querySelectorAll('input')].find(i => /目标/.test(i.closest('tr').querySelector('label').textContent));
        const beforeSubmit = { targetDisabled: targetBefore ? targetBefore.disabled : null, targetValue: targetBefore ? targetBefore.value : null };
        // 回填后直接提交，验证 formState 已被事件驱动更新
        const form = document.getElementById('legacy-backfill-form');
        form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
        const status = document.getElementById('legacy-submit-status').textContent;
        const cards = [...document.querySelectorAll('.receipt-card')];
        const last = cards[cards.length - 1];
        const text = last ? last.textContent : '';
        const targetInput = [...form.querySelectorAll('input')].find(i => /目标/.test(i.closest('tr').querySelector('label').textContent));
        return { receipt: resp, status, lastCard: text, beforeSubmit, targetDisabled: targetInput ? targetInput.disabled : null, targetValue: targetInput ? targetInput.value : null };
      })()`);
      const r = receipt.receipt;
      // upgrade：5 必填；exempt_vex/mitigate：靶场已禁用目标版本（无需清空），4 必填
      const expectedFilled = action === 'upgrade' ? 5 : 4;
      check(`A3 ${action} 回执 ok`, r && r.ok === true, r && r.message);
      check(`A3 ${action} filledFields=${expectedFilled}`, r && r.filledFields.length === expectedFilled, JSON.stringify(r && r.filledFields));
      check(`A3 ${action} missingFields 为空`, r && r.missingFields.length === 0, JSON.stringify(r && r.missingFields));
      check(`A3 ${action} 提交成功`, /提交成功/.test(receipt.status), receipt.status);
      check(`A3 ${action} 回执卡片含 CVE`, receipt.lastCard.includes(ticket.cve_id));
      if (action !== 'upgrade') {
        check(`A3 ${action} 回填时目标版本已禁用且清空`, receipt.beforeSubmit.targetDisabled === true && receipt.beforeSubmit.targetValue === '', JSON.stringify(receipt.beforeSubmit));
        check(`A3 ${action} 回执含 rationale`, receipt.lastCard.includes(ticket.rationale.slice(0, 12)));
      } else {
        check(`A3 upgrade 回执含目标版本`, receipt.lastCard.includes('2.17.1'));
      }
    }

    // --- A4：非表单页面返回明确提示 ---
    const noForm = await cdp.eval(`(async () => {
      document.getElementById('legacy-backfill-form').remove();
      const resp = await new Promise((resolve) => window.__msgHandler({ type: 'SBOM_BACKFILL_TICKET', payload: ${JSON.stringify(TICKETS.upgrade)} }, {}, resolve));
      return resp;
    })()`);
    check('A4 无表单页面明确提示', noForm.ok === false && /未检测到漏洞填报表单/.test(noForm.message), noForm.message);

    // --- A6：模拟 Day 18 旧脚本残留 -> PING 无 backfill 标记 -> 升级注入后回填成功 ---
    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${PORT}/` });
    await new Promise((r) => setTimeout(r, 800));
    const upgradeFlow = await cdp.eval(`(async () => {
      // 1) 注入“旧版”监听器：只答 PING（无 backfill 标记），回填消息 return false 关闭端口
      window.__handlers = [];
      window.__msgHandler = null;
      window.chrome = {
        runtime: {
          onMessage: {
            addListener(fn) { window.__handlers.push(fn); },
            removeListener(fn) { window.__handlers = window.__handlers.filter(h => h !== fn); },
          },
          lastError: null,
        },
      };
      const legacyListener = (msg, _s, sendResponse) => {
        // Day 18 原版对一切消息（含 PING）都 return false，不应答
        return false; // 旧版对回填消息关闭端口
      };
      window.chrome.runtime.onMessage.addListener(legacyListener);
      const dispatch = (msg) => new Promise((resolve) => {
        // Chrome 语义：首个 sendResponse 生效；无监听器应答且无人 return true => 端口关闭
        const listeners = window.__handlers.slice();
        let responded = false;
        let keepOpen = false;
        const done = (r) => { if (!responded) { responded = true; resolve(r); } };
        for (const h of listeners) {
          const ret = h(msg, {}, done);
          if (ret === true) keepOpen = true;
          if (responded) break;
        }
        if (!keepOpen && !responded) resolve({ __portClosed: true });
      });
      // 2) 旧脚本 PING 无应答/无 backfill 标记 -> ensureContentScript 应判定需升级
      const pingOld = await dispatch({ type: 'PING_LEGACY_PORTAL' });
      const needsUpgrade = !(pingOld && pingOld.ok && pingOld.backfill === true) || !!pingOld.__portClosed;
      // 3) 旧脚本回填 -> 端口关闭（复现报错）
      const oldBackfill = await dispatch({ type: 'SBOM_BACKFILL_TICKET', payload: ${JSON.stringify(TICKETS.upgrade)} });
      // 4) executeScript 兜底注入新版 content.js
      ${CONTENT_JS}
      const pingNew = await dispatch({ type: 'PING_LEGACY_PORTAL' });
      const newBackfill = await dispatch({ type: 'SBOM_BACKFILL_TICKET', payload: ${JSON.stringify(TICKETS.upgrade)} });
      return { needsUpgrade, oldPortClosed: !!oldBackfill.__portClosed, pingNewOk: !!(pingNew && pingNew.backfill === true), newOk: !!(newBackfill && newBackfill.ok === true), newMsg: newBackfill && newBackfill.message };
    })()`);
    check('A6 旧脚本 PING 无 backfill 标记触发升级', upgradeFlow.needsUpgrade === true);
    check('A6 旧脚本回填端口关闭（复现报错）', upgradeFlow.oldPortClosed === true);
    check('A6 升级注入后 PING 带 backfill 标记', upgradeFlow.pingNewOk === true);
    check('A6 升级注入后回填成功', upgradeFlow.newOk === true, upgradeFlow.newMsg);

    // --- A5：刷新后 id 全变 ---
    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${PORT}/` });
    await new Promise((r) => setTimeout(r, 800));
    const ids2 = await cdp.eval(`[...document.querySelectorAll('#legacy-backfill-form input, #legacy-backfill-form select, #legacy-backfill-form textarea')].map(e => e.id)`);
    const ids1 = ids.map((x) => x.id);
    check('A5 刷新后随机 id 全部变化', ids2.length === 5 && ids2.every((id, i) => id !== ids1[i]), JSON.stringify(ids2));
  } finally {
    if (cdp) cdp.close();
    chrome.kill('SIGTERM');
    server.close();
    // Chrome 退出可能稍慢，延迟清理临时 profile，避免 ENOTEMPTY
    setTimeout(() => { try { fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {} }, 1500);
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (failed.length) { console.log('FAILED:', failed.map((f) => f.name).join(', ')); process.exit(1); }
  console.log('Day 19 DOM/backfill verification: ALL PASS');
}

main().catch((err) => { console.error(err); process.exit(1); });
