/* Day 19：老旧内网漏洞平台内容脚本 —— 无语义 DOM 自动回填。
 *
 * 红线：
 *  - 严禁硬编码任何 id / name / data-field；只按可见文本锚点（label / th / 表单行）
 *    结合 htmlFor、closest 行容器、兄弟节点定位真实控件。
 *  - 写值一律走原型链原生 setter（HTMLInputElement / HTMLTextAreaElement /
 *    HTMLSelectElement），并依次派发 input / change / blur（bubbles:true），
 *    以驱动老旧页面仅监听原生事件的内部 formState。
 *  - 回填顺序：先填“处置动作”（select 按 value 或 option 文本双向匹配），
 *    触发 change 后等待一个渲染帧，再填其余字段与条件字段。
 *  - exempt_vex / mitigate：若目标版本输入框存在且未禁用，清空并派发事件；
 *    rationale 准确填入理由 / 缓解措施文本框。
 *  - 返回结构化回执 { ok, filledFields, missingFields, message }。
 */
'use strict';

(function () {
  /* 版本化幂等注入：重复 executeScript 时先移除上一版监听器再注册，
   * 避免旧版（Day 18 仅 PING）监听器对回填消息 return false 关闭端口。 */
  var CONTENT_VERSION = 19;
  if (window.__sbomFdeOnMessage) {
    try { chrome.runtime.onMessage.removeListener(window.__sbomFdeOnMessage); } catch (_e) {}
  }
  window.__sbomFdeContentLoaded = CONTENT_VERSION;

  var ACTION_ALIASES = {
    upgrade: ['upgrade', '版本升级', '升级修复', '升级', '版本升级修复'],
    exempt_vex: ['exemptvex', 'vex豁免', 'vex', '豁免'],
    mitigate: ['mitigate', '临时缓解', '缓解措施', '缓解', '补偿性缓解', '补偿措施']
  };

  var FIELD_DEFS = {
    cve_id: { tag: 'input', keywords: [/CVE/i, /漏洞编号/] },
    pkg_name: { tag: 'input', keywords: [/组件/, /包名/] },
    action: { tag: 'select', keywords: [/处置动作/, /处理动作/] },
    target_version: { tag: 'input', keywords: [/目标.*版本/, /修复版本/] },
    rationale: { tag: 'textarea', keywords: [/理由/, /依据/, /缓解/] }
  };

  var REQUIRED_BY_ACTION = {
    upgrade: ['cve_id', 'pkg_name', 'action', 'target_version', 'rationale'],
    exempt_vex: ['cve_id', 'pkg_name', 'action', 'rationale'],
    mitigate: ['cve_id', 'pkg_name', 'action', 'rationale']
  };

  function norm(s) {
    return String(s == null ? '' : s).toLowerCase().replace(/[\s_\-（）()：:]/g, '');
  }

  function textOf(el) {
    return (el && (el.textContent || '') || '').replace(/\s+/g, ' ').trim();
  }

  function isFillable(el) {
    var tag = el.tagName.toLowerCase();
    if (tag === 'select' || tag === 'textarea') return true;
    if (tag !== 'input') return false;
    var type = (el.getAttribute('type') || 'text').toLowerCase();
    return ['text', 'number', 'email', 'url', 'search', 'tel', ''].indexOf(type) !== -1;
  }

  /* 收集与控件关联的可见文本：label[for] / 包裹 label / 行内 label、th / 兄弟单元格。 */
  function labelTexts(el) {
    var texts = [];
    if (el.id) {
      try {
        var lab = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
        if (lab) texts.push(textOf(lab));
      } catch (_e) { /* 忽略非法选择器 */ }
    }
    var wrap = el.closest('label');
    if (wrap) texts.push(textOf(wrap));

    var row = el.closest('tr');
    if (row) {
      row.querySelectorAll('label, th, .label, .lbl').forEach(function (n) {
        if (!n.contains(el)) texts.push(textOf(n));
      });
      /* 兄弟单元格（label 在左列、控件在右列的经典表格布局） */
      var cell = el.closest('td, th');
      if (cell && cell.previousElementSibling) texts.push(textOf(cell.previousElementSibling));
    } else {
      var container = el.closest('.form-row, .form-group, .field, li, .row, fieldset');
      if (container) {
        container.querySelectorAll('label, .label, th').forEach(function (n) {
          if (!n.contains(el)) texts.push(textOf(n));
        });
      }
    }
    if (el.getAttribute('aria-label')) texts.push(el.getAttribute('aria-label'));
    return texts.filter(Boolean);
  }

  /* 语义锚点定位：为每个字段挑选得分最高的控件；同一控件冲突时保留最高分字段。 */
  function locateFields() {
    var controls = Array.prototype.slice.call(
      document.querySelectorAll('input, select, textarea')
    ).filter(isFillable);

    var best = {}; /* key -> {el, score} */
    controls.forEach(function (el) {
      var texts = labelTexts(el);
      if (!texts.length) return;
      var tag = el.tagName.toLowerCase();
      Object.keys(FIELD_DEFS).forEach(function (key) {
        var def = FIELD_DEFS[key];
        var score = 0;
        def.keywords.forEach(function (re) {
          if (texts.some(function (t) { return re.test(t); })) score += 1;
        });
        if (score === 0) return;
        if (tag === def.tag) score += 2; else score -= 1;
        if (!best[key] || score > best[key].score) best[key] = { el: el, score: score };
      });
    });

    /* 冲突消解：一个控件只能归属一个字段 */
    var byEl = new Map();
    Object.keys(best).forEach(function (key) {
      var entry = best[key];
      var prev = byEl.get(entry.el);
      if (!prev || entry.score > prev.score) byEl.set(entry.el, { key: key, score: entry.score });
    });
    var fields = {};
    byEl.forEach(function (v, el) { fields[v.key] = el; });
    return fields;
  }

  function setNativeValue(el, value) {
    var proto;
    if (el instanceof HTMLTextAreaElement) proto = HTMLTextAreaElement.prototype;
    else if (el instanceof HTMLSelectElement) proto = HTMLSelectElement.prototype;
    else proto = HTMLInputElement.prototype;
    var desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && desc.set) desc.set.call(el, value);
    else el.value = value; /* 极端兜底 */
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    el.dispatchEvent(new Event('blur', { bubbles: true }));
  }

  function selectAction(select, action) {
    var aliases = ACTION_ALIASES[action] || [norm(action)];
    var options = Array.prototype.slice.call(select.options);
    var opt = options.find(function (o) { return o.value === action; });
    if (!opt) {
      opt = options.find(function (o) {
        var candidates = [norm(o.value), norm(o.textContent)];
        return aliases.some(function (a) { return candidates.indexOf(a) !== -1; });
      });
    }
    if (!opt) {
      opt = options.find(function (o) {
        var t = norm(o.textContent);
        return aliases.some(function (a) { return t.indexOf(a) !== -1; });
      });
    }
    if (!opt) return false;
    setNativeValue(select, opt.value);
    return true;
  }

  function nextFrame() {
    return new Promise(function (resolve) {
      if (typeof requestAnimationFrame === 'function') {
        requestAnimationFrame(function () { setTimeout(resolve, 0); });
      } else {
        setTimeout(resolve, 0);
      }
    });
  }

  function hasValue(v) {
    return v != null && String(v).trim() !== '';
  }

  async function backfill(payload) {
    var action = payload && payload.action;
    if (!ACTION_ALIASES[action]) {
      return { ok: false, filledFields: [], missingFields: [], message: '不支持的处置动作：' + action };
    }

    var fields = locateFields();
    if (!fields.action && !fields.cve_id) {
      return { ok: false, filledFields: [], missingFields: [], message: '当前页面未检测到漏洞填报表单' };
    }

    var filled = [];
    var missing = [];

    /* 1) 先填处置动作，触发 change 后等待一个渲染帧 */
    if (fields.action && !fields.action.disabled) {
      if (selectAction(fields.action, action)) filled.push('action');
      else missing.push('action');
    } else {
      missing.push('action');
    }
    await nextFrame();

    /* 2) 动作联动后重新定位（条件字段可能启用/禁用、标签可能变化） */
    fields = locateFields();

    /* 3) 其余基础字段 */
    ['cve_id', 'pkg_name', 'rationale'].forEach(function (key) {
      var el = fields[key];
      var val = payload[key];
      if (el && !el.disabled && hasValue(val)) {
        setNativeValue(el, String(val));
        filled.push(key);
      } else if (REQUIRED_BY_ACTION[action].indexOf(key) !== -1) {
        missing.push(key);
      }
    });

    /* 4) 条件字段：目标版本 */
    var target = fields.target_version;
    var targetCleared = false;
    if (action === 'upgrade') {
      if (target && !target.disabled && hasValue(payload.target_version)) {
        setNativeValue(target, String(payload.target_version));
        filled.push('target_version');
      } else {
        missing.push('target_version');
      }
    } else {
      /* exempt_vex / mitigate：存在且未禁用则清空并派发事件 */
      if (target && !target.disabled) {
        setNativeValue(target, '');
        filled.push('target_version');
        targetCleared = true;
      }
    }

    var required = REQUIRED_BY_ACTION[action];
    /* 去重 missing，且仅保留必填项 */
    missing = required.filter(function (k) { return filled.indexOf(k) === -1; });
    var expected = required.length + (targetCleared ? 1 : 0);
    var ok = missing.length === 0;
    var message = ok
      ? '已回填 ' + filled.length + '/' + expected + ' 字段，可直接点击提交'
      : '回填未完成：缺少 ' + missing.join('、') + '（已填 ' + filled.length + '/' + expected + '）';
    return { ok: ok, filledFields: filled, missingFields: missing, message: message };
  }

  var onMessage = function (message, _sender, sendResponse) {
    if (message && message.type === 'PING_LEGACY_PORTAL') {
      /* backfill:true 为能力标记：侧边栏据此判断是否需要 executeScript 升级注入 */
      sendResponse({ ok: true, backfill: true, version: CONTENT_VERSION, title: document.title, url: location.href });
      return false;
    }
    if (message && message.type === 'SBOM_BACKFILL_TICKET') {
      backfill(message.payload || {}).then(sendResponse).catch(function (err) {
        sendResponse({ ok: false, filledFields: [], missingFields: [], message: '回填异常：' + (err && err.message) });
      });
      return true; /* 异步应答，保持消息通道 */
    }
    return false;
  };
  window.__sbomFdeOnMessage = onMessage;
  chrome.runtime.onMessage.addListener(onMessage);

  console.log('[SBOM-FDE] Legacy portal content script ready (Day 19 backfill)');
})();
