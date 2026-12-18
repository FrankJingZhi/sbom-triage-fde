/* Day 19–20：老旧内网漏洞平台内容脚本 —— 无语义 DOM 自动回填 + 跨页面字段悬停高亮联动。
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
 *
 * Day 20 新增（与回填共用同一定位器，单一事实源）：
 *  - locateFieldByKey(fieldKey, action)：统一 5 字段定位器
 *    （cve_id / pkg_name / action / target_version / rationale），
 *    隐藏/不存在安全返回 { ok:false, reason:"field_hidden"|"field_not_found" }，绝不抛 TypeError；
 *    rationale 按页面当前激活动作（优先）或工单 action 精准映射到可见目标文本域。
 *  - 消息协议：SBOM_HIGHLIGHT_FIELD {fieldKey,ticketId,action,label,seq} /
 *    SBOM_CLEAR_HIGHLIGHT {seq}；lastSeq 丢弃过期旧序号，防快速扫过乱序闪烁。
 *  - 高亮零残留：注入命名空间样式表 #sbom-fde-highlight-style（幂等），
 *    仅切换 .sbom-fde-field-highlight 类，严禁改写 element.style.* 行内样式；
 *    高亮前先 clearHighlight()（任意时刻至多 1 个高亮框）；
 *    命中可见元素仅在不在视口内时 scrollIntoView({behavior:"smooth",block:"center",inline:"nearest"})；
 *    可选悬浮徽章 data-sbom-fde-badge="true"，清除时同步销毁。
 *  - beforeunload / pagehide 清理兜底，页面切换不报错。
 */
'use strict';

(function () {
  /* 版本化幂等注入：重复 executeScript 时先移除上一版监听器再注册，
   * 避免旧版（Day 18 仅 PING）监听器对回填消息 return false 关闭端口。 */
  var CONTENT_VERSION = 20;
  if (window.__sbomFdeOnMessage) {
    try { chrome.runtime.onMessage.removeListener(window.__sbomFdeOnMessage); } catch (_e) {}
  }
  /* Day 20：重注入时先清理上一版高亮残留与页面生命周期监听器（零残留） */
  if (typeof window.__sbomFdeClearHighlight === 'function') {
    try { window.__sbomFdeClearHighlight(); } catch (_e) {}
  }
  if (window.__sbomFdePageHideCleanup) {
    try {
      window.removeEventListener('beforeunload', window.__sbomFdePageHideCleanup);
      window.removeEventListener('pagehide', window.__sbomFdePageHideCleanup);
    } catch (_e) {}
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

  /* 语义锚点定位：为每个字段挑选得分最高的控件；同一控件冲突时保留最高分字段。
   * Day 19 回填与 Day 20 高亮共用的单一事实源，严禁依赖随机 id/name。 */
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

  /* ---------- Day 20：可见性与统一字段定位器 ---------- */

  /* 元素自身是否可见：display:none / visibility:hidden / hidden 属性 /
   * 零尺寸 / 完全透明 / 表单控件 disabled（老旧页面切 exempt_vex 时禁用目标版本）。 */
  function isElementVisible(el) {
    if (!el || !el.isConnected) return false;
    try {
      if (el.disabled) return false;
      var style = window.getComputedStyle(el);
      if (!style) return false;
      if (style.display === 'none' || style.visibility === 'hidden') return false;
      if (Number(style.opacity) === 0) return false;
      var rects = el.getClientRects();
      if (!rects || rects.length === 0) return false;
      var r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    } catch (_e) {
      return false;
    }
  }

  /* 任一祖先隐藏即视为隐藏（行级 display:none / hidden 属性等）。 */
  function isElementChainVisible(el) {
    if (!isElementVisible(el)) return false;
    var node = el.parentElement;
    while (node) {
      try {
        if (node.hidden) return false;
        var style = window.getComputedStyle(node);
        if (style && (style.display === 'none' || style.visibility === 'hidden')) return false;
      } catch (_e) {
        return false;
      }
      node = node.parentElement;
    }
    return true;
  }

  /* 从处置动作 select 的当前选中项反推页面激活动作（value 或 option 文本别名匹配）。 */
  function detectPageAction(fields) {
    var sel = fields && fields.action;
    if (!sel || sel.tagName !== 'SELECT') return null;
    var opt = sel.options && sel.options[sel.selectedIndex];
    if (!opt) return null;
    var candidates = [norm(opt.value), norm(opt.textContent)];
    var keys = Object.keys(ACTION_ALIASES);
    for (var i = 0; i < keys.length; i++) {
      var key = keys[i];
      var aliases = ACTION_ALIASES[key];
      for (var j = 0; j < aliases.length; j++) {
        if (candidates.indexOf(aliases[j]) !== -1) return key;
      }
    }
    return null;
  }

  /* rationale 候选文本域：按“页面激活动作优先、工单 action 兜底”排序。
   * 单文本域页面（本靶场）直接命中；多文本域页面按动作关键词精准挑选可见者。 */
  function pickRationaleElement(pageAction, ticketAction) {
    var areas = Array.prototype.slice.call(document.querySelectorAll('textarea')).filter(isFillable);
    if (!areas.length) return null;
    var visible = areas.filter(isElementChainVisible);
    if (!visible.length) return null; /* 全部隐藏：交由上层报 field_hidden */
    var pool = visible.length ? visible : areas;
    if (pool.length === 1) return pool[0];
    var actions = [];
    if (pageAction && ACTION_ALIASES[pageAction]) actions.push(pageAction);
    if (ticketAction && ACTION_ALIASES[ticketAction] && actions.indexOf(ticketAction) === -1) {
      actions.push(ticketAction);
    }
    var ACTION_AREA_HINTS = {
      upgrade: [/研判/, /修复理由/, /升级理由/, /处置理由/],
      exempt_vex: [/vex/i, /豁免/],
      mitigate: [/缓解/, /补偿/]
    };
    for (var i = 0; i < actions.length; i++) {
      var hints = ACTION_AREA_HINTS[actions[i]] || [];
      for (var j = 0; j < pool.length; j++) {
        var texts = labelTexts(pool[j]);
        if (hints.some(function (re) { return texts.some(function (t) { return re.test(t); }); })) {
          return pool[j];
        }
      }
    }
    return pool[0];
  }

  /* 统一 5 字段定位器（单一事实源，复用 Day 19 语义锚点）：
   *   { ok:true, el } 或 { ok:false, reason:"field_hidden"|"field_not_found" }。
   * 任何 DOM 异常均被捕获，绝不向外抛 TypeError。 */
  function locateFieldByKey(fieldKey, action) {
    try {
      if (!FIELD_DEFS[fieldKey]) return { ok: false, reason: 'field_not_found' };
      var fields = locateFields();
      var el = null;
      if (fieldKey === 'rationale') {
        var pageAction = detectPageAction(fields);
        el = pickRationaleElement(pageAction, action);
        if (!el) {
          /* 存在文本域但全部隐藏 → field_hidden；完全没有 → field_not_found */
          var anyArea = document.querySelector('textarea');
          return { ok: false, reason: anyArea ? 'field_hidden' : 'field_not_found' };
        }
      } else {
        el = fields[fieldKey] || null;
        if (!el) return { ok: false, reason: 'field_not_found' };
      }
      if (!isElementChainVisible(el)) return { ok: false, reason: 'field_hidden' };
      return { ok: true, el: el };
    } catch (_e) {
      return { ok: false, reason: 'field_not_found' };
    }
  }

  /* ---------- Day 20：非侵入式高亮（零样式残留） ---------- */

  var HIGHLIGHT_STYLE_ID = 'sbom-fde-highlight-style';
  var HIGHLIGHT_CLASS = 'sbom-fde-field-highlight';
  var HIGHLIGHT_CSS =
    '.sbom-fde-field-highlight {' +
    '  outline: 3px solid #2563eb !important;' +
    '  outline-offset: 2px;' +
    '  box-shadow: 0 0 0 6px rgba(37, 99, 235, 0.18), 0 2px 10px rgba(37, 99, 235, 0.35) !important;' +
    '  transition: outline-color 120ms ease, box-shadow 120ms ease;' +
    '}' +
    '[data-sbom-fde-badge="true"] {' +
    '  position: fixed; z-index: 2147483647; pointer-events: none;' +
    '  background: #2563eb; color: #fff;' +
    '  font: 12px/1.4 -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif;' +
    '  padding: 2px 8px; border-radius: 4px;' +
    '  box-shadow: 0 2px 6px rgba(0, 0, 0, 0.25);' +
    '  max-width: 260px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;' +
    '}';

  var highlightedEl = null;
  var badgeEl = null;

  function ensureHighlightStyle() {
    if (document.getElementById(HIGHLIGHT_STYLE_ID)) return;
    var style = document.createElement('style');
    style.id = HIGHLIGHT_STYLE_ID;
    style.textContent = HIGHLIGHT_CSS;
    (document.head || document.documentElement).appendChild(style);
  }

  /* 清除高亮：只移除类与本插件创建的徽章节点，绝不触碰目标元素行内样式。 */
  function clearHighlight() {
    if (highlightedEl) {
      try { highlightedEl.classList.remove(HIGHLIGHT_CLASS); } catch (_e) {}
      highlightedEl = null;
    }
    if (badgeEl) {
      try { badgeEl.remove(); } catch (_e) {}
      badgeEl = null;
    }
    /* 兜底：清理任何历史残留（含重注入前的旧节点），保证至多 1 个高亮框 */
    try {
      document.querySelectorAll('.' + HIGHLIGHT_CLASS).forEach(function (n) {
        n.classList.remove(HIGHLIGHT_CLASS);
      });
      document.querySelectorAll('[data-sbom-fde-badge="true"]').forEach(function (n) {
        n.remove();
      });
    } catch (_e) {}
  }
  window.__sbomFdeClearHighlight = clearHighlight;

  function createBadge(el, label) {
    try {
      var badge = document.createElement('div');
      badge.setAttribute('data-sbom-fde-badge', 'true');
      badge.textContent = '联动字段：' + (label || '工单字段');
      document.body.appendChild(badge);
      var r = el.getBoundingClientRect();
      var bw = badge.offsetWidth || 120;
      var bh = badge.offsetHeight || 20;
      var left = Math.max(4, Math.min(r.left, window.innerWidth - bw - 4));
      var top = r.top - bh - 6;
      if (top < 4) top = Math.min(r.bottom + 6, window.innerHeight - bh - 4);
      /* 徽章是本插件自建节点，行内定位仅作用于自身，不触碰页面元素 */
      badge.style.left = left + 'px';
      badge.style.top = top + 'px';
      badgeEl = badge;
    } catch (_e) { /* 徽章为可选增强，失败不影响高亮 */ }
  }

  /* 仅在元素不在视口内时平滑滚动居中，避免已可见元素来回抖动。 */
  function scrollFieldIntoView(el) {
    try {
      var r = el.getBoundingClientRect();
      var vh = window.innerHeight || document.documentElement.clientHeight || 0;
      var vw = window.innerWidth || document.documentElement.clientWidth || 0;
      var fullyVisible = r.top >= 0 && r.bottom <= vh && r.left >= 0 && r.right <= vw;
      if (!fullyVisible && typeof el.scrollIntoView === 'function') {
        el.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' });
      }
    } catch (_e) { /* 滚动失败不影响高亮 */ }
  }

  function highlightField(message) {
    /* 高亮前强制清理上一个高亮（任意时刻至多 1 个高亮框） */
    clearHighlight();
    var located = locateFieldByKey(message && message.fieldKey, message && message.action);
    if (!located.ok) return located;
    ensureHighlightStyle();
    var el = located.el;
    el.classList.add(HIGHLIGHT_CLASS);
    highlightedEl = el;
    createBadge(el, message && message.label);
    scrollFieldIntoView(el);
    return { ok: true };
  }

  /* ---------- Day 19：原生 setter 回填（逻辑保持不变） ---------- */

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

  /* ---------- 消息路由（Day 19 PING/回填 + Day 20 高亮/清除） ---------- */

  /* lastSeq：丢弃过期旧序号消息（含清除），防快速扫过 5 字段时乱序闪烁。 */
  var lastSeq = 0;
  function seqOf(message) {
    var seq = Number(message && message.seq);
    return Number.isFinite(seq) ? seq : 0;
  }

  var onMessage = function (message, _sender, sendResponse) {
    if (message && message.type === 'PING_LEGACY_PORTAL') {
      /* backfill:true / highlight:true 为能力标记：侧边栏据此判断是否需要 executeScript 升级注入 */
      sendResponse({
        ok: true, backfill: true, highlight: true, version: CONTENT_VERSION,
        title: document.title, url: location.href
      });
      return false;
    }
    if (message && message.type === 'SBOM_BACKFILL_TICKET') {
      backfill(message.payload || {}).then(sendResponse).catch(function (err) {
        sendResponse({ ok: false, filledFields: [], missingFields: [], message: '回填异常：' + (err && err.message) });
      });
      return true; /* 异步应答，保持消息通道 */
    }
    if (message && message.type === 'SBOM_HIGHLIGHT_FIELD') {
      var seq = seqOf(message);
      if (seq <= lastSeq) {
        sendResponse({ ok: false, reason: 'stale_seq' });
        return false;
      }
      lastSeq = seq;
      var result;
      try {
        result = highlightField(message);
      } catch (err) {
        result = { ok: false, reason: 'field_not_found' };
      }
      sendResponse(result);
      return false;
    }
    if (message && message.type === 'SBOM_CLEAR_HIGHLIGHT') {
      var clearSeq = seqOf(message);
      if (clearSeq <= lastSeq) {
        sendResponse({ ok: true, stale: true });
        return false;
      }
      lastSeq = clearSeq;
      clearHighlight();
      sendResponse({ ok: true });
      return false;
    }
    return false;
  };
  window.__sbomFdeOnMessage = onMessage;
  chrome.runtime.onMessage.addListener(onMessage);

  /* 页面卸载/隐藏兜底清理：beforeunload / pagehide 均不抛错 */
  var onPageHideCleanup = function () {
    try { clearHighlight(); } catch (_e) {}
  };
  window.__sbomFdePageHideCleanup = onPageHideCleanup;
  window.addEventListener('beforeunload', onPageHideCleanup);
  window.addEventListener('pagehide', onPageHideCleanup);

  console.log('[SBOM-FDE] Legacy portal content script ready (Day 20 backfill + hover highlight)');
})();
