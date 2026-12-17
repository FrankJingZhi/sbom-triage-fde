/* 老旧内网漏洞平台模拟脚本（零依赖、零构建）。
 *
 * 刻意还原的老旧系统痛点：
 *  1. DOMContentLoaded 时随机重写全部表单控件的 id/name（legacy_fld_<随机8位>），
 *     并同步 label[for]；DOM 上不残留任何语义化固定 id（如 cve_id）。
 *     稳定语义锚点只保留 data-field 属性（供 Day 19/20 插件按语义定位）。
 *  2. 内部 formState 仅通过原生 input / change / blur 事件同步；
 *     校验只读 formState，绝不读取未触发事件的 DOM value
 *     （还原 React/老框架受控校验坑：程序直塞 value 不派发事件 => 校验看不到值）。
 */
(function () {
  'use strict';

  var FIELD_KEYS = ['cve_id', 'pkg_name', 'action', 'target_version', 'rationale'];
  var FIELD_LABELS = {
    cve_id: '漏洞编号',
    pkg_name: '开源组件名称',
    action: '处置动作',
    target_version: '目标修复版本',
    rationale: '处置理由/VEX依据/缓解方案'
  };
  var ACTION_LABELS = { upgrade: '版本升级', exempt_vex: 'VEX 豁免', mitigate: '缓解措施' };
  var CVE_RE = /^CVE-\d{4}-\d{4,}$/;

  /* 内部受控状态：唯一事实源，仅由事件回调写入 */
  var formState = { cve_id: '', pkg_name: '', action: '', target_version: '', rationale: '' };
  var fieldEls = {};   /* data-field -> 控件元素 */
  var fieldIds = {};   /* data-field -> 本次加载随机生成的 id（=name） */
  var ledgerSeq = 0;

  function randomToken() {
    var chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
    var out = '';
    var buf = new Uint8Array(8);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(buf);
    } else {
      for (var i = 0; i < 8; i++) buf[i] = Math.floor(Math.random() * 256);
    }
    for (var j = 0; j < 8; j++) out += chars.charAt(buf[j] % chars.length);
    return out;
  }

  /* 随机化全部表单控件 id/name，并同步 label[for] 与顶部只读提示条 */
  function randomizeFieldIds() {
    var used = {};
    var controls = document.querySelectorAll('#legacy-backfill-form input[data-field], #legacy-backfill-form select[data-field], #legacy-backfill-form textarea[data-field]');
    controls.forEach(function (el) {
      var token;
      do { token = 'legacy_fld_' + randomToken(); } while (used[token]);
      used[token] = true;
      var key = el.getAttribute('data-field');
      el.id = token;
      el.name = token;
      fieldIds[key] = token;
      var label = document.querySelector('#legacy-backfill-form label[data-field="' + key + '"]');
      if (label) label.setAttribute('for', token);
    });
    renderIdNotice();
  }

  function renderIdNotice() {
    var listEl = document.getElementById('legacy-field-id-list');
    var parts = FIELD_KEYS.map(function (key) {
      return FIELD_LABELS[key] + '=' + (fieldIds[key] || '(未生成)');
    });
    listEl.textContent = parts.join(' ｜ ');
  }

  /* ---- 校验：只读 formState，绝不读 DOM value ---- */
  function fieldError(key) {
    var v = String(formState[key] == null ? '' : formState[key]).trim();
    switch (key) {
      case 'cve_id':
        if (!v) return '漏洞编号必填';
        if (!CVE_RE.test(v)) return 'CVE 编号格式不正确（应为 CVE-年份-序号，大写）';
        return '';
      case 'pkg_name':
        return v ? '' : '开源组件名称必填';
      case 'action':
        if (!v) return '请选择处置动作';
        return ACTION_LABELS[v] ? '' : '处置动作不在允许范围内';
      case 'target_version':
        if (formState.action === 'upgrade' && !v) return '处置动作为“版本升级”时，目标修复版本必填';
        return '';
      case 'rationale':
        if (!v) return '处置理由 / VEX 依据 / 缓解方案必填';
        if (v.length < 10) return '处置说明不少于 10 个字符';
        return '';
      default:
        return '';
    }
  }

  function showFieldError(key, message) {
    var errEl = document.querySelector('.field-err[data-err="' + key + '"]');
    var el = fieldEls[key];
    if (errEl) errEl.textContent = message;
    if (el) el.classList.toggle('invalid', Boolean(message));
  }

  function validateField(key) {
    showFieldError(key, fieldError(key));
  }

  function validateAll() {
    var firstBad = null;
    FIELD_KEYS.forEach(function (key) {
      var msg = fieldError(key);
      showFieldError(key, msg);
      if (msg && !firstBad) firstBad = key;
    });
    return firstBad;
  }

  /* 处置动作联动：版本升级 => 目标修复版本标星必填（同样只依据 formState） */
  function refreshActionUI() {
    var required = formState.action === 'upgrade';
    var star = document.querySelector('[data-role="target-version-required"]');
    var hint = document.querySelector('[data-role="target-version-hint"]');
    if (star) star.hidden = !required;
    if (hint) hint.textContent = required ? '当前处置动作为“版本升级”，本项必填' : '处置动作为“版本升级”时必填';
    validateField('target_version');
  }

  /* ---- 事件绑定：formState 仅由 input/change/blur 同步 ---- */
  function bindField(el) {
    var key = el.getAttribute('data-field');
    fieldEls[key] = el;
    var sync = function () {
      formState[key] = el.value;
      if (key === 'action') refreshActionUI();
      validateField(key);
    };
    el.addEventListener('input', sync);
    el.addEventListener('change', sync);
    el.addEventListener('blur', sync);
  }

  function setStatus(message, ok) {
    var statusEl = document.getElementById('legacy-submit-status');
    statusEl.textContent = message;
    statusEl.className = 'submit-status ' + (ok ? 'ok' : 'err');
  }

  function appendLedgerRow(record) {
    var emptyRow = document.getElementById('legacy-ledger-empty');
    if (emptyRow) emptyRow.remove();
    var tbody = document.getElementById('legacy-ledger-body');
    var tr = document.createElement('tr');
    tr.setAttribute('data-ledger-seq', String(record.seq));
    var cells = [
      String(record.seq),
      record.cve_id,
      record.pkg_name,
      ACTION_LABELS[record.action] || record.action,
      record.target_version || '—',
      record.rationale,
      record.time
    ];
    cells.forEach(function (text) {
      var td = document.createElement('td');
      td.textContent = text; /* 统一 textContent，防 XSS */
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }

  function resetForm() {
    FIELD_KEYS.forEach(function (key) {
      formState[key] = '';
      if (fieldEls[key]) fieldEls[key].value = '';
      showFieldError(key, '');
    });
    refreshActionUI();
  }

  function onSubmit(ev) {
    ev.preventDefault();
    /* 受控校验：只信 formState。若外部脚本直改 DOM value 而未派发
     * input/change/blur 事件，这里将按“未填写”处理（刻意保留的老系统坑）。 */
    var firstBad = validateAll();
    if (firstBad) {
      setStatus('提交失败：请修正表单中标红的必填项（' + FIELD_LABELS[firstBad] + '）', false);
      if (fieldEls[firstBad]) fieldEls[firstBad].focus();
      return;
    }
    ledgerSeq += 1;
    var record = {
      seq: ledgerSeq,
      cve_id: formState.cve_id.trim(),
      pkg_name: formState.pkg_name.trim(),
      action: formState.action,
      target_version: formState.target_version.trim(),
      rationale: formState.rationale.trim(),
      time: new Date().toLocaleString('zh-CN', { hour12: false })
    };
    appendLedgerRow(record);
    resetForm();
    setStatus('提交成功：整改单已写入下方台账（序号 ' + record.seq + '）', true);
  }

  document.addEventListener('DOMContentLoaded', function () {
    var controls = document.querySelectorAll('#legacy-backfill-form input[data-field], #legacy-backfill-form select[data-field], #legacy-backfill-form textarea[data-field]');
    controls.forEach(bindField);
    randomizeFieldIds();
    refreshActionUI();
    document.getElementById('legacy-backfill-form').addEventListener('submit', onSubmit);
    document.getElementById('legacy-reset-btn').addEventListener('click', function () {
      resetForm();
      setStatus('', true);
    });
  });
})();
