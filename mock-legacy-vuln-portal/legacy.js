/* 老旧内网漏洞平台模拟脚本（零依赖、零构建）。
 *
 * 刻意还原的老旧系统痛点：
 *  1. 每次加载随机重写全部表单控件 id/name（fld_<随机hex>），同步 label[for]；
 *     DOM 不保留任何语义化固定 id/name/data-field，自动化只能按可见文本锚点定位。
 *  2. 内部 formState 仅通过原生 input/change/blur 事件同步；提交校验只读 formState。
 *     控制台直接改 el.value 而不派发事件 => 校验按“未填写”拦截。
 *  3. 处置动作联动：upgrade 必填目标版本；exempt_vex/mitigate 清空并禁用目标版本，
 *     理由标签随动作切换为 VEX 豁免理由/缓解措施。
 */
(function () {
  'use strict';

  var FIELD_KEYS = ['cve_id', 'pkg_name', 'action', 'target_version', 'rationale'];
  var FIELD_LABELS = {
    cve_id: '漏洞编号',
    pkg_name: '开源组件名称',
    action: '处置动作',
    target_version: '目标修复版本',
    rationale: '处置理由/依据'
  };
  var ACTION_LABELS = { upgrade: '版本升级', exempt_vex: 'VEX 豁免', mitigate: '临时缓解' };
  var CVE_RE = /^CVE-\d{4}-\d{4,}$/;

  var formState = { cve_id: '', pkg_name: '', action: '', target_version: '', rationale: '' };
  var fieldEls = {};
  var fieldRows = {};
  var labelEls = {};
  var errorEls = {};
  var fieldIds = {};
  var ledgerSeq = 0;

  function randomHex(bytes) {
    var buf = new Uint8Array(bytes);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(buf);
    } else {
      for (var i = 0; i < bytes; i++) buf[i] = Math.floor(Math.random() * 256);
    }
    var out = '';
    for (var j = 0; j < buf.length; j++) out += buf[j].toString(16).padStart(2, '0');
    return out;
  }

  function keyFromLabelText(text) {
    if (/CVE|漏洞编号/i.test(text)) return 'cve_id';
    if (/组件|包名/i.test(text)) return 'pkg_name';
    if (/处置动作|处理动作/i.test(text)) return 'action';
    if (/目标.*版本|修复版本/i.test(text)) return 'target_version';
    if (/理由|依据|缓解/i.test(text)) return 'rationale';
    return null;
  }

  /* 页面自身也按可见 label 文本建立内部映射，不依赖任何固定 id/name。 */
  function locateFields() {
    var form = document.getElementById('legacy-backfill-form');
    var rows = form.querySelectorAll('tbody tr');
    rows.forEach(function (row) {
      var control = row.querySelector('input, select, textarea');
      var label = row.querySelector('label');
      if (!control || !label) return;
      var key = keyFromLabelText(label.textContent || '');
      if (!key || fieldEls[key]) return;
      fieldEls[key] = control;
      fieldRows[key] = row;
      labelEls[key] = label;
      errorEls[key] = row.querySelector('.field-err');
    });
  }

  function randomizeFieldIds() {
    var used = {};
    FIELD_KEYS.forEach(function (key) {
      var el = fieldEls[key];
      if (!el) return;
      var token;
      do { token = 'fld_' + randomHex(8); } while (used[token]);
      used[token] = true;
      el.id = token;
      el.name = token;
      fieldIds[key] = token;
      if (labelEls[key]) labelEls[key].setAttribute('for', token);
    });
    renderIdNotice();
  }

  function renderIdNotice() {
    var listEl = document.getElementById('legacy-field-id-list');
    listEl.textContent = FIELD_KEYS.map(function (key) {
      return FIELD_LABELS[key] + '=' + (fieldIds[key] || '(未生成)');
    }).join(' ｜ ');
  }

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
        if (!v) return '处置理由 / VEX 依据 / 缓解措施必填';
        if (v.length < 10) return '处置说明不少于 10 个字符';
        return '';
      default:
        return '';
    }
  }

  function showFieldError(key, message) {
    if (errorEls[key]) errorEls[key].textContent = message;
    if (fieldEls[key]) fieldEls[key].classList.toggle('invalid', Boolean(message));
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

  function setLabelText(key, text) {
    var label = labelEls[key];
    if (!label) return;
    var span = label.querySelector('.label-text');
    if (span) span.textContent = text;
  }

  function refreshActionUI() {
    var action = formState.action;
    var required = action === 'upgrade';
    var conditional = action === 'exempt_vex' || action === 'mitigate';
    var star = fieldRows.target_version && fieldRows.target_version.querySelector('.target-required');
    var hint = fieldRows.target_version && fieldRows.target_version.querySelector('.target-hint');
    if (star) star.hidden = !required;
    if (hint) hint.textContent = required ? '当前处置动作为“版本升级”，本项必填' : '仅“版本升级”需要填写目标版本';
    if (fieldEls.target_version) {
      fieldEls.target_version.disabled = conditional;
      if (conditional) {
        fieldEls.target_version.value = '';
        formState.target_version = '';
        showFieldError('target_version', '');
      }
    }
    if (action === 'exempt_vex') setLabelText('rationale', 'VEX 豁免理由 / 依据：');
    else if (action === 'mitigate') setLabelText('rationale', '缓解措施 / 依据：');
    else setLabelText('rationale', '研判理由 / 依据：');
    validateField('target_version');
  }

  function bindField(key) {
    var el = fieldEls[key];
    if (!el) return;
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
    [
      String(record.seq), record.cve_id, record.pkg_name,
      ACTION_LABELS[record.action] || record.action,
      record.target_version || '—', record.rationale, record.time
    ].forEach(function (text) {
      var td = document.createElement('td');
      td.textContent = text;
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }

  function appendReceiptCard(record) {
    var list = document.getElementById('legacy-receipt-list');
    var empty = list.querySelector('.receipt-empty');
    if (empty) empty.remove();
    var card = document.createElement('article');
    card.className = 'receipt-card';
    var title = document.createElement('h3');
    title.textContent = '已入库工单回执 #' + record.seq;
    card.appendChild(title);
    var dl = document.createElement('dl');
    [
      ['提交时间', record.time],
      ['CVE 编号', record.cve_id],
      ['组件', record.pkg_name],
      ['处置动作', ACTION_LABELS[record.action] || record.action],
      ['目标版本', record.target_version || '—（不适用）'],
      ['理由 / 依据', record.rationale]
    ].forEach(function (pair) {
      var dt = document.createElement('dt');
      dt.textContent = pair[0];
      var dd = document.createElement('dd');
      dd.textContent = pair[1];
      dl.appendChild(dt);
      dl.appendChild(dd);
    });
    card.appendChild(dl);
    list.appendChild(card);
  }

  function resetForm() {
    FIELD_KEYS.forEach(function (key) {
      formState[key] = '';
      if (fieldEls[key]) {
        fieldEls[key].value = '';
        fieldEls[key].disabled = false;
      }
      showFieldError(key, '');
    });
    refreshActionUI();
  }

  function onSubmit(ev) {
    ev.preventDefault();
    /* 受控校验：只信 formState；外部直改 DOM value 未派发事件时按未填写拦截。 */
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
      target_version: formState.action === 'upgrade' ? formState.target_version.trim() : '',
      rationale: formState.rationale.trim(),
      time: new Date().toLocaleString('zh-CN', { hour12: false })
    };
    appendLedgerRow(record);
    appendReceiptCard(record);
    resetForm();
    setStatus('提交成功：工单已入库，回执卡片已追加到页面底部（序号 ' + record.seq + '）', true);
  }

  document.addEventListener('DOMContentLoaded', function () {
    locateFields();
    FIELD_KEYS.forEach(bindField);
    randomizeFieldIds();
    refreshActionUI();
    document.getElementById('legacy-backfill-form').addEventListener('submit', onSubmit);
    document.getElementById('legacy-reset-btn').addEventListener('click', function () {
      resetForm();
      setStatus('', true);
    });
  });
})();
