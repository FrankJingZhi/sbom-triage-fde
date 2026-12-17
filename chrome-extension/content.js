/* Day 18：老旧内网漏洞平台内容脚本。
 * 仅做握手探针；Day 19 自动回填 / Day 20 悬停联动在此消息通道上扩展。 */
'use strict';

console.log('[SBOM-FDE] Legacy portal content script ready');

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message && message.type === 'PING_LEGACY_PORTAL') {
    sendResponse({ ok: true, title: document.title, url: location.href });
    return false; /* 同步应答，无需保持通道 */
  }
  return false;
});
