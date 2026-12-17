/* Day 18：MV3 Service Worker——点击工具栏图标直接打开侧边栏。 */
'use strict';

function enableActionOpenPanel() {
  chrome.sidePanel
    .setPanelBehavior({ openPanelOnActionClick: true })
    .catch((err) => console.error('[SBOM-FDE] setPanelBehavior failed:', err));
}

chrome.runtime.onInstalled.addListener(enableActionOpenPanel);
chrome.runtime.onStartup.addListener(enableActionOpenPanel);
/* Service Worker 每次被唤醒也兜底设置一次（幂等） */
enableActionOpenPanel();
