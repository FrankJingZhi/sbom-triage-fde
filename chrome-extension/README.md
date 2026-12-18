# SBOM Triage FDE 侧边栏插件（Day 20 交付）

Chrome Manifest V3，纯原生 HTML/CSS/JS，零构建。

## 加载与使用
1. 启动后端：仓库根目录 `npm run dev:backend`（127.0.0.1:8000）。
2. 启动模拟老旧平台：见 `mock-legacy-vuln-portal/README.md`（127.0.0.1:8090）。
3. Chrome 打开 `chrome://extensions` → 开启「开发者模式」→「加载已解压的扩展程序」→ 选择本目录。
   （Chrome 137+ 品牌版已忽略命令行 `--load-extension`，请走开发者模式 UI；
   自动化测试可用 `--enable-unsafe-extension-debugging` + CDP `Extensions.loadUnpacked`。）
4. 点击工具栏图标直接打开侧边栏（`openPanelOnActionClick: true`）。

## 后端契约（唯一事实源：backend/app/auth.py 与 backend/app/api/tickets.py）
- `POST /api/auth/login`，JSON `{username, password}` → `{access_token, token_type, user:{username, tenant_id, role, allowed_classifications}}`。
- `GET /api/tickets?action=&approval_source=`，`Authorization: Bearer <token>` → `{items:[...], total}`；
  items 扁平字段：`id/tenant_id/cve_id/pkg_name/installed_version/action/target_version/rationale/approval_source/approved_by/created_at`。
- 严禁传 `tenant_id` 等权限参数（后端 `reject_forged_scope_params` 一律 403）；租户视角由 JWT 决定。
- 内置演示账号：`dev_team_a/dev123456`（tenant_a）、`sec_auditor/sec123456`（tenant_sec，跨租户审计）。

## 行为要点
- 会话持久化 `chrome.storage.local`（access_token/username/role/tenant_id），重开自动恢复；退出清空全部 local 存储与内存工单。
- HTTP 401 → 清 Token、退回登录页、提示「登录已过期，请重新登录」；网络失败 → 醒目错误条。
- 顶部状态灯经 `chrome.tabs.sendMessage(PING_LEGACY_PORTAL)` 探测老旧平台（8090），非目标页/切换不抛未捕获异常。
- 每张卡片底部「一键回填到当前页」：`chrome.tabs.query` 取激活标签页 → `sendMessage(SBOM_BACKFILL_TICKET, payload)`；
  未注入时 `chrome.scripting.executeScript` 兜底注入 `content.js`；回执 `{ok, filledFields, missingFields, message}` 就地展示。
- content script 无语义锚点定位（label/th/行文本 + htmlFor/closest/兄弟节点），原生 setter + input/change/blur；
  先填处置动作等一个渲染帧，再填其余字段；exempt_vex/mitigate 清空目标版本。
- MV3 CSP：无内联脚本/事件属性，全部文本经 `textContent` 渲染。

## Day 20：跨页面工单字段悬停高亮联动
- 统一 5 字段定位器 `locateFieldByKey(fieldKey, action)`（content.js，与 Day 19 回填共用
  `locateFields()` 语义锚点，单一事实源，严禁依赖随机 id/name）：
  `cve_id / pkg_name / action / target_version / rationale`；
  隐藏（含 exempt_vex/mitigate 禁用的目标版本）或不存在时安全返回
  `{ ok:false, reason:"field_hidden" | "field_not_found" }`，绝不抛 TypeError；
  rationale 按页面激活动作（优先）或工单 action 精准映射到可见文本域。
- 消息协议（Side Panel → Content Script）：
  - 高亮 `{ type:"SBOM_HIGHLIGHT_FIELD", fieldKey, ticketId, action, label, seq }`
  - 清除 `{ type:"SBOM_CLEAR_HIGHLIGHT", seq }`
  - 侧边栏自增 seq + 40ms 防抖 + 同字段去重；content script 记录 lastSeq 丢弃过期旧序号。
  - 发送前 `chrome.tabs.query({active:true,currentWindow:true})`；非靶场页/受限页/未注入
    （Receiving end does not exist）一律静默降级，状态栏温和提示一次，控制台零 Uncaught Error。
- 非侵入式高亮：样式表 `#sbom-fde-highlight-style`（幂等注入）+ 类 `.sbom-fde-field-highlight`
  （outline / box-shadow / transition），严禁改写目标元素行内样式；高亮前先 `clearHighlight()`
  （任意时刻至多 1 个高亮框）；仅元素不在视口内时
  `scrollIntoView({behavior:"smooth",block:"center",inline:"nearest"})`；
  悬浮徽章 `data-sbom-fde-badge="true"` 标注联动字段中文名，清除时同步销毁。
- 侧边栏 5 字段区域均标注 `data-highlight-field="<fieldKey>"`（pointerenter/pointerleave +
  cursor/背景态反馈）；全出口强制清除：离开字段 / 离开工单列表 / 离开整个侧边栏
  （document.documentElement）/ window.blur / visibilitychange / 切换工单 / 切换筛选 /
  退出登录 / 刷新列表 / 切换标签页；content script 在 beforeunload / pagehide 兜底清理。
- PING 回执新增 `highlight:true` 能力标记（`backfill:true` 保留，Day 19 升级注入逻辑不变）。

## 验证
- 静态 + 逻辑契约校验（标准库，显式 UTF-8）：
  `uv --project backend run python scripts/verify_day20_extension.py`
- Day 19 真实浏览器回归（回填三类动作 + 受控校验 + 随机 ID）：
  `node scripts/verify_day19_dom.mjs`
- Day 20 真实浏览器验收（高亮/清除/seq 乱序/零残留/滚动/徽章）：
  `node scripts/verify_day20_dom.mjs`
