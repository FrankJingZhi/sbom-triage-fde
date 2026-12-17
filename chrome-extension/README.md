# SBOM Triage FDE 侧边栏插件（Day 19 交付）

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
