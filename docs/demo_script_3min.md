# SBOM 合规研判：3 分钟端到端 POC 演示分镜

> 目标：180 秒内证明「研判提效、结论可溯源、动作有门禁、数据不出边界、系统可离线落地」。  
> 事实源：本仓库真实页面、接口与 `backend/db/init.sql` 表结构。看板数值以现场 `GET /api/metrics/summary` 返回为准，脚本不预写任何百分比。

## 演示前约定

- Compose 入口为 `http://localhost`；本地热重载入口为 `http://127.0.0.1:5173`，API 为 `http://127.0.0.1:8000`。
- 单条研判统一使用页面的「结构化流（默认）」，对应 `POST /api/v1/triage/structured-stream`。
- 账号使用仓库内置演示身份：`sec_auditor`（全局审计）与 `dev_team_a`（`tenant_a` 研发视角）。
- 合规 PDF 的 OCR、向量化和入库在录屏前通过 `POST /api/compliance/ingest` 完成，不把等待时间算进 3 分钟，也不虚构一个前端上传按钮。
- 跨页表格使用 `data/license_matrix_cross_page.pdf`，SBOM 使用 `data/sbom/trivy_public_mini.json` 或 `data/sbom/trivy_public_report.json`。
- 老旧平台为 `http://127.0.0.1:8090`，插件加载 `chrome-extension/`；Langfuse 控制台为 `http://localhost:3001`，仅在启用 observability profile 时展示。

## 分镜总表

| 时间 | 主题 | 必须留下的验收证据 |
| --- | --- | --- |
| 0:00–0:30 | 效能看板总览 | 三个 KPI 的分子、分母和统计视角 |
| 0:30–1:00 | 解析、去噪、PDF 溯源 | `dev_only` 去噪；角标跳页并框选原文 |
| 1:00–1:30 | 护栏、双轨分流、HITL | 版本/低分挂起原因；批准后正式工单 |
| 1:30–2:00 | 租户隔离与脱敏 | 切号前后数据差异；原文/外发左右对照 |
| 2:00–2:30 | 批量续接与插件回填 | F5 进度仍在；随机 ID 页面回填及悬停高亮 |
| 2:30–3:00 | 纠错、可观测、离线 | `.jsonl`、私有 Trace、Langfuse 停止后业务可用 |

---

## 0:00–0:30｜业务痛点与效能看板总览

**操作路径**

1. 以 `sec_auditor` 登录，直接点击顶部「效能看板」。
2. 点一次「刷新」，先指「全局审计视角」和数据更新时间，再依次指向「SBOM 确定性去噪率」「工单自动放行占比」「正式工单误判纠错率」。
3. 在误判率卡片停留 2 秒，明确读出「去重纠错工单 / 总正式工单」；顺带指出流式直接纠错是独立计数，不塞进分子。

**画面焦点**

- KPI 下方的小字口径，而不只是大号百分比。
- `denoise_rate = dev_only_count / total_vulns`；`auto_approval_rate = auto_approved_count / total_tickets`。
- `ticket_misjudgment_rate = corrected_ticket_count / total_tickets`，同一工单重复纠错只算一个工单。

**口播核心金句**

「先看结果，不看模型自己报喜。开发依赖在进大模型前就被确定性去噪，只有满足规则的绿灯项才自动建单。误判率按去重工单计算，流式纠错单独摆放，分子分母都能和工单列表对账。」

## 0:30–1:00｜脏数据解析、依赖去噪与 PDF 跨页表格溯源

**操作路径**

1. 切回「研判工作台」。中栏先点「仅开发」，指出 `dev_only` 记录及去噪统计；再切「全部」，选择一条运行时漏洞并点「发起 AI 合规研判」。
2. 右侧出现引用角标后，点击回答中的 `[1]` 或溯源标签。
3. 左侧 PDF 自动跳到对应页，展示跨页续表内容和高亮框；将鼠标移到高亮区域，说明它对应返回的 `page_num` 与归一化 `bbox`。

**画面焦点**

- 左栏真实 PDF 页码变化和高亮框，不是引用文本的一张静态截图。
- 跨页表格在续页仍保留语义表头；扫描页由 OCR 兜底。
- 去噪发生在依赖解析/研判前，不靠提示词请求模型“忽略开发依赖”。

**口播核心金句**

「我们不是把 PDF 随便切成一段段文本：pdfplumber 提取表格，RapidOCR 兜底扫描件，跨页续表会补回表头。开发依赖先做确定性去噪，真正需要判断的漏洞才进入后续链路。最关键的是点角标能跳回原始页并框出原文，结论可以复核，不是模型说哪来的就信哪。」

## 1:00–1:30｜防幻觉护栏、双轨分流与 HITL 审批闭环

**操作路径**

1. 在「待人工审批」先扫过两条提前由真实研判链路产生的挂起记录：一条 `unverified_version_requires_approval`，一条 `low_confidence_requires_approval`。录屏不现场等待三次版本重试。
2. 回到工作台，对一条 `HIGH/CRITICAL` 的 `upgrade` 或一条 `exempt_vex` 样本发起结构化研判，出现 `hitl_pending`。
3. 进入「待人工审批」展开该记录。升级项确认目标版本；若将 `manual_review` 改为 `mitigate`，必须填写补偿性缓解措施。点击批准。
4. 切到「正式工单结果」，展示新工单的 `approval_source=human_approved`；再指出另一条自动工单的 `auto_approved` 来源。

**画面焦点**

- 挂起时只有 `hitl_approvals(status='pending')`，没有正式工单；批准后才出现 `vuln_tickets`。
- 触发原因、审批动作和审批来源清晰可见。
- `manual_review` 不能被原样批准成正式动作，必须选择 `upgrade / exempt_vex / mitigate` 之一。

**口播核心金句**

「模型推荐的版本先查本地 `pkg_registry_index`，不存在就带着真实版本列表重试，三次仍不过就降级 `manual_review`；召回相似度低于 0.72，链路在调用 LLM 前就拦截。最后能不能建单不是模型说了算：高危升级和 VEX 必须人工批准，批准事务成功后才写正式工单。」

## 1:30–2:00｜企业安全红线：租户硬隔离与脱敏审计

**操作路径**

1. 在 `sec_auditor` 视角展示 `sec_audit / internal_0day` 种子漏洞或文档检索结果；点击「切换账号」换成 `dev_team_a`，对同一列表或同一关键词再次查询，确认不可见。
2. 在预先打开的开发 token 终端页回车一条 `GET /api/vulns?tenant_id=sec_audit` 请求，展示 **403**；不在页面里手敲长命令。
3. 回到工作台，对含模拟 AKSK、内网 Git、主机名和私网 IP 的样本发起研判，点击「已脱敏 N 处 · 查看对比」。
4. 在「安全脱敏审计」弹窗展示左侧本地内容与右侧外发占位符；AKSK 高敏原文开关保持默认关闭。

**画面焦点**

- 研发角色只能看到 `shared` 与本租户、`public / internal_dev`；`internal_0day` 在 SQL 层就不可见。
- `tenant_id / classification / role / override_filter` 由服务端裁决，伪造查询参数直接 403。
- 弹窗是当次请求的内存审计映射；退出或切号后工作区卸载，不把映射写入 Storage。

**口播核心金句**

「租户隔离不是前端把按钮藏起来，而是 JWT 推导范围后直接拼进 SQL，伪造租户参数一律 403。外发前，AKSK、Git、内网主机和 IP 已换成占位符；这里左边用于本地审计，右边才是发给模型的内容。映射只活在本次请求内存里，流式回答回来后还能在本地还原文本。」

## 2:00–2:30｜批量异步研判、F5 续接与 Chrome 插件回填

**操作路径**

1. 打开「批量上传」，选择准备好的 SBOM JSON，看到 `parsing / denoising / triaging` 阶段推进。
2. 在 `triaging` 未完成时按 **F5**。页面刷新后抽屉自动展开，按当前租户恢复任务并继续轮询；强调没有重复上传。
3. 切到预开的 `http://127.0.0.1:8090`，打开「SBOM 工单助手」侧边栏并登录，选一张正式工单点「一键回填到当前页」。
4. 指向页面本次随机生成的字段 ID 提示，再将鼠标依次悬停在侧边栏 CVE、目标版本和理由字段，展示老页面同步高亮；移开后高亮清除。

**画面焦点**

- 刷新恢复的是 `POST /api/triage/upload` 返回的 `task_id`，前端继续调用 `GET /api/triage/tasks/{task_id}`。
- localStorage key 为 `sbom_active_batch_task:${tenantId}`，不会切账号串单。
- 老平台每次刷新都会重写控件 `id/name`；插件只按可见 label、表头和表单行定位，并派发原生 `input/change/blur` 事件。

**口播核心金句**

「批量任务跑在 Celery 和 Redis 里，浏览器只是进度窗口，所以 F5 不是重来，而是按租户找回 `task_id` 继续看。老系统一行代码都不用改：插件按可见文本锚点回填，随机 ID 也不怕。鼠标悬停还能联动高亮目标字段，让操作员清楚看到数据落在哪。」

## 2:30–3:00｜误判纠错、Langfuse 私有化追踪与断网 Fail-Open

**操作路径**

1. 在「正式工单结果 → 误判纠错记录」选一条记录，展示原判定、人工期望动作和来源；点击「导出评测集 (.jsonl)」，打开下载文件的一行，指出 `original_action / expected_action / reason`。
2. 切到预开的 Langfuse `http://localhost:3001`，打开 `triage.sse.single` Trace，依次点 `vector_retrieval`、`llm_triage_attempt_1`、`registry_version_check`、`triage_dispatch`。展示脱敏后的内容和 `response_latency_ms`；SSE 场景指出 `sse_first_result_ms`。
3. 最后切到已按 `deploy/offline/README_OFFLINE.md` 启动的断网 VM 终端：停止 Langfuse，执行 `curl -fsS http://127.0.0.1/api/health`，再运行既有 `verify_day24_nginx_sse.py` 故障注入脚本，展示业务帧仍完整到达。

**画面焦点**

- 纠错只新增 `triage_feedbacks`，不回写原 `vuln_tickets`；导出走 `GET /api/feedbacks/export.jsonl`，仍受租户过滤。
- 非流式 Instructor 调用不伪造 TTFT；`sse_first_result_ms` 只统计到 `triage_result`，不是静态 `meta` 帧。
- 离线包由 `load_and_up.sh` 校验 `SHA256SUMS`、加载本地镜像并以 `--no-build --pull never` 启动；Langfuse 停止不影响健康和 SSE。

**口播核心金句**

「纠错不会偷偷改掉原工单，而是沉淀成可导出的 `.jsonl` 评测集，下一轮就有的放失地回归。Langfuse 跑在私有化环境里，上报内容同样脱敏，时延也只记真实能测到的口径。最后即使外网和 Langfuse 都不可用，离线包仍然 Fail-Open，业务接口与 SSE 照常工作。」

---

## 录屏前 60 秒 Checklist

### 0–15 秒：服务与端口

- [ ] `docker compose ps` 中 PG、Redis、backend、celery-worker、nginx 状态正常；`curl -fsS http://127.0.0.1/api/health` 返回成功。
- [ ] 热重载演示时，API `8000`、前端 `5173`、Celery Worker 均已启动；旧平台 `8090` 可打开。
- [ ] 批量演示需要 Worker 在线；仅演示 Langfuse 时才启动 `--profile observability` 并确认 `3001` 可登录。
- [ ] 断网收尾使用另一台已导入离线包的 VM，或提前准备好的终端页，避免现场拔网线影响前半段。

### 15–30 秒：种子数据与演示节奏

- [ ] `data/license_matrix_cross_page.pdf` 已完成解析和向量入库；页面能打开原 PDF，角标可跳页高亮。
- [ ] SBOM 中同时有 `runtime_direct / runtime_transitive / dev_only`，并有 HIGH 高危升级、VEX、低危自动绿灯样本。
- [ ] `pkg_registry_index` 同时准备真实版本和虚构版本样本；版本失败与低分挂起记录已提前通过真实链路生成，避免录屏等待重试。
- [ ] `sec_audit / internal_0day` 仅用于审计视角；普通研发样本与密钥全部为虚构。
- [ ] 效能看板已有审批、自动/人工工单和纠错样本，三个 KPI 不会全部为 0；误判率分子、分母已和列表人工对账。

### 30–45 秒：浏览器、插件与预开页面

- [ ] 主窗口按「效能看板 → 研判工作台 → 待人工审批 → 正式工单结果」顺序预开；浏览器缩放 100%，隐藏书签栏和无关通知。
- [ ] 两个账号的登录状态已验证；伪造租户参数的 403 终端命令已粘贴好但未提前展示 token。
- [ ] 批量 SBOM 文件在 Finder/文件选择器默认目录中；F5 测试只做一次，避免任务状态混乱。
- [ ] `chrome-extension/` 已通过开发者模式加载；旧平台、插件侧边栏、Langfuse Trace 和离线 VM 终端均已预开。
- [ ] 插件回填前清空旧表单；悬停高亮后确认无残留框。

### 45–60 秒：防泄露与故障恢复

- [ ] 录屏区域不出现真实 `.env`、`LLM_API_KEY`、`EMBEDDING_API_KEY`、Langfuse Secret、生产域名或真实内网 IP。
- [ ] 按仓库 README 的安全提示，**关闭 whistle 代理后再演示**，防止抓包文件记录明文密钥；脱敏弹窗的「显示高敏原文（AKSK）」保持关闭。
- [ ] 离线包内没有开发机 `.env`；`EMBEDDING_API_KEY / LLM_API_KEY` 为空，生产前需替换所有 `change-me`。
- [ ] 若使用故障注入，演示结束恢复 `ENABLE_FAULT_INJECTION=false`；若做过 Nginx buffering-on 演练，先恢复 `proxy_buffering off`。
- [ ] 若停止过 Langfuse，结尾说明这是 Fail-Open 演练；正式验收后按需要恢复 `--observability`。
