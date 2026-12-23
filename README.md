# 项目启动

```bash
# 全栈交付：PG + Redis + FastAPI + Celery Worker + Frontend/Nginx
docker compose up -d --build
# 打开 http://localhost；宿主端口可用 .env 的 NGINX_PORT 修改

# 可选 Langfuse v2 可观测栈（http://localhost:3001）
docker compose --profile observability up -d --build
```

## 本地热重载开发

```bash
# 1. 仅启动基础设施，避免与本地 API/Worker/前端进程重复
docker compose up -d db redis

# 2. 后端 API（热重载）
uv --project backend run uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload

# 3. Celery Worker（批量研判）
npm run dev:celery

# 4. 前端 / 旧漏洞门户
npm run dev:frontend
npm run dev:old-portal
```

## 抓包：whistle 查看网络请求

分两层，互相独立，按需启用。Whistle 客户端需保持运行（代理 `127.0.0.1:8888`）。

### A. 浏览器侧（前端 + 后端 API）

用代理插件接管你**现有的 Chrome**，按 URL 分流，不影响日常浏览。

**1. 建代理情景模式**

Chrome 应用商店装 SwitchyOmega（搜不到原版就用 SwitchyNG 等分支，概念一致），
右键工具栏图标 → 选项（Options）→ 左侧 New profile：

- 名称 `whistle`，类型选 Proxy Profile（代理服务器），Create
- Protocol `HTTP`，Server `127.0.0.1`，Port `8888`
- Bypass List（不代理的地址列表）只保留一行：

  ```
  <-loopback>
  ```

  > 这一行是抓 localhost 的关键，**不要删**。`<-loopback>` 在 Chrome 代理语法里的含义是
  > 「取消对本机地址的默认直连」。要删的是 `<local>`、`localhost`、`127.0.0.1`
  > 这类会把本机排除出去的条目。整栏留空通常也可以，但显式写上最保险。

- 点左下角 **Apply changes**（SwitchyOmega 所有改动都要点它才生效）

**2. 启用方式：选固定模式，不要选自动切换**

点工具栏 ZeroOmega 图标，选 **`whistle`**（第 1 步建的固定模式），刷新项目页即可。

> 不建议用「自动切换 / Switch Profile」来抓本项目。实测发现：切换模式的配置里
> 没有 bypass 字段（它的选项页只有切换规则、默认情景、在线规则列表三块），
> `<-loopback>` 只存在于固定模式里，于是 Chrome 对 localhost 的默认直连不会被取消，
> 规则命中了也照样直连——表现为 whistle 里一条前端请求都没有，
> 但后端出网（走环境变量那层）完全正常。要抓本机回环，就用固定模式。

固定模式的代价是调试期间全浏览器流量都经过 whistle，其它网站也会出现在 Network 里；
不用时切回 **Direct（直接连接）** 即可，不必禁用插件。

打开 `http://localhost:5173` 并登录、点几个功能，Whistle Network 应同时出现
`localhost:5173` 和 `127.0.0.1:8000` 的记录。

**4. 抓不到时按顺序排查**

- 图标是否停在 `sbom-dev`；每次改完是否点了 Apply changes
- Bypass List 是否有 `<-loopback>`，是否残留 `<local>`
- 页面报 `ERR_PROXY_CONNECTION_FAILED` → Whistle 客户端没启动
- 前端请用 `localhost:5173`，不要用 `127.0.0.1:5173`：Vite 只监听 IPv6 回环，
  后者经代理会返回 502

### B. 后端侧（LLM / Embedding / Langfuse 出网调用）

后端进程的三个出站目标不经过浏览器，需要让 Python 自己走代理：

```bash
# 方式一：用带代理的启动命令（推荐，不污染当前 shell）
npm run dev:backend:whistle
npm run dev:celery:whistle      # 批量研判的 LLM 调用在 worker 里，要抓必须一起带

# 方式二：在当前 shell 注入，之后照常 npm run dev:backend
source scripts/whistle_env.sh
```

原理（见 [whistle_env.sh](scripts/whistle_env.sh)）：设 `HTTP_PROXY` / `HTTPS_PROXY` 并清空 `NO_PROXY`，
再把 certifi 系统 CA 与 whistle 根证书合成 `.whistle/ca-bundle.pem` 交给 `SSL_CERT_FILE`。
httpx 0.29 在 `trust_env=True` 时会读取这两个变量，因此无需改任何业务代码，
`OpenAI` / `AsyncOpenAI` / Instructor / Langfuse SDK 全部自动走代理。

出站链路：`llmapi.isrc.ac.cn`（研判）、`api.siliconflow.cn`（向量化）、`localhost:3001`（Langfuse 上报）。

> 安全提示：启用后 whistle 会 MITM 解密前两个 HTTPS 域名，`LLM_API_KEY` / `EMBEDDING_API_KEY`
> 会以明文形式落在本地抓包记录里。调试完记得关掉代理再启动后端。

### 查看与过滤

在 Whistle **Network** 面板，底部过滤框支持 `m:`（方法）、`s:`（状态码）、`h:`（头）、`b:`（响应体）：

```
127.0.0.1:8000          # 只看后端 API
llmapi.isrc.ac.cn       # 只看 LLM 网关调用
b:triage                # 只看响应体含 triage 的记录
```

建议规则见 [whistle/sbom.rules](whistle/sbom.rules)：只给五条链路各加一个 `x-whistle-scope` 响应头标记，
不改写响应体、不影响业务，便于在 Network 里按链路区分。

## Day 21：Langfuse v2 私有化可观测

```bash
# 1. 启动 Langfuse（独立 PG，不污染业务库；宿主端口 3001）
docker compose --profile observability up -d
# 默认登录 http://localhost:3001 （admin@sbom-triage.local / Day23Langfuse!）
# 既有 Day21 数据卷沿用原账号/密钥；新部署请在根目录 .env 自定义
# 旧 docker-compose.langfuse.yml 已废弃

# 2. .env 已含 LANGFUSE_ENABLED / LANGFUSE_HOST / LANGFUSE_PUBLIC_KEY /
#    LANGFUSE_SECRET_KEY / LLM_INPUT_COST_PER_1M / LLM_OUTPUT_COST_PER_1M

# 3. 端到端验收（需 API / Celery Worker / sbom-pg / sbom-redis 已启动）
uv --project backend run python scripts/verify_day21_langfuse.py               # mock 批量（不耗 LLM 配额）
uv --project backend run python scripts/verify_day21_langfuse.py --batch-mode real
```

- SSE 单条 Trace：`triage.sse.single`（vector_retrieval / llm_triage_attempt_N /
  registry_version_check / triage_dispatch，response_latency_ms + Token/成本明细 +
  双轨分流 tags）。非流式 Generation 不写 `completion_start_time`，避免 Langfuse
  把整体响应时延误显示为 TTFT；`sse_first_result_ms` 只统计到 `triage_result` 帧。
- Celery 批量 Trace：`triage.batch.celery`（sbom_parse_and_denoise 去噪压缩率 +
  逐条 vuln_item_triage + mock 模式模拟成本 + 顶层 token/cost/响应时延汇总）。
- Fail-Open：`LANGFUSE_ENABLED=false`、Key 缺失或服务不可达时全部埋点静默 NoOp，
  业务接口与 Worker 零影响；所有上报经 Day 13 脱敏，零明文内网资产。

### 脱敏映射边界

- 公网 Embedding 与 LLM messages 共用业务请求的 `RequestSanitizer`；同一请求内，
  同一资产在检索 query 和 Prompt 中复用相同占位符。
- Langfuse 上报另用 Trace 作用域的 `TraceSanitizer`，以覆盖 Trace/Span 的 metadata、
  dict 键等观测字段。因此 generation 与 vector_retrieval 中的 `__IP_1__` **不保证
  指向同一资产**，不得跨业务/观测两套映射做占位符关联或还原。
- 映射原文只保留在各自请求/任务内存中，不上报 Langfuse。后续收敛方向是让
  「上报给 Langfuse 的内容 ⊆ 已发给 LLM 的内容」，从源头减少第二套映射。
- FastAPI 每请求结束不再显式 flush，避免 Langfuse 故障时堆积 `to_thread` 与
  daemon flush 线程；SDK 每秒批量上报，仅 Celery 任务结束及进程关停时有界 flush。
- 本地 `Qwen4-Max` 成本按阿里云 Model Studio 中国区标准实时价配置为
  `$1.413/$4.24`（输入/输出，USD / 1M tokens，2026-12-21），不含缓存或批量折扣。
