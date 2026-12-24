# Day 24 断网离线交付包

目标机：Linux amd64、Docker Engine、Docker Compose v2、`curl`、Python 3（仅演练脚本需要）。
整个目录拷贝到断网 VM 后运行，不需要 registry、源码、Node.js 或 Python 虚拟环境。

## 1. 导入、启动、健康检查

```bash
cd sbom-triage-day24-offline-linux-amd64
chmod +x load_and_up.sh scripts/verify_day24_nginx_sse.py
./load_and_up.sh
```

脚本依次校验 `SHA256SUMS`、执行 `docker load -i images.tar.gz`，再用两个 Compose 文件执行
`up -d --no-build --pull never`。首次运行仅从 `.env.offline.example` 生成目标机 `.env`；
交付包没有开发机真实 `.env`，外部 LLM/Embedding Key 均为空，批量演示默认 `BATCH_TRIAGE_MODE=mock`。

健康检查与服务状态：

```bash
curl -fsS http://127.0.0.1/api/health
docker compose -f docker-compose.yml -f docker-compose.offline.override.yml ps -a
```

如修改了 `NGINX_PORT`，健康地址相应改为 `http://127.0.0.1:<端口>/api/health`。
生产使用前请替换 `.env` 中所有 `change-me` 演示密钥；不要把该 `.env` 回传或重新打包。

可选 Langfuse（先启用上报，再启动 observability profile）：

```bash
sed -i 's/^LANGFUSE_ENABLED=.*/LANGFUSE_ENABLED=true/' .env
./load_and_up.sh --observability
```

Langfuse 控制台为 `http://127.0.0.1:3001`，账号为 `admin@sbom-triage.local`，密码取
`.env` 的 `LANGFUSE_INIT_USER_PASSWORD`。默认不启用上报，避免无可观测服务时产生无效后台上报。

## 2. 准备 SSE 演练样本

以下仅新增 `day24-demo` 演示漏洞，便于登录和 SSE 测量；正式数据可通过既有上传入口导入。

```bash
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.offline.override.yml)

"${COMPOSE[@]}" exec -T db psql -U postgres -d sbom_triage <<'SQL'
DELETE FROM sbom_vulns WHERE scan_id = 'day24-demo';
INSERT INTO sbom_vulns (
  scan_id, cve_id, pkg_name, installed_version, fixed_version, severity,
  pkg_path, dep_scope, raw_json, tenant_id, classification
) VALUES (
  'day24-demo', 'CVE-2024-12345', 'day24-demo-package', '1.0.0', '2.0.0',
  'HIGH', 'package.json', 'runtime_direct', '{}', 'shared', 'public'
);
SQL

# 仅在故障演练时开启；生产保持 false。
sed -i 's/^ENABLE_FAULT_INJECTION=.*/ENABLE_FAULT_INJECTION=true/' .env
"${COMPOSE[@]}" up -d --no-build --pull never --force-recreate backend
```

`mid_stream_error` 会在 `meta` 后按既有 Day 9 契约生成 `error`、`done`，不调用外部 LLM。
脚本仅用 Python 标准库，逐帧输出 `elapsed_ms` 和相对上一帧的 `interval_ms`：

```bash
python3 scripts/verify_day24_nginx_sse.py \
  --scan-id day24-demo --cve-id CVE-2024-12345 \
  --chaos-mode mid_stream_error --label buffering-off | tee buffering-off.txt
```

正常业务流可去掉 `--chaos-mode`；需要人工追问时追加 `--question "..."`。

## 3. 刻意破坏：Nginx proxy_buffering on

后端响应带 `X-Accel-Buffering: no`。为了刻意验证 Nginx 配置本身，故障演练必须同时设置
`proxy_buffering on` 和 `proxy_ignore_headers X-Accel-Buffering`，否则该响应头仍会禁用缓冲。

```bash
# 只改运行中 Nginx 容器，不改交付镜像或仓库配置。
"${COMPOSE[@]}" exec -T nginx sed -i \
  's/proxy_buffering off;/proxy_buffering on; proxy_ignore_headers X-Accel-Buffering;/' \
  /etc/nginx/conf.d/default.conf
"${COMPOSE[@]}" exec -T nginx nginx -t
"${COMPOSE[@]}" exec -T nginx nginx -s reload

python3 scripts/verify_day24_nginx_sse.py \
  --scan-id day24-demo --cve-id CVE-2024-12345 \
  --chaos-mode mid_stream_error --label buffering-on | tee buffering-on.txt
```

对比两份输出：缓冲开启时首帧会等待后续数据或流结束，多个帧可能在相近 `elapsed_ms`
集中抵达；恢复 `off` 后 `meta` 应先抵达，`error`/`done` 随后到达。正常业务流的处理耗时
会放大帧间隔差异，故障注入流用于断网下快速、确定性地验证机制。

```bash
# 从已加载镜像重建 Nginx，恢复 proxy_buffering off 并移除临时 ignore 配置。
"${COMPOSE[@]}" up -d --no-build --pull never --force-recreate nginx

python3 scripts/verify_day24_nginx_sse.py \
  --scan-id day24-demo --cve-id CVE-2024-12345 \
  --chaos-mode mid_stream_error --label buffering-off-restored
```

演练结束后将 `ENABLE_FAULT_INJECTION=false` 写回 `.env` 并重建 backend。

## 4. 刻意破坏：Langfuse Fail-Open

先按上文启用 `LANGFUSE_ENABLED=true` 和故障注入，再用 `--observability` 启动。
停止 Langfuse 后，业务健康检查和完整 SSE 登录/分帧仍须成功：

```bash
OBSERVE=(docker compose --profile observability -f docker-compose.yml -f docker-compose.offline.override.yml)
"${OBSERVE[@]}" stop langfuse
curl -fsS http://127.0.0.1/api/health
python3 scripts/verify_day24_nginx_sse.py \
  --scan-id day24-demo --cve-id CVE-2024-12345 \
  --chaos-mode mid_stream_error --label langfuse-stopped
"${OBSERVE[@]}" ps -a
```

第二种方式是不依赖 Langfuse 容器状态，直接关闭上报并重建业务进程：

```bash
sed -i 's/^LANGFUSE_ENABLED=.*/LANGFUSE_ENABLED=false/' .env
"${COMPOSE[@]}" up -d --no-build --pull never --force-recreate backend celery-worker
curl -fsS http://127.0.0.1/api/health
python3 scripts/verify_day24_nginx_sse.py \
  --scan-id day24-demo --cve-id CVE-2024-12345 \
  --chaos-mode mid_stream_error --label langfuse-disabled
```

两种方式都应返回 HTTP 200 健康检查，SSE 都应有 `meta`、`error`（预期故障注入）和 `done`，
不得因 Langfuse 停止或禁用而登录失败、无响应或丢失业务帧。恢复时重新设置
`LANGFUSE_ENABLED=true`，再执行 `./load_and_up.sh --observability`。
