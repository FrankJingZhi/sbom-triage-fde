# SBOM Triage FDE — Backend

## Day 16：Redis + Celery 批量异步研判（macOS zsh/bash）

### 组件
- `app/celery_app.py`：Celery 实例（broker/result 均为 `REDIS_URL`，默认
  `redis://localhost:6379/0`）；JSON 序列化、`Asia/Shanghai`、
  `task_track_started` / `task_acks_late` / `worker_prefetch_multiplier=1`、
  `result_extended=True`（result backend 保存 kwargs，供进度过期后校验租户归属）。
  `worker_process_init` 信号中 `engine.dispose()` + Redis 连接池重置，
  prefork 子进程绝不复用父进程连接。
- `app/tasks/sbom_triage.py`：`triage_sbom_batch_task(batch_id, vuln_items,
  tenant_id, role, mode="real", item_delay_ms=0)`。
  - real：复用 Day 6/7 `fetch_vuln` + `run_guarded_triage`（租户/密级 SQL 硬过滤、
    低相似度短路、`pkg_registry_index` 离线版本硬校验、Day 13 脱敏）；
    命中 HITL 仅写 `hitl_approvals(pending)`，绝不写 `vuln_tickets`。
  - mock：不消耗 LLM Token，按 `item_delay_ms` 模拟耗时。
  - `dev_only` 规则去噪跳过 LLM（real 模式以库内 `sbom_vulns.dep_scope` 为准）；
    单条异常隔离（畸形 CVE / 缺必填字段 / simulate_error）记入 `errors`，
    标记 `manual_review`/`failed`，绝不炸整批。
- `app/services/batch_progress.py`：进度 Key `sbom:batch:{task_id}:progress`
  （TTL 3600），字段 `task_id/batch_id/tenant_id/status/stage/total/processed/
  succeeded/skipped_dev_only/failed/updated_at`。
- `app/api/batch_triage.py`：
  - `POST /api/triage/batch`（JWT 鉴权 + 防伪造权限参数）→ 202
    `{"task_id","batch_id","status":"QUEUED"}`；`tenant_id/role` 只从验签 JWT 透传。
  - `GET /api/triage/tasks/{task_id}` → Celery 状态 + Redis 进度合并；
    非本租户（非 sec_auditor）一律 404（fail-closed，不泄露存在性）。
- `GET /health`：轻量探针，不做任何 DB/Redis/LLM 操作，直接 `{"status":"ok"}`。

### 启动（仓库根目录）
```bash
# 仅启动基础设施（已含 sbom-pg:5433 / sbom-redis:6379）
docker compose up -d db redis

# API（--reload 热重载）
uv --project backend run uvicorn --app-dir backend --reload-dir backend \
    app.main:app --host 127.0.0.1 --port 8000 --reload

# Worker：prefork（默认）
uv --project backend run celery -A app.celery_app:celery_app worker \
    --loglevel=INFO --concurrency=2 --pool=prefork
# 或 threads（macOS 备选）
uv --project backend run celery -A app.celery_app:celery_app worker \
    --loglevel=INFO --concurrency=4 --pool=threads
```
注：`-A app.celery_app:celery_app` 需在 backend 目录下执行，或加 `--workdir backend`；
从仓库根目录可用 `cd backend && .venv/bin/celery -A app.celery_app:celery_app worker ...`。

### 验收
```bash
# mock 压测（断网可跑，零 Token）：12 条批量 + 20 次 /health 高频探测
uv --project backend run python backend/scripts/verify_day16_celery.py \
    --mode mock --delay-ms 300
# real（真实 Embedding/LLM + 离线版本校验 + HITL pending 落库）
uv --project backend run python backend/scripts/verify_day16_celery.py --mode real
# 单测（零外部依赖）
uv --project backend run pytest backend/tests/test_day16_batch_triage.py -v
```
验收断言：/health 20 次最大耗时 < 50ms；批量 total=12 / succeeded=9 /
skipped_dev_only=2 / failed=1（INVALID-CVE 单条隔离）；进度 COMPLETED/done。
报告输出：`backend/scripts/day16_celery_report.json`。

### Day 16 实测结果（2026-12-15，macOS arm64）
| 组合 | /health avg | p95 | max | 批量结果 |
|---|---|---|---|---|
| prefork + mock(300ms) | 4.55ms | 5.42ms | 12.34ms | PASS 9/2/1 |
| threads + mock(300ms) | 3.95ms | 5.15ms | 5.48ms | PASS 9/2/1 |
| threads + real | 4.18ms | 5.38ms | 14.23ms | PASS 9/2/1，9 条 upgrade 版本全部存在于 pkg_registry_index，5 条 HITL 仅 pending、0 建单 |
| prefork + real | 3.26ms | 5.19ms | 5.84ms | PASS 9/2/1 |

安全破坏测试（在线 HTTP）：无 Token 401；伪造 tenant_id/role/classification 403；
dev 偷看 sec 任务 404；未知任务 404（fail-closed）；sec_auditor 全局审计可见。
