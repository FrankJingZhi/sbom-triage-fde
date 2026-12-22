-- ============================================================================
-- Day 22：误判纠错入库表 triage_feedbacks（幂等，可重复执行）
--
-- 用途：把研发/审计对研判结论的「误判纠错」沉淀为结构化样本，经
--       GET /api/feedbacks/export.jsonl 导出为离线评测集（每行一个 JSON 样本）。
--
-- 双落盘约定（务必同步，两处 DDL 完全一致）：
--   - backend/db/init.sql                    -> 全新数据卷首次初始化
--     （docker-entrypoint-initdb.d/01_init.sql）；
--   - 本文件                                 -> 存量数据卷热迁移
--     （旧卷不会重跑 init.sql，必须显式执行本脚本）。
--   backend/tests/test_day22_feedbacks.py 逐字节比对两文件的 DAY22 DDL 段落，
--   任何一侧改动忘记同步都会在单测阶段直接失败。
--
-- 执行方式（仓库根目录，任选其一）：
--   psql "$DATABASE_URL" -f backend/db/migrate_day22_feedbacks.sql
--   backend/.venv/bin/python backend/scripts/init_db.py   # 重放 init.sql（含本段）
--
-- 前置依赖：sbom_vulns / vuln_tickets 必须已存在（Day 1-18 的 init.sql 已建）。
-- 红线：本迁移只新增表与索引，绝不改动 Day 1-21 任何既有表结构与数据。
-- ============================================================================

-- BEGIN DAY22 DDL（与 backend/db/init.sql 同名段落严格一致，勿单边修改）
-- Day 22：误判纠错反馈表（研判结论的人工纠错样本，导出为 .jsonl 离线评测集）
-- 枚举与 backend/app/schemas/feedback.py、init.sql CHECK 三方严格一致；
-- ticket_id / vuln_id 为可空回链（上游清理时置空，既不阻塞删除也不丢纠错样本）；
-- tenant_id / classification 由服务端按验签 JWT 裁决（继承自工单行或漏洞行），
-- 客户端传入一律被 reject_forged_scope_params 拒绝（403）。
CREATE TABLE IF NOT EXISTS triage_feedbacks (
    id                      SERIAL PRIMARY KEY,
    ticket_id               INT REFERENCES vuln_tickets(id) ON DELETE SET NULL,
    vuln_id                 INT REFERENCES sbom_vulns(id) ON DELETE SET NULL,
    cve_id                  TEXT NOT NULL,
    package_name            TEXT NOT NULL,
    original_action         TEXT NOT NULL,
    expected_action         TEXT NOT NULL,
    expected_fixed_version  TEXT,
    approval_source         VARCHAR(32) NOT NULL DEFAULT 'triage_stream',
    reason                  TEXT NOT NULL,
    submitted_by            TEXT NOT NULL,
    tenant_id               VARCHAR(64) NOT NULL DEFAULT 'shared',
    classification          VARCHAR(32) NOT NULL DEFAULT 'public',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_triage_feedbacks_original_action
        CHECK (original_action IN ('upgrade', 'exempt_vex', 'mitigate', 'manual_review')),
    CONSTRAINT chk_triage_feedbacks_expected_action
        CHECK (expected_action IN ('upgrade', 'exempt_vex', 'mitigate', 'manual_review')),
    CONSTRAINT chk_triage_feedbacks_approval_source
        CHECK (approval_source IN ('auto_approved', 'human_approved', 'triage_stream')),
    CONSTRAINT chk_triage_feedbacks_classification
        CHECK (classification IN ('public', 'internal_dev', 'internal_0day'))
);

CREATE INDEX IF NOT EXISTS idx_triage_feedbacks_tenant_created
    ON triage_feedbacks (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_triage_feedbacks_cve_id ON triage_feedbacks (cve_id);
CREATE INDEX IF NOT EXISTS idx_triage_feedbacks_ticket_id ON triage_feedbacks (ticket_id);
-- END DAY22 DDL
