-- SBOM Triage FDE 数据库初始化脚本
-- 由 docker-entrypoint-initdb.d 在数据卷首次初始化时自动执行

-- 启用 pgvector 向量扩展
CREATE EXTENSION IF NOT EXISTS vector;

-- 合规规范父块表：保存解析出的章节/表格级完整内容（父文档块）
CREATE TABLE IF NOT EXISTS compliance_parents (
    id            SERIAL PRIMARY KEY,
    doc_name      TEXT NOT NULL,                -- 来源 PDF 文件名
    section_title TEXT,                         -- 章节标题（可为空）
    content_md    TEXT NOT NULL,                -- 父块完整 Markdown 内容
    is_table      BOOLEAN DEFAULT FALSE,        -- 是否为表格块
    page_num      INT NOT NULL,                 -- 所在页码（1 起）
    bbox          JSONB NOT NULL,               -- 页面坐标包围盒
    -- Day 12：租户/密级安全隔离字段（存量默认 shared/public，密级枚举见 CHECK）
    tenant_id      VARCHAR(64) NOT NULL DEFAULT 'shared',
    classification VARCHAR(32) NOT NULL DEFAULT 'public',
    created_at    TIMESTAMPTZ DEFAULT NOW(),
    CONSTRAINT chk_compliance_parents_classification
        CHECK (classification IN ('public', 'internal_dev', 'internal_0day'))
);

-- 合规规范子块表：父块切分后的检索粒度 chunk，带向量列
CREATE TABLE IF NOT EXISTS compliance_children (
    id         SERIAL PRIMARY KEY,
    parent_id  INT NOT NULL REFERENCES compliance_parents(id) ON DELETE CASCADE,
    chunk_text TEXT NOT NULL,                   -- 子块文本
    page_num   INT NOT NULL,
    bbox       JSONB NOT NULL,
    -- 向量维度默认 1024（如 bge-m3）；若改用 OpenAI text-embedding-3-small 等模型可改为 1536
    embedding  vector(1024),
    -- Day 12：租户/密级安全隔离字段（与父表保持一致，入库侧同值写入）
    tenant_id      VARCHAR(64) NOT NULL DEFAULT 'shared',
    classification VARCHAR(32) NOT NULL DEFAULT 'public',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    CONSTRAINT chk_compliance_children_classification
        CHECK (classification IN ('public', 'internal_dev', 'internal_0day'))
);

-- 子块向量 HNSW 索引（余弦距离）
CREATE INDEX IF NOT EXISTS idx_compliance_children_embedding_hnsw
    ON compliance_children USING hnsw (embedding vector_cosine_ops);

-- SBOM 漏洞扫描结果表
CREATE TABLE IF NOT EXISTS sbom_vulns (
    id                SERIAL PRIMARY KEY,
    scan_id           TEXT NOT NULL,            -- 一次扫描的批次标识
    cve_id            TEXT NOT NULL,            -- 漏洞编号（CVE/GHSA 等）
    pkg_name          TEXT NOT NULL,            -- 组件名
    installed_version TEXT NOT NULL,            -- 当前安装版本
    fixed_version     TEXT,                     -- 修复版本（可能为空）
    severity          TEXT NOT NULL,            -- 严重级别
    pkg_path          TEXT,                     -- 组件引入路径
    dep_scope         TEXT,                     -- 依赖范围（direct/transitive/dev 等）
    raw_json          JSONB NOT NULL,           -- 扫描器原始 JSON
    -- Day 12：租户/密级安全隔离字段（存量默认 shared/public）
    tenant_id         VARCHAR(64) NOT NULL DEFAULT 'shared',
    classification    VARCHAR(32) NOT NULL DEFAULT 'public',
    created_at        TIMESTAMPTZ DEFAULT NOW(),
    CONSTRAINT chk_sbom_vulns_classification
        CHECK (classification IN ('public', 'internal_dev', 'internal_0day'))
);

-- 常用查询的 B-Tree 索引
CREATE INDEX IF NOT EXISTS idx_sbom_vulns_cve_id ON sbom_vulns (cve_id);
CREATE INDEX IF NOT EXISTS idx_sbom_vulns_scan_id ON sbom_vulns (scan_id);

-- Day 12：(tenant_id, classification) B-Tree 复合索引（租户/密级硬过滤加速）
CREATE INDEX IF NOT EXISTS idx_compliance_parents_tenant_classification
    ON compliance_parents (tenant_id, classification);
CREATE INDEX IF NOT EXISTS idx_compliance_children_tenant_classification
    ON compliance_children (tenant_id, classification);
CREATE INDEX IF NOT EXISTS idx_sbom_vulns_tenant_classification
    ON sbom_vulns (tenant_id, classification);

-- 离线包版本索引表：记录各生态注册表中真实存在的包版本，
-- 供研判时校验 LLM 推荐升级版本是否真实存在（防幻觉版本号）
CREATE TABLE IF NOT EXISTS pkg_registry_index (
    id                 SERIAL PRIMARY KEY,
    ecosystem          VARCHAR(32) NOT NULL,      -- 包生态（npm/pypi/maven 等）
    pkg_name           VARCHAR(255) NOT NULL,     -- 包名
    version            VARCHAR(64) NOT NULL,      -- 版本号
    is_fixed_candidate BOOLEAN NOT NULL DEFAULT TRUE,  -- 是否可作为修复升级候选版本
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (ecosystem, pkg_name, version)
);

-- 按生态 + 包名查询全部已知版本的联合索引
CREATE INDEX IF NOT EXISTS idx_pkg_registry_lookup
    ON pkg_registry_index (ecosystem, pkg_name);

-- Day 8：HITL 待审批挂起表（高危升级 / VEX 豁免 / manual_review 降级必须先人工审批）
-- id 为应用层生成的 UUID 文本，接口直接返回清晰字符串 approval_id
-- 闭环升级：proposed_action 允许 manual_review；tenant_id/classification/vuln_id
-- 支持租户硬过滤与漏洞回链；同一 (tenant_id, cve_id, package_name) 仅一条 pending
-- 由 triage_dispatcher 先查后插幂等保证（不建全局唯一索引，兼容历史/外部数据）。
CREATE TABLE IF NOT EXISTS hitl_approvals (
    id                     TEXT PRIMARY KEY,
    cve_id                 TEXT NOT NULL,
    package_name           TEXT NOT NULL,
    severity               TEXT,                  -- CRITICAL / HIGH / MEDIUM / LOW
    proposed_action        TEXT NOT NULL,         -- upgrade / exempt_vex / manual_review
    proposed_fixed_version TEXT,
    trigger_reason         TEXT NOT NULL,         -- vex_exemption_requires_approval / high_risk_upgrade_requires_approval / manual_review_requires_approval / low_confidence_requires_approval / unverified_version_requires_approval
    proposal_json          JSONB NOT NULL,        -- 完整 VulnTriageResult + 漏洞元信息 + 溯源引用
    status                 TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected')),
    reviewer               TEXT,
    review_comment         TEXT,
    -- 闭环升级：租户/密级隔离列（入库时取自漏洞行；历史数据经迁移回填）
    tenant_id              VARCHAR(64) NOT NULL DEFAULT 'shared',
    classification         VARCHAR(32) NOT NULL DEFAULT 'public',
    -- 闭环升级：可空外键回链 sbom_vulns（漏洞清理时置空，不阻塞删除）
    vuln_id                INT REFERENCES sbom_vulns(id) ON DELETE SET NULL,
    created_at             TIMESTAMPTZ DEFAULT NOW(),
    updated_at             TIMESTAMPTZ DEFAULT NOW(),
    CONSTRAINT chk_hitl_approvals_action
        CHECK (proposed_action IN ('upgrade', 'exempt_vex', 'manual_review'))
);

CREATE INDEX IF NOT EXISTS idx_hitl_approvals_status ON hitl_approvals (status);
CREATE INDEX IF NOT EXISTS idx_hitl_approvals_vuln_id ON hitl_approvals (vuln_id);
CREATE INDEX IF NOT EXISTS idx_hitl_approvals_tenant_status ON hitl_approvals (tenant_id, status);

-- Day 8：正式生效工单表（审批通过 或 自动绿灯 才写入）
-- 人工工单：approval_id UNIQUE 数据库层兜底防重复建单（Day 8 契约不变）；
-- 自动工单：approval_id 为 NULL、approval_source='auto_approved'，
-- 防重由 triage_dispatcher 按 vuln_id /（tenant_id, cve_id, package_name）
-- 先查后插幂等保证（同一漏洞可出现在多个扫描批次，不做全局唯一约束）。
CREATE TABLE IF NOT EXISTS vuln_tickets (
    id                  SERIAL PRIMARY KEY,
    approval_id         TEXT UNIQUE REFERENCES hitl_approvals(id),
    cve_id              TEXT NOT NULL,
    package_name        TEXT NOT NULL,
    final_action        TEXT NOT NULL,
    final_fixed_version TEXT,
    vex_justification   TEXT,
    reviewer            TEXT NOT NULL,
    review_comment      TEXT,
    ticket_status       TEXT NOT NULL DEFAULT 'open',
    -- 闭环升级：审批来源（人工审批 / 自动绿灯）
    approval_source     VARCHAR(32) NOT NULL DEFAULT 'human_approved',
    -- 闭环升级：最终处置说明（exempt_vex 的 VEX 理由 / mitigate 的补偿性缓解措施）
    final_rationale     TEXT,
    -- 闭环升级：租户/密级隔离列 + 可空外键回链 sbom_vulns
    tenant_id           VARCHAR(64) NOT NULL DEFAULT 'shared',
    classification      VARCHAR(32) NOT NULL DEFAULT 'public',
    vuln_id             INT REFERENCES sbom_vulns(id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ DEFAULT NOW(),
    CONSTRAINT chk_vuln_tickets_approval_source
        CHECK (approval_source IN ('human_approved', 'auto_approved')),
    CONSTRAINT chk_vuln_tickets_action
        CHECK (final_action IN ('upgrade', 'exempt_vex', 'mitigate'))
);

CREATE INDEX IF NOT EXISTS idx_vuln_tickets_cve_id ON vuln_tickets (cve_id);
CREATE INDEX IF NOT EXISTS idx_vuln_tickets_tenant_created ON vuln_tickets (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_tickets_action ON vuln_tickets (final_action);
CREATE INDEX IF NOT EXISTS idx_vuln_tickets_approval_source ON vuln_tickets (approval_source);

-- ============================================================================
-- Day 22：误判纠错入库（triage_feedbacks）
-- BEGIN DAY22 DDL（与 backend/db/migrate_day22_feedbacks.sql 同名段落严格一致，
-- 勿单边修改；test_day22_feedbacks.py 逐字节比对两段 DDL）
-- ============================================================================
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
