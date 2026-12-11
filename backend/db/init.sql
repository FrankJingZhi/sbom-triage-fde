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

-- Day 8：HITL 待审批挂起表（高危升级 / VEX 豁免必须先人工审批）
-- id 为应用层生成的 UUID 文本，接口直接返回清晰字符串 approval_id
CREATE TABLE IF NOT EXISTS hitl_approvals (
    id                     TEXT PRIMARY KEY,
    cve_id                 TEXT NOT NULL,
    package_name           TEXT NOT NULL,
    severity               TEXT,                  -- CRITICAL / HIGH / MEDIUM / LOW
    proposed_action        TEXT NOT NULL,         -- 对齐 VulnTriageResult.action 枚举
    proposed_fixed_version TEXT,
    trigger_reason         TEXT NOT NULL,         -- vex_exemption_requires_approval / high_risk_upgrade_requires_approval
    proposal_json          JSONB NOT NULL,        -- 完整 VulnTriageResult + 漏洞元信息 + 溯源引用
    status                 TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected')),
    reviewer               TEXT,
    review_comment         TEXT,
    created_at             TIMESTAMPTZ DEFAULT NOW(),
    updated_at             TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_hitl_approvals_status ON hitl_approvals (status);

-- Day 8：正式生效工单表（仅审批通过后写入；approval_id UNIQUE 数据库层兜底防重复建单）
CREATE TABLE IF NOT EXISTS vuln_tickets (
    id                  SERIAL PRIMARY KEY,
    approval_id         TEXT NOT NULL UNIQUE REFERENCES hitl_approvals(id),
    cve_id              TEXT NOT NULL,
    package_name        TEXT NOT NULL,
    final_action        TEXT NOT NULL,
    final_fixed_version TEXT,
    vex_justification   TEXT,
    reviewer            TEXT NOT NULL,
    review_comment      TEXT,
    ticket_status       TEXT NOT NULL DEFAULT 'open',
    created_at          TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vuln_tickets_cve_id ON vuln_tickets (cve_id);
