-- Day 12：租户与密级安全隔离字段（幂等迁移，可重复执行）
-- 适用表：compliance_parents / compliance_children / sbom_vulns
-- 历史存量数据默认补齐为 tenant_id='shared', classification='public'，
-- 不影响前 11 天既有功能（与 backend/db/init.sql 中的 DDL 保持一致）。

-- 1. 新增隔离字段（IF NOT EXISTS 保证幂等；NOT NULL DEFAULT 自动回填存量行）
ALTER TABLE compliance_parents
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NOT NULL DEFAULT 'shared';
ALTER TABLE compliance_parents
    ADD COLUMN IF NOT EXISTS classification VARCHAR(32) NOT NULL DEFAULT 'public';

ALTER TABLE compliance_children
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NOT NULL DEFAULT 'shared';
ALTER TABLE compliance_children
    ADD COLUMN IF NOT EXISTS classification VARCHAR(32) NOT NULL DEFAULT 'public';

ALTER TABLE sbom_vulns
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NOT NULL DEFAULT 'shared';
ALTER TABLE sbom_vulns
    ADD COLUMN IF NOT EXISTS classification VARCHAR(32) NOT NULL DEFAULT 'public';

-- 2. 存量数据兜底回填（新列为 NOT NULL，正常不会有 NULL；防御性幂等）
UPDATE compliance_parents SET tenant_id = 'shared' WHERE tenant_id IS NULL;
UPDATE compliance_parents SET classification = 'public' WHERE classification IS NULL;
UPDATE compliance_children SET tenant_id = 'shared' WHERE tenant_id IS NULL;
UPDATE compliance_children SET classification = 'public' WHERE classification IS NULL;
UPDATE sbom_vulns SET tenant_id = 'shared' WHERE tenant_id IS NULL;
UPDATE sbom_vulns SET classification = 'public' WHERE classification IS NULL;

-- 3. 密级合法枚举 CHECK 约束（DROP IF EXISTS + ADD，重复执行幂等）
--    合法密级：public / internal_dev / internal_0day
ALTER TABLE compliance_parents DROP CONSTRAINT IF EXISTS chk_compliance_parents_classification;
ALTER TABLE compliance_parents ADD CONSTRAINT chk_compliance_parents_classification
    CHECK (classification IN ('public', 'internal_dev', 'internal_0day'));

ALTER TABLE compliance_children DROP CONSTRAINT IF EXISTS chk_compliance_children_classification;
ALTER TABLE compliance_children ADD CONSTRAINT chk_compliance_children_classification
    CHECK (classification IN ('public', 'internal_dev', 'internal_0day'));

ALTER TABLE sbom_vulns DROP CONSTRAINT IF EXISTS chk_sbom_vulns_classification;
ALTER TABLE sbom_vulns ADD CONSTRAINT chk_sbom_vulns_classification
    CHECK (classification IN ('public', 'internal_dev', 'internal_0day'));

-- 4. (tenant_id, classification) B-Tree 复合索引，提升硬过滤效率
CREATE INDEX IF NOT EXISTS idx_compliance_parents_tenant_classification
    ON compliance_parents (tenant_id, classification);
CREATE INDEX IF NOT EXISTS idx_compliance_children_tenant_classification
    ON compliance_children (tenant_id, classification);
CREATE INDEX IF NOT EXISTS idx_sbom_vulns_tenant_classification
    ON sbom_vulns (tenant_id, classification);
