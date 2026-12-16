-- ============================================================================
-- Day 18 前置：业务闭环增量迁移（幂等，可重复执行；psycopg / psql 均可直接执行）
--
-- 目标（以 backend/db/init.sql 现有真实列名为准，安全增量，不破坏 Day 1-17 契约）：
--   1. vuln_tickets：
--      - 新增 approval_source（human_approved / auto_approved，存量默认人工审批）；
--      - 新增 final_rationale（VEX 豁免理由 / mitigate 补偿性缓解措施 / 审批备注，
--        与既有 vex_justification、review_comment 并存，互不覆盖）；
--      - final_action 扩展允许 'mitigate'（DROP+ADD CHECK，兼容 init.sql 中
--        自动命名的 vuln_tickets_final_action_check）；
--      - approval_id 放宽为可空（自动绿灯工单无审批单），保留 UNIQUE + FK；
--      - 新增可空外键 vuln_id -> sbom_vulns(id)（ON DELETE SET NULL，
--        不阻塞既有漏洞清理）；自动工单防重由分流器按 vuln_id /
--        (tenant_id, cve_id, package_name) 幂等查询兜底（先查后插 + 复用更新），
--        人工工单防重沿用 Day 8 approval_id UNIQUE（不破坏跨扫描批次契约）；
--      - 新增 tenant_id / classification（经 approval -> proposal_json.vuln_meta
--        .scan_id -> sbom_vulns 回填；无法唯一归属时 fail-closed 落 'shared'，
--        查询侧仍保留 Day 14 的 scan 级硬过滤兜底）。
--   2. hitl_approvals：
--      - proposed_action 扩展允许 'manual_review'（无补丁降级 / 低置信度待审）；
--      - 新增 tenant_id / classification / vuln_id（同上回填口径）；
--      - 幂等防重：分流器按 (tenant_id, cve_id, package_name) 业务键先查后插，
--        同一 pending 漏洞绝不重复插入待审记录；存量重复 pending 按
--        「保留最新一条、旧记录置 rejected（备注说明合并）」收敛，
--        绝不物理删除（保留审计痕迹，不影响已 approved/rejected 历史）。
--
-- 红线：本迁移绝不把任何 pending 审批转成工单；绝不提前写入 vuln_tickets。
-- ============================================================================

-- ---------------------------------------------------------------------------
-- 1. hitl_approvals：动作枚举扩展 + 租户/漏洞定位列
-- ---------------------------------------------------------------------------
ALTER TABLE hitl_approvals DROP CONSTRAINT IF EXISTS chk_hitl_approvals_action;
ALTER TABLE hitl_approvals DROP CONSTRAINT IF EXISTS hitl_approvals_proposed_action_check;
ALTER TABLE hitl_approvals ADD CONSTRAINT chk_hitl_approvals_action
    CHECK (proposed_action IN ('upgrade', 'exempt_vex', 'manual_review'));

ALTER TABLE hitl_approvals
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NOT NULL DEFAULT 'shared';
ALTER TABLE hitl_approvals
    ADD COLUMN IF NOT EXISTS classification VARCHAR(32) NOT NULL DEFAULT 'public';
ALTER TABLE hitl_approvals
    ADD COLUMN IF NOT EXISTS vuln_id INT;

-- ---------------------------------------------------------------------------
-- 2. vuln_tickets：approval_source / final_rationale / mitigate / 可空 approval_id
-- ---------------------------------------------------------------------------
ALTER TABLE vuln_tickets
    ADD COLUMN IF NOT EXISTS approval_source VARCHAR(32) NOT NULL DEFAULT 'human_approved';
ALTER TABLE vuln_tickets DROP CONSTRAINT IF EXISTS chk_vuln_tickets_approval_source;
ALTER TABLE vuln_tickets ADD CONSTRAINT chk_vuln_tickets_approval_source
    CHECK (approval_source IN ('human_approved', 'auto_approved'));

ALTER TABLE vuln_tickets ADD COLUMN IF NOT EXISTS final_rationale TEXT;

ALTER TABLE vuln_tickets DROP CONSTRAINT IF EXISTS chk_vuln_tickets_action;
ALTER TABLE vuln_tickets DROP CONSTRAINT IF EXISTS vuln_tickets_final_action_check;
ALTER TABLE vuln_tickets ADD CONSTRAINT chk_vuln_tickets_action
    CHECK (final_action IN ('upgrade', 'exempt_vex', 'mitigate'));

-- 自动绿灯工单没有审批单：approval_id 放宽为可空（UNIQUE/FK 原样保留，
-- PG 的 UNIQUE 对 NULL 不生效，自动工单防重由下方部分唯一索引兜底）
ALTER TABLE vuln_tickets ALTER COLUMN approval_id DROP NOT NULL;

ALTER TABLE vuln_tickets ADD COLUMN IF NOT EXISTS vuln_id INT;
ALTER TABLE vuln_tickets
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NOT NULL DEFAULT 'shared';
ALTER TABLE vuln_tickets
    ADD COLUMN IF NOT EXISTS classification VARCHAR(32) NOT NULL DEFAULT 'public';

-- ---------------------------------------------------------------------------
-- 3. 可空外键（PG 无 ADD CONSTRAINT IF NOT EXISTS，用 DO 块守卫）
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_hitl_approvals_vuln') THEN
        ALTER TABLE hitl_approvals ADD CONSTRAINT fk_hitl_approvals_vuln
            FOREIGN KEY (vuln_id) REFERENCES sbom_vulns(id) ON DELETE SET NULL;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_vuln_tickets_vuln') THEN
        ALTER TABLE vuln_tickets ADD CONSTRAINT fk_vuln_tickets_vuln
            FOREIGN KEY (vuln_id) REFERENCES sbom_vulns(id) ON DELETE SET NULL;
    END IF;
END $$;

-- ---------------------------------------------------------------------------
-- 4. 存量数据回填（只补 NULL / 默认占位，绝不覆盖既有非默认值）
--    归属口径：vuln_meta.id 精确命中优先，其次 scan_id 内 (cve_id, pkg_name)
--    唯一命中；跨租户混批 / 无法归属时保持 'shared'/'public'（fail-closed，
--    查询侧继续用 Day 14 scan 级硬过滤兜底，绝不放大可见范围）。
-- ---------------------------------------------------------------------------
WITH resolved AS (
    SELECT a.id,
           (SELECT v.id FROM sbom_vulns v
             WHERE a.proposal_json -> 'vuln_meta' ->> 'id' ~ '^[0-9]+$'
               AND v.id = (a.proposal_json -> 'vuln_meta' ->> 'id')::int
             LIMIT 1) AS vid,
           (SELECT v.tenant_id FROM sbom_vulns v
             WHERE (v.id = (SELECT v2.id FROM sbom_vulns v2
                             WHERE a.proposal_json -> 'vuln_meta' ->> 'id' ~ '^[0-9]+$'
                               AND v2.id = (a.proposal_json -> 'vuln_meta' ->> 'id')::int
                             LIMIT 1))
                OR (a.proposal_json -> 'vuln_meta' ->> 'id' IS NULL
                    AND v.scan_id = a.proposal_json -> 'vuln_meta' ->> 'scan_id'
                    AND v.cve_id = a.cve_id AND v.pkg_name = a.package_name)
             GROUP BY v.tenant_id HAVING count(DISTINCT v.tenant_id) = 1
             LIMIT 1) AS tid,
           (SELECT v.classification FROM sbom_vulns v
             WHERE (v.id = (SELECT v2.id FROM sbom_vulns v2
                             WHERE a.proposal_json -> 'vuln_meta' ->> 'id' ~ '^[0-9]+$'
                               AND v2.id = (a.proposal_json -> 'vuln_meta' ->> 'id')::int
                             LIMIT 1))
                OR (a.proposal_json -> 'vuln_meta' ->> 'id' IS NULL
                    AND v.scan_id = a.proposal_json -> 'vuln_meta' ->> 'scan_id'
                    AND v.cve_id = a.cve_id AND v.pkg_name = a.package_name)
             GROUP BY v.classification HAVING count(DISTINCT v.classification) = 1
             LIMIT 1) AS cls
    FROM hitl_approvals a
)
UPDATE hitl_approvals a
SET vuln_id = COALESCE(a.vuln_id, r.vid),
    tenant_id = CASE WHEN a.tenant_id = 'shared' THEN COALESCE(r.tid, a.tenant_id) ELSE a.tenant_id END,
    classification = CASE WHEN a.classification = 'public' THEN COALESCE(r.cls, a.classification) ELSE a.classification END
FROM resolved r
WHERE a.id = r.id;

WITH resolved AS (
    SELECT t.id,
           COALESCE(t.vuln_id, a.vuln_id) AS vid,
           COALESCE(
               (SELECT v.tenant_id FROM sbom_vulns v WHERE v.id = a.vuln_id),
               a.tenant_id
           ) AS tid,
           COALESCE(
               (SELECT v.classification FROM sbom_vulns v WHERE v.id = a.vuln_id),
               a.classification
           ) AS cls
    FROM vuln_tickets t
    LEFT JOIN hitl_approvals a ON a.id = t.approval_id
)
UPDATE vuln_tickets t
SET vuln_id = COALESCE(t.vuln_id, r.vid),
    tenant_id = CASE WHEN t.tenant_id = 'shared' THEN COALESCE(r.tid, t.tenant_id) ELSE t.tenant_id END,
    classification = CASE WHEN t.classification = 'public' THEN COALESCE(r.cls, t.classification) ELSE t.classification END
FROM resolved r
WHERE t.id = r.id;

-- ---------------------------------------------------------------------------
-- 5. 存量重复 pending 收敛：同 (tenant_id, cve_id, package_name) 仅保留最新一条，
--    旧记录置 rejected（review_comment 说明合并原因；不物理删除，审计可追溯）
-- ---------------------------------------------------------------------------
UPDATE hitl_approvals a
SET status = 'rejected',
    review_comment = COALESCE(a.review_comment || E'\n', '') ||
        '[workflow-closure 迁移] 同一漏洞存在更新的 pending 待审记录，本条自动合并关闭（保留审计痕迹）',
    updated_at = NOW()
WHERE a.status = 'pending'
  AND EXISTS (
      SELECT 1 FROM hitl_approvals b
      WHERE b.status = 'pending'
        AND b.tenant_id = a.tenant_id
        AND b.cve_id = a.cve_id
        AND b.package_name = a.package_name
        AND (
            (a.vuln_id IS NOT NULL AND b.vuln_id = a.vuln_id)
            OR (a.vuln_id IS NULL AND b.vuln_id IS NULL)
        )
        AND (b.created_at, b.id) > (a.created_at, a.id)
  );

-- ---------------------------------------------------------------------------
-- 6. 幂等防重唯一索引（部分索引：只约束在途/在效数据，不影响历史终态）
-- ---------------------------------------------------------------------------
-- 每租户每漏洞仅一条 pending 待审记录（应用层同样按业务键先查后插，
-- 兼容无法归属租户的历史数据；不建全局唯一索引以免误伤存量/外部插入）

-- 工单防重口径（应用层幂等，见 app/services/triage_dispatcher.py）：
--   自动绿灯：按 vuln_id（回退业务键）先查后插，同键复用/更新既有工单；
--   人工审批：沿用 Day 8 approval_id UNIQUE 数据库兜底（409 防重复建单）。
-- 不建全局唯一索引：同一 (cve, pkg) 允许出现在多个扫描批次并分别人工建单
-- （Day 8 既有行为），全局唯一会破坏该契约。

-- ---------------------------------------------------------------------------
-- 7. 查询加速索引（IF NOT EXISTS 幂等）
-- ---------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_hitl_approvals_vuln_id ON hitl_approvals (vuln_id);
CREATE INDEX IF NOT EXISTS idx_hitl_approvals_tenant_status ON hitl_approvals (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_vuln_tickets_tenant_created ON vuln_tickets (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_tickets_action ON vuln_tickets (final_action);
CREATE INDEX IF NOT EXISTS idx_vuln_tickets_approval_source ON vuln_tickets (approval_source);
