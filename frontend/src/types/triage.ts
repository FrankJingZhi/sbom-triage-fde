/** 与后端真实接口/DDL 对齐的类型定义（严禁臆造字段）。
 *
 * - VulnItem / VulnListResponse  <- GET /api/vulns（backend/app/api/vulns.py）
 * - Citation / TriageMeta 等     <- POST /api/v1/triage/stream 的 SSE 帧
 *   帧顺序：meta -> citations -> delta* -> (error) -> done
 */

export type DepScope = 'runtime_direct' | 'runtime_transitive' | 'dev_only';

/** sbom_vulns 基础信息 + 后端构造的依赖传染路径 */
export interface VulnItem {
  id: number;
  scan_id: string;
  cve_id: string;
  pkg_name: string;
  installed_version: string;
  fixed_version: string | null;
  severity: string;
  pkg_path: string | null;
  dep_scope: DepScope | null;
  dependency_chain: string[];
}

export interface ScopeCounts {
  runtime_direct: number;
  runtime_transitive: number;
  dev_only: number;
}

export interface VulnListResponse {
  items: VulnItem[];
  total: number;
  scope_counts: ScopeCounts;
}

/** 归一化 bbox：[x0, y0, x1, y1]，左上角原点，取值 [0,1] */
export type BBox = [number, number, number, number];

/** citations 帧中的单条溯源（index 与回答中 [n] 角标一致，从 1 起） */
export interface Citation {
  index: number;
  parent_id: number;
  doc_name: string;
  section_title: string | null;
  page_num: number;
  bbox: BBox;
  is_table: boolean;
  similarity: number;
  content_preview: string;
}

/** meta 帧：漏洞详情 + 降噪提示 */
export interface TriageMeta {
  id: number;
  scan_id: string;
  cve_id: string;
  pkg_name: string;
  installed_version: string;
  fixed_version: string | null;
  severity: string;
  dep_scope: DepScope | null;
  denoise_hint: string;
}

/** done 帧：收尾统计 */
export interface TriageDone {
  citation_count: number;
  model: string;
  elapsed_ms: number;
}

/** POST /api/v1/triage/stream 入参（vuln_id 与 cve_id 至少其一） */
export interface TriageStreamPayload {
  scan_id: string;
  cve_id?: string;
  vuln_id?: number;
  top_k?: number;
  /** 人工追问（可选）：后端优先围绕该问题作答 */
  question?: string;
}

/** 左栏当前激活的溯源定位；nonce 用于同页重复点击时重放聚焦动效 */
export interface ActiveSource {
  index: number;
  doc_name: string;
  page_num: number;
  bbox: BBox;
  nonce: number;
}

/** ===== Day 9：结构化流（/api/v1/triage/structured-stream）与故障降级类型 ===== */

/** 结构化研判动作（对齐后端 VulnTriageResult.action 枚举） */
export type TriageAction = 'upgrade' | 'exempt_vex' | 'manual_review';

/** triage_result 帧中的 result 字段（对齐后端 VulnTriageResult） */
export interface StructuredTriageResult {
  cve_id: string;
  pkg_name: string;
  action: TriageAction;
  recommended_version: string | null;
  confidence: number;
  rationale: string;
  source_parent_ids: number[];
}

/** triage_result 帧（Day 9 新增 degraded 标识；guardrail 对齐后端护栏名） */
export interface TriageResultFrame {
  result: StructuredTriageResult;
  guardrail: 'low_similarity' | 'retry_exhausted' | null;
  llm_called: boolean;
  max_similarity: number;
  retry_count: number;
  degraded?: boolean;
}

/** hitl_pending 帧 proposal.vuln_meta（对齐后端 _VULN_META_KEYS / sbom_vulns 列） */
export interface HitlVulnMeta {
  id: number;
  scan_id: string;
  cve_id: string;
  pkg_name: string;
  installed_version: string;
  fixed_version: string | null;
  severity: string | null;
  dep_scope: DepScope | null;
  pkg_path: string | null;
}

/** hitl_pending 帧完整提案（对齐后端 proposal_json，Day 10 审批卡片预填数据源） */
export interface HitlProposal {
  triage_result: StructuredTriageResult;
  vuln_meta: HitlVulnMeta;
  citations: Citation[];
  guardrail: 'low_similarity' | 'retry_exhausted' | null;
  max_similarity: number;
  llm_called: boolean;
  retry_count: number;
  degraded?: boolean;
}

/** hitl_pending 帧（Day 8 结构化流：高危升级 / VEX 豁免挂起人工审批） */
export interface HitlPendingFrame {
  approval_id: string;
  status: 'pending';
  trigger_reason: string;
  cve_id: string;
  package_name: string;
  proposal: HitlProposal;
}

/** ===== Day 10：可编辑 HITL 审批卡片 / POST /api/hitl/approve ===== */

export type HitlDecision = 'approved' | 'rejected';

/** 审批请求体（对齐后端 HitlApproveRequest；覆写值优先落库） */
export interface HitlApprovePayload {
  approval_id: string;
  decision: HitlDecision;
  reviewer?: string;
  override_action?: TriageAction;
  override_fixed_version?: string;
  review_comment?: string;
}

/** vuln_tickets 工单（对齐 backend/db/init.sql 与 approve 返回的 ticket 字段） */
export interface HitlTicket {
  id: number;
  approval_id: string;
  cve_id: string;
  package_name: string;
  final_action: TriageAction;
  final_fixed_version: string | null;
  vex_justification: string | null;
  reviewer: string;
  review_comment: string | null;
  ticket_status: string;
  created_at: string;
}

/** POST /api/hitl/approve 200 返回体 */
export interface HitlApproveResponse {
  approval_id: string;
  status: HitlDecision;
  ticket_id: number | null;
  ticket: HitlTicket | null;
}

/** 标准 error 帧（Day 9 兜底帧带 code / retryable；旧帧仅 message） */
export interface SSEErrorFrame {
  code?: string;
  message?: string;
  retryable?: boolean;
}

/** 前端研判错误分类：离线断网 / 服务端 HTTP 异常 / 流式传输中断 */
export type TriageErrorKind = 'offline' | 'http' | 'stream';

/** ===== Day 15：安全脱敏审计（SSE event: redaction_audit） ===== */

/** 敏感类型：严格对齐后端 Day 13 脱敏规则枚举（app/core/sanitizer.py） */
export type RedactionCategory = 'AKSK' | 'GIT' | 'HOST' | 'IP';

/** 单条脱敏映射：orig/sanitized 区间为 Python 切片语义（左闭右开）。
 *  后端保证 original_text[orig_start:orig_end] === original_value 且
 *  sanitized_text[sanitized_start:sanitized_end] === placeholder；
 *  同一敏感值多次出现各占一条 item（复用同一占位符、区间各自独立）。 */
export interface RedactionAuditItem {
  id: string;
  category: RedactionCategory;
  placeholder: string;
  original_value: string;
  masked_preview: string;
  orig_start: number;
  orig_end: number;
  sanitized_start: number;
  sanitized_end: number;
}

/** redaction_audit 帧 data（与 sources 同级前置推送，先于任何 LLM 输出） */
export interface RedactionAuditPayload {
  original_text: string;
  sanitized_text: string;
  total_redactions: number;
  counts_by_type: Partial<Record<RedactionCategory, number>>;
  items: RedactionAuditItem[];
  /** Day 13 兼容元信息（仅 type/placeholder，零原文） */
  records?: { type: string; placeholder: string }[];
}

/** ===== Day 17：批量 SBOM 上传与分阶段实时进度 =====
 *  事实源对齐 backend/app/api/batch_triage.py（POST /api/triage/upload、
 *  GET /api/triage/tasks/{task_id}）与 backend/app/services/batch_progress.py
 *  的 write_upload_progress 字段契约（严禁臆造字段）。 */

/** 上传任务对外状态（QUEUED/RUNNING/COMPLETED/FAILED；FAILURE 为 Celery 终态兜底） */
export type UploadTaskStatus = 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'FAILURE' | 'PENDING';

/** 4 阶段 + 排队/失败终态（对齐后端 UPLOAD_STAGE_LABELS） */
export type UploadTaskStage =
  | 'queued'
  | 'parsing'
  | 'denoising'
  | 'triaging'
  | 'completed'
  | 'failed';

/** Redis 进度 JSON（sbom:batch:{task_id}:progress，TTL 86400） */
export interface UploadTaskProgress {
  task_id: string;
  tenant_id: string;
  filename: string;
  status: UploadTaskStatus;
  stage: UploadTaskStage;
  stage_label: string;
  percent: number;
  total: number;
  processed: number;
  dev_only_skipped: number;
  failed_count: number;
  errors: UploadTaskError[];
  updated_at: string;
}

/** 单条异常隔离记录（对齐后端 _failure_record；任务级失败为 stage/error 结构） */
export interface UploadTaskError {
  index?: number;
  cve_id?: string | null;
  pkg_name?: string | null;
  status?: string;
  action?: string;
  error: string;
  stage?: string;
}

/** POST /api/triage/upload 202 响应体 */
export interface UploadSubmitResponse {
  task_id: string;
  status: 'QUEUED';
  stage: 'queued';
  poll_url: string;
}

/** GET /api/triage/tasks/{task_id} 200 响应体（Day 16 合并结构 + Day 17 进度字段） */
export interface UploadTaskStatusResponse {
  task_id: string;
  batch_id: string | null;
  status: UploadTaskStatus;
  celery_status: string;
  progress: UploadTaskProgress | null;
  result: Record<string, unknown> | null;
  error: string | null;
}
