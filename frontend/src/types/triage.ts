/** 与后端真实接口/DDL 对齐的类型定义（严禁臆造字段）。
 *
 * - VulnItem / VulnListResponse  <- GET /api/vulns（backend/app/api/vulns.py）
 * - Citation / TriageMeta 等     <- POST /api/v1/triage/stream 的 SSE 帧
 *   帧顺序：meta -> citations -> delta* -> (error) -> done
 */

export type DepScope = 'runtime_direct' | 'runtime_transitive' | 'dev_only';

/** 闭环：漏洞工作流状态（对齐 GET /api/vulns 的 workflow_status 计算字段，
 *  优先级 ticketed > pending_approval > ignored_dev > untriaged） */
export type WorkflowStatus = 'untriaged' | 'pending_approval' | 'ticketed' | 'ignored_dev';

/** 闭环：漏洞列表处理状态筛选（对齐后端 workflow_filter=todo|done|all） */
export type WorkflowFilter = 'all' | 'todo' | 'done';

/** 闭环：正式工单审批来源（对齐 vuln_tickets.approval_source CHECK 枚举） */
export type ApprovalSource = 'human_approved' | 'auto_approved';

/** 闭环：人工审批可选的最终处置出口（对齐后端 APPROVAL_FINAL_ACTIONS；
 *  manual_review 不是处置出口，mitigate 为无补丁时的补偿性缓解措施） */
export type FinalAction = 'upgrade' | 'exempt_vex' | 'mitigate';

/** sbom_vulns 基础信息 + 后端构造的依赖传染路径 + 闭环工作流计算字段 */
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
  /** 闭环：工作流状态（后端 LEFT JOIN 最新审批/工单计算） */
  workflow_status: WorkflowStatus;
  approval_id: string | null;
  ticket_id: number | null;
  ticket_action: FinalAction | null;
  approval_source: ApprovalSource | null;
  final_target_version: string | null;
  final_note: string | null;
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

/** done 帧：收尾统计（闭环升级：结构化流附带双轨分流结论） */
export interface TriageDone {
  citation_count: number;
  model: string;
  elapsed_ms: number;
  hitl_required?: boolean;
  approval_id?: string | null;
  outcome?: 'pending_approval' | 'auto_ticketed';
  ticket_id?: number;
  approval_source?: ApprovalSource;
}

/** 闭环：auto_ticketed 帧（低危绿灯自动放行，正式工单已生效待执行） */
export interface AutoTicketedFrame {
  ticket_id: number;
  approval_source: 'auto_approved';
  cve_id: string;
  package_name: string;
  final_action: FinalAction;
  final_target_version: string | null;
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
  guardrail: 'low_similarity' | 'retry_exhausted' | 'prompt_injection' | null;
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
  tenant_id?: string | null;
  classification?: string | null;
}

/** hitl_pending 帧完整提案（对齐后端 proposal_json，Day 10 审批卡片预填数据源） */
export interface HitlProposal {
  triage_result: StructuredTriageResult;
  vuln_meta: HitlVulnMeta;
  citations: Citation[];
  guardrail: 'low_similarity' | 'retry_exhausted' | 'prompt_injection' | null;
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

/** 审批请求体（对齐后端 HitlApproveRequest；覆写值优先落库）。
 *  闭环升级：override_action 仅允许三条正式处置出口（FinalAction）；
 *  final_action / final_target_version / final_rationale 为等价字面别名入参。 */
export interface HitlApprovePayload {
  approval_id: string;
  decision: HitlDecision;
  reviewer?: string;
  override_action?: FinalAction;
  override_fixed_version?: string;
  review_comment?: string;
  final_action?: FinalAction;
  final_target_version?: string;
  final_rationale?: string;
}

/** vuln_tickets 工单（对齐 backend/db/init.sql 与 approve 返回的 ticket 字段） */
export interface HitlTicket {
  id: number;
  approval_id: string;
  cve_id: string;
  package_name: string;
  final_action: FinalAction;
  final_fixed_version: string | null;
  vex_justification: string | null;
  final_rationale: string | null;
  reviewer: string;
  review_comment: string | null;
  ticket_status: string;
  approval_source: ApprovalSource;
  created_at: string;
}

/** ===== 闭环：待人工审批中心（GET /api/hitl/approvals） ===== */

export type HitlApprovalStatus = 'pending' | 'approved' | 'rejected';
export type HitlApprovalStatusFilter = HitlApprovalStatus | 'all';

/** hitl_approvals 单条记录（对齐后端 list_approvals 返回字段） */
export interface HitlApprovalItem {
  id: string;
  cve_id: string;
  package_name: string;
  severity: string | null;
  proposed_action: TriageAction;
  proposed_fixed_version: string | null;
  trigger_reason: string;
  proposal_json: HitlProposal;
  status: HitlApprovalStatus;
  reviewer: string | null;
  review_comment: string | null;
  created_at: string;
  updated_at: string;
  tenant_id: string;
  classification: string;
  vuln_id: number | null;
}

export interface HitlApprovalsResponse {
  items: HitlApprovalItem[];
  total: number;
}

/** ===== 闭环：正式工单结果看板（GET /api/tickets） ===== */

/** 扁平工单字段（对齐后端 list_formal_tickets 统一数据源契约） */
export interface FormalTicket {
  id: number;
  tenant_id: string;
  cve_id: string;
  pkg_name: string;
  installed_version: string | null;
  action: FinalAction;
  target_version: string | null;
  rationale: string | null;
  approval_source: ApprovalSource;
  approved_by: string;
  created_at: string;
}

export interface TicketListResponse {
  items: FormalTicket[];
  total: number;
}

/** 正式工单筛选参数（action / approval_source，缺省=全部） */
export interface TicketFilters {
  action?: FinalAction;
  approval_source?: ApprovalSource;
}

/** ===== Day 25：研判效能看板（GET /api/metrics/summary） ===== */

export interface MetricsScope {
  role: string;
  tenant_id: string;
  is_global_auditor: boolean;
}

export interface SbomMetrics {
  total_vulns: number;
  dev_only_count: number;
  runtime_direct_count: number;
  runtime_transitive_count: number;
  unknown_scope_count: number;
  denoise_rate: number;
}

export interface HitlMetrics {
  total_approvals: number;
  pending_count: number;
  approved_count: number;
  rejected_count: number;
  resolution_rate: number;
  by_proposed_action: Record<TriageAction, number>;
}

export interface TicketMetrics {
  total_tickets: number;
  auto_approved_count: number;
  human_approved_count: number;
  auto_approval_rate: number;
  by_action: Record<FinalAction, number>;
}

export interface CorrectionFlow {
  original_action: FeedbackAction;
  expected_action: FeedbackAction;
  count: number;
}

export interface FeedbackMetrics {
  total_feedbacks: number;
  corrected_ticket_count: number;
  stream_feedback_count: number;
  ticket_misjudgment_rate: number;
  by_expected_action: Record<FeedbackAction, number>;
  top_correction_flows: CorrectionFlow[];
}

export interface MetricsSummary {
  scope: MetricsScope;
  sbom: SbomMetrics;
  hitl: HitlMetrics;
  tickets: TicketMetrics;
  feedbacks: FeedbackMetrics;
  generated_at: string;
}

/** ===== Day 22：误判纠错入库（triage_feedbacks）与 .jsonl 评测集导出 =====
 *  事实源对齐 backend/app/schemas/feedback.py 与 backend/db/init.sql 的
 *  triage_feedbacks DDL（枚举三处严格一致，严禁臆造字段）。 */

/** 纠错动作枚举：三条正式处置出口 + manual_review
 *  （右栏流式研判的降级结论本身就是待纠错对象，故比审批出口多一档） */
export type FeedbackAction = FinalAction | 'manual_review';

/** 纠错样本来源：工单继承 auto/human_approved，右栏流式为 triage_stream */
export type FeedbackSource = ApprovalSource | 'triage_stream';

/** POST /api/feedbacks 请求体。
 *  入口 A 传 ticket_id（后端按工单行回填上下文）；
 *  入口 B 传 cve_id + package_name + original_action（右栏流式结果区）。
 *  红线：绝不携带 tenant_id / classification / submitted_by（后端 403 / 忽略）。 */
export interface FeedbackCreatePayload {
  ticket_id?: number;
  vuln_id?: number;
  cve_id?: string;
  package_name?: string;
  original_action?: FeedbackAction;
  expected_action: FeedbackAction;
  expected_fixed_version?: string;
  approval_source?: FeedbackSource;
  reason: string;
}

/** triage_feedbacks 单行（对齐后端 FeedbackItem） */
export interface FeedbackItem {
  id: number;
  ticket_id: number | null;
  vuln_id: number | null;
  cve_id: string;
  package_name: string;
  original_action: FeedbackAction;
  expected_action: FeedbackAction;
  expected_fixed_version: string | null;
  approval_source: FeedbackSource;
  reason: string;
  submitted_by: string;
  tenant_id: string;
  classification: string;
  created_at: string;
}

export interface FeedbackListResponse {
  items: FeedbackItem[];
  total: number;
}

/** 纠错列表/导出可选筛选（非法值后端 422） */
export interface FeedbackFilters {
  expected_action?: FeedbackAction;
  approval_source?: FeedbackSource;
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

/** 上传任务对外状态（QUEUED/RUNNING/COMPLETED/FAILED；FAILURE 为 Celery 终态兜底；
 *  Day 19 心跳判定兼容小写 queued/pending/processing/running 与 succeeded） */
export type UploadTaskStatus =
  | 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'FAILURE' | 'PENDING'
  | 'queued' | 'pending' | 'processing' | 'running' | 'completed' | 'succeeded' | 'failed';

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

/** GET /api/triage/tasks/{task_id} 200 响应体（Day 16 合并结构 + Day 17 进度字段
 *  + Day 19 心跳超时判定 is_stale / stale_seconds / stale_reason） */
export interface UploadTaskStatusResponse {
  task_id: string;
  batch_id: string | null;
  status: UploadTaskStatus;
  celery_status: string;
  progress: UploadTaskProgress | null;
  result: Record<string, unknown> | null;
  error: string | null;
  is_stale: boolean;
  stale_seconds: number | null;
  stale_reason: string | null;
}

/** ===== Git 仓库 Trivy 在线扫描（/api/scans） ===== */

export interface RepoScanRequest {
  repo_url: string;
  ref?: string | null;
  scan_id?: string | null;
  auto_ingest?: boolean;
  sync_registry?: boolean;
  git_token?: string | null;
  git_username?: string | null;
}

export interface RepoScanSubmitResponse {
  task_id: string;
  scan_id: string;
  repo_url: string;
  ref: string | null;
  status: 'QUEUED';
  stage: 'queued';
  poll_url: string;
  report_url: string;
}

export type RepoScanStage =
  | 'queued'
  | 'cloning'
  | 'scanning'
  | 'ingesting'
  | 'completed'
  | 'failed';

export interface RepoScanVulnSummary {
  target_count: number;
  package_count: number;
  raw_count: number;
  deduped_count: number;
  dep_scope_counts: ScopeCounts;
  severity_counts: Record<string, number>;
  ingested: boolean;
  ingest_note: string;
  registry_synced_count: number;
  tenant_id: string;
  classification: string;
}

export interface RepoScanProgress {
  task_id: string;
  tenant_id: string;
  repo_url: string;
  ref: string | null;
  scan_id: string;
  auto_ingest: boolean;
  sync_registry: boolean;
  status: UploadTaskStatus | 'REVOKED';
  stage: RepoScanStage;
  stage_label: string;
  percent: number;
  report_ready: boolean;
  report_filename: string | null;
  report_size_bytes: number | null;
  vuln_summary: RepoScanVulnSummary | null;
  error: string | null;
  updated_at: string;
}

export interface RepoScanResult {
  task_id: string;
  scan_id: string;
  status: 'COMPLETED' | 'FAILED';
  report_ready: boolean;
  report_filename?: string;
  report_size_bytes?: number;
  vuln_summary?: RepoScanVulnSummary;
  error?: string;
}

export interface RepoScanStatusResponse {
  task_id: string;
  status: UploadTaskStatus | 'REVOKED';
  celery_status: string;
  progress: RepoScanProgress | null;
  result: RepoScanResult | null;
  error: string | null;
  is_stale: boolean;
  stale_seconds: number | null;
  stale_reason: string | null;
  report_download_url: string | null;
}

/** ===== 数据导入中心（对齐 backend/app/api/data_import.py / vulns.py / compliance.py） ===== */

/** 一键导入四分项开关（默认前三 true，internal_0day 可选默认 false） */
export interface DataImportModules {
  sbom_baseline: boolean;
  day18_tickets: boolean;
  compliance_policies: boolean;
  internal_0day: boolean;
}

export type DataImportModuleKey = keyof DataImportModules;

/** 单分项执行结果：ok / skipped / error + 入库数量明细 + 耗时 */
export interface DataImportModuleResult {
  status: 'ok' | 'skipped' | 'error';
  detail: string;
  counts: Record<string, number>;
  elapsed_ms: number;
}

/** POST /api/data-import/bootstrap-demo 200 响应体 */
export interface BootstrapDemoResponse {
  modules: Record<DataImportModuleKey, DataImportModuleResult>;
  total_elapsed_ms: number;
}

/** POST /api/compliance/ingest 200 响应体（复用既有合规入库路由） */
export interface ComplianceIngestResponse {
  doc_name: string;
  tenant_id: string;
  classification: string;
  parents: number;
  children: number;
}

/** POST /api/vulns/ingest 200 响应体（解析统计摘要，tenant/密级由后端裁决） */
export interface SbomIngestResponse {
  scan_id: string;
  tenant_id: string;
  classification: string;
  raw_count: number;
  deduped_count: number;
  dep_scope_counts: ScopeCounts;
  registry_synced_count: number;
}
