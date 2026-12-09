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

/** hitl_pending 帧（Day 8 结构化流：高危升级 / VEX 豁免挂起人工审批） */
export interface HitlPendingFrame {
  approval_id: string;
  status: 'pending';
  trigger_reason: string;
  cve_id: string;
  package_name: string;
}

/** 标准 error 帧（Day 9 兜底帧带 code / retryable；旧帧仅 message） */
export interface SSEErrorFrame {
  code?: string;
  message?: string;
  retryable?: boolean;
}

/** 前端研判错误分类：离线断网 / 服务端 HTTP 异常 / 流式传输中断 */
export type TriageErrorKind = 'offline' | 'http' | 'stream';
