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
