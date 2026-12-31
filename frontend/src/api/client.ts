import type {
  BootstrapDemoResponse,
  ComplianceIngestResponse,
  DataImportModules,
  DepScope,
  FeedbackCreatePayload,
  FeedbackFilters,
  FeedbackItem,
  FeedbackListResponse,
  HitlApprovalStatusFilter,
  HitlApprovalsResponse,
  HitlApprovePayload,
  HitlApproveResponse,
  MetricsSummary,
  RepoScanRequest,
  RepoScanStatusResponse,
  RepoScanSubmitResponse,
  SbomIngestResponse,
  TicketFilters,
  TicketListResponse,
  TriageErrorKind,
  TriageStreamPayload,
  UploadSubmitResponse,
  UploadTaskStatusResponse,
  VulnListResponse,
  WorkflowFilter,
} from '../types/triage';
import { authFetch, API_BASE_URL } from '../lib/auth';
import { consumeSSEStream, type SSEFrame } from '../utils/sse';

// 统一从 lib/auth 出口，旧引用（App / PdfPanel）无需感知模块迁移
export { API_BASE_URL };

/** 只读 PDF 地址：GET /api/documents/{doc_name}（需 Bearer Token，见 fetchDocumentPdf） */
export function documentUrl(docName: string): string {
  return API_BASE_URL + '/api/documents/' + encodeURIComponent(docName);
}

/** 鉴权拉取 PDF 字节流：react-pdf 以 { data } 渲染，避免裸 URL 无 Authorization 头。
 *  401 由 authFetch 全局拦截（清 Token + 弹登录框）；其余非 2xx 抛错由面板展示。 */
export async function fetchDocumentPdf(docName: string): Promise<ArrayBuffer> {
  const res = await authFetch(documentUrl(docName));
  if (!res.ok) {
    let detail = 'HTTP ' + res.status;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      // PDF 接口错误体可能非 JSON，保留状态码描述
    }
    throw new Error('PDF 获取失败：' + detail);
  }
  return res.arrayBuffer();
}

/** GET /api/vulns（可选 dep_scope 过滤 + 闭环 workflow_filter=todo|done|all；
 *  Day 12：scope_counts 为当前角色可见范围内的统计） */
export async function fetchVulns(
  depScope?: DepScope,
  workflowFilter?: WorkflowFilter,
): Promise<VulnListResponse> {
  const params = new URLSearchParams();
  if (depScope) params.set('dep_scope', depScope);
  if (workflowFilter && workflowFilter !== 'all') params.set('workflow_filter', workflowFilter);
  const qs = params.toString();
  const res = await authFetch(API_BASE_URL + '/api/vulns' + (qs ? '?' + qs : ''));
  if (!res.ok) {
    let detail = 'HTTP ' + res.status;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      // 非 JSON 错误体，保留状态码描述
    }
    throw new Error('GET /api/vulns 失败：' + detail);
  }
  return (await res.json()) as VulnListResponse;
}

/** Day 9：研判请求错误（区分 离线断网 / 服务端 HTTP 异常 / 流式传输中断） */
export class TriageStreamError extends Error {
  readonly kind: TriageErrorKind;
  readonly status?: number;

  constructor(kind: TriageErrorKind, message: string, status?: number) {
    super(message);
    this.name = 'TriageStreamError';
    this.kind = kind;
    this.status = status;
  }
}

/** Day 9：流式研判可选参数（endpoint 切换 + 仅 DEV 调试用的故障注入头） */
export interface TriageStreamOptions {
  /** 默认 free-text /stream；structured-stream 返回 triage_result 结构化帧 */
  endpoint?: 'stream' | 'structured-stream';
  /** 仅 DEV 调试下拉注入；后端还需 ENABLE_FAULT_INJECTION=true 才生效 */
  chaosMode?: 'http_500' | 'mid_stream_error';
}

/** POST /api/v1/triage/{stream|structured-stream}：authFetch + ReadableStream 消费 SSE。
 *
 * Day 9 错误契约（绝不白屏，全部转为 TriageStreamError 供 UI 渲染错误卡片）：
 *  (a) fetch 网络异常（DevTools Offline / 断网）      -> kind='offline'
 *  (b) 非 2xx HTTP 状态码（如模拟 500）              -> kind='http'（带 status）
 *  (c) SSE 读流中途异常                               -> kind='stream'
 * 流内 event: error 帧由调用方在 onFrame 中自行处理。
 * Day 12：Authorization 头由 authFetch 统一附加；401 触发全局登录门禁。
 */
export async function openTriageStream(
  payload: TriageStreamPayload,
  onFrame: (frame: SSEFrame) => void,
  signal?: AbortSignal,
  options?: TriageStreamOptions,
): Promise<void> {
  const endpoint = options?.endpoint ?? 'stream';
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'text/event-stream',
  };
  if (options?.chaosMode) headers['X-Chaos-Mode'] = options.chaosMode;

  let res: Response;
  try {
    res = await authFetch(API_BASE_URL + '/api/v1/triage/' + endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal,
    });
  } catch (err) {
    if (signal?.aborted) throw err;
    const detail = err instanceof Error ? err.message : String(err);
    throw new TriageStreamError(
      'offline',
      '网络请求失败（可能处于离线状态）：' + detail,
    );
  }

  if (!res.ok) {
    let detail = 'HTTP ' + res.status;
    try {
      const body = (await res.json()) as { detail?: string; error_code?: string };
      if (body.detail) detail = body.detail;
      if (body.error_code) detail += '（' + body.error_code + '）';
    } catch {
      // 非 JSON 错误体，保留状态码描述
    }
    throw new TriageStreamError('http', detail, res.status);
  }

  try {
    await consumeSSEStream(res, onFrame);
  } catch (err) {
    if (signal?.aborted) throw err;
    const detail = err instanceof Error ? err.message : String(err);
    throw new TriageStreamError('stream', '流式传输中断：' + detail);
  }
}

/** ===== Day 10：HITL 审批提交 ===== */

/** 409 重复审批冲突：卡片内温和提示并锁定表单，绝不走全局错误降级 */
export class HitlConflictError extends Error {
  readonly status = 409;

  constructor(message: string) {
    super(message);
    this.name = 'HitlConflictError';
  }
}

/** POST /api/hitl/approve：提交人工编辑后的最新字段值（后端覆写值优先落库）。
 *
 * - 200 -> HitlApproveResponse（含工单 ID 与最终落库版本）；
 * - 409 -> HitlConflictError（该挂起单已处理，防重复提交）；
 * - 其他非 2xx / 网络异常 -> 普通 Error，由卡片内联展示，不触发全局横幅；
 * - reviewer 由后端强制取验签 JWT 用户名，前端不传身份字段。
 */
export async function approveHitl(
  payload: HitlApprovePayload,
): Promise<HitlApproveResponse> {
  const res = await authFetch(API_BASE_URL + '/api/hitl/approve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (res.status === 409) {
    let detail = '该挂起单已处理，请勿重复提交';
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      // 非 JSON 错误体，保留默认温和文案
    }
    throw new HitlConflictError(detail);
  }
  if (!res.ok) {
    let detail = 'HTTP ' + res.status;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      // 非 JSON 错误体，保留状态码描述
    }
    throw new Error('审批提交失败：' + detail);
  }
  return (await res.json()) as HitlApproveResponse;
}

/** ===== 闭环：待人工审批中心 + 正式工单结果看板 ===== */

/** GET /api/hitl/approvals?status=pending|approved|rejected|all（默认 pending）。
 *  JWT 鉴权 + 租户硬过滤由后端裁决；401 全局拦截，其余非 2xx 抛错由视图内联展示。 */
export async function fetchHitlApprovals(
  status: HitlApprovalStatusFilter = 'pending',
  signal?: AbortSignal,
): Promise<HitlApprovalsResponse> {
  const res = await authFetch(
    API_BASE_URL + '/api/hitl/approvals?status=' + encodeURIComponent(status),
    { signal },
  );
  if (!res.ok) {
    throw new Error('GET /api/hitl/approvals 失败：' + (await readErrorDetail(res)));
  }
  return (await res.json()) as HitlApprovalsResponse;
}

/** GET /api/tickets（created_at DESC；可选 action / approval_source 筛选）。
 *  「正式工单结果」看板与 Day 18 Chrome 插件的统一数据源。 */
export async function fetchTickets(
  filters?: TicketFilters,
  signal?: AbortSignal,
): Promise<TicketListResponse> {
  const params = new URLSearchParams();
  if (filters?.action) params.set('action', filters.action);
  if (filters?.approval_source) params.set('approval_source', filters.approval_source);
  const qs = params.toString();
  const res = await authFetch(API_BASE_URL + '/api/tickets' + (qs ? '?' + qs : ''), { signal });
  if (!res.ok) {
    throw new Error('GET /api/tickets 失败：' + (await readErrorDetail(res)));
  }
  return (await res.json()) as TicketListResponse;
}

/** GET /api/metrics/summary：当前 JWT 可见范围内的效能聚合。
 *  401 由 authFetch 触发统一登出；AbortSignal 用于切换视图/刷新时取消旧请求。 */
export async function fetchMetricsSummary(signal?: AbortSignal): Promise<MetricsSummary> {
  const res = await authFetch(API_BASE_URL + '/api/metrics/summary', { signal });
  if (!res.ok) {
    throw new Error('GET /api/metrics/summary 失败：' + (await readErrorDetail(res)));
  }
  return (await res.json()) as MetricsSummary;
}

/** ===== Day 17：批量 SBOM 上传 + 任务进度查询 =====
 *  Authorization 头由 authFetch 统一附加（当前登录 JWT）；
 *  401 触发全局登录门禁；其余错误转为带状态码的 Error 供面板内联展示。 */

/** 带 HTTP 状态码的上传/轮询错误（面板据此区分 400/413/403/404 等边界） */
export class UploadApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = 'UploadApiError';
    this.status = status;
  }
}

async function readErrorDetail(res: Response): Promise<string> {
  let detail = 'HTTP ' + res.status;
  try {
    const body = (await res.json()) as { detail?: string };
    if (body.detail) detail = body.detail;
  } catch {
    // 非 JSON 错误体，保留状态码描述
  }
  return detail;
}

/** ===== Day 22：误判纠错入库 + .jsonl 评测集导出 ===== */

/** 导出结果（样本条数 + 落盘文件名），供按钮旁即时反馈。 */
export interface FeedbackExportResult {
  filename: string;
  count: number;
  bytes: number;
}

/** POST /api/feedbacks：提交一条误判纠错（201 -> FeedbackItem）。
 *  submitted_by / tenant_id / classification 由后端按验签 JWT 裁决，前端不传。 */
export async function createFeedback(
  payload: FeedbackCreatePayload,
  signal?: AbortSignal,
): Promise<FeedbackItem> {
  const res = await authFetch(API_BASE_URL + '/api/feedbacks', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal,
  });
  if (!res.ok) {
    throw new UploadApiError(
      'POST /api/feedbacks 失败：' + (await readErrorDetail(res)),
      res.status,
    );
  }
  return (await res.json()) as FeedbackItem;
}

/** GET /api/feedbacks（created_at DESC；可选 expected_action / approval_source 筛选）。 */
export async function fetchFeedbacks(
  filters?: FeedbackFilters,
  signal?: AbortSignal,
): Promise<FeedbackListResponse> {
  const params = new URLSearchParams();
  if (filters?.expected_action) params.set('expected_action', filters.expected_action);
  if (filters?.approval_source) params.set('approval_source', filters.approval_source);
  const qs = params.toString();
  const res = await authFetch(
    API_BASE_URL + '/api/feedbacks' + (qs ? '?' + qs : ''),
    { signal },
  );
  if (!res.ok) {
    throw new Error('GET /api/feedbacks 失败：' + (await readErrorDetail(res)));
  }
  return (await res.json()) as FeedbackListResponse;
}

/** GET /api/feedbacks/export.jsonl：带鉴权下载评测集并触发浏览器落盘。
 *
 * 红线：导出接口需 Authorization 头，绝不能用裸 <a href>（无 Token 必然 401）。
 * 这里走 authFetch -> response.blob() -> ObjectURL -> 一次性 <a download>，
 * 401 由 authFetch 全局拦截弹登录框；0 条样本后端返回 200 空文本（合法 0 行
 * JSONL），count=0 交由调用方提示「暂无样本」。 */
export async function downloadFeedbacksJsonl(
  filters?: FeedbackFilters,
  signal?: AbortSignal,
): Promise<FeedbackExportResult> {
  const params = new URLSearchParams();
  if (filters?.expected_action) params.set('expected_action', filters.expected_action);
  if (filters?.approval_source) params.set('approval_source', filters.approval_source);
  const qs = params.toString();

  let res: Response;
  try {
    res = await authFetch(
      API_BASE_URL + '/api/feedbacks/export.jsonl' + (qs ? '?' + qs : ''),
      { signal },
    );
  } catch (err) {
    if (signal?.aborted) throw err;
    throw new Error(
      '网络请求失败，无法连接后端：' + (err instanceof Error ? err.message : String(err)),
    );
  }
  if (!res.ok) {
    throw new UploadApiError(
      '评测集导出失败：' + (await readErrorDetail(res)),
      res.status,
    );
  }

  const disposition = res.headers.get('Content-Disposition') ?? '';
  const matched = /filename="?([^";]+)"?/i.exec(disposition);
  const filename = matched?.[1]?.trim() || 'triage_eval_dataset.jsonl';

  const blob = await res.blob();
  const text = await blob.text();
  const count = text.split('\n').filter((line) => line.trim() !== '').length;

  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  // 立即释放会让部分浏览器取消下载，延后一拍再回收
  setTimeout(() => URL.revokeObjectURL(url), 10_000);

  return { filename, count, bytes: blob.size };
}

/** POST /api/triage/upload（multipart/form-data，字段 file；不手动设 Content-Type，
 *  由浏览器自动携带 boundary）。202 -> { task_id, status, stage, poll_url }。 */
export async function uploadSbomFile(
  file: File,
  signal?: AbortSignal,
): Promise<UploadSubmitResponse> {
  const form = new FormData();
  form.append('file', file);
  let res: Response;
  try {
    res = await authFetch(API_BASE_URL + '/api/triage/upload', {
      method: 'POST',
      body: form,
      signal,
    });
  } catch (err) {
    if (signal?.aborted) throw err;
    throw new Error(
      '网络请求失败，无法连接后端：' + (err instanceof Error ? err.message : String(err)),
    );
  }
  if (!res.ok) {
    throw new UploadApiError(await readErrorDetail(res), res.status);
  }
  return (await res.json()) as UploadSubmitResponse;
}

/** GET /api/triage/tasks/{task_id}：轮询进度（600ms 递归 setTimeout 由面板驱动）。
 *  403（越权）/ 404（不存在或已过期）转 UploadApiError，面板停止轮询并提示。 */
export async function fetchUploadTaskStatus(
  taskId: string,
  signal?: AbortSignal,
): Promise<UploadTaskStatusResponse> {
  let res: Response;
  try {
    res = await authFetch(
      API_BASE_URL + '/api/triage/tasks/' + encodeURIComponent(taskId),
      { signal },
    );
  } catch (err) {
    if (signal?.aborted) throw err;
    throw new Error(
      '网络请求失败（可能处于离线状态）：' +
        (err instanceof Error ? err.message : String(err)),
    );
  }
  if (!res.ok) {
    throw new UploadApiError(await readErrorDetail(res), res.status);
  }
  return (await res.json()) as UploadTaskStatusResponse;
}

/** ===== 数据导入中心：一键初始化 + 合规文档 / SBOM 报告上传 =====
 *  错误统一 UploadApiError（保留 status 与后端 detail 原文），
 *  403/409/413/422 由弹窗内联展示；401 由 authFetch 全局拦截。 */

/** POST /api/data-import/bootstrap-demo：仅 sec_auditor（非审计员 403）；
 *  并发重复触发 409（单实例防重锁）。 */
export async function bootstrapDemo(
  modules: DataImportModules,
): Promise<BootstrapDemoResponse> {
  let res: Response;
  try {
    res = await authFetch(API_BASE_URL + '/api/data-import/bootstrap-demo', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ modules }),
    });
  } catch (err) {
    throw new Error(
      '网络请求失败，无法连接后端：' + (err instanceof Error ? err.message : String(err)),
    );
  }
  if (!res.ok) {
    throw new UploadApiError(await readErrorDetail(res), res.status);
  }
  return (await res.json()) as BootstrapDemoResponse;
}

/** POST /api/compliance/ingest（复用既有路由）：multipart file + classification
 *  + tenant_id（该路由允许且需要这两个 Form 字段，越权由后端 403 裁决）。 */
export async function ingestComplianceDoc(
  file: File,
  classification: string,
  tenantId: string,
): Promise<ComplianceIngestResponse> {
  const form = new FormData();
  form.append('file', file);
  form.append('classification', classification);
  form.append('tenant_id', tenantId);
  let res: Response;
  try {
    res = await authFetch(API_BASE_URL + '/api/compliance/ingest', {
      method: 'POST',
      body: form,
    });
  } catch (err) {
    throw new Error(
      '网络请求失败，无法连接后端：' + (err instanceof Error ? err.message : String(err)),
    );
  }
  if (!res.ok) {
    throw new UploadApiError(await readErrorDetail(res), res.status);
  }
  return (await res.json()) as ComplianceIngestResponse;
}

/** POST /api/vulns/ingest：Trivy JSON 仅入库去噪 + 可选 registry 同步。
 *  绝不传 tenant_id / classification（router 级 reject_forged_scope_params，
 *  伪造一律 403），身份由后端按验签 JWT 裁决。 */
export async function ingestSbomReport(
  file: File,
  options?: { scanId?: string; syncRegistry?: boolean },
): Promise<SbomIngestResponse> {
  const form = new FormData();
  form.append('file', file);
  if (options?.scanId) form.append('scan_id', options.scanId);
  form.append('sync_registry', String(options?.syncRegistry ?? true));
  let res: Response;
  try {
    res = await authFetch(API_BASE_URL + '/api/vulns/ingest', {
      method: 'POST',
      body: form,
    });
  } catch (err) {
    throw new Error(
      '网络请求失败，无法连接后端：' + (err instanceof Error ? err.message : String(err)),
    );
  }
  if (!res.ok) {
    throw new UploadApiError(await readErrorDetail(res), res.status);
  }
  return (await res.json()) as SbomIngestResponse;
}

/** POST /api/scans/repo：身份字段由后端从 JWT 提取，前端只传扫描参数。 */
export async function submitRepoScan(
  payload: RepoScanRequest,
): Promise<RepoScanSubmitResponse> {
  let res: Response;
  try {
    res = await authFetch(API_BASE_URL + '/api/scans/repo', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  } catch (err) {
    throw new Error(
      '网络请求失败，无法连接后端：' + (err instanceof Error ? err.message : String(err)),
    );
  }
  if (!res.ok) {
    throw new UploadApiError(await readErrorDetail(res), res.status);
  }
  return (await res.json()) as RepoScanSubmitResponse;
}

/** GET /api/scans/{taskId}：轮询 Redis/Celery 合并进度。 */
export async function fetchRepoScanStatus(
  taskId: string,
  signal?: AbortSignal,
): Promise<RepoScanStatusResponse> {
  let res: Response;
  try {
    res = await authFetch(
      API_BASE_URL + '/api/scans/' + encodeURIComponent(taskId),
      { signal },
    );
  } catch (err) {
    if (signal?.aborted) throw err;
    throw new Error(
      '网络请求失败（可能处于离线状态）：' +
        (err instanceof Error ? err.message : String(err)),
    );
  }
  if (!res.ok) {
    throw new UploadApiError(await readErrorDetail(res), res.status);
  }
  return (await res.json()) as RepoScanStatusResponse;
}

function repoReportFilename(disposition: string, fallback: string): string {
  const encoded = /filename\*=UTF-8''([^;]+)/i.exec(disposition)?.[1]?.trim();
  if (encoded) {
    try {
      return decodeURIComponent(encoded.replace(/^"|"$/g, ''));
    } catch {
      // 非法编码时回退普通 filename / 调用方文件名。
    }
  }
  return /filename="?([^";]+)"?/i.exec(disposition)?.[1]?.trim() || fallback;
}

/** 带 Authorization 下载 Trivy JSON，并通过浏览器 Blob 落盘。 */
export async function downloadRepoScanReport(
  taskId: string,
  fallbackFilename?: string,
): Promise<string> {
  let res: Response;
  try {
    res = await authFetch(
      API_BASE_URL + '/api/scans/' + encodeURIComponent(taskId) + '/report',
    );
  } catch (err) {
    throw new Error(
      '网络请求失败，无法下载报告：' + (err instanceof Error ? err.message : String(err)),
    );
  }
  if (!res.ok) {
    throw new UploadApiError(await readErrorDetail(res), res.status);
  }
  const fallback = fallbackFilename?.trim() || taskId + '.json';
  const filename = repoReportFilename(
    res.headers.get('Content-Disposition') ?? '',
    fallback,
  );
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  return filename;
}
