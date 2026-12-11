import type {
  DepScope,
  HitlApprovePayload,
  HitlApproveResponse,
  TriageErrorKind,
  TriageStreamPayload,
  VulnListResponse,
} from '../types/triage';
import { consumeSSEStream, type SSEFrame } from '../utils/sse';

/** API Base URL：Vite 环境变量 VITE_API_BASE_URL，默认本机 8000 */
export const API_BASE_URL: string =
  (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? 'http://127.0.0.1:8000';

/** 只读 PDF 地址：GET /api/documents/{doc_name} */
export function documentUrl(docName: string): string {
  return API_BASE_URL + '/api/documents/' + encodeURIComponent(docName);
}

/** GET /api/vulns（可选 dep_scope 过滤；Day 12：scope_counts 为当前角色可见范围内的统计） */
export async function fetchVulns(depScope?: DepScope): Promise<VulnListResponse> {
  const qs = depScope ? '?dep_scope=' + encodeURIComponent(depScope) : '';
  const res = await fetch(API_BASE_URL + '/api/vulns' + qs);
  if (!res.ok) {
    throw new Error('GET /api/vulns 失败：HTTP ' + res.status);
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

/** POST /api/v1/triage/{stream|structured-stream}：fetch + ReadableStream 消费 SSE。
 *
 * Day 9 错误契约（绝不白屏，全部转为 TriageStreamError 供 UI 渲染错误卡片）：
 *  (a) fetch 网络异常（DevTools Offline / 断网）      -> kind='offline'
 *  (b) 非 2xx HTTP 状态码（如模拟 500）              -> kind='http'（带 status）
 *  (c) SSE 读流中途异常                               -> kind='stream'
 * 流内 event: error 帧由调用方在 onFrame 中自行处理。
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
    res = await fetch(API_BASE_URL + '/api/v1/triage/' + endpoint, {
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
 * - 其他非 2xx / 网络异常 -> 普通 Error，由卡片内联展示，不触发全局横幅。
 */
export async function approveHitl(
  payload: HitlApprovePayload,
): Promise<HitlApproveResponse> {
  const res = await fetch(API_BASE_URL + '/api/hitl/approve', {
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
