import type {
  DepScope,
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

/** GET /api/vulns（可选 dep_scope 过滤；scope_counts 始终为全量统计） */
export async function fetchVulns(depScope?: DepScope): Promise<VulnListResponse> {
  const qs = depScope ? '?dep_scope=' + encodeURIComponent(depScope) : '';
  const res = await fetch(API_BASE_URL + '/api/vulns' + qs);
  if (!res.ok) {
    throw new Error('GET /api/vulns 失败：HTTP ' + res.status);
  }
  return (await res.json()) as VulnListResponse;
}

/** POST /api/v1/triage/stream：fetch + ReadableStream 消费 SSE（禁用 EventSource） */
export async function openTriageStream(
  payload: TriageStreamPayload,
  onFrame: (frame: SSEFrame) => void,
  signal?: AbortSignal,
): Promise<void> {
  const res = await fetch(API_BASE_URL + '/api/v1/triage/stream', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
    body: JSON.stringify(payload),
    signal,
  });
  if (!res.ok) {
    let detail = 'HTTP ' + res.status;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      // 非 JSON 错误体，保留状态码描述
    }
    throw new Error('研判接口失败：' + detail);
  }
  await consumeSSEStream(res, onFrame);
}
