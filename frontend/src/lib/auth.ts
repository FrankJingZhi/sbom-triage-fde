/** 统一鉴权与请求模块（Day 11/12 后端 JWT 的前端唯一入口）。
 *
 * 事实源对齐 backend/app/auth.py：
 * - POST /api/auth/login  入参 { username, password }
 *   返回 { access_token, token_type, user: { username, tenant_id, role, allowed_classifications } }
 * - GET  /api/auth/me     返回 CurrentUser（刷新页面后校验 sessionStorage 中的 Token）
 *
 * 红线：
 * - 身份/权限一律来自后端签发的 JWT，前端绝不伪造或透传
 *   tenant_id / role / allowed_classifications 作为鉴权依据；
 * - Storage 仅保存 access_token + 基础展示信息（用户名/租户/角色），
 *   严禁把 Day 15 redaction_audit 明文 / AKSK 写入任何 Storage；
 * - 任意业务接口 401 -> 全局拦截：清空会话并弹出登录框（登录已失效）。
 */

import { useSyncExternalStore } from 'react';

/** API Base URL：Vite 环境变量 VITE_API_BASE_URL，默认本机 8000 */
export const API_BASE_URL: string =
  (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? 'http://127.0.0.1:8000';

/** 后端 CurrentUser 展示快照（仅用于渲染身份徽章，绝不回传作为鉴权依据） */
export interface AuthUser {
  username: string;
  tenant_id: string;
  role: 'dev_team_a' | 'sec_auditor';
  allowed_classifications: string[];
}

export interface AuthSession {
  accessToken: string;
  user: AuthUser;
  /** 每次登录自增：作为工作区 remount key，确保切换账号时旧会话状态全部销毁 */
  sessionId: number;
}

export interface AuthState {
  session: AuthSession | null;
  /** 401 全局拦截触发时为 true：登录框展示「登录已失效，请重新登录」 */
  expired: boolean;
}

/** sessionStorage 仅存 Token + 展示信息，方便刷新调试；绝不存审计明文 */
const STORAGE_KEY = 'sbom-triage.auth';

let sessionCounter = 0;
function nextSessionId(): number {
  sessionCounter += 1;
  return sessionCounter;
}

function loadStoredSession(): AuthSession | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { access_token?: unknown; user?: AuthUser };
    if (typeof parsed.access_token !== 'string' || parsed.access_token === '') return null;
    const u = parsed.user;
    if (
      !u ||
      typeof u.username !== 'string' ||
      typeof u.tenant_id !== 'string' ||
      typeof u.role !== 'string' ||
      !Array.isArray(u.allowed_classifications)
    ) {
      return null;
    }
    return { accessToken: parsed.access_token, user: u, sessionId: nextSessionId() };
  } catch {
    return null;
  }
}

function persistSession(session: AuthSession | null): void {
  try {
    if (session) {
      sessionStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({ access_token: session.accessToken, user: session.user }),
      );
    } else {
      sessionStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // Storage 不可用（隐私模式等）时静默降级为纯内存态
  }
}

/** React 内存态为渲染事实源；sessionStorage 只是刷新持久化的镜像 */
let state: AuthState = { session: loadStoredSession(), expired: false };
const listeners = new Set<() => void>();

function setState(next: AuthState): void {
  state = next;
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function getSnapshot(): AuthState {
  return state;
}

/** 订阅鉴权状态（会话 / 401 失效标记），供 App 门禁与登录框使用 */
export function useAuth(): AuthState {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

/** 真实后端登录：POST /api/auth/login（login 本身免鉴权，不走 authFetch，
 *  其 401 属「账号或密码错误」，绝不触发全局失效拦截）。 */
export async function login(username: string, password: string): Promise<AuthUser> {
  let res: Response;
  try {
    res = await fetch(API_BASE_URL + '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
  } catch (err) {
    throw new Error(
      '网络请求失败，无法连接后端：' + (err instanceof Error ? err.message : String(err)),
    );
  }
  if (!res.ok) {
    let detail = 'HTTP ' + res.status;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) detail = body.detail + '（HTTP ' + res.status + '）';
    } catch {
      // 非 JSON 错误体，保留状态码描述
    }
    throw new Error(detail);
  }
  const data = (await res.json()) as {
    access_token: string;
    token_type: string;
    user: AuthUser;
  };
  const session: AuthSession = {
    accessToken: data.access_token,
    user: data.user,
    sessionId: nextSessionId(),
  };
  restorePromise = null;
  persistSession(session);
  setState({ session, expired: false });
  return data.user;
}

/** 安全登出 / 切换账号：清空内存态与 sessionStorage。
 *  App 侧以 session 为门禁卸载整个工作区（对话记录 / 研判流 / redaction_audit
 *  审计缓存随之销毁，SSE 由组件卸载 cleanup 自动 abort），防跨租户残留。
 *  Day 19：批量上传面板随工作区卸载清理轮询定时器；localStorage 活跃任务
 *  按 tenantId 隔离保留（sbom_active_batch_task:${tenantId}），切回同租户可续接，
 *  绝不在登出时误清其他租户的活跃任务记录。 */
export function logout(): void {
  restorePromise = null;
  persistSession(null);
  setState({ session: null, expired: false });
}

/** 统一鉴权请求：自动附加 Authorization: Bearer <token>；
 *  覆盖普通 REST / PDF 预览下载 / SSE 流式研判等全部业务接口。
 *  任意接口 401 -> 清空会话 + expired 标记（登录框自动弹出）。 */
export async function authFetch(url: string, options: RequestInit = {}): Promise<Response> {
  const headers = new Headers(options.headers);
  const token = state.session?.accessToken;
  if (token) headers.set('Authorization', 'Bearer ' + token);
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401 && state.session) {
    persistSession(null);
    setState({ session: null, expired: true });
  }
  return res;
}

let restorePromise: Promise<void> | null = null;

/** 刷新页面后：用 sessionStorage 中的 Token 真实调用 GET /api/auth/me 验签。
 *  - 200：以后端最新 CurrentUser 覆盖展示信息；
 *  - 401：authFetch 全局拦截已清理会话并弹出登录框；
 *  - 网络异常（离线）：保留本地会话，业务请求自行降级。 */
export function restoreSession(): Promise<void> {
  if (!state.session) return Promise.resolve();
  if (!restorePromise) {
    restorePromise = (async () => {
      try {
        const res = await authFetch(API_BASE_URL + '/api/auth/me');
        if (!res.ok) return;
        const user = (await res.json()) as AuthUser;
        if (state.session) {
          const session: AuthSession = { ...state.session, user };
          persistSession(session);
          setState({ session, expired: false });
        }
      } catch {
        // 离线场景保留会话，恢复网络后业务请求可重试
      }
    })();
  }
  return restorePromise;
}
