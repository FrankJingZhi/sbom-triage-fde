import { useCallback, useEffect, useRef, useState } from 'react';
import { fetchUploadTaskStatus, uploadSbomFile, UploadApiError } from '../api/client';
import {
  clearActiveBatchTask,
  readActiveBatchTask,
  storeActiveBatchTask,
} from '../lib/batchTask';
import type {
  UploadSubmitResponse,
  UploadTaskProgress,
  UploadTaskStage,
  UploadTaskStatus,
  UploadTaskStatusResponse,
} from '../types/triage';

/** Day 19：批量 SBOM 上传与分阶段实时进度面板（F5 强刷无缝续接 + 心跳超时兜底）。
 *
 * 契约事实源：
 * - POST /api/triage/upload -> 202 { task_id, status:"QUEUED", stage:"queued", poll_url }
 *   202 后立即持久化 { taskId, tenantId, filename, savedAt } 到
 *   localStorage[sbom_active_batch_task:${tenantId}]（按租户隔离，防切换账号串单）。
 * - GET /api/triage/tasks/{task_id} -> { status, progress, is_stale, stale_seconds, stale_reason, ... }
 * - 轮询：递归 setTimeout（600ms）+ AbortController；组件卸载 / 切换账号 / 登出清理定时器。
 * - 终止守卫：
 *   终态（COMPLETED/succeeded/FAILED/FAILURE）-> 停轮询 + 清 localStorage + 刷新列表；
 *   is_stale=true -> 停轮询 + 琥珀/红色心跳告警（最后心跳时间 + 卡住秒数）+「清除并重新上传」；
 *   401/403/404 -> 停轮询 + 清无效本地缓存。 */

const POLL_INTERVAL_MS = 600;
const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;

/** 4 阶段步骤条定义（顺序与后端 stage 推进严格一致） */
const STAGES: { key: UploadTaskStage; label: string }[] = [
  { key: 'parsing', label: '依赖树解析' },
  { key: 'denoising', label: '规则去噪' },
  { key: 'triaging', label: 'AI 深度研判' },
  { key: 'completed', label: '研判完成' },
];

const STAGE_ORDER: Record<UploadTaskStage, number> = {
  queued: -1,
  parsing: 0,
  denoising: 1,
  triaging: 2,
  completed: 3,
  failed: -1,
};

const STATUS_BADGE: Record<UploadTaskStatus, { label: string; cls: string }> = {
  QUEUED: { label: '排队中', cls: 'border-slate-300 bg-slate-50 text-slate-600' },
  PENDING: { label: '排队中', cls: 'border-slate-300 bg-slate-50 text-slate-600' },
  RUNNING: { label: '研判中', cls: 'border-sky-300 bg-sky-50 text-sky-700' },
  COMPLETED: { label: '已完成', cls: 'border-emerald-300 bg-emerald-50 text-emerald-700' },
  FAILED: { label: '失败', cls: 'border-rose-300 bg-rose-50 text-rose-700' },
  FAILURE: { label: '失败', cls: 'border-rose-300 bg-rose-50 text-rose-700' },
  queued: { label: '排队中', cls: 'border-slate-300 bg-slate-50 text-slate-600' },
  pending: { label: '排队中', cls: 'border-slate-300 bg-slate-50 text-slate-600' },
  processing: { label: '研判中', cls: 'border-sky-300 bg-sky-50 text-sky-700' },
  running: { label: '研判中', cls: 'border-sky-300 bg-sky-50 text-sky-700' },
  completed: { label: '已完成', cls: 'border-emerald-300 bg-emerald-50 text-emerald-700' },
  succeeded: { label: '已完成', cls: 'border-emerald-300 bg-emerald-50 text-emerald-700' },
  failed: { label: '失败', cls: 'border-rose-300 bg-rose-50 text-rose-700' },
};

const TERMINAL_STATUSES = new Set<string>([
  'COMPLETED', 'SUCCEEDED', 'FAILED', 'FAILURE', 'SUCCESS',
  'completed', 'succeeded', 'failed', 'failure', 'success',
]);

function isTerminal(status: string | null | undefined): boolean {
  return status != null && TERMINAL_STATUSES.has(status);
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
}

function formatHeartbeat(iso: string | null | undefined): string {
  if (!iso) return '未知';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', { hour12: false });
}

/** 实时指标卡片 */
function MetricCard({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <div className={'rounded-lg border px-3 py-2 ' + tone}>
      <div className="text-[10px] font-medium opacity-70">{label}</div>
      <div className="font-mono text-lg font-bold leading-6">{value}</div>
    </div>
  );
}

interface BatchUploadPanelProps {
  /** 当前登录租户（localStorage key 隔离维度；切换账号时组件 remount） */
  tenantId: string;
  /** 闭环：批量研判到达终态时通知父级刷新漏洞列表 / 待人工审批 / 正式工单与角标 */
  onTaskFinished?: () => void;
}

export default function BatchUploadPanel({ tenantId, onTaskFinished }: BatchUploadPanelProps) {
  const [file, setFile] = useState<File | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [taskId, setTaskId] = useState<string | null>(null);
  const [taskFilename, setTaskFilename] = useState<string | null>(null);
  const [taskStatus, setTaskStatus] = useState<UploadTaskStatus | null>(null);
  const [progress, setProgress] = useState<UploadTaskProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pollWarning, setPollWarning] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [staleInfo, setStaleInfo] = useState<{
    reason: string;
    seconds: number | null;
    lastHeartbeat: string | null;
  } | null>(null);

  const inputRef = useRef<HTMLInputElement>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const uploadAbortRef = useRef<AbortController | null>(null);
  const mountedRef = useRef(true);
  const tenantRef = useRef(tenantId);
  tenantRef.current = tenantId;

  /** 清理轮询定时器 + 中止在途请求（卸载 / 停止轮询 / 重新上传时调用） */
  const stopPolling = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    abortRef.current?.abort();
    abortRef.current = null;
  }, []);

  /** 终态统一收尾：停轮询 + 清当前租户缓存 + 刷新漏洞/待审/工单列表 */
  const finishTerminal = useCallback(
    (data: UploadTaskStatusResponse) => {
      if (!['COMPLETED', 'completed', 'succeeded', 'SUCCEEDED'].includes(data.status)) {
        const detail =
          data.progress?.errors?.[0]?.error ?? data.error ?? '任务执行失败';
        setError('批量研判失败：' + detail);
      }
      clearActiveBatchTask(tenantRef.current);
      stopPolling();
      onTaskFinished?.();
    },
    [stopPolling, onTaskFinished],
  );

  /** 递归 setTimeout 轮询：每 600ms 一次；终态 / is_stale / 401/403/404 停止 */
  const schedulePoll = useCallback(
    (id: string, immediate = false) => {
      timerRef.current = setTimeout(async () => {
        if (!mountedRef.current) return;
        const controller = new AbortController();
        abortRef.current = controller;
        try {
          const data: UploadTaskStatusResponse = await fetchUploadTaskStatus(
            id,
            controller.signal,
          );
          if (!mountedRef.current || controller.signal.aborted) return;
          setPollWarning(null);
          setTaskStatus(data.status);
          if (data.progress) setProgress(data.progress);

          // Day 19：心跳超时 -> 立刻停轮询，展示琥珀/红色告警 + 清除按钮
          if (data.is_stale && !isTerminal(data.status)) {
            setStaleInfo({
              reason: data.stale_reason ?? 'Worker 心跳超时，疑似中断',
              seconds: data.stale_seconds,
              lastHeartbeat: data.progress?.updated_at ?? null,
            });
            stopPolling();
            return;
          }
          setStaleInfo(null);

          if (isTerminal(data.status)) {
            finishTerminal(data);
            return;
          }
          schedulePoll(id);
        } catch (err) {
          if (!mountedRef.current || controller.signal.aborted) return;
          if (
            err instanceof UploadApiError &&
            (err.status === 401 || err.status === 403 || err.status === 404)
          ) {
            // 401（登录失效）/ 403（越权）/ 404（不存在或已过期）：停轮询 + 清无效缓存
            setError(
              err.status === 403
                ? '无权查看该任务进度（任务归属其他租户）'
                : err.status === 401
                  ? '登录已失效，请重新登录'
                  : '任务不存在或进度已过期（24 小时 TTL），请重新上传',
            );
            clearActiveBatchTask(tenantRef.current);
            stopPolling();
            return;
          }
          // 网络失败等瞬时错误：保留已有进度视图，提示后继续重试
          setPollWarning(
            '进度查询暂时失败，正在自动重试：' +
              (err instanceof Error ? err.message : String(err)),
          );
          schedulePoll(id);
        }
      }, immediate ? 0 : POLL_INTERVAL_MS);
    },
    [stopPolling, finishTerminal],
  );

  /** 启动对指定任务的轮询（上传成功后 / 刷新恢复时调用；恢复时立即拉一次） */
  const startPolling = useCallback(
    (id: string, immediate = false) => {
      stopPolling();
      setTaskId(id);
      schedulePoll(id, immediate);
    },
    [schedulePoll, stopPolling],
  );

  // 刷新恢复 / 组件挂载：读取当前租户 localStorage 活跃任务，立即恢复进度条并拉起轮询；
  // 卸载 / 切换账号 / 登出时清理定时器与在途请求（Workspace 以 sessionId remount）。
  useEffect(() => {
    mountedRef.current = true;
    const stored = readActiveBatchTask(tenantId);
    if (stored) {
      setTaskId(stored.taskId);
      setTaskFilename(stored.filename);
      // F5 刷新重新挂载：立刻恢复进度条展示并拉起 GET 轮询（首次请求 0ms 发出）
      schedulePoll(stored.taskId, true);
    }
    return () => {
      mountedRef.current = false;
      stopPolling();
      uploadAbortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tenantId]);

  /** 文件选择统一校验：仅 .json、非空、<=50MB（后端仍做权威校验） */
  const acceptFile = useCallback((candidate: File | null) => {
    setFileError(null);
    if (!candidate) {
      setFile(null);
      return;
    }
    if (!candidate.name.toLowerCase().endsWith('.json')) {
      setFile(null);
      setFileError('仅接受 .json 扩展名的 Trivy/SBOM 文件');
      return;
    }
    if (candidate.size === 0) {
      setFile(null);
      setFileError('文件为空，请选择有效的 SBOM JSON');
      return;
    }
    if (candidate.size > MAX_UPLOAD_BYTES) {
      setFile(null);
      setFileError('文件超过 50MB 上限（' + formatBytes(candidate.size) + '）');
      return;
    }
    setFile(candidate);
  }, []);

  const handleUpload = useCallback(async () => {
    if (!file || uploading) return;
    setUploading(true);
    setError(null);
    setPollWarning(null);
    setStaleInfo(null);
    setProgress(null);
    setTaskStatus(null);
    stopPolling();
    const controller = new AbortController();
    uploadAbortRef.current = controller;
    try {
      const res: UploadSubmitResponse = await uploadSbomFile(file, controller.signal);
      if (!mountedRef.current || controller.signal.aborted) return;
      // 202 后立即按租户隔离持久化，F5 强刷可无缝续接
      storeActiveBatchTask({
        taskId: res.task_id,
        tenantId,
        filename: file.name,
        savedAt: new Date().toISOString(),
      });
      setTaskFilename(file.name);
      setTaskStatus(res.status);
      startPolling(res.task_id);
    } catch (err) {
      if (!mountedRef.current || controller.signal.aborted) return;
      if (err instanceof UploadApiError) {
        if (err.status === 413) setError('上传被拒绝：文件超过 50MB 上限');
        else if (err.status === 400) setError('上传被拒绝：' + err.message);
        else setError('上传失败（HTTP ' + err.status + '）：' + err.message);
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
      clearActiveBatchTask(tenantId);
    } finally {
      if (mountedRef.current) setUploading(false);
      uploadAbortRef.current = null;
    }
  }, [file, uploading, startPolling, stopPolling, tenantId]);

  /** 心跳超时 / 无效缓存后的「清除并重新上传」：清 localStorage + 停轮询 + 重置视图 */
  const handleClearAndReupload = useCallback(() => {
    clearActiveBatchTask(tenantId);
    stopPolling();
    setTaskId(null);
    setTaskFilename(null);
    setTaskStatus(null);
    setProgress(null);
    setStaleInfo(null);
    setError(null);
    setPollWarning(null);
    setFile(null);
    setFileError(null);
    inputRef.current?.focus();
  }, [tenantId, stopPolling]);

  const stage = progress?.stage ?? (taskId ? 'queued' : null);
  const percent = progress?.percent ?? 0;
  const status = taskStatus ?? (taskId ? 'QUEUED' : null);
  const badge = status ? STATUS_BADGE[status] : null;
  const activeIdx = stage ? STAGE_ORDER[stage] : -1;
  const failed = status === 'FAILED' || status === 'FAILURE' || status === 'failed';
  const done = status === 'COMPLETED' || status === 'completed' || status === 'succeeded';
  const stale = staleInfo !== null;

  return (
    <div className="flex h-full min-h-0 flex-col bg-white">
      <div className="border-b border-slate-200 px-3 py-2">
        <h2 className="text-[13px] font-bold text-slate-800">批量 SBOM 上传与实时研判进度</h2>
        <p className="mt-0.5 text-[11px] text-slate-400">
          Trivy JSON · 50MB 上限 · Celery 异步研判 · F5 刷新自动续接
        </p>
      </div>

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto px-3 py-3">
        {/* 文件选择 / 拖拽区 */}
        <div
          className={
            'flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed px-3 py-4 text-center transition-colors ' +
            (dragOver
              ? 'border-sky-400 bg-sky-50'
              : 'border-slate-300 bg-slate-50 hover:border-sky-300 hover:bg-sky-50/40')
          }
          role="button"
          tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') inputRef.current?.click();
          }}
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragOver(false);
            acceptFile(e.dataTransfer.files.item(0));
          }}
        >
          <input
            ref={inputRef}
            type="file"
            accept=".json,application/json"
            className="hidden"
            onChange={(e) => {
              acceptFile(e.target.files?.item(0) ?? null);
              e.target.value = '';
            }}
          />
          <span className="text-[12px] font-semibold text-slate-600">
            点击选择或拖拽 Trivy/SBOM JSON 文件到此处
          </span>
          <span className="mt-1 text-[11px] text-slate-400">仅接受 .json，最大 50MB</span>
          {file && (
            <span className="mt-2 inline-flex max-w-full items-center gap-1.5 rounded border border-sky-200 bg-white px-2 py-1 font-mono text-[11px] text-sky-700">
              <span className="truncate">{file.name}</span>
              <span className="shrink-0 text-slate-400">{formatBytes(file.size)}</span>
            </span>
          )}
        </div>
        {fileError && (
          <div className="rounded border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-700" role="alert">
            {fileError}
          </div>
        )}
        <button
          className="w-full rounded-lg bg-sky-600 px-3 py-2 text-[12px] font-semibold text-white transition-colors hover:bg-sky-700 disabled:cursor-not-allowed disabled:bg-slate-300"
          disabled={!file || uploading}
          onClick={() => void handleUpload()}
        >
          {uploading ? '上传中…' : '上传并开始批量研判'}
        </button>

        {/* 任务进度视图 */}
        {taskId && (
          <div
            className={
              'space-y-3 rounded-lg border p-3 ' +
              (stale ? 'border-amber-400 bg-amber-50/40' : 'border-slate-200')
            }
          >
            {/* 顶部总进度条 + 状态徽章 */}
            <div className="flex items-center justify-between gap-2">
              <span className="truncate font-mono text-[10px] text-slate-400" title={taskId}>
                task {taskId.slice(0, 12)}…
              </span>
              {badge && (
                <span className={'shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold ' + badge.cls}>
                  {stale ? '心跳超时' : badge.label}
                </span>
              )}
            </div>
            {taskFilename && (
              <div className="truncate font-mono text-[10px] text-slate-500" title={taskFilename}>
                文件：{taskFilename}
              </div>
            )}
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-100">
              <div
                className={
                  'h-full rounded-full transition-all duration-500 ease-out ' +
                  (stale
                    ? 'bg-amber-500'
                    : failed
                      ? 'bg-rose-500'
                      : done
                        ? 'bg-emerald-500'
                        : 'bg-sky-500')
                }
                style={{ width: percent + '%' }}
                role="progressbar"
                aria-valuenow={percent}
                aria-valuemin={0}
                aria-valuemax={100}
              />
            </div>
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-slate-500">
                {stale
                  ? '已停止轮询：Worker 心跳超时'
                  : failed
                    ? '批量研判失败'
                    : (progress?.stage_label ?? '已接收文件，等待 Worker 调度')}
              </span>
              <span className="font-mono font-bold text-slate-700">{percent}%</span>
            </div>

            {/* Day 19：心跳超时告警（琥珀/红色）+ 清除并重新上传 */}
            {staleInfo && (
              <div className="rounded border border-amber-400 bg-amber-50 px-2.5 py-2" role="alert">
                <div className="text-[11px] font-bold text-amber-900">
                  ⚠ 心跳超时告警
                </div>
                <div className="mt-1 text-[11px] leading-4 text-amber-800">
                  {staleInfo.reason}
                </div>
                <div className="mt-1 font-mono text-[10px] text-amber-700">
                  最后心跳：{formatHeartbeat(staleInfo.lastHeartbeat)}
                  {staleInfo.seconds != null && (
                    <span className="ml-2">已卡住 {staleInfo.seconds}s</span>
                  )}
                </div>
                <button
                  className="mt-2 w-full rounded border border-amber-500 bg-white px-2 py-1.5 text-[11px] font-semibold text-amber-800 hover:bg-amber-100"
                  onClick={handleClearAndReupload}
                >
                  清除并重新上传
                </button>
              </div>
            )}

            {/* 4 阶段步骤条 */}
            <ol className="flex items-start gap-1">
              {STAGES.map((s, i) => {
                const isDone = done || (!failed && !stale && activeIdx > i);
                const isActive = !done && !failed && !stale && activeIdx === i;
                const isFailedHere = (failed || stale) && activeIdx === i;
                return (
                  <li key={s.key} className="flex min-w-0 flex-1 flex-col items-center gap-1">
                    <div className="flex w-full items-center">
                      <span className={'h-0.5 flex-1 ' + (i === 0 ? 'bg-transparent' : isDone || isActive ? 'bg-sky-300' : 'bg-slate-200')} />
                      <span
                        className={
                          'flex h-5 w-5 shrink-0 items-center justify-center rounded-full border text-[10px] font-bold ' +
                          (isDone
                            ? 'border-emerald-400 bg-emerald-500 text-white'
                            : isFailedHere
                              ? stale
                                ? 'border-amber-400 bg-amber-500 text-white'
                                : 'border-rose-400 bg-rose-500 text-white'
                              : isActive
                                ? 'border-sky-500 bg-sky-500 text-white'
                                : 'border-slate-300 bg-white text-slate-400')
                        }
                      >
                        {isDone ? '✓' : isFailedHere ? (stale ? '!' : '✕') : i + 1}
                      </span>
                      <span className={'h-0.5 flex-1 ' + (i === STAGES.length - 1 ? 'bg-transparent' : isDone ? 'bg-sky-300' : 'bg-slate-200')} />
                    </div>
                    <span
                      className={
                        'text-center text-[10px] leading-3 ' +
                        (isActive ? 'font-bold text-sky-700' : isDone ? 'text-emerald-600' : 'text-slate-400')
                      }
                    >
                      {i + 1}. {s.label}
                    </span>
                  </li>
                );
              })}
            </ol>

            {/* 实时指标卡片 */}
            <div className="grid grid-cols-2 gap-2">
              <MetricCard label="总漏洞数 total" value={progress?.total ?? 0} tone="border-slate-200 bg-slate-50 text-slate-700" />
              <MetricCard label="已研判 processed" value={progress?.processed ?? 0} tone="border-sky-200 bg-sky-50 text-sky-700" />
              <MetricCard label="规则去噪跳过 dev_only_skipped" value={progress?.dev_only_skipped ?? 0} tone="border-emerald-200 bg-emerald-50 text-emerald-700" />
              <MetricCard label="单条异常隔离 failed_count" value={progress?.failed_count ?? 0} tone="border-amber-200 bg-amber-50 text-amber-700" />
            </div>

            {/* 单条异常隔离明细（不中断整批） */}
            {(progress?.errors?.length ?? 0) > 0 && (
              <div className="rounded border border-amber-200 bg-amber-50 px-2.5 py-1.5">
                <div className="text-[10px] font-bold text-amber-800">
                  异常隔离明细（{progress?.errors.length} 条，整批继续）
                </div>
                <ul className="mt-1 max-h-24 space-y-0.5 overflow-y-auto">
                  {progress?.errors.map((e, i) => (
                    <li key={i} className="truncate font-mono text-[10px] text-amber-700" title={e.error}>
                      {e.cve_id ?? e.stage ?? 'task'}: {e.error}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {/* 错误与边界提示（不白屏） */}
        {error && (
          <div className="rounded border border-rose-300 bg-rose-50 px-2.5 py-2 text-[11px] text-rose-700" role="alert">
            {error}
            {(error.includes('过期') || error.includes('无权') || error.includes('失效')) && (
              <button
                className="mt-2 w-full rounded border border-rose-300 bg-white px-2 py-1 text-[11px] font-semibold text-rose-700 hover:bg-rose-100"
                onClick={handleClearAndReupload}
              >
                清除并重新上传
              </button>
            )}
          </div>
        )}
        {pollWarning && !error && !stale && (
          <div className="rounded border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-[11px] text-amber-800" role="status">
            {pollWarning}
          </div>
        )}
      </div>
    </div>
  );
}
