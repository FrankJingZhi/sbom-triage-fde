import { useCallback, useEffect, useRef, useState } from 'react';
import { fetchUploadTaskStatus, uploadSbomFile, UploadApiError } from '../api/client';
import { readStoredTaskId, storeTaskId } from '../lib/batchTask';
import type {
  UploadSubmitResponse,
  UploadTaskProgress,
  UploadTaskStage,
  UploadTaskStatus,
  UploadTaskStatusResponse,
} from '../types/triage';

/** Day 17：批量 SBOM 上传与分阶段实时进度面板。
 *
 * 契约事实源：
 * - POST /api/triage/upload -> 202 { task_id, status:"QUEUED", stage:"queued", poll_url }
 * - GET  /api/triage/tasks/{task_id} -> { status, progress: UploadTaskProgress, ... }
 * - 轮询：递归 setTimeout（600ms）+ AbortController；组件卸载清理定时器并中止在途请求；
 *   COMPLETED / FAILED（含 Celery FAILURE 兜底）停止轮询；
 * - task_id 写入 localStorage（sbom_active_task_id），刷新后自动恢复轮询。 */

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
};

function isTerminal(status: UploadTaskStatus): boolean {
  return status === 'COMPLETED' || status === 'FAILED' || status === 'FAILURE';
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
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
  /** 闭环：批量研判到达终态（COMPLETED/FAILED）时通知父级刷新列表与角标 */
  onTaskFinished?: () => void;
}

export default function BatchUploadPanel({ onTaskFinished }: BatchUploadPanelProps) {
  const [file, setFile] = useState<File | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [taskId, setTaskId] = useState<string | null>(null);
  const [taskStatus, setTaskStatus] = useState<UploadTaskStatus | null>(null);
  const [progress, setProgress] = useState<UploadTaskProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pollWarning, setPollWarning] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);

  const inputRef = useRef<HTMLInputElement>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const uploadAbortRef = useRef<AbortController | null>(null);
  const mountedRef = useRef(true);

  /** 清理轮询定时器 + 中止在途请求（卸载 / 停止轮询 / 重新上传时调用） */
  const stopPolling = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    abortRef.current?.abort();
    abortRef.current = null;
  }, []);

  /** 递归 setTimeout 轮询：每 600ms 一次，终态停止；网络抖动保留进度并提示重试 */
  const schedulePoll = useCallback(
    (id: string) => {
      timerRef.current = setTimeout(async () => {
        if (!mountedRef.current) return;
        const controller = new AbortController();
        abortRef.current = controller;
        try {
          const data: UploadTaskStatusResponse = await fetchUploadTaskStatus(
            id,
            controller.signal,
          );
          if (!mountedRef.current) return;
          setPollWarning(null);
          setTaskStatus(data.status);
          if (data.progress) setProgress(data.progress);
          if (isTerminal(data.status)) {
            if (data.status !== 'COMPLETED') {
              const detail =
                data.progress?.errors?.[0]?.error ?? data.error ?? '任务执行失败';
              setError('批量研判失败：' + detail);
            }
            storeTaskId(null);
            stopPolling();
            // 闭环：批量研判完成 -> 刷新中栏列表与顶部 Tab 角标
            onTaskFinished?.();
            return;
          }
          schedulePoll(id);
        } catch (err) {
          if (!mountedRef.current || controller.signal.aborted) return;
          if (err instanceof UploadApiError && (err.status === 403 || err.status === 404)) {
            // 越权 / 任务不存在或已过期：停止轮询，明确提示
            setError(
              err.status === 403
                ? '无权查看该任务进度（任务归属其他租户）'
                : '任务不存在或进度已过期（24 小时 TTL），请重新上传',
            );
            storeTaskId(null);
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
      }, POLL_INTERVAL_MS);
    },
    [stopPolling, onTaskFinished],
  );

  /** 启动对指定任务的轮询（上传成功后 / 刷新恢复时调用） */
  const startPolling = useCallback(
    (id: string) => {
      stopPolling();
      setTaskId(id);
      schedulePoll(id);
    },
    [schedulePoll, stopPolling],
  );

  // 刷新恢复：localStorage 中的 active task 立即恢复轮询；卸载时清理定时器与在途请求
  useEffect(() => {
    mountedRef.current = true;
    const stored = readStoredTaskId();
    if (stored) {
      setTaskId(stored);
      schedulePoll(stored);
    }
    return () => {
      mountedRef.current = false;
      stopPolling();
      uploadAbortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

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
    setProgress(null);
    setTaskStatus(null);
    stopPolling();
    const controller = new AbortController();
    uploadAbortRef.current = controller;
    try {
      const res: UploadSubmitResponse = await uploadSbomFile(file, controller.signal);
      if (!mountedRef.current) return;
      storeTaskId(res.task_id);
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
      storeTaskId(null);
    } finally {
      if (mountedRef.current) setUploading(false);
      uploadAbortRef.current = null;
    }
  }, [file, uploading, startPolling, stopPolling]);

  const stage = progress?.stage ?? (taskId ? 'queued' : null);
  const percent = progress?.percent ?? 0;
  const status = taskStatus ?? (taskId ? 'QUEUED' : null);
  const badge = status ? STATUS_BADGE[status] : null;
  const activeIdx = stage ? STAGE_ORDER[stage] : -1;
  const failed = status === 'FAILED' || status === 'FAILURE';
  const done = status === 'COMPLETED';

  return (
    <div className="flex h-full min-h-0 flex-col bg-white">
      <div className="border-b border-slate-200 px-3 py-2">
        <h2 className="text-[13px] font-bold text-slate-800">批量 SBOM 上传与实时研判进度</h2>
        <p className="mt-0.5 text-[11px] text-slate-400">
          Trivy JSON · 50MB 上限 · Celery 异步研判 · 600ms 实时进度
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
          <div className="space-y-3 rounded-lg border border-slate-200 p-3">
            {/* 顶部总进度条 + 状态徽章 */}
            <div className="flex items-center justify-between gap-2">
              <span className="truncate font-mono text-[10px] text-slate-400" title={taskId}>
                task {taskId.slice(0, 12)}…
              </span>
              {badge && (
                <span className={'shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold ' + badge.cls}>
                  {badge.label}
                </span>
              )}
            </div>
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-100">
              <div
                className={
                  'h-full rounded-full transition-all duration-500 ease-out ' +
                  (failed ? 'bg-rose-500' : done ? 'bg-emerald-500' : 'bg-sky-500')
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
                {failed ? '批量研判失败' : (progress?.stage_label ?? '已接收文件，等待 Worker 调度')}
              </span>
              <span className="font-mono font-bold text-slate-700">{percent}%</span>
            </div>

            {/* 4 阶段步骤条 */}
            <ol className="flex items-start gap-1">
              {STAGES.map((s, i) => {
                const isDone = done || (!failed && activeIdx > i);
                const isActive = !done && !failed && activeIdx === i;
                const isFailedHere = failed && activeIdx === i;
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
                              ? 'border-rose-400 bg-rose-500 text-white'
                              : isActive
                                ? 'border-sky-500 bg-sky-500 text-white'
                                : 'border-slate-300 bg-white text-slate-400')
                        }
                      >
                        {isDone ? '✓' : isFailedHere ? '✕' : i + 1}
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
          </div>
        )}
        {pollWarning && !error && (
          <div className="rounded border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-[11px] text-amber-800" role="status">
            {pollWarning}
          </div>
        )}
      </div>
    </div>
  );
}
