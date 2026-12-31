import { useEffect, useRef, useState } from 'react'
import {
  bootstrapDemo,
  downloadRepoScanReport,
  fetchRepoScanStatus,
  ingestComplianceDoc,
  ingestSbomReport,
  submitRepoScan,
  UploadApiError,
} from '../api/client'
import type { AuthUser } from '../lib/auth'
import type {
  BootstrapDemoResponse,
  ComplianceIngestResponse,
  DataImportModuleKey,
  DataImportModules,
  RepoScanStatusResponse,
  RepoScanSubmitResponse,
  SbomIngestResponse,
} from '../types/triage'

/** 数据导入中心弹窗（风格对齐 FeedbackModal）：按角色渲染分区——
 *  1. 一键导入演示基线（四分项勾选，仅 sec_auditor 渲染整段分区，
 *     非审计员完全隐藏；409 防重友好提示；后端 403 红线不变）；
 *  2. 合规文档上传（复用 POST /api/compliance/ingest，403 原文内联展示）；
 *  3. SBOM 报告上传（POST /api/vulns/ingest，仅入库去噪不耗 LLM Token）。
 *  任一模块成功后回调 onImported（父级 bumpRefresh 刷新列表/角标/看板）。 */

const MODULE_META: {
  key: DataImportModuleKey
  label: string
  hint: string
  local: boolean
}[] = [
  {
    key: 'sbom_baseline',
    label: 'SBOM 漏洞报告 + 离线版本库',
    hint: '解析 trivy_public_report.json 入库并同步 pkg_registry_index（纯本地，0 外网依赖）',
    local: true,
  },
  {
    key: 'day18_tickets',
    label: '多租户正式工单与审批演示种子',
    hint: '幂等写入 day18-demo 工单/审批对比数据（纯本地，0 外网依赖）',
    local: true,
  },
  {
    key: 'compliance_policies',
    label: '合规规范 PDF 与漏洞处置策略向量化',
    hint: '入库 data/compliance/*.pdf + 跨页许可证矩阵 + 处置规范（依赖 Embedding 接口）',
    local: false,
  },
  {
    key: 'internal_0day',
    label: '（可选）机密 internal_0day 演示文档',
    hint: '入库 mock_internal_0day.md（sec_audit 租户，演示租户硬隔离；依赖 Embedding 接口）',
    local: false,
  },
]

const STATUS_META = {
  ok: { label: '成功', cls: 'border-emerald-300 bg-emerald-50 text-emerald-700' },
  skipped: { label: '跳过', cls: 'border-slate-200 bg-slate-50 text-slate-400' },
  error: { label: '失败', cls: 'border-rose-300 bg-rose-50 text-rose-700' },
} as const

const CLASSIFICATION_OPTIONS = [
  { value: 'public', label: 'public（公开）' },
  { value: 'internal_dev', label: 'internal_dev（内部研发）' },
  { value: 'internal_0day', label: 'internal_0day（机密 0day，仅审计员）' },
]

const COMPLIANCE_MAX_BYTES = 10 * 1024 * 1024
const SBOM_MAX_BYTES = 50 * 1024 * 1024

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(1) + ' MB'
  if (bytes >= 1024) return (bytes / 1024).toFixed(1) + ' KB'
  return bytes + ' B'
}

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

function isRepoScanTerminal(status: string | undefined): boolean {
  return ['COMPLETED', 'FAILED', 'FAILURE', 'REVOKED'].includes(status ?? '')
}

function readRepoScanTask(key: string): string | null {
  try {
    return localStorage.getItem(key)
  } catch {
    return null
  }
}

function writeRepoScanTask(key: string, taskId: string): void {
  try {
    localStorage.setItem(key, taskId)
  } catch {
    // Storage 不可用时仅失去关闭重开续接能力，不影响当前轮询。
  }
}

function removeRepoScanTask(key: string, taskId: string): void {
  try {
    if (localStorage.getItem(key) === taskId) localStorage.removeItem(key)
  } catch {
    // 隐私模式下 Storage 不可读时无需额外处理。
  }
}

interface DataImportModalProps {
  user: AuthUser
  onClose: () => void
  /** 任一模块入库成功回调（父级 bumpRefresh） */
  onImported: () => void
}

export default function DataImportModal({ user, onClose, onImported }: DataImportModalProps) {
  const isAuditor = user.role === 'sec_auditor'

  // --- 一键导入 ---
  const [modules, setModules] = useState<DataImportModules>({
    sbom_baseline: true,
    day18_tickets: true,
    compliance_policies: true,
    internal_0day: false,
  })
  const [bootRunning, setBootRunning] = useState(false)
  const [bootError, setBootError] = useState<string | null>(null)
  const [bootResult, setBootResult] = useState<BootstrapDemoResponse | null>(null)

  // --- 合规文档上传 ---
  const [docFile, setDocFile] = useState<File | null>(null)
  const [docClassification, setDocClassification] = useState('public')
  const [docTenant, setDocTenant] = useState('shared')
  const [docCustomTenant, setDocCustomTenant] = useState(false)
  const [docUploading, setDocUploading] = useState(false)
  const [docError, setDocError] = useState<string | null>(null)
  const [docResult, setDocResult] = useState<ComplianceIngestResponse | null>(null)

  // --- SBOM 报告上传 ---
  const [sbomFile, setSbomFile] = useState<File | null>(null)
  const [sbomScanId, setSbomScanId] = useState('')
  const [syncRegistry, setSyncRegistry] = useState(true)
  const [sbomUploading, setSbomUploading] = useState(false)
  const [sbomError, setSbomError] = useState<string | null>(null)
  const [sbomResult, setSbomResult] = useState<SbomIngestResponse | null>(null)

  // --- Git 仓库在线扫描（后台轮询不阻塞弹窗关闭） ---
  const repoScanStorageKey = `sbom_repo_scan_task:${user.tenant_id}`
  const repoScanNotifiedStorageKey = `sbom_repo_scan_notified:${user.tenant_id}`
  const [repoUrl, setRepoUrl] = useState('')
  const [repoRef, setRepoRef] = useState('')
  const [repoScanId, setRepoScanId] = useState('')
  const [repoGitToken, setRepoGitToken] = useState('')
  const [repoGitUsername, setRepoGitUsername] = useState('')
  const [repoAutoIngest, setRepoAutoIngest] = useState(true)
  const [repoSyncRegistry, setRepoSyncRegistry] = useState(true)
  const [scanSubmitting, setScanSubmitting] = useState(false)
  const [repoScanTaskId, setRepoScanTaskId] = useState<string | null>(() =>
    readRepoScanTask(repoScanStorageKey),
  )
  const [repoScanSubmission, setRepoScanSubmission] =
    useState<RepoScanSubmitResponse | null>(null)
  const [repoScanStatus, setRepoScanStatus] = useState<RepoScanStatusResponse | null>(null)
  const [repoScanError, setRepoScanError] = useState<string | null>(null)
  const [repoScanDownloading, setRepoScanDownloading] = useState(false)
  const [repoScanDownloaded, setRepoScanDownloaded] = useState<string | null>(null)
  const repoScanAbortRef = useRef<AbortController | null>(null)
  const repoScanStorageKeyRef = useRef(repoScanStorageKey)
  const onImportedRef = useRef(onImported)
  repoScanStorageKeyRef.current = repoScanStorageKey

  useEffect(() => {
    onImportedRef.current = onImported
  }, [onImported])

  useEffect(() => {
    repoScanAbortRef.current?.abort()
    repoScanAbortRef.current = null
    setRepoScanTaskId(readRepoScanTask(repoScanStorageKey))
    setRepoScanSubmission(null)
    setRepoScanStatus(null)
    setRepoScanError(null)
    setRepoGitToken('')
    setRepoScanDownloaded(null)
    setRepoScanDownloading(false)
  }, [repoScanStorageKey])

  useEffect(() => {
    if (!repoScanTaskId) return
    const taskId = repoScanTaskId
    const storageKey = repoScanStorageKey
    const notifiedStorageKey = repoScanNotifiedStorageKey
    const controller = new AbortController()
    repoScanAbortRef.current = controller
    let disposed = false
    let timer: ReturnType<typeof setTimeout> | undefined

    const poll = async () => {
      try {
        const next = await fetchRepoScanStatus(taskId, controller.signal)
        if (
          disposed ||
          controller.signal.aborted ||
          repoScanStorageKeyRef.current !== storageKey
        ) {
          return
        }
        setRepoScanStatus(next)
        setRepoScanError(null)
        const summary = next.progress?.vuln_summary ?? next.result?.vuln_summary
        if (
          next.status === 'COMPLETED' &&
          summary?.ingested &&
          readRepoScanTask(notifiedStorageKey) !== taskId
        ) {
          writeRepoScanTask(notifiedStorageKey, taskId)
          onImportedRef.current()
        }
        if (!isRepoScanTerminal(next.status)) {
          timer = setTimeout(() => void poll(), 2000)
        }
      } catch (err) {
        if (
          disposed ||
          controller.signal.aborted ||
          repoScanStorageKeyRef.current !== storageKey
        ) {
          return
        }
        const staleTask =
          err instanceof UploadApiError && (err.status === 403 || err.status === 404)
        if (staleTask) {
          removeRepoScanTask(storageKey, taskId)
          removeRepoScanTask(notifiedStorageKey, taskId)
          setRepoScanTaskId(null)
          setRepoScanSubmission(null)
          setRepoScanStatus(null)
        }
        setRepoScanError(errorText(err))
        if (!staleTask) timer = setTimeout(() => void poll(), 2000)
      }
    }

    void poll()
    return () => {
      disposed = true
      if (timer !== undefined) clearTimeout(timer)
      controller.abort()
      if (repoScanAbortRef.current === controller) repoScanAbortRef.current = null
    }
  }, [repoScanNotifiedStorageKey, repoScanStorageKey, repoScanTaskId])

  const repoScanActive = Boolean(
    repoScanTaskId && !isRepoScanTerminal(repoScanStatus?.status),
  )
  const repoScanFormLocked = scanSubmitting || repoScanActive
  const anyBusy = bootRunning || docUploading || sbomUploading || scanSubmitting
  const repoScanSummary =
    repoScanStatus?.progress?.vuln_summary ?? repoScanStatus?.result?.vuln_summary ?? null
  const repoScanPercent =
    repoScanStatus?.progress?.percent ?? (isRepoScanTerminal(repoScanStatus?.status) ? 100 : 0)
  const repoScanStageLabel =
    repoScanStatus?.progress?.stage_label ??
    (repoScanStatus?.status === 'COMPLETED'
      ? '仓库扫描完成'
      : repoScanStatus?.status === 'FAILED'
        ? '仓库扫描失败'
        : '正在获取扫描进度…')

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !anyBusy) onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose, anyBusy])

  const tenantOptions = ['shared', ...(user.tenant_id !== 'shared' ? [user.tenant_id] : [])]
  const effectiveDocTenant = docCustomTenant ? docTenant.trim() : docTenant

  const handleBootstrap = async () => {
    if (!isAuditor || bootRunning) return
    setBootRunning(true)
    setBootError(null)
    setBootResult(null)
    try {
      const res = await bootstrapDemo(modules)
      setBootResult(res)
      if (Object.values(res.modules).some((m) => m.status === 'ok')) onImported()
    } catch (err) {
      setBootError(
        err instanceof UploadApiError && err.status === 409
          ? '已有一键导入任务正在执行，请等待完成后再试。'
          : errorText(err),
      )
    } finally {
      setBootRunning(false)
    }
  }

  const pickDocFile = (file: File | null) => {
    setDocResult(null)
    setDocError(null)
    if (!file) {
      setDocFile(null)
      return
    }
    const name = file.name.toLowerCase()
    if (!['.pdf', '.md', '.txt'].some((ext) => name.endsWith(ext))) {
      setDocFile(null)
      setDocError('仅支持 .pdf / .md / .txt 文件')
      return
    }
    if (file.size === 0) {
      setDocFile(null)
      setDocError('文件为空，无法上传')
      return
    }
    if (file.size > COMPLIANCE_MAX_BYTES) {
      setDocFile(null)
      setDocError('文件超过 10MB 上限（当前 ' + formatBytes(file.size) + '）')
      return
    }
    setDocFile(file)
  }

  const handleDocUpload = async () => {
    if (!docFile || docUploading || !effectiveDocTenant) return
    setDocUploading(true)
    setDocError(null)
    setDocResult(null)
    try {
      const res = await ingestComplianceDoc(docFile, docClassification, effectiveDocTenant)
      setDocResult(res)
      onImported()
    } catch (err) {
      // 403 权限红线：后端 detail 原文内联展示（演示租户/密级硬隔离）
      setDocError(errorText(err))
    } finally {
      setDocUploading(false)
    }
  }

  const pickSbomFile = (file: File | null) => {
    setSbomResult(null)
    setSbomError(null)
    if (!file) {
      setSbomFile(null)
      return
    }
    if (!file.name.toLowerCase().endsWith('.json')) {
      setSbomFile(null)
      setSbomError('仅支持 .json 扩展名的 Trivy 报告')
      return
    }
    if (file.size === 0) {
      setSbomFile(null)
      setSbomError('文件为空，无法上传')
      return
    }
    if (file.size > SBOM_MAX_BYTES) {
      setSbomFile(null)
      setSbomError('文件超过 50MB 上限（当前 ' + formatBytes(file.size) + '）')
      return
    }
    setSbomFile(file)
  }

  const handleSbomUpload = async () => {
    if (!sbomFile || sbomUploading) return
    setSbomUploading(true)
    setSbomError(null)
    setSbomResult(null)
    try {
      const res = await ingestSbomReport(sbomFile, {
        scanId: sbomScanId.trim() || undefined,
        syncRegistry,
      })
      setSbomResult(res)
      onImported()
    } catch (err) {
      setSbomError(errorText(err))
    } finally {
      setSbomUploading(false)
    }
  }

  const handleRepoScanSubmit = async () => {
    if (!repoUrl.trim() || repoScanFormLocked) return
    const submittedStorageKey = repoScanStorageKey
    const gitToken = repoGitToken.trim()
    const gitUsername = repoGitUsername.trim()
    setScanSubmitting(true)
    setRepoScanError(null)
    setRepoScanDownloaded(null)
    try {
      const res = await submitRepoScan({
        repo_url: repoUrl.trim(),
        ref: repoRef.trim() || undefined,
        scan_id: repoScanId.trim() || undefined,
        auto_ingest: repoAutoIngest,
        sync_registry: repoAutoIngest && repoSyncRegistry,
        git_token: gitToken || undefined,
        git_username: gitToken && gitUsername ? gitUsername : undefined,
      })
      setRepoGitToken('')
      writeRepoScanTask(submittedStorageKey, res.task_id)
      if (repoScanStorageKeyRef.current !== submittedStorageKey) return
      setRepoScanStatus(null)
      setRepoScanSubmission(res)
      setRepoScanTaskId(res.task_id)
    } catch (err) {
      setRepoScanError(errorText(err))
    } finally {
      setScanSubmitting(false)
    }
  }

  const handleRepoScanDownload = async () => {
    if (!repoScanTaskId || repoScanDownloading) return
    setRepoScanDownloading(true)
    setRepoScanError(null)
    setRepoScanDownloaded(null)
    try {
      const filename = await downloadRepoScanReport(
        repoScanTaskId,
        repoScanStatus?.progress?.report_filename ??
          repoScanStatus?.result?.report_filename ??
          undefined,
      )
      setRepoScanDownloaded(filename)
    } catch (err) {
      setRepoScanError(errorText(err))
    } finally {
      setRepoScanDownloading(false)
    }
  }

  const clearRepoScanTracking = () => {
    const taskId = repoScanTaskId
    repoScanAbortRef.current?.abort()
    repoScanAbortRef.current = null
    if (taskId) {
      removeRepoScanTask(repoScanStorageKey, taskId)
      removeRepoScanTask(repoScanNotifiedStorageKey, taskId)
    }
    setRepoScanTaskId(null)
    setRepoScanStatus(null)
    setRepoScanSubmission(null)
    setRepoScanError(null)
    setRepoScanDownloaded(null)
    setRepoScanDownloading(false)
  }

  return (
    <div
      className='fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4'
      role='dialog'
      aria-modal='true'
      aria-label='数据导入中心'
      onClick={() => !anyBusy && onClose()}
    >
      <div
        className='flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl bg-white shadow-2xl'
        onClick={(e) => e.stopPropagation()}
      >
        <div className='shrink-0 border-b border-slate-200 px-4 py-3'>
          <div className='flex items-center gap-2'>
            <span className='text-sm font-bold text-slate-800'>⇪ 数据导入中心</span>
            <span className='rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-semibold text-slate-600'>
              {isAuditor
                ? '演示基线 · 合规文档 · SBOM 报告 · 仓库扫描'
                : '合规文档 · SBOM 报告 · 仓库扫描'}
            </span>
            <button
              className='ml-auto rounded px-2 py-0.5 text-[12px] text-slate-400 hover:bg-slate-100 hover:text-slate-600 disabled:opacity-40'
              disabled={anyBusy}
              onClick={onClose}
            >
              关闭
            </button>
          </div>
        </div>

        <div className='min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-3'>
          {/* ===== 分区一：一键导入演示基线（仅审计员渲染，非审计员整段隐藏） ===== */}
          {isAuditor && (
          <section className='rounded-lg border border-slate-200 px-3 py-2.5'>
            <div className='flex items-center gap-2'>
              <span className='text-xs font-bold text-slate-700'>一键导入演示基线数据</span>
              <span className='rounded border border-violet-200 bg-violet-50 px-1.5 py-px text-[10px] font-semibold text-violet-700'>
                仅安全审计员
              </span>
            </div>
            <div className='mt-2 space-y-1.5'>
              {MODULE_META.map((m) => (
                <label
                  key={m.key}
                  className='flex cursor-pointer items-start gap-2 rounded border border-slate-100 px-2 py-1.5 hover:bg-slate-50'
                >
                  <input
                    type='checkbox'
                    className='mt-0.5 accent-indigo-600'
                    checked={modules[m.key]}
                    disabled={bootRunning}
                    onChange={(e) =>
                      setModules((prev) => ({ ...prev, [m.key]: e.target.checked }))
                    }
                  />
                  <span className='min-w-0'>
                    <span className='flex flex-wrap items-center gap-1.5 text-[11px] font-semibold text-slate-700'>
                      {m.label}
                      <span
                        className={
                          'rounded border px-1 py-px text-[10px] font-normal ' +
                          (m.local
                            ? 'border-emerald-200 bg-emerald-50 text-emerald-600'
                            : 'border-sky-200 bg-sky-50 text-sky-600')
                        }
                      >
                        {m.local ? '纯本地' : '依赖 Embedding'}
                      </span>
                    </span>
                    <span className='mt-0.5 block text-[10px] leading-4 text-slate-400'>
                      {m.hint}
                    </span>
                  </span>
                </label>
              ))}
            </div>
            <button
              className='mt-2 rounded bg-indigo-600 px-3 py-1.5 text-[12px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-40'
              disabled={bootRunning || !Object.values(modules).some(Boolean)}
              title='按勾选项执行一键导入'
              onClick={() => void handleBootstrap()}
            >
              {bootRunning ? '导入执行中…' : '执行一键导入'}
            </button>
            {bootError && (
              <div
                className='mt-2 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-[11px] leading-5 text-rose-800'
                role='alert'
              >
                {bootError}
              </div>
            )}
            {bootResult && (
              <div className='mt-2 space-y-1.5' role='status'>
                {MODULE_META.map((m) => {
                  const r = bootResult.modules[m.key]
                  const meta = STATUS_META[r.status]
                  const counts = Object.entries(r.counts)
                    .map(([k, v]) => k + '=' + v)
                    .join(' · ')
                  return (
                    <div
                      key={m.key}
                      className={'rounded border px-2 py-1.5 text-[11px] leading-4 ' + meta.cls}
                    >
                      <div className='flex flex-wrap items-center gap-x-2 font-semibold'>
                        <span>{m.label}</span>
                        <span className='rounded border border-current px-1 py-px text-[10px]'>
                          {meta.label}
                        </span>
                        {r.status !== 'skipped' && (
                          <span className='font-normal tabular-nums'>{r.elapsed_ms} ms</span>
                        )}
                      </div>
                      <div className='mt-0.5 break-words font-normal opacity-90'>{r.detail}</div>
                      {counts && (
                        <div className='mt-0.5 break-words font-mono text-[10px] font-normal opacity-75'>
                          {counts}
                        </div>
                      )}
                    </div>
                  )
                })}
                <div className='text-right text-[10px] tabular-nums text-slate-400'>
                  总耗时 {bootResult.total_elapsed_ms} ms
                </div>
              </div>
            )}
          </section>
          )}

          {/* ===== 分区二：合规文档上传 ===== */}
          <section className='rounded-lg border border-slate-200 px-3 py-2.5'>
            <div className='text-xs font-bold text-slate-700'>上传合规文档（.pdf / .md / .txt，≤10MB）</div>
            <div className='mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2'>
              <label className='block'>
                <span className='text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
                  密级
                </span>
                <select
                  className='mt-1 w-full rounded border border-slate-300 bg-white px-2 py-1.5 text-[12px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
                  value={docClassification}
                  disabled={docUploading}
                  onChange={(e) => setDocClassification(e.target.value)}
                >
                  {CLASSIFICATION_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </label>
              <label className='block'>
                <span className='text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
                  租户
                </span>
                {isAuditor && docCustomTenant ? (
                  <input
                    className='mt-1 w-full rounded border border-slate-300 px-2 py-1.5 font-mono text-[12px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
                    placeholder='自定义租户，如 sec_audit'
                    value={docTenant}
                    disabled={docUploading}
                    onChange={(e) => setDocTenant(e.target.value)}
                  />
                ) : (
                  <select
                    className='mt-1 w-full rounded border border-slate-300 bg-white px-2 py-1.5 text-[12px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
                    value={docTenant}
                    disabled={docUploading}
                    onChange={(e) => setDocTenant(e.target.value)}
                  >
                    {tenantOptions.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                )}
              </label>
            </div>
            {isAuditor && (
              <label className='mt-1.5 flex items-center gap-1.5 text-[11px] text-slate-500'>
                <input
                  type='checkbox'
                  className='accent-indigo-600'
                  checked={docCustomTenant}
                  disabled={docUploading}
                  onChange={(e) => {
                    setDocCustomTenant(e.target.checked)
                    setDocTenant(e.target.checked ? '' : 'shared')
                  }}
                />
                自定义租户（审计员专属，越权写入由后端 403 裁决）
              </label>
            )}
            <div className='mt-2 flex flex-wrap items-center gap-2'>
              <input
                type='file'
                accept='.pdf,.md,.txt'
                className='min-w-0 flex-1 text-[11px] text-slate-500 file:mr-2 file:rounded file:border file:border-slate-300 file:bg-slate-50 file:px-2 file:py-1 file:text-[11px] file:font-semibold file:text-slate-600 hover:file:bg-slate-100'
                disabled={docUploading}
                onChange={(e) => pickDocFile(e.target.files?.[0] ?? null)}
              />
              <button
                className='rounded bg-indigo-600 px-3 py-1.5 text-[12px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-40'
                disabled={!docFile || docUploading || !effectiveDocTenant}
                onClick={() => void handleDocUpload()}
              >
                {docUploading ? '入库中…' : '上传入库'}
              </button>
            </div>
            {docFile && (
              <div className='mt-1 text-[10px] text-slate-400'>
                已选择 {docFile.name}（{formatBytes(docFile.size)}）
              </div>
            )}
            {docError && (
              <div
                className='mt-2 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-[11px] leading-5 text-rose-800'
                role='alert'
              >
                {docError}
              </div>
            )}
            {docResult && (
              <div
                className='mt-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-[11px] leading-5 text-emerald-800'
                role='status'
              >
                <div className='font-bold'>✓ {docResult.doc_name} 已入库</div>
                <div className='mt-0.5'>
                  租户 {docResult.tenant_id} · 密级 {docResult.classification} · 父块{' '}
                  {docResult.parents} / 子块 {docResult.children}
                </div>
              </div>
            )}
          </section>

          {/* ===== 分区三：SBOM 报告上传 ===== */}
          <section className='rounded-lg border border-slate-200 px-3 py-2.5'>
            <div className='text-xs font-bold text-slate-700'>
              上传 SBOM 漏洞扫描报告（Trivy .json，≤50MB，仅入库去噪）
            </div>
            <div className='mt-2 flex flex-wrap items-end gap-2'>
              <label className='min-w-0 flex-1'>
                <span className='text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
                  scan_id（选填，缺省按文件名 + UTC 时间戳生成）
                </span>
                <input
                  className='mt-1 w-full rounded border border-slate-300 px-2 py-1.5 font-mono text-[12px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
                  placeholder='如 juice-shop-baseline-v1'
                  value={sbomScanId}
                  disabled={sbomUploading}
                  onChange={(e) => setSbomScanId(e.target.value)}
                />
              </label>
              <label className='flex shrink-0 items-center gap-1.5 pb-2 text-[11px] text-slate-600'>
                <input
                  type='checkbox'
                  className='accent-indigo-600'
                  checked={syncRegistry}
                  disabled={sbomUploading}
                  onChange={(e) => setSyncRegistry(e.target.checked)}
                />
                同步离线版本库
              </label>
            </div>
            <div className='mt-2 flex flex-wrap items-center gap-2'>
              <input
                type='file'
                accept='.json'
                className='min-w-0 flex-1 text-[11px] text-slate-500 file:mr-2 file:rounded file:border file:border-slate-300 file:bg-slate-50 file:px-2 file:py-1 file:text-[11px] file:font-semibold file:text-slate-600 hover:file:bg-slate-100'
                disabled={sbomUploading}
                onChange={(e) => pickSbomFile(e.target.files?.[0] ?? null)}
              />
              <button
                className='rounded bg-indigo-600 px-3 py-1.5 text-[12px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-40'
                disabled={!sbomFile || sbomUploading}
                onClick={() => void handleSbomUpload()}
              >
                {sbomUploading ? '解析入库中…' : '上传入库'}
              </button>
            </div>
            {sbomFile && (
              <div className='mt-1 text-[10px] text-slate-400'>
                已选择 {sbomFile.name}（{formatBytes(sbomFile.size)}）
              </div>
            )}
            {sbomError && (
              <div
                className='mt-2 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-[11px] leading-5 text-rose-800'
                role='alert'
              >
                {sbomError}
              </div>
            )}
            {sbomResult && (
              <div
                className='mt-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-[11px] leading-5 text-emerald-800'
                role='status'
              >
                <div className='font-bold'>✓ 已入库 scan_id={sbomResult.scan_id}</div>
                <div className='mt-0.5'>
                  租户 {sbomResult.tenant_id} · 密级 {sbomResult.classification} · 原始{' '}
                  {sbomResult.raw_count} 条 → 去噪后 {sbomResult.deduped_count} 条 · 版本库新增{' '}
                  {sbomResult.registry_synced_count} 行
                </div>
                <div className='mt-0.5 font-mono text-[10px]'>
                  runtime_direct={sbomResult.dep_scope_counts.runtime_direct} ·
                  runtime_transitive={sbomResult.dep_scope_counts.runtime_transitive} ·
                  dev_only={sbomResult.dep_scope_counts.dev_only}
                </div>
              </div>
            )}
          </section>

          {/* ===== 分区四：Git 仓库在线扫描（后台任务可关闭弹窗续接） ===== */}
          <section className='rounded-lg border border-slate-200 px-3 py-2.5'>
            <div className='text-xs font-bold text-slate-700'>
              在线扫描 Git 仓库（Trivy 生成 JSON 并可选入库）
            </div>
            <div className='mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2'>
              <label className='block sm:col-span-2'>
                <span className='text-[10px] font-semibold text-slate-400'>
                  仓库 HTTPS URL（必填）
                </span>
                <input
                  type='url'
                  required
                  className='mt-1 w-full rounded border border-slate-300 px-2 py-1.5 font-mono text-[12px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
                  placeholder='https://github.com/owner/repo 或 https://gitlab.example.com/group/repo'
                  value={repoUrl}
                  disabled={repoScanFormLocked}
                  onChange={(e) => setRepoUrl(e.target.value)}
                />
              </label>
              <label className='block'>
                <span className='text-[10px] font-semibold text-slate-400'>
                  分支 / Tag（选填）
                </span>
                <input
                  className='mt-1 w-full rounded border border-slate-300 px-2 py-1.5 font-mono text-[12px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
                  placeholder='main'
                  value={repoRef}
                  disabled={repoScanFormLocked}
                  onChange={(e) => setRepoRef(e.target.value)}
                />
              </label>
              <label className='block'>
                <span className='text-[10px] font-semibold text-slate-400'>
                  scan_id（选填）
                </span>
                <input
                  className='mt-1 w-full rounded border border-slate-300 px-2 py-1.5 font-mono text-[12px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
                  placeholder='缺省按仓库与 ref 生成'
                  value={repoScanId}
                  disabled={repoScanFormLocked}
                  onChange={(e) => setRepoScanId(e.target.value)}
                />
              </label>
              <label className='block'>
                <span className='text-[10px] font-semibold text-slate-400'>
                  私有仓库 Access Token（选填）
                </span>
                <input
                  type='password'
                  autoComplete='off'
                  className='mt-1 w-full rounded border border-slate-300 px-2 py-1.5 font-mono text-[12px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
                  placeholder='GitLab/GitHub PAT'
                  value={repoGitToken}
                  disabled={repoScanFormLocked}
                  onChange={(e) => setRepoGitToken(e.target.value)}
                />
                <span className='mt-1 block text-[10px] leading-4 text-slate-400'>
                  GitLab/GitHub PAT，仅用于本次克隆，不落库不存浏览器
                </span>
              </label>
              <label className='block'>
                <span className='text-[10px] font-semibold text-slate-400'>
                  用户名（选填）
                </span>
                <input
                  autoComplete='off'
                  className='mt-1 w-full rounded border border-slate-300 px-2 py-1.5 font-mono text-[12px] focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
                  placeholder='oauth2'
                  value={repoGitUsername}
                  disabled={repoScanFormLocked}
                  onChange={(e) => setRepoGitUsername(e.target.value)}
                />
              </label>
            </div>
            <div className='mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5'>
              <label className='flex items-center gap-1.5 text-[11px] text-slate-600'>
                <input
                  type='checkbox'
                  className='accent-indigo-600'
                  checked={repoAutoIngest}
                  disabled={repoScanFormLocked}
                  onChange={(e) => setRepoAutoIngest(e.target.checked)}
                />
                扫描后自动入库
              </label>
              <label className='flex items-center gap-1.5 text-[11px] text-slate-600'>
                <input
                  type='checkbox'
                  className='accent-indigo-600'
                  checked={repoSyncRegistry}
                  disabled={repoScanFormLocked || !repoAutoIngest}
                  onChange={(e) => setRepoSyncRegistry(e.target.checked)}
                />
                同步离线版本库
              </label>
              <button
                className='ml-auto rounded bg-indigo-600 px-3 py-1.5 text-[12px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-40'
                disabled={!repoUrl.trim() || repoScanFormLocked}
                onClick={() => void handleRepoScanSubmit()}
              >
                {scanSubmitting
                  ? '提交中…'
                  : repoScanActive
                    ? '扫描进行中…'
                    : '开始仓库扫描'}
              </button>
            </div>

            {repoScanTaskId && (
              <div className='mt-3' role='status'>
                <div className='flex items-center gap-2 text-[11px] text-slate-600'>
                  <span className='min-w-0 flex-1 break-words'>
                    {repoScanStageLabel}
                  </span>
                  <span className='shrink-0 tabular-nums'>
                    {repoScanPercent}%
                  </span>
                </div>
                <div
                  className='mt-1 h-1.5 overflow-hidden rounded bg-slate-100'
                  role='progressbar'
                  aria-label='仓库扫描进度'
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={repoScanPercent}
                >
                  <div
                    className='h-full rounded bg-indigo-500 transition-[width]'
                    style={{ width: `${repoScanPercent}%` }}
                  />
                </div>
                <div className='mt-1 flex items-center gap-2'>
                  <span className='min-w-0 flex-1 break-all font-mono text-[10px] text-slate-400'>
                    task_id={repoScanTaskId}
                  </span>
                  <button
                    className='shrink-0 rounded border border-slate-300 px-2 py-0.5 text-[10px] font-semibold text-slate-500 hover:bg-slate-100 disabled:opacity-40'
                    disabled={scanSubmitting}
                    onClick={clearRepoScanTracking}
                  >
                    清除记录
                  </button>
                </div>
                {repoScanStatus?.is_stale && (
                  <div className='mt-2 flex items-center gap-2 rounded border border-amber-300 bg-amber-50 px-2 py-1.5 text-[11px] leading-4 text-amber-800'>
                    <span className='min-w-0 flex-1'>
                      {repoScanStatus.stale_reason ?? '扫描进度心跳超时，请稍后重试'}
                    </span>
                    <button
                      className='shrink-0 rounded border border-amber-400 px-2 py-1 font-semibold hover:bg-amber-100 disabled:opacity-40'
                      disabled={scanSubmitting}
                      onClick={clearRepoScanTracking}
                    >
                      放弃跟踪并重试
                    </button>
                  </div>
                )}
              </div>
            )}

            {repoScanStatus?.status === 'COMPLETED' && (
              <div className='mt-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-[11px] leading-5 text-emerald-800'>
                <div className='font-bold'>
                  ✓ 扫描完成 scan_id=
                  {repoScanStatus.progress?.scan_id ??
                    repoScanStatus.result?.scan_id ??
                    repoScanSubmission?.scan_id ??
                    '-'}
                </div>
                {repoScanSummary && (
                  <>
                    <div className='mt-0.5'>
                      Target {repoScanSummary.target_count} · Package{' '}
                      {repoScanSummary.package_count} · 原始漏洞 {repoScanSummary.raw_count}{' '}
                      条 → 去噪后 {repoScanSummary.deduped_count} 条
                    </div>
                    <div className='mt-0.5 font-mono text-[10px]'>
                      runtime_direct=
                      {repoScanSummary.dep_scope_counts.runtime_direct} ·
                      runtime_transitive=
                      {repoScanSummary.dep_scope_counts.runtime_transitive} · dev_only=
                      {repoScanSummary.dep_scope_counts.dev_only}
                    </div>
                    <div className='mt-0.5'>
                      {repoScanSummary.ingest_note}
                      {repoScanSummary.ingested &&
                        ` · 版本库新增 ${repoScanSummary.registry_synced_count} 行`}
                    </div>
                  </>
                )}
                {repoScanStatus.report_download_url && (
                  <button
                    className='mt-2 rounded bg-emerald-700 px-3 py-1.5 text-[12px] font-semibold text-white hover:bg-emerald-600 disabled:opacity-40'
                    disabled={repoScanDownloading}
                    onClick={() => void handleRepoScanDownload()}
                  >
                    {repoScanDownloading ? '下载中…' : '下载 Trivy JSON 报告'}
                  </button>
                )}
                {repoScanDownloaded && (
                  <div className='mt-1 text-[10px]'>已下载 {repoScanDownloaded}</div>
                )}
              </div>
            )}

            {repoScanStatus &&
              ['FAILED', 'FAILURE', 'REVOKED'].includes(repoScanStatus.status) && (
                <div
                  className='mt-2 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-[11px] leading-5 text-rose-800'
                  role='alert'
                >
                  <div className='font-bold'>仓库扫描失败</div>
                  <div className='mt-0.5 break-words'>
                    {repoScanStatus.error ?? repoScanStatus.progress?.error ?? '未知错误'}
                  </div>
                </div>
              )}
            {repoScanError && (
              <div
                className='mt-2 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-[11px] leading-5 text-rose-800'
                role='alert'
              >
                {repoScanError}
              </div>
            )}
          </section>
        </div>

        <div className='flex shrink-0 items-center gap-2 border-t border-slate-200 px-4 py-2.5'>
          <span className='text-[10px] leading-4 text-slate-400'>
            SBOM 上传的租户/密级由后端按登录身份裁决；入库成功后自动刷新漏洞列表与看板。
          </span>
          <button
            className='ml-auto rounded border border-slate-300 px-3 py-1.5 text-[12px] font-semibold text-slate-600 hover:bg-slate-100 disabled:opacity-40'
            disabled={anyBusy}
            onClick={onClose}
          >
            完成
          </button>
        </div>
      </div>
    </div>
  )
}
