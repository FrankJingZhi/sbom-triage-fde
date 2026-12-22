import { useEffect, useMemo, useState } from 'react'
import { createFeedback, UploadApiError } from '../api/client'
import type {
  FeedbackAction,
  FeedbackCreatePayload,
  FeedbackItem,
  FeedbackSource,
} from '../types/triage'

/** Day 22：「误判纠错」弹窗（工单看板与右栏研判结果区共用的唯一入口）。
 *
 * 提交 POST /api/feedbacks：
 *  - 只读上下文（CVE / 组件 / 原判动作 / 来源标签）由调用方注入，
 *    工单入口只传 ticket_id，后端按库内工单行回填，绝不信任前端拼接；
 *  - expected_action 四选一（含 manual_review：流式降级结论本身可被纠错）；
 *  - expected_fixed_version 选填，选中 upgrade 时提示可填；
 *  - reason 必填（后端 strip 后 < 2 字符返回 422）；
 *  - 提交中禁用按钮，成功后展示入库回执并回调父组件。
 *
 * 红线：绝不拼装/透传 tenant_id、classification、submitted_by（后端按验签
 * JWT 强制裁决，客户端携带越权字段会被 reject_forged_scope_params 直接 403）；
 * 纠错只新增 triage_feedbacks 样本，绝不回写/篡改已生效的 vuln_tickets 工单。 */

const ACTION_OPTIONS: { key: FeedbackAction; label: string; hint: string }[] = [
  { key: 'upgrade', label: '升级修复', hint: '应升级至官方修复版本（可附目标版本）' },
  { key: 'exempt_vex', label: 'VEX 豁免', hint: '运行态不可达 / 不受影响，应走豁免' },
  { key: 'mitigate', label: '缓解措施', hint: '无补丁时的补偿性缓解处置' },
  { key: 'manual_review', label: '转人工研判', hint: '证据不足，应降级交人工复核' },
]

const SOURCE_LABEL: Record<FeedbackSource, string> = {
  auto_approved: '护栏自动放行',
  human_approved: '人工审批',
  triage_stream: '流式研判结果',
}

export interface FeedbackContext {
  /** 工单入口：仅传 ticket_id，上下文由后端按工单行回填 */
  ticket_id?: number
  /** 流式入口：三要素 + 可选 vuln_id */
  vuln_id?: number
  cve_id?: string
  package_name?: string
  original_action?: FeedbackAction
  approval_source?: FeedbackSource
  /** 只读展示：组件当前版本等补充上下文（不参与提交） */
  installed_version?: string | null
  /** 只读展示：工单号外的来源说明，如「工单 #12 · 租户 tenant_a」 */
  contextNote?: string
}

interface FeedbackModalProps {
  context: FeedbackContext
  onClose: () => void
  /** 入库成功回调（父级可刷新列表 / 提示样本数） */
  onSubmitted?: (item: FeedbackItem) => void
}

export default function FeedbackModal({
  context,
  onClose,
  onSubmitted,
}: FeedbackModalProps) {
  const [expected, setExpected] = useState<FeedbackAction>(() =>
    context.original_action && context.original_action !== 'manual_review'
      ? 'manual_review'
      : 'mitigate',
  )
  const [version, setVersion] = useState('')
  const [reason, setReason] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState<FeedbackItem | null>(null)

  // Esc 关闭；成功回执展示期间允许关闭但不再重复提交
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !submitting) onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose, submitting])

  const expectedLabel = useMemo(
    () => ACTION_OPTIONS.find((o) => o.key === expected)?.label ?? expected,
    [expected],
  )
  const sameAsOriginal =
    context.original_action !== undefined && context.original_action === expected
  const trimmedReason = reason.trim()
  const canSubmit =
    !submitting && !saved && trimmedReason.length >= 2 && !sameAsOriginal

  const handleSubmit = async () => {
    if (!canSubmit) return
    setSubmitting(true)
    setError(null)
    const payload: FeedbackCreatePayload = {
      expected_action: expected,
      reason: trimmedReason,
    }
    if (context.ticket_id !== undefined) {
      payload.ticket_id = context.ticket_id
    } else {
      if (context.vuln_id !== undefined) payload.vuln_id = context.vuln_id
      if (context.cve_id) payload.cve_id = context.cve_id
      if (context.package_name) payload.package_name = context.package_name
      if (context.original_action) payload.original_action = context.original_action
      if (context.approval_source) payload.approval_source = context.approval_source
    }
    const versionInput = version.trim()
    if (versionInput) payload.expected_fixed_version = versionInput

    try {
      const item = await createFeedback(payload)
      setSaved(item)
      onSubmitted?.(item)
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err)
      setError(
        err instanceof UploadApiError && err.status === 404
          ? '该记录不在当前账号的可见范围内（或已被清理），无法提交纠错。'
          : detail,
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div
      className='fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4'
      role='dialog'
      aria-modal='true'
      aria-label='报告误判纠错'
      onClick={() => !submitting && onClose()}
    >
      <div
        className='flex max-h-[90vh] w-full max-w-xl flex-col overflow-hidden rounded-xl bg-white shadow-2xl'
        onClick={(e) => e.stopPropagation()}
      >
        <div className='shrink-0 border-b border-slate-200 px-4 py-3'>
          <div className='flex items-center gap-2'>
            <span className='text-sm font-bold text-slate-800'>⚠ 误判纠错</span>
            <span className='rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-semibold text-slate-600'>
              入库为离线评测样本
            </span>
            <button
              className='ml-auto rounded px-2 py-0.5 text-[12px] text-slate-400 hover:bg-slate-100 hover:text-slate-600 disabled:opacity-40'
              disabled={submitting}
              onClick={onClose}
            >
              关闭
            </button>
          </div>
          <p className='mt-1 text-[11px] leading-4 text-slate-500'>
            纠正本次研判/处置结论，提交后写入 triage_feedbacks，
            可通过「导出评测集」导出为 .jsonl 用于离线回归评测。
          </p>
        </div>

        <div className='min-h-0 flex-1 overflow-y-auto px-4 py-3'>
          {/* 只读上下文 */}
          <div className='rounded-lg border border-slate-200 bg-slate-50 px-3 py-2'>
            <div className='flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px]'>
              <span className='font-mono font-bold text-slate-800'>
                {context.cve_id ?? '（工单回填 CVE）'}
              </span>
              <span className='font-mono text-slate-600'>
                {context.package_name ?? '（工单回填组件）'}
                {context.installed_version ? '@' + context.installed_version : ''}
              </span>
            </div>
            <div className='mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px]'>
              <span className='rounded border border-slate-300 bg-white px-1.5 py-0.5 font-semibold text-slate-700'>
                原判：
                {context.original_action
                  ? (ACTION_OPTIONS.find((o) => o.key === context.original_action)
                      ?.label ?? context.original_action)
                  : '（以工单最终处置为准）'}
              </span>
              {context.approval_source && (
                <span className='rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-semibold text-indigo-700'>
                  来源：{SOURCE_LABEL[context.approval_source]}
                </span>
              )}
              {context.ticket_id !== undefined && (
                <span className='rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-slate-500'>
                  工单 #{context.ticket_id}
                </span>
              )}
            </div>
            {context.contextNote && (
              <div className='mt-1 text-[10px] text-slate-400'>{context.contextNote}</div>
            )}
          </div>

          {/* 正确处置 */}
          <div className='mt-3'>
            <div className='text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
              正确的处置结论
            </div>
            <div className='mt-1.5 grid grid-cols-2 gap-1.5'>
              {ACTION_OPTIONS.map((opt) => {
                const active = expected === opt.key
                return (
                  <button
                    key={opt.key}
                    type='button'
                    title={opt.hint}
                    disabled={submitting || !!saved}
                    onClick={() => setExpected(opt.key)}
                    className={
                      'rounded-lg border px-2.5 py-2 text-left text-[11px] transition-colors disabled:opacity-60 ' +
                      (active
                        ? 'border-indigo-400 bg-indigo-50 text-indigo-800'
                        : 'border-slate-200 bg-white text-slate-600 hover:border-slate-300 hover:bg-slate-50')
                    }
                  >
                    <span className='flex items-center gap-1.5 font-semibold'>
                      <span
                        className={
                          'h-3 w-3 shrink-0 rounded-full border ' +
                          (active ? 'border-indigo-500 bg-indigo-500' : 'border-slate-300 bg-white')
                        }
                      />
                      {opt.label}
                      <span className='font-mono text-[10px] font-normal text-slate-400'>
                        {opt.key}
                      </span>
                    </span>
                    <span className='mt-0.5 block leading-4 text-slate-500'>{opt.hint}</span>
                  </button>
                )
              })}
            </div>
            {sameAsOriginal && (
              <p className='mt-1.5 text-[11px] font-semibold text-amber-700'>
                预期结论与原判相同，无纠错信息量，请改选其他处置出口。
              </p>
            )}
          </div>

          {/* 目标版本 */}
          <div className='mt-3'>
            <label className='block text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
              预期修复版本（选填）
            </label>
            <input
              className={
                'mt-1 w-full rounded border px-2 py-1.5 font-mono text-[12px] focus:outline-none disabled:bg-slate-50 ' +
                (expected === 'upgrade'
                  ? 'border-indigo-300 focus:border-indigo-400'
                  : 'border-slate-300 focus:border-indigo-400')
              }
              placeholder={
                expected === 'upgrade'
                  ? '选中「升级修复」时建议填写，例如 2.0.1（留空表示待人工确认版本）'
                  : '仅「升级修复」需要版本号，其他处置可留空'
              }
              value={version}
              disabled={submitting || !!saved}
              onChange={(e) => setVersion(e.target.value)}
            />
          </div>

          {/* 纠错理由 */}
          <div className='mt-3'>
            <label className='block text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
              误判理由（必填，评测样本核心字段）
            </label>
            <textarea
              className='mt-1 max-h-40 min-h-20 w-full resize-y rounded border border-slate-300 px-2 py-1.5 text-[12px] leading-5 focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
              rows={4}
              placeholder='为什么原判是错的？引用合规条款 / 运行时可达性 / 生产事实，支持换行与中文标点（导出 JSONL 时自动转义为单行样本）。'
              value={reason}
              disabled={submitting || !!saved}
              onChange={(e) => setReason(e.target.value)}
            />
            <div className='mt-0.5 text-right text-[10px] text-slate-400'>
              {trimmedReason.length} 字
            </div>
          </div>

          {error && (
            <div
              className='mt-2 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-[11px] leading-5 text-rose-800'
              role='alert'
            >
              {error}
            </div>
          )}

          {saved && (
            <div
              className='mt-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-[11px] leading-5 text-emerald-800'
              role='status'
            >
              <div className='font-bold'>✓ 纠错样本已入库（#{saved.id}）</div>
              <div className='mt-0.5'>
                原判 {saved.original_action} → 预期 {expectedLabel}
                {saved.expected_fixed_version ? ' · 目标 ' + saved.expected_fixed_version : ''}
                {' · 来源 '}
                {SOURCE_LABEL[saved.approval_source] ?? saved.approval_source}
              </div>
              <div className='mt-0.5 text-emerald-700'>
                提交人 {saved.submitted_by}（服务端按 JWT 记录）· 可在工单看板点「导出评测集」取回 .jsonl
              </div>
            </div>
          )}
        </div>

        <div className='flex shrink-0 items-center gap-2 border-t border-slate-200 px-4 py-2.5'>
          <div className='min-w-0'>
            <span className='block text-[10px] leading-4 text-slate-400'>
              注：纠错记录仅用于沉淀 AI 评测集与模型优化，不会篡改已生效的正式工单。
            </span>
            <span className='block text-[10px] leading-4 text-slate-300'>
              租户 / 密级由后端按登录身份裁决，前端不参与
            </span>
          </div>
          <button
            className='ml-auto rounded border border-slate-300 px-3 py-1.5 text-[12px] font-semibold text-slate-600 hover:bg-slate-100 disabled:opacity-40'
            disabled={submitting}
            onClick={onClose}
          >
            {saved ? '完成' : '取消'}
          </button>
          <button
            className='rounded bg-indigo-600 px-3 py-1.5 text-[12px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-40'
            disabled={!canSubmit}
            onClick={() => void handleSubmit()}
          >
            {submitting ? '提交中…' : saved ? '已提交' : '提交纠错'}
          </button>
        </div>
      </div>
    </div>
  )
}
