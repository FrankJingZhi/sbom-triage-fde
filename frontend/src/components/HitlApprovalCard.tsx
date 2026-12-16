import { useState } from 'react'
import { approveHitl, HitlConflictError } from '../api/client'
import type {
  FinalAction,
  HitlApproveResponse,
  HitlDecision,
  HitlPendingFrame,
} from '../types/triage'

/** 触发原因 -> 中文标题（与后端 hitl_approvals.trigger_reason 对齐） */
const TRIGGER_LABEL: Record<string, string> = {
  high_risk_upgrade_requires_approval: '高危升级需人工审批',
  vex_exemption_requires_approval: 'VEX 豁免需人工审批',
  manual_review_requires_approval: '安全降级 / 转人工研判',
  low_confidence_requires_approval: '低置信度需人工复核',
  unverified_version_requires_approval: '目标版本未通过离线校验',
}

/** 处置出口枚举 -> 中文标签（闭环升级：对齐后端 APPROVAL_FINAL_ACTIONS，
 *  manual_review 不是处置出口；mitigate 为无补丁时的补偿性缓解措施） */
const ACTION_LABEL: Record<FinalAction, string> = {
  upgrade: '升级修复（upgrade）',
  exempt_vex: 'VEX 豁免（exempt_vex）',
  mitigate: '补偿性缓解措施（mitigate）',
}

interface HitlApprovalCardProps {
  pending: HitlPendingFrame
  /** 闭环：审批/驳回成功后回调（父级刷新中栏列表与顶部 Tab 角标） */
  onResolved?: (res: HitlApproveResponse) => void
}

/** Day 10：可编辑「高危变更 / VEX 人工审批卡片」。
 *
 * - 用 hitl_pending 事件负载（proposal）预填动作 / AI 建议版本 / 风险摘要；
 * - 目标版本与审批备注可编辑；版本偏离 AI 建议时展示「已人工覆写」标识；
 * - 提交走 POST /api/hitl/approve，提交的是编辑后的最新值；
 * - 200 -> 只读「已审批入库」态（工单 ID + 最终落库版本）；
 * - 409 -> 温和提示「该挂起单已处理」并锁定表单，绝不触发全局报错；
 * - 「驳回 / 暂不入库」-> decision=rejected，后端绝不建单。
 */
export default function HitlApprovalCard({ pending, onResolved }: HitlApprovalCardProps) {
  const triage = pending.proposal.triage_result
  const vulnMeta = pending.proposal.vuln_meta
  const aiVersion = triage.recommended_version ?? ''

  // 闭环：审批出口仅允许三条正式处置动作；AI 建议 manual_review 时默认 mitigate
  const defaultAction: FinalAction =
    triage.action === 'upgrade' || triage.action === 'exempt_vex' ? triage.action : 'mitigate'
  const [action, setAction] = useState<FinalAction>(defaultAction)
  const [version, setVersion] = useState<string>(aiVersion)
  const [comment, setComment] = useState<string>('')
  const [submitting, setSubmitting] = useState<HitlDecision | null>(null)
  const [result, setResult] = useState<HitlApproveResponse | null>(null)
  const [conflict, setConflict] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const locked = result !== null || conflict !== null
  const busy = submitting !== null
  const versionOverridden = version.trim() !== aiVersion
  const actionOverridden = action !== defaultAction

  const submit = async (decision: HitlDecision) => {
    if (locked || busy) return
    if (decision === 'approved' && action === 'mitigate' && comment.trim() === '') {
      setError('mitigate 须填写补偿性缓解措施（审批备注）')
      return
    }
    if (decision === 'approved' && action === 'upgrade' && version.trim() === '' && aiVersion === '') {
      setError('upgrade 须填写目标修复版本')
      return
    }
    setSubmitting(decision)
    setError(null)
    try {
      const res = await approveHitl({
        approval_id: pending.approval_id,
        decision,
        // reviewer 不再由前端传入：后端强制取验签 JWT 用户名（Day 14）
        // 通过：始终提交用户编辑后的最新动作与目标版本（空串由后端回退提案值）
        ...(decision === 'approved'
          ? {
              override_action: action,
              override_fixed_version: version.trim() === '' ? undefined : version.trim(),
            }
          : {}),
        review_comment: comment.trim() === '' ? undefined : comment.trim(),
      })
      setResult(res)
      onResolved?.(res)
    } catch (err) {
      if (err instanceof HitlConflictError) {
        // 409：温和提示 + 锁定表单，不触发 Day 9 全局错误降级；
        // 该单已被处理 -> 通知父级刷新列表与角标（与决策卡片行为一致）
        setConflict(err.message)
        onResolved?.({
          approval_id: pending.approval_id,
          status: 'approved',
          ticket_id: null,
          ticket: null,
        })
      } else {
        setError(err instanceof Error ? err.message : String(err))
      }
    } finally {
      setSubmitting(null)
    }
  }

  return (
    <div className='rounded-lg border-2 border-sky-300 bg-sky-50/60 p-3'>
      <div className='flex flex-wrap items-center gap-x-2 gap-y-0.5'>
        <span className='text-[12px] font-bold text-sky-900'>
          高危变更 / VEX 人工审批
        </span>
        <span className='rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-semibold text-sky-700'>
          {TRIGGER_LABEL[pending.trigger_reason] ?? pending.trigger_reason}
        </span>
        <span className='ml-auto font-mono text-[10px] text-sky-500'>
          {pending.approval_id}
        </span>
      </div>

      <div className='mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-700'>
        <span className='font-mono font-bold'>{pending.cve_id}</span>
        <span className='font-mono'>
          {pending.package_name}
          {vulnMeta.installed_version ? '@' + vulnMeta.installed_version : ''}
        </span>
        {vulnMeta.severity && (
          <span className='rounded bg-rose-100 px-1 py-0.5 text-[10px] font-bold text-rose-700'>
            {vulnMeta.severity}
          </span>
        )}
        {vulnMeta.dep_scope && (
          <span className='text-slate-400'>{vulnMeta.dep_scope}</span>
        )}
      </div>
      <p className='mt-1 text-[11px] leading-5 text-slate-600'>
        风险摘要：{triage.rationale}
      </p>

      {/* 已审批入库：只读态 */}
      {result?.status === 'approved' && result.ticket && (
        <div className='mt-2 rounded border border-emerald-300 bg-emerald-50 px-2 py-1.5 text-[11px] text-emerald-800'>
          <div className='font-bold'>
            ✓ 已审批入库 · 工单 #{result.ticket_id}
          </div>
          <div className='mt-0.5'>
            最终动作：{ACTION_LABEL[result.ticket.final_action] ?? result.ticket.final_action}
            {' · 最终落库版本：'}
            <span className='font-mono font-bold'>
              {result.ticket.final_fixed_version ?? '（无 / 不适用）'}
            </span>
          </div>
          {result.ticket.review_comment && (
            <div className='mt-0.5 text-emerald-700'>
              审批备注：{result.ticket.review_comment}
            </div>
          )}
        </div>
      )}

      {/* 已驳回：只读态，未建工单 */}
      {result?.status === 'rejected' && (
        <div className='mt-2 rounded border border-slate-300 bg-slate-100 px-2 py-1.5 text-[11px] text-slate-600'>
          已驳回 / 暂不入库 · 未创建任何工单，挂起单状态已置为 rejected。
        </div>
      )}

      {/* 409 重复审批：温和提示并锁定表单 */}
      {conflict && (
        <div className='mt-2 rounded border border-amber-300 bg-amber-50 px-2 py-1.5 text-[11px] text-amber-800'>
          该挂起单已处理，请勿重复提交。{conflict}
        </div>
      )}

      {result === null && (
        <div className='mt-2 space-y-2'>
          <div>
            <label className='mb-0.5 block text-[10px] font-semibold uppercase tracking-wide text-slate-500'>
              审批动作
            </label>
            <div className='flex items-center gap-2'>
              <select
                className='rounded border border-slate-300 bg-white px-2 py-1 text-[12px] focus:border-sky-400 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400'
                value={action}
                disabled={locked || busy}
                onChange={(e) => setAction(e.target.value as FinalAction)}
              >
                {(Object.keys(ACTION_LABEL) as FinalAction[]).map((a) => (
                  <option key={a} value={a}>
                    {ACTION_LABEL[a]}
                  </option>
                ))}
              </select>
              {actionOverridden && (
                <span className='rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700'>
                  已人工调整，原 AI 建议：{triage.action}
                </span>
              )}
            </div>
          </div>

          <div>
            <label className='mb-0.5 block text-[10px] font-semibold uppercase tracking-wide text-slate-500'>
              目标修复版本
            </label>
            <div className='flex items-center gap-2'>
              <input
                className='w-40 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[12px] focus:border-sky-400 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400'
                value={version}
                placeholder={aiVersion === '' ? '无 AI 建议版本' : aiVersion}
                disabled={locked || busy}
                onChange={(e) => setVersion(e.target.value)}
              />
              {versionOverridden && (
                <span className='rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700'>
                  已人工覆写，原 AI 建议：{aiVersion === '' ? '无' : aiVersion}
                </span>
              )}
            </div>
          </div>

          <div>
            <label className='mb-0.5 block text-[10px] font-semibold uppercase tracking-wide text-slate-500'>
              审批备注 / 豁免理由
            </label>
            <textarea
              className='w-full resize-none rounded border border-slate-300 bg-white px-2 py-1 text-[12px] leading-5 focus:border-sky-400 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400'
              rows={2}
              value={comment}
              placeholder='填写审批意见；VEX 豁免时作为豁免理由落库（留空则沿用 AI 研判理由）'
              disabled={locked || busy}
              onChange={(e) => setComment(e.target.value)}
            />
          </div>

          {error && (
            <div className='rounded border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] text-rose-700'>
              {error}（可修改后重试）
            </div>
          )}

          <div className='flex items-center gap-2'>
            <button
              className='rounded bg-sky-600 px-3 py-1.5 text-[12px] font-semibold text-white hover:bg-sky-500 disabled:opacity-40'
              disabled={locked || busy}
              onClick={() => void submit('approved')}
            >
              {submitting === 'approved' ? '提交中…' : '确认审批并入库'}
            </button>
            <button
              className='rounded border border-slate-300 bg-white px-3 py-1.5 text-[12px] font-semibold text-slate-600 hover:bg-slate-100 disabled:opacity-40'
              disabled={locked || busy}
              onClick={() => void submit('rejected')}
            >
              {submitting === 'rejected' ? '驳回中…' : '驳回 / 暂不入库'}
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
