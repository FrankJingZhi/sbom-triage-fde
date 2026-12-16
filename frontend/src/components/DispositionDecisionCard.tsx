import { useMemo, useState } from 'react'
import { approveHitl, HitlConflictError } from '../api/client'
import type {
  FinalAction,
  HitlApproveResponse,
  HitlPendingFrame,
} from '../types/triage'

/** 闭环：「人工处置决策卡片」——manual_review 降级 / 高危升级 / VEX 豁免
 *  待审项的统一就地闭环入口（右栏 SSE 与「待人工审批」中心共用）。
 *
 * 三个单选处置出口（对齐后端 APPROVAL_FINAL_ACTIONS）：
 *   A. exempt_vex —— 申请 VEX 豁免：填写不可达/豁免佐证理由；
 *   B. mitigate   —— 补偿性缓解措施：预填 AI 建议缓解思路，允许人工编辑；
 *   C. upgrade    —— 人工指定版本/替代方案：手动输入经人工确认的目标版本与说明。
 *
 * 「确认签字并生成正式工单」-> POST /api/hitl/approve（decision=approved +
 * final_action / final_target_version / final_rationale），成功后只读态
 * 展示「已生成正式工单 #ID」；驳回 -> decision=rejected，绝不建单；
 * 409 -> 温和提示「该挂起单已处理」并锁定表单（继承 Day 10 契约）。 */

const TRIGGER_LABEL: Record<string, string> = {
  high_risk_upgrade_requires_approval: '高危升级需人工审批',
  vex_exemption_requires_approval: 'VEX 豁免需人工审批',
  manual_review_requires_approval: '安全降级 / 转人工研判',
  low_confidence_requires_approval: '低置信度需人工复核',
  unverified_version_requires_approval: '目标版本未通过离线校验',
}

const ACTION_LABEL: Record<FinalAction, string> = {
  upgrade: '升级修复',
  exempt_vex: 'VEX 豁免',
  mitigate: '补偿性缓解措施',
}

/** 无补丁场景的 AI 缓解思路预填（选项 B 可编辑草稿，非最终结论） */
const MITIGATION_DRAFT =
  '建议缓解思路（可编辑）：启用 WAF 虚拟补丁规则拦截该漏洞攻击载荷；' +
  '收敛组件暴露面（限制入口路由 / 关闭受影响功能 / 仅内网可达）；' +
  '对受影响输入做严格校验与长度限制；官方补丁发布后立即升级并复核。'

interface DispositionDecisionCardProps {
  pending: HitlPendingFrame
  /** 审批/驳回成功后的回调（父级刷新列表与 Tab 角标） */
  onResolved?: (res: HitlApproveResponse) => void
}

type ExitOption = {
  key: FinalAction
  title: string
  hint: string
}

const EXIT_OPTIONS: ExitOption[] = [
  {
    key: 'exempt_vex',
    title: '选项 A · 申请 VEX 豁免（exempt_vex）',
    hint: '填写不可达 / 豁免佐证理由，作为 VEX 豁免依据落库',
  },
  {
    key: 'mitigate',
    title: '选项 B · 补偿性缓解措施（mitigate）',
    hint: '无官方补丁时的生产处置：预填 AI 缓解思路，允许人工编辑',
  },
  {
    key: 'upgrade',
    title: '选项 C · 人工指定版本 / 替代方案（upgrade）',
    hint: '手动输入经人工确认的目标版本与说明（人工背书，可偏离 AI 建议）',
  },
]

export default function DispositionDecisionCard({
  pending,
  onResolved,
}: DispositionDecisionCardProps) {
  const triage = pending.proposal.triage_result
  const vulnMeta = pending.proposal.vuln_meta
  const aiVersion = triage.recommended_version ?? ''

  /** 默认出口：AI 建议 upgrade 时预选 C，其余（manual_review / exempt_vex）预选 B/A */
  const defaultExit: FinalAction =
    triage.action === 'upgrade' ? 'upgrade' : triage.action === 'exempt_vex' ? 'exempt_vex' : 'mitigate'

  const [exit, setExit] = useState<FinalAction>(defaultExit)
  const [version, setVersion] = useState<string>(aiVersion)
  const [rationale, setRationale] = useState<string>(() =>
    defaultExit === 'mitigate' ? MITIGATION_DRAFT : '',
  )
  const [submitting, setSubmitting] = useState<'approved' | 'rejected' | null>(null)
  const [result, setResult] = useState<HitlApproveResponse | null>(null)
  const [conflict, setConflict] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const locked = result !== null || conflict !== null
  const busy = submitting !== null

  /** 切换出口时按出口预填草稿（已人工编辑的内容不覆盖：仅在为空/仍为草稿时预填） */
  const switchExit = (next: FinalAction) => {
    setExit(next)
    setError(null)
    if (next === 'mitigate' && (rationale.trim() === '' || rationale === MITIGATION_DRAFT)) {
      setRationale(MITIGATION_DRAFT)
    }
    if (next === 'upgrade' && version.trim() === '' && aiVersion !== '') {
      setVersion(aiVersion)
    }
  }

  const validationError = useMemo<string | null>(() => {
    if (exit === 'upgrade' && version.trim() === '') {
      return '选项 C 须填写经人工确认的目标版本（upgrade 必填）'
    }
    if (exit === 'mitigate' && rationale.trim() === '') {
      return '选项 B 须填写补偿性缓解措施（mitigate 必填）'
    }
    if (exit === 'exempt_vex' && rationale.trim() === '') {
      return '选项 A 须填写不可达 / 豁免佐证理由'
    }
    return null
  }, [exit, version, rationale])

  const submit = async (decision: 'approved' | 'rejected') => {
    if (locked || busy) return
    if (decision === 'approved' && validationError) {
      setError(validationError)
      return
    }
    setSubmitting(decision)
    setError(null)
    try {
      const res = await approveHitl({
        approval_id: pending.approval_id,
        decision,
        // reviewer 由后端强制取验签 JWT 用户名（Day 14），前端绝不传身份字段
        ...(decision === 'approved'
          ? {
              final_action: exit,
              final_target_version:
                exit === 'upgrade' && version.trim() !== '' ? version.trim() : undefined,
              final_rationale: rationale.trim() === '' ? undefined : rationale.trim(),
            }
          : {
              review_comment: rationale.trim() === '' ? undefined : rationale.trim(),
            }),
      })
      setResult(res)
      onResolved?.(res)
    } catch (err) {
      if (err instanceof HitlConflictError) {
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
    <div className='rounded-lg border-2 border-amber-300 bg-amber-50/50 p-3'>
      <div className='flex flex-wrap items-center gap-x-2 gap-y-0.5'>
        <span className='text-[12px] font-bold text-amber-900'>人工处置决策卡片</span>
        <span className='rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800'>
          {TRIGGER_LABEL[pending.trigger_reason] ?? pending.trigger_reason}
        </span>
        <span className='ml-auto font-mono text-[10px] text-amber-600'>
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
        {vulnMeta.dep_scope && <span className='text-slate-400'>{vulnMeta.dep_scope}</span>}
      </div>
      <p className='mt-1 text-[11px] leading-5 text-slate-600'>
        AI 研判摘要：{triage.rationale}
      </p>

      {/* 已生成正式工单：只读态 */}
      {result?.status === 'approved' && result.ticket && (
        <div className='mt-2 rounded border border-emerald-300 bg-emerald-50 px-2 py-1.5 text-[11px] text-emerald-800'>
          <div className='font-bold'>✓ 已生成正式工单 #{result.ticket_id}</div>
          <div className='mt-0.5'>
            最终处置：{ACTION_LABEL[result.ticket.final_action] ?? result.ticket.final_action}
            {' · 目标版本：'}
            <span className='font-mono font-bold'>
              {result.ticket.final_fixed_version ?? '（无 / 不适用）'}
            </span>
            {' · 审批来源：人工审批'}
          </div>
          {(result.ticket.final_rationale || result.ticket.review_comment) && (
            <div className='mt-0.5 whitespace-pre-wrap text-emerald-700'>
              处置说明：{result.ticket.final_rationale ?? result.ticket.review_comment}
            </div>
          )}
        </div>
      )}

      {/* 已驳回：只读态，未建工单 */}
      {result?.status === 'rejected' && (
        <div className='mt-2 rounded border border-slate-300 bg-slate-100 px-2 py-1.5 text-[11px] text-slate-600'>
          已驳回 · 未创建任何工单，待审项状态已置为 rejected。
        </div>
      )}

      {/* 409 重复审批：温和提示并锁定表单 */}
      {conflict && (
        <div className='mt-2 rounded border border-amber-300 bg-amber-50 px-2 py-1.5 text-[11px] text-amber-800'>
          该挂起单已处理，请勿重复提交。{conflict}
        </div>
      )}

      {result === null && !conflict && (
        <div className='mt-2 space-y-2'>
          <div className='space-y-1.5' role='radiogroup' aria-label='处置出口'>
            {EXIT_OPTIONS.map((opt) => (
              <label
                key={opt.key}
                className={
                  'flex cursor-pointer items-start gap-2 rounded border px-2 py-1.5 transition-colors ' +
                  (exit === opt.key
                    ? 'border-amber-400 bg-white shadow-sm'
                    : 'border-slate-200 bg-white/60 hover:border-amber-300')
                }
              >
                <input
                  type='radio'
                  name={'disposition-exit-' + pending.approval_id}
                  className='mt-0.5 accent-amber-600'
                  checked={exit === opt.key}
                  disabled={locked || busy}
                  onChange={() => switchExit(opt.key)}
                />
                <span className='min-w-0'>
                  <span className='block text-[11px] font-semibold text-slate-800'>
                    {opt.title}
                  </span>
                  <span className='block text-[10px] leading-4 text-slate-500'>{opt.hint}</span>
                </span>
              </label>
            ))}
          </div>

          {exit === 'upgrade' && (
            <div>
              <label className='mb-0.5 block text-[10px] font-semibold uppercase tracking-wide text-slate-500'>
                人工确认的目标版本（必填，可人工背书）
              </label>
              <div className='flex items-center gap-2'>
                <input
                  className='w-44 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[12px] focus:border-amber-400 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400'
                  value={version}
                  placeholder={aiVersion === '' ? '无 AI 建议版本，请人工指定' : aiVersion}
                  disabled={locked || busy}
                  onChange={(e) => setVersion(e.target.value)}
                />
                {aiVersion !== '' && version.trim() !== aiVersion && (
                  <span className='rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700'>
                    已人工背书，原 AI 建议：{aiVersion}
                  </span>
                )}
              </div>
            </div>
          )}

          <div>
            <label className='mb-0.5 block text-[10px] font-semibold uppercase tracking-wide text-slate-500'>
              {exit === 'exempt_vex'
                ? 'VEX 豁免佐证理由（必填）'
                : exit === 'mitigate'
                  ? '补偿性缓解措施（必填，可编辑 AI 预填草稿）'
                  : '人工处置说明（可选）'}
            </label>
            <textarea
              className='w-full resize-none rounded border border-slate-300 bg-white px-2 py-1 text-[12px] leading-5 focus:border-amber-400 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400'
              rows={3}
              value={rationale}
              placeholder={
                exit === 'exempt_vex'
                  ? '如：该组件仅开发期使用，生产构建不可达；附佐证链路…'
                  : exit === 'mitigate'
                    ? '如：WAF 虚拟补丁 + 输入限制 + 暴露面收敛…'
                    : '补充人工确认依据 / 替代方案说明…'
              }
              disabled={locked || busy}
              onChange={(e) => setRationale(e.target.value)}
            />
          </div>

          {error && (
            <div className='rounded border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] text-rose-700'>
              {error}（可修改后重试）
            </div>
          )}

          <div className='flex items-center gap-2'>
            <button
              className='rounded bg-amber-600 px-3 py-1.5 text-[12px] font-semibold text-white hover:bg-amber-500 disabled:opacity-40'
              disabled={locked || busy}
              onClick={() => void submit('approved')}
            >
              {submitting === 'approved' ? '提交中…' : '确认签字并生成正式工单'}
            </button>
            <button
              className='rounded border border-slate-300 bg-white px-3 py-1.5 text-[12px] font-semibold text-slate-600 hover:bg-slate-100 disabled:opacity-40'
              disabled={locked || busy}
              onClick={() => void submit('rejected')}
            >
              {submitting === 'rejected' ? '驳回中…' : '驳回'}
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
