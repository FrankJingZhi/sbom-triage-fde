import { useCallback, useEffect, useState } from 'react'
import { fetchHitlApprovals } from '../api/client'
import DispositionDecisionCard from './DispositionDecisionCard'
import type {
  HitlApprovalItem,
  HitlApproveResponse,
  HitlPendingFrame,
} from '../types/triage'

/** 闭环：「待人工审批」中心（数据源 GET /api/hitl/approvals?status=pending）。
 *
 * 集中列出单条 SSE 与批量 Celery 研判产生的所有待审项（高危升级 / VEX 豁免 /
 * manual_review 降级）；每行展开后直接复用「人工处置决策卡片」就地完成
 * 批准或驳回；审批成功后条目从待审列表移出，并通过 onResolved 通知父级
 * 实时刷新中栏列表与顶部 Tab 角标（待审 -1 / 正式工单 +1）。 */

const TRIGGER_LABEL: Record<string, string> = {
  high_risk_upgrade_requires_approval: '高危升级',
  vex_exemption_requires_approval: 'VEX 豁免',
  manual_review_requires_approval: '安全降级 / 人工研判',
  low_confidence_requires_approval: '低置信度复核',
  unverified_version_requires_approval: '版本未校验',
}

const PROPOSED_LABEL: Record<string, string> = {
  upgrade: '升级修复',
  exempt_vex: 'VEX 豁免',
  manual_review: '转人工研判',
}

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: 'bg-rose-600 text-white',
  HIGH: 'bg-orange-500 text-white',
  MEDIUM: 'bg-amber-400 text-amber-950',
  LOW: 'bg-sky-100 text-sky-700',
}

/** 把 approvals 列表行适配为决策卡片所需的 HitlPendingFrame 结构 */
function toPendingFrame(item: HitlApprovalItem): HitlPendingFrame {
  return {
    approval_id: item.id,
    status: 'pending',
    trigger_reason: item.trigger_reason,
    cve_id: item.cve_id,
    package_name: item.package_name,
    proposal: item.proposal_json,
  }
}

interface ApprovalCenterPanelProps {
  /** 父级刷新信号（审批成功 / 批量完成 / 单条研判落库后自增） */
  refreshNonce: number
  /** 审批/驳回成功：通知父级刷新角标与中栏列表 */
  onResolved: (res: HitlApproveResponse) => void
}

export default function ApprovalCenterPanel({
  refreshNonce,
  onResolved,
}: ApprovalCenterPanelProps) {
  const [items, setItems] = useState<HitlApprovalItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [expandedId, setExpandedId] = useState<string | null>(null)
  /** 本视图内已处理的条目（即时移出列表，无需等待下一轮拉取） */
  const [resolvedIds, setResolvedIds] = useState<Set<string>>(() => new Set())

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setError(null)
    fetchHitlApprovals('pending', controller.signal)
      .then((res) => {
        setItems(res.items)
        setResolvedIds(new Set())
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setError(err instanceof Error ? err.message : String(err))
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [refreshNonce])

  const handleResolved = useCallback(
    (approvalId: string, res: HitlApproveResponse) => {
      // 就地移出待审列表（批准/驳回/409 已处理均不再 pending）
      setResolvedIds((prev) => new Set(prev).add(approvalId))
      setExpandedId(null)
      onResolved(res)
    },
    [onResolved],
  )

  const visible = items.filter((it) => !resolvedIds.has(it.id))

  return (
    <div className='flex h-full min-h-0 flex-col bg-white'>
      <div className='flex items-center gap-2 border-b border-slate-200 px-4 py-2.5'>
        <h2 className='text-[13px] font-bold text-slate-800'>待人工审批中心</h2>
        <span className='rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-bold tabular-nums text-amber-800'>
          {visible.length} 条待审
        </span>
        <span className='text-[11px] text-slate-400'>
          单条 SSE 与批量研判的全部挂起项 · 展开即可就地批准 / 驳回
        </span>
      </div>

      <div className='min-h-0 flex-1 overflow-y-auto px-4 py-3'>
        {loading && (
          <div className='p-6 text-center text-xs text-slate-400'>待审列表加载中…</div>
        )}
        {error && <div className='p-6 text-center text-xs text-rose-500'>{error}</div>}
        {!loading && !error && visible.length === 0 && (
          <div className='p-10 text-center text-sm text-slate-400'>
            <p className='text-2xl'>✓</p>
            <p className='mt-2'>当前没有待人工审批的挂起项</p>
            <p className='mt-1 text-[11px]'>
              高危升级 / VEX 豁免 / 安全降级项会自动汇聚到这里
            </p>
          </div>
        )}

        <div className='space-y-2'>
          {visible.map((item) => {
            const expanded = expandedId === item.id
            const sev = (item.severity ?? '').toUpperCase()
            return (
              <div
                key={item.id}
                className='rounded-lg border border-slate-200 bg-white shadow-sm'
              >
                <button
                  className='flex w-full flex-wrap items-center gap-x-2 gap-y-1 px-3 py-2 text-left hover:bg-slate-50'
                  onClick={() => setExpandedId(expanded ? null : item.id)}
                >
                  <span
                    className={
                      'shrink-0 rounded px-1.5 py-px text-[10px] font-bold ' +
                      (SEVERITY_BADGE[sev] ?? 'bg-slate-200 text-slate-600')
                    }
                  >
                    {item.severity ?? '未知'}
                  </span>
                  <span className='font-mono text-xs font-semibold text-slate-800'>
                    {item.cve_id}
                  </span>
                  <span className='font-mono text-[11px] text-slate-500'>
                    {item.package_name}
                    {item.proposal_json.vuln_meta?.installed_version
                      ? '@' + item.proposal_json.vuln_meta.installed_version
                      : ''}
                  </span>
                  <span className='rounded border border-amber-200 bg-amber-50 px-1.5 py-px text-[10px] font-semibold text-amber-700'>
                    {TRIGGER_LABEL[item.trigger_reason] ?? item.trigger_reason}
                  </span>
                  <span className='rounded bg-slate-100 px-1.5 py-px text-[10px] text-slate-500'>
                    AI 建议：{PROPOSED_LABEL[item.proposed_action] ?? item.proposed_action}
                    {item.proposed_fixed_version ? ' → ' + item.proposed_fixed_version : ''}
                  </span>
                  <span className='ml-auto flex items-center gap-2 text-[10px] text-slate-400'>
                    <span className='font-mono'>{item.tenant_id}</span>
                    <span>{new Date(item.created_at).toLocaleString()}</span>
                    <span className='text-slate-500'>{expanded ? '收起 ▴' : '处置 ▾'}</span>
                  </span>
                </button>
                {expanded && (
                  <div className='border-t border-slate-100 px-3 py-2.5'>
                    <DispositionDecisionCard
                      pending={toPendingFrame(item)}
                      onResolved={(res) => handleResolved(item.id, res)}
                    />
                  </div>
                )}
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
