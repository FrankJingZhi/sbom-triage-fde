import { useCallback, useEffect, useState } from 'react'
import { fetchTickets } from '../api/client'
import type {
  ApprovalSource,
  FinalAction,
  FormalTicket,
  TicketFilters,
} from '../types/triage'

/** 闭环：「正式工单结果」看板（数据源 GET /api/tickets，created_at DESC）。
 *
 * - 按处置动作（全部 / 升级 / VEX 豁免 / 缓解措施）与审批来源
 *   （全部 / 人工审批 / 自动放行）筛选；
 * - 表格：工单号 / CVE / 组件与当前版本 / 最终处置徽章 / 目标版本与说明 /
 *   审批来源 / 审批人 / 生成时间；
 * - 每行「复制工单摘要」：纯文本摘要写入剪贴板，方便粘贴到 Git PR / Jira
 *   （亦为 Day 18 Chrome 侧边栏插件做视觉对照）。 */

const ACTION_META: Record<FinalAction, { label: string; badge: string }> = {
  upgrade: { label: '升级修复', badge: 'border-sky-200 bg-sky-50 text-sky-700' },
  exempt_vex: { label: 'VEX 豁免', badge: 'border-violet-200 bg-violet-50 text-violet-700' },
  mitigate: { label: '缓解措施', badge: 'border-amber-200 bg-amber-50 text-amber-700' },
}

const SOURCE_META: Record<ApprovalSource, { label: string; badge: string }> = {
  human_approved: { label: '人工审批', badge: 'border-indigo-200 bg-indigo-50 text-indigo-700' },
  auto_approved: { label: '护栏自动放行', badge: 'border-emerald-200 bg-emerald-50 text-emerald-700' },
}

const ACTION_FILTERS: { key: FinalAction | 'all'; label: string }[] = [
  { key: 'all', label: '全部' },
  { key: 'upgrade', label: '升级' },
  { key: 'exempt_vex', label: 'VEX 豁免' },
  { key: 'mitigate', label: '缓解措施' },
]

const SOURCE_FILTERS: { key: ApprovalSource | 'all'; label: string }[] = [
  { key: 'all', label: '全部' },
  { key: 'human_approved', label: '人工审批' },
  { key: 'auto_approved', label: '自动放行' },
]

/** 工单摘要纯文本（研发粘贴到 Git PR / Jira 的统一格式） */
export function ticketSummary(t: FormalTicket): string {
  const lines = [
    '[SBOM 合规处置工单 #' + t.id + ']',
    'CVE：' + t.cve_id,
    '组件：' + t.pkg_name + '@' + (t.installed_version ?? '未知版本'),
    '处置动作：' + (ACTION_META[t.action]?.label ?? t.action),
    '目标版本：' + (t.target_version ?? '（无 / 不适用）'),
    '处置说明：' + (t.rationale ?? '（无）'),
    '审批来源：' + (SOURCE_META[t.approval_source]?.label ?? t.approval_source),
    '审批人：' + t.approved_by,
    '租户：' + t.tenant_id,
    '生成时间：' + new Date(t.created_at).toLocaleString(),
  ]
  return lines.join('\n')
}

interface TicketsBoardPanelProps {
  /** 父级刷新信号（审批成功 / 批量完成 / 自动建单后自增） */
  refreshNonce: number
}

export default function TicketsBoardPanel({ refreshNonce }: TicketsBoardPanelProps) {
  const [items, setItems] = useState<FormalTicket[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [actionFilter, setActionFilter] = useState<FinalAction | 'all'>('all')
  const [sourceFilter, setSourceFilter] = useState<ApprovalSource | 'all'>('all')
  const [copiedId, setCopiedId] = useState<number | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setError(null)
    const filters: TicketFilters = {}
    if (actionFilter !== 'all') filters.action = actionFilter
    if (sourceFilter !== 'all') filters.approval_source = sourceFilter
    fetchTickets(filters, controller.signal)
      .then((res) => setItems(res.items))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setError(err instanceof Error ? err.message : String(err))
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [actionFilter, sourceFilter, refreshNonce])

  const copySummary = useCallback(async (t: FormalTicket) => {
    const text = ticketSummary(t)
    try {
      await navigator.clipboard.writeText(text)
      setCopiedId(t.id)
      setTimeout(() => setCopiedId((cur) => (cur === t.id ? null : cur)), 1600)
    } catch {
      // 剪贴板不可用（非安全上下文等）：降级为选中文本提示，绝不静默失败
      window.prompt('复制以下工单摘要：', text)
    }
  }, [])

  return (
    <div className='flex h-full min-h-0 flex-col bg-white'>
      <div className='border-b border-slate-200 px-4 py-2.5'>
        <div className='flex items-center gap-2'>
          <h2 className='text-[13px] font-bold text-slate-800'>正式工单结果</h2>
          <span className='rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-bold tabular-nums text-emerald-800'>
            {items.length} 张已生效
          </span>
          <span className='text-[11px] text-slate-400'>
            人工审批与护栏自动放行的全部正式工单 · 按生成时间倒序
          </span>
        </div>
        <div className='mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5'>
          <div className='flex items-center gap-1'>
            <span className='text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
              处置动作
            </span>
            {ACTION_FILTERS.map((f) => (
              <button
                key={f.key}
                className={
                  'rounded-full px-2.5 py-0.5 text-[11px] ' +
                  (actionFilter === f.key
                    ? 'bg-slate-800 text-white'
                    : 'bg-slate-100 text-slate-500 hover:bg-slate-200')
                }
                onClick={() => setActionFilter(f.key)}
              >
                {f.label}
              </button>
            ))}
          </div>
          <div className='flex items-center gap-1'>
            <span className='text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
              审批来源
            </span>
            {SOURCE_FILTERS.map((f) => (
              <button
                key={f.key}
                className={
                  'rounded-full px-2.5 py-0.5 text-[11px] ' +
                  (sourceFilter === f.key
                    ? 'bg-slate-800 text-white'
                    : 'bg-slate-100 text-slate-500 hover:bg-slate-200')
                }
                onClick={() => setSourceFilter(f.key)}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className='min-h-0 flex-1 overflow-y-auto'>
        {loading && <div className='p-6 text-center text-xs text-slate-400'>工单列表加载中…</div>}
        {error && <div className='p-6 text-center text-xs text-rose-500'>{error}</div>}
        {!loading && !error && items.length === 0 && (
          <div className='p-10 text-center text-sm text-slate-400'>
            当前筛选条件下暂无正式工单
          </div>
        )}
        {!loading && !error && items.length > 0 && (
          <table className='w-full border-collapse text-left text-[11px]'>
            <thead className='sticky top-0 z-10 bg-slate-50 text-[10px] uppercase tracking-wide text-slate-400'>
              <tr className='border-b border-slate-200'>
                <th className='px-3 py-2 font-semibold'>工单号</th>
                <th className='px-2 py-2 font-semibold'>CVE 编号</th>
                <th className='px-2 py-2 font-semibold'>组件 / 当前版本</th>
                <th className='px-2 py-2 font-semibold'>最终处置</th>
                <th className='px-2 py-2 font-semibold'>目标版本 / 说明</th>
                <th className='px-2 py-2 font-semibold'>审批来源</th>
                <th className='px-2 py-2 font-semibold'>审批人</th>
                <th className='px-2 py-2 font-semibold'>生成时间</th>
                <th className='px-2 py-2 font-semibold'>操作</th>
              </tr>
            </thead>
            <tbody>
              {items.map((t) => {
                const action = ACTION_META[t.action]
                const source = SOURCE_META[t.approval_source]
                return (
                  <tr key={t.id} className='border-b border-slate-100 align-top hover:bg-slate-50'>
                    <td className='px-3 py-2 font-mono font-bold text-slate-800'>#{t.id}</td>
                    <td className='px-2 py-2 font-mono font-semibold text-slate-700'>{t.cve_id}</td>
                    <td className='px-2 py-2 font-mono text-slate-600'>
                      {t.pkg_name}
                      <span className='text-slate-400'>@{t.installed_version ?? '?'}</span>
                    </td>
                    <td className='px-2 py-2'>
                      <span
                        className={
                          'inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ' +
                          (action?.badge ?? 'border-slate-200 bg-slate-50 text-slate-600')
                        }
                      >
                        {action?.label ?? t.action}
                      </span>
                    </td>
                    <td className='max-w-[260px] px-2 py-2'>
                      {t.target_version && (
                        <div className='font-mono font-semibold text-slate-700'>
                          → {t.target_version}
                        </div>
                      )}
                      <div className='mt-0.5 line-clamp-3 whitespace-pre-wrap leading-4 text-slate-500'>
                        {t.rationale ?? '（无说明）'}
                      </div>
                    </td>
                    <td className='px-2 py-2'>
                      <span
                        className={
                          'inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ' +
                          (source?.badge ?? 'border-slate-200 bg-slate-50 text-slate-600')
                        }
                      >
                        {source?.label ?? t.approval_source}
                      </span>
                    </td>
                    <td className='px-2 py-2 font-mono text-slate-600'>{t.approved_by}</td>
                    <td className='whitespace-nowrap px-2 py-2 text-slate-500'>
                      {new Date(t.created_at).toLocaleString()}
                    </td>
                    <td className='px-2 py-2'>
                      <button
                        className={
                          'whitespace-nowrap rounded border px-2 py-1 text-[10px] font-semibold transition-colors ' +
                          (copiedId === t.id
                            ? 'border-emerald-300 bg-emerald-50 text-emerald-700'
                            : 'border-slate-300 bg-white text-slate-600 hover:bg-slate-100')
                        }
                        title='复制纯文本工单摘要，粘贴到 Git PR / Jira'
                        onClick={() => void copySummary(t)}
                      >
                        {copiedId === t.id ? '✓ 已复制' : '复制工单摘要'}
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
