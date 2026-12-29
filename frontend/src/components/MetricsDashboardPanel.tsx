import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { fetchMetricsSummary } from '../api/client'
import type {
  FeedbackAction,
  FinalAction,
  HitlMetrics,
  MetricsSummary,
  SbomMetrics,
  TicketMetrics,
  TriageAction,
} from '../types/triage'

const ACTION_LABEL: Record<FeedbackAction, string> = {
  upgrade: '升级修复',
  exempt_vex: 'VEX 豁免',
  mitigate: '缓解措施',
  manual_review: '转人工研判',
}

const ACTION_BAR_COLOR: Record<FeedbackAction, string> = {
  upgrade: 'bg-sky-500',
  exempt_vex: 'bg-violet-500',
  mitigate: 'bg-amber-500',
  manual_review: 'bg-slate-400',
}

function formatPercent(value: number): string {
  const safe = Number.isFinite(value) ? Math.min(1, Math.max(0, value)) : 0
  return new Intl.NumberFormat('zh-CN', {
    style: 'percent',
    minimumFractionDigits: 1,
    maximumFractionDigits: 2,
  }).format(safe)
}

function formatTimestamp(value: string): string {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString('zh-CN', { hour12: false })
}

function RefreshIcon({ spinning }: { spinning: boolean }) {
  return (
    <svg
      aria-hidden="true"
      className={'h-3.5 w-3.5 ' + (spinning ? 'animate-spin' : '')}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M20 11a8.1 8.1 0 0 0-15.5-2M4 4v5h5" />
      <path d="M4 13a8.1 8.1 0 0 0 15.5 2M20 20v-5h-5" />
    </svg>
  )
}

function KpiCard({
  title,
  value,
  detail,
  badge,
  valueClass,
  children,
}: {
  title: string
  value: string
  detail: string
  badge?: ReactNode
  valueClass: string
  children: ReactNode
}) {
  return (
    <article className="min-h-[168px] min-w-0 rounded-md border border-slate-200 bg-white p-4 shadow-sm">
      <div className="flex min-h-5 items-center justify-between gap-2">
        <h3 className="text-[12px] font-semibold text-slate-600">{title}</h3>
        {badge}
      </div>
      <p className={'mt-3 text-[30px] font-semibold leading-none tabular-nums ' + valueClass}>
        {value}
      </p>
      <p className="mt-2 text-[11px] leading-4 text-slate-500">{detail}</p>
      <div className="mt-3 border-t border-slate-100 pt-2.5">{children}</div>
    </article>
  )
}

function ChartSection({
  title,
  description,
  aside,
  children,
}: {
  title: string
  description: string
  aside?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="min-w-0 rounded-md border border-slate-200 bg-white shadow-sm">
      <header className="flex min-h-[57px] items-center justify-between gap-3 border-b border-slate-100 px-4 py-2.5">
        <div className="min-w-0">
          <h3 className="text-[13px] font-semibold text-slate-800">{title}</h3>
          <p className="mt-0.5 text-[10px] leading-4 text-slate-400">{description}</p>
        </div>
        {aside}
      </header>
      <div className="p-4">{children}</div>
    </section>
  )
}

function MetricBar({
  label,
  code,
  value,
  total,
  color,
}: {
  label: string
  code?: string
  value: number
  total: number
  color: string
}) {
  const width = total > 0 ? Math.min(100, Math.max(0, (value / total) * 100)) : 0
  return (
    <div className="flex min-w-0 items-center gap-2">
      <div className="w-[104px] shrink-0 truncate text-[11px] text-slate-600" title={label}>
        {label}
        {code && <span className="ml-1 font-mono text-[9px] text-slate-400">{code}</span>}
      </div>
      <div className="h-1.5 min-w-0 flex-1 overflow-hidden rounded-sm bg-slate-100">
        <div className={'h-full rounded-sm ' + color} style={{ width: width + '%' }} />
      </div>
      <span className="w-8 shrink-0 text-right text-[11px] font-semibold tabular-nums text-slate-700">
        {value}
      </span>
    </div>
  )
}

function ScopeStackedBar({ sbom }: { sbom: SbomMetrics }) {
  const segments = [
    { key: 'runtime_direct', label: '运行时直接依赖', count: sbom.runtime_direct_count, color: '#0ea5e9' },
    { key: 'runtime_transitive', label: '运行时传递依赖', count: sbom.runtime_transitive_count, color: '#6366f1' },
    { key: 'dev_only', label: '开发依赖去噪', count: sbom.dev_only_count, color: '#10b981' },
    { key: 'unknown', label: '未知依赖范围', count: sbom.unknown_scope_count, color: '#cbd5e1' },
  ]
  let cursor = 0
  const rects = segments.map((segment) => {
    const width = sbom.total_vulns > 0 ? (segment.count / sbom.total_vulns) * 600 : 0
    const rect = { ...segment, x: cursor, width }
    cursor += width
    return rect
  })

  return (
    <div>
      <svg
        className="h-7 w-full"
        viewBox="0 0 600 28"
        preserveAspectRatio="none"
        role="img"
        aria-label={'SBOM 依赖范围分布，共 ' + sbom.total_vulns + ' 个漏洞'}
      >
        <rect x="0" y="0" width="600" height="28" rx="4" fill="#f1f5f9" />
        {rects.map((rect) => rect.width > 0 && (
          <rect key={rect.key} x={rect.x} y="0" width={rect.width} height="28" fill={rect.color}>
            <title>{rect.label}：{rect.count}</title>
          </rect>
        ))}
      </svg>
      <div className="mt-4 grid grid-cols-1 gap-x-5 gap-y-2.5 sm:grid-cols-2">
        {segments.map((segment) => (
          <div key={segment.key} className="flex min-w-0 items-center gap-2 text-[11px]">
            <span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ backgroundColor: segment.color }} />
            <span className="min-w-0 truncate text-slate-600" title={segment.label}>{segment.label}</span>
            <span className="ml-auto shrink-0 font-semibold tabular-nums text-slate-800">{segment.count}</span>
          </div>
        ))}
      </div>
      {sbom.total_vulns === 0 && (
        <p className="mt-3 text-center text-[11px] text-slate-400">暂无漏洞数据，分布以 0 展示</p>
      )}
    </div>
  )
}

function TicketSourceDonut({ tickets }: { tickets: TicketMetrics }) {
  const radius = 44
  const circumference = 2 * Math.PI * radius
  const sources = [
    { key: 'auto', label: '绿灯自动', count: tickets.auto_approved_count, color: '#10b981' },
    { key: 'human', label: '人工审批', count: tickets.human_approved_count, color: '#6366f1' },
  ]
  let cumulative = 0
  const arcs = sources.map((source) => {
    const length = tickets.total_tickets > 0
      ? (source.count / tickets.total_tickets) * circumference
      : 0
    const arc = { ...source, length, offset: -cumulative }
    cumulative += length
    return arc
  })

  return (
    <div className="flex flex-col items-center gap-5 sm:flex-row">
      <div className="w-[150px] shrink-0">
        <svg className="mx-auto h-[132px] w-[132px]" viewBox="0 0 120 120" role="img" aria-label="正式工单审批来源环形图">
          <g transform="rotate(-90 60 60)">
            <circle cx="60" cy="60" r={radius} fill="none" stroke="#eef2f7" strokeWidth="13" />
            {arcs.map((arc) => arc.length > 0 && (
              <circle
                key={arc.key}
                cx="60"
                cy="60"
                r={radius}
                fill="none"
                stroke={arc.color}
                strokeWidth="13"
                strokeDasharray={arc.length + ' ' + (circumference - arc.length)}
                strokeDashoffset={arc.offset}
              >
                <title>{arc.label}：{arc.count}</title>
              </circle>
            ))}
          </g>
          <text x="60" y="59" textAnchor="middle" fill="#1e293b" fontSize="21" fontWeight="700">
            {tickets.total_tickets}
          </text>
          <text x="60" y="75" textAnchor="middle" fill="#94a3b8" fontSize="9">
            正式工单
          </text>
        </svg>
        <div className="mt-1 flex justify-center gap-3 text-[10px] text-slate-500">
          {sources.map((source) => (
            <span key={source.key} className="flex items-center gap-1 whitespace-nowrap">
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: source.color }} />
              {source.label} {source.count}
            </span>
          ))}
        </div>
      </div>
      <div className="min-w-0 flex-1 space-y-3 self-stretch">
        <p className="text-[11px] font-semibold text-slate-500">最终处置动作</p>
        {(Object.keys(ACTION_LABEL) as FeedbackAction[])
          .filter((action): action is FinalAction => action !== 'manual_review')
          .map((action) => (
            <MetricBar
              key={action}
              label={ACTION_LABEL[action]}
              code={action}
              value={tickets.by_action[action]}
              total={tickets.total_tickets}
              color={ACTION_BAR_COLOR[action]}
            />
          ))}
        {tickets.total_tickets === 0 && (
          <p className="pt-2 text-[11px] text-slate-400">暂无正式工单</p>
        )}
      </div>
    </div>
  )
}

function HitlDistribution({ hitl }: { hitl: HitlMetrics }) {
  const statuses = [
    { key: 'pending', label: '待人工审批', count: hitl.pending_count, color: 'bg-amber-500' },
    { key: 'approved', label: '已批准', count: hitl.approved_count, color: 'bg-emerald-500' },
    { key: 'rejected', label: '已驳回', count: hitl.rejected_count, color: 'bg-rose-500' },
  ]
  return (
    <div className="grid grid-cols-1 gap-5 md:grid-cols-2 xl:grid-cols-1 2xl:grid-cols-2">
      <div>
        <p className="mb-3 text-[11px] font-semibold text-slate-500">审批状态</p>
        <div className="space-y-3">
          {statuses.map((status) => (
            <MetricBar
              key={status.key}
              label={status.label}
              value={status.count}
              total={hitl.total_approvals}
              color={status.color}
            />
          ))}
        </div>
      </div>
      <div className="border-t border-slate-100 pt-4 md:border-l md:border-t-0 md:pl-5 md:pt-0 xl:border-l-0 xl:border-t xl:pl-0 xl:pt-4 2xl:border-l 2xl:border-t-0 2xl:pl-5 2xl:pt-0">
        <p className="mb-3 text-[11px] font-semibold text-slate-500">提案动作</p>
        <div className="space-y-3">
          {(Object.keys(hitl.by_proposed_action) as TriageAction[]).map((action) => (
            <MetricBar
              key={action}
              label={ACTION_LABEL[action]}
              code={action}
              value={hitl.by_proposed_action[action]}
              total={hitl.total_approvals}
              color={ACTION_BAR_COLOR[action]}
            />
          ))}
        </div>
      </div>
    </div>
  )
}

interface MetricsDashboardPanelProps {
  refreshNonce: number
}

export default function MetricsDashboardPanel({ refreshNonce }: MetricsDashboardPanelProps) {
  const [summary, setSummary] = useState<MetricsSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [manualNonce, setManualNonce] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setError(null)
    fetchMetricsSummary(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) setSummary(data)
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setError(err instanceof Error ? err.message : String(err))
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [refreshNonce, manualNonce])

  const refresh = useCallback(() => setManualNonce((nonce) => nonce + 1), [])
  const isEmpty = useMemo(() => summary !== null
    && summary.sbom.total_vulns === 0
    && summary.hitl.total_approvals === 0
    && summary.tickets.total_tickets === 0
    && summary.feedbacks.total_feedbacks === 0, [summary])

  const scopeLabel = summary
    ? summary.scope.is_global_auditor
      ? '全局审计视角'
      : '本租户视角 · ' + summary.scope.tenant_id
    : '统计视角确认中'

  return (
    <div className="flex h-full min-h-0 flex-col bg-[#f6f7f9]">
      <div className="flex min-h-[52px] shrink-0 flex-wrap items-center gap-x-3 gap-y-1 border-b border-slate-200 bg-white px-4 py-2">
        <div>
          <h2 className="text-[13px] font-bold text-slate-800">研判效能看板</h2>
          <p className="text-[10px] text-slate-400">SBOM 去噪、审批闭环与误判纠错统一口径</p>
        </div>
        <span className={'rounded-full border px-2 py-0.5 text-[10px] font-semibold ' + (summary?.scope.is_global_auditor
          ? 'border-violet-200 bg-violet-50 text-violet-700'
          : 'border-emerald-200 bg-emerald-50 text-emerald-700')}>
          {scopeLabel}
        </span>
        <div className="ml-auto flex items-center gap-3">
          {summary && (
            <time className="text-[10px] tabular-nums text-slate-400" dateTime={summary.generated_at}>
              数据更新 {formatTimestamp(summary.generated_at)}
            </time>
          )}
          <button
            type="button"
            className="flex h-7 items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 text-[11px] font-semibold text-slate-600 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-60"
            onClick={refresh}
            disabled={loading}
            title="重新拉取当前权限范围内的效能数据"
          >
            <RefreshIcon spinning={loading} />
            {loading ? '刷新中' : '刷新'}
          </button>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto p-4">
        {loading && !summary && (
          <div className="flex min-h-[320px] items-center justify-center" role="status">
            <div className="text-center text-slate-400">
              <RefreshIcon spinning />
              <p className="mt-2 text-[12px]">正在聚合当前权限范围内的数据…</p>
            </div>
          </div>
        )}

        {error && (
          <div className="flex min-h-[320px] items-center justify-center" role="alert">
            <div className="text-center">
              <p className="text-[13px] font-semibold text-rose-600">效能数据加载失败</p>
              <p className="mt-2 max-w-lg break-words text-[11px] leading-5 text-slate-500">{error}</p>
              <button
                type="button"
                className="mt-4 flex items-center gap-1.5 rounded border border-rose-200 bg-white px-3 py-1.5 text-[11px] font-semibold text-rose-600 hover:bg-rose-50"
                onClick={refresh}
              >
                <RefreshIcon spinning={false} />
                重试
              </button>
            </div>
          </div>
        )}

        {summary && !error && (
          <div className="mx-auto max-w-[1680px] space-y-4">
            {isEmpty && (
              <div className="rounded-md border border-dashed border-slate-300 bg-white px-4 py-2.5 text-center text-[11px] text-slate-500">
                当前权限范围内暂无业务数据，全部指标按 0 展示
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
              <KpiCard
                title="SBOM 确定性去噪率"
                value={formatPercent(summary.sbom.denoise_rate)}
                detail={'dev_only 去噪 ' + summary.sbom.dev_only_count + ' / 总漏洞 ' + summary.sbom.total_vulns}
                valueClass="text-emerald-600"
                badge={<span className="whitespace-nowrap rounded-full bg-emerald-50 px-2 py-0.5 text-[9px] font-semibold text-emerald-700">0 Token 拦截</span>}
              >
                <p className="text-[10px] leading-4 text-slate-400">开发依赖在研判前确定性剔除，不进入 LLM</p>
              </KpiCard>

              <KpiCard
                title="工单自动放行占比"
                value={formatPercent(summary.tickets.auto_approval_rate)}
                detail={'自动放行 ' + summary.tickets.auto_approved_count + ' / 正式工单 ' + summary.tickets.total_tickets}
                valueClass="text-sky-600"
              >
                <div className="flex items-center justify-between gap-2 text-[10px]">
                  <span className="flex items-center gap-1.5 text-emerald-700">
                    <span className="h-2 w-2 rounded-full bg-emerald-500" />绿灯自动 {summary.tickets.auto_approved_count}
                  </span>
                  <span className="flex items-center gap-1.5 text-indigo-700">
                    <span className="h-2 w-2 rounded-full bg-indigo-500" />人工审批 {summary.tickets.human_approved_count}
                  </span>
                </div>
              </KpiCard>

              <KpiCard
                title="HITL 审批闭环率"
                value={formatPercent(summary.hitl.resolution_rate)}
                detail={'已处理 ' + (summary.hitl.approved_count + summary.hitl.rejected_count) + ' / 总审批单 ' + summary.hitl.total_approvals}
                valueClass="text-indigo-600"
                badge={<span className="whitespace-nowrap rounded-full bg-amber-50 px-2 py-0.5 text-[9px] font-semibold text-amber-700">待审 {summary.hitl.pending_count}</span>}
              >
                <p className="text-[10px] leading-4 text-slate-400">
                  已批准 {summary.hitl.approved_count} · 已驳回 {summary.hitl.rejected_count}
                </p>
              </KpiCard>

              <KpiCard
                title="正式工单误判纠错率"
                value={formatPercent(summary.feedbacks.ticket_misjudgment_rate)}
                detail={'去重纠错工单 ' + summary.feedbacks.corrected_ticket_count + ' / 总正式工单 ' + summary.tickets.total_tickets}
                valueClass="text-rose-600"
              >
                <p className="text-[10px] leading-4 text-slate-400">
                  重复纠错按工单去重；流式直接纠错 {summary.feedbacks.stream_feedback_count} 条，独立统计且不计入分子
                </p>
              </KpiCard>
            </div>

            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              <ChartSection
                title="SBOM 依赖范围分布"
                description="当前权限范围内全部漏洞；unknown 含空值与未识别范围"
                aside={<span className="text-[11px] font-semibold tabular-nums text-slate-500">{summary.sbom.total_vulns} 个漏洞</span>}
              >
                <ScopeStackedBar sbom={summary.sbom} />
              </ChartSection>

              <ChartSection
                title="正式工单来源与处置动作"
                description="环形图为审批来源；条形为最终生效动作，不回写纠错结论"
                aside={<span className="text-[11px] font-semibold tabular-nums text-slate-500">{summary.feedbacks.total_feedbacks} 条纠错样本</span>}
              >
                <TicketSourceDonut tickets={summary.tickets} />
              </ChartSection>

              <ChartSection
                title="HITL 审批状态与提案动作"
                description="已处理 = approved + rejected；提案动作保留审批前原始建议"
                aside={<span className="rounded-full bg-amber-50 px-2 py-0.5 text-[10px] font-semibold text-amber-700">{summary.hitl.pending_count} 条待审</span>}
              >
                <HitlDistribution hitl={summary.hitl} />
              </ChartSection>

              <ChartSection
                title="误判纠错流向"
                description="按原判定与人工期望动作聚类，次数降序展示前 6 条"
                aside={<span className="text-[11px] font-semibold tabular-nums text-slate-500">{summary.feedbacks.corrected_ticket_count} 个去重纠错工单</span>}
              >
                <dl className="grid grid-cols-2 gap-x-4 gap-y-2 border-b border-slate-100 pb-3 sm:grid-cols-4">
                  {(Object.keys(summary.feedbacks.by_expected_action) as FeedbackAction[]).map((action) => (
                    <div key={action} className="flex items-baseline justify-between gap-2">
                      <dt className="truncate text-[10px] text-slate-400" title={ACTION_LABEL[action]}>{ACTION_LABEL[action]}</dt>
                      <dd className="text-[13px] font-semibold tabular-nums text-slate-700">{summary.feedbacks.by_expected_action[action]}</dd>
                    </div>
                  ))}
                </dl>
                {summary.feedbacks.top_correction_flows.length === 0 ? (
                  <div className="py-7 text-center">
                    <p className="text-[12px] text-slate-500">暂无误判纠错流向</p>
                    <p className="mt-1 text-[10px] text-slate-400">产生纠错样本后将在此按流向聚合</p>
                  </div>
                ) : (
                  <div className="mt-2 overflow-x-auto">
                    <table className="w-full min-w-[360px] border-collapse text-left text-[11px]">
                      <thead>
                        <tr className="border-b border-slate-100 text-[10px] text-slate-400">
                          <th className="py-2 font-medium">原判定</th>
                          <th className="py-2 font-medium">人工期望动作</th>
                          <th className="py-2 text-right font-medium">次数</th>
                        </tr>
                      </thead>
                      <tbody>
                        {summary.feedbacks.top_correction_flows.map((flow) => (
                          <tr key={flow.original_action + '->' + flow.expected_action} className="border-b border-slate-50 last:border-0">
                            <td className="py-2.5 text-slate-600">{ACTION_LABEL[flow.original_action]}</td>
                            <td className="py-2.5 text-slate-700">
                              <span className="mr-2 text-slate-300">→</span>{ACTION_LABEL[flow.expected_action]}
                            </td>
                            <td className="py-2.5 text-right font-semibold tabular-nums text-slate-800">{flow.count}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </ChartSection>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
