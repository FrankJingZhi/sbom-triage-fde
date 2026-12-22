import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { downloadFeedbacksJsonl, fetchFeedbacks, fetchTickets } from '../api/client'
import type {
  ApprovalSource,
  FeedbackAction,
  FeedbackFilters,
  FeedbackItem,
  FeedbackSource,
  FinalAction,
  FormalTicket,
  TicketFilters,
} from '../types/triage'
import FeedbackModal, { type FeedbackContext } from './FeedbackModal'

/** 闭环：「正式工单结果」看板（数据源 GET /api/tickets，created_at DESC）。
 *
 * - 按处置动作（全部 / 升级 / VEX 豁免 / 缓解措施）与审批来源
 *   （全部 / 人工审批 / 自动放行）筛选；
 * - 表格：工单号 / CVE / 组件与当前版本 / 最终处置徽章 / 目标版本与说明 /
 *   审批来源 / 审批人 / 生成时间；
 * - 每行「复制工单摘要」：纯文本摘要写入剪贴板，方便粘贴到 Git PR / Jira
 *   （亦为 Day 18 Chrome 侧边栏插件做视觉对照）；
 * - Day 22：每行「误判纠错」打开 FeedbackModal（auto_approved 与 human_approved
 *   两类工单均可纠错，只提交 ticket_id，上下文由后端按库内工单行回填）。
 *
 * Day 22 体验补全：纠错记录成为一等公民，不再「提交后无处可看」。
 * - 头部二级切换「正式工单」｜「误判纠错记录」：后者直接渲染
 *   GET /api/feedbacks 的结构化表格（原判 → 期望双徽章、完整多行理由、
 *   来源、提交人与时间），支持 expected_action / approval_source 筛选；
 * - 工单行「已纠错 (N)」由服务端反馈记录按 ticket_id 聚合得出，
 *   刷新页面 / 重登账号后依然成立（不再依赖内存 Set），
 *   新提交成功后立即重拉纠错列表与计数；
 * - 导出按钮与纠错视图同口径：按钮旁实时显示当前可导出样本数，
 *   导出内容 = 当前账号可见 + 当前纠错筛选命中的记录。
 *   注意：纠错只新增 triage_feedbacks，绝不回写 vuln_tickets（工单保持原样）。 */

const ACTION_META: Record<FinalAction, { label: string; badge: string }> = {
  upgrade: { label: '升级修复', badge: 'border-sky-200 bg-sky-50 text-sky-700' },
  exempt_vex: { label: 'VEX 豁免', badge: 'border-violet-200 bg-violet-50 text-violet-700' },
  mitigate: { label: '缓解措施', badge: 'border-amber-200 bg-amber-50 text-amber-700' },
}

/** 纠错动作徽章：三条正式处置出口 + manual_review（研判流降级结论也可被纠正） */
const FEEDBACK_ACTION_META: Record<FeedbackAction, { label: string; badge: string }> = {
  ...ACTION_META,
  manual_review: { label: '转人工研判', badge: 'border-slate-300 bg-slate-100 text-slate-600' },
}

const SOURCE_META: Record<ApprovalSource, { label: string; badge: string }> = {
  human_approved: { label: '人工审批', badge: 'border-indigo-200 bg-indigo-50 text-indigo-700' },
  auto_approved: { label: '护栏自动放行', badge: 'border-emerald-200 bg-emerald-50 text-emerald-700' },
}

/** 纠错来源徽章：在工单来源之上补「右栏研判流」（无工单号的直报样本） */
const FEEDBACK_SOURCE_META: Record<FeedbackSource, { label: string; badge: string }> = {
  ...SOURCE_META,
  triage_stream: { label: '右栏研判流', badge: 'border-cyan-200 bg-cyan-50 text-cyan-700' },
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

/** 纠错视图筛选：期望动作四选一 + 来源三选一（含研判流） */
const FEEDBACK_ACTION_FILTERS: { key: FeedbackAction | 'all'; label: string }[] = [
  { key: 'all', label: '全部' },
  { key: 'upgrade', label: '期望升级' },
  { key: 'exempt_vex', label: '期望 VEX 豁免' },
  { key: 'mitigate', label: '期望缓解措施' },
  { key: 'manual_review', label: '期望转人工' },
]

const FEEDBACK_SOURCE_FILTERS: { key: FeedbackSource | 'all'; label: string }[] = [
  { key: 'all', label: '全部' },
  { key: 'auto_approved', label: '护栏自动放行' },
  { key: 'human_approved', label: '人工审批' },
  { key: 'triage_stream', label: '右栏研判流' },
]

type BoardView = 'tickets' | 'feedbacks'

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
  // Day 22：二级视图 / 纠错弹窗目标工单 / 导出状态
  const [view, setView] = useState<BoardView>('tickets')
  const [feedbackTarget, setFeedbackTarget] = useState<FormalTicket | null>(null)
  const [exporting, setExporting] = useState(false)
  const [exportNote, setExportNote] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null)
  const exportAbortRef = useRef<AbortController | null>(null)
  // Day 22：纠错记录（当前筛选命中的列表 + 全量计数源）与筛选状态
  const [feedbacks, setFeedbacks] = useState<FeedbackItem[]>([])
  const [allFeedbacks, setAllFeedbacks] = useState<FeedbackItem[]>([])
  const [fbLoading, setFbLoading] = useState(true)
  const [fbError, setFbError] = useState<string | null>(null)
  const [fbActionFilter, setFbActionFilter] = useState<FeedbackAction | 'all'>('all')
  const [fbSourceFilter, setFbSourceFilter] = useState<FeedbackSource | 'all'>('all')
  // 新纠错入库后自增：驱动列表与计数整体重拉（唯一事实源为服务端）
  const [feedbackNonce, setFeedbackNonce] = useState(0)

  useEffect(() => () => exportAbortRef.current?.abort(), [])

  // --- 工单列表：沿用原口径（动作 / 来源筛选 + 父级刷新信号） -----------------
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

  // --- 纠错记录：筛选列表 + 全量计数（服务端硬过滤，刷新后不丢） ---------------
  useEffect(() => {
    const controller = new AbortController()
    setFbLoading(true)
    setFbError(null)
    const filters: FeedbackFilters = {}
    if (fbActionFilter !== 'all') filters.expected_action = fbActionFilter
    if (fbSourceFilter !== 'all') filters.approval_source = fbSourceFilter
    // 两次请求语义不同：feedbacks 用于当前视图与导出条数，
    // allFeedbacks 不带筛选，专供工单行「已纠错 (N)」计数——
    // 否则切筛选时工单行的历史纠错次数会跟着缩水。
    Promise.all([
      fetchFeedbacks(filters, controller.signal),
      fetchFeedbacks(undefined, controller.signal),
    ])
      .then(([filtered, all]) => {
        setFeedbacks(filtered.items)
        setAllFeedbacks(all.items)
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setFbError(err instanceof Error ? err.message : String(err))
      })
      .finally(() => {
        if (!controller.signal.aborted) setFbLoading(false)
      })
    return () => controller.abort()
  }, [fbActionFilter, fbSourceFilter, refreshNonce, feedbackNonce])

  /** ticket_id -> 纠错次数（数据源为服务端全量记录，而非内存标记） */
  const feedbackCounts = useMemo(() => {
    const counts = new Map<number, number>()
    for (const f of allFeedbacks) {
      if (f.ticket_id !== null) {
        counts.set(f.ticket_id, (counts.get(f.ticket_id) ?? 0) + 1)
      }
    }
    return counts
  }, [allFeedbacks])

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

  /** 导出 .jsonl 评测集：与「误判纠错记录」视图同筛选口径（服务端硬过滤） */
  const handleExport = useCallback(async () => {
    exportAbortRef.current?.abort()
    const controller = new AbortController()
    exportAbortRef.current = controller
    setExporting(true)
    setExportNote(null)
    try {
      const filters: FeedbackFilters = {}
      if (fbActionFilter !== 'all') filters.expected_action = fbActionFilter
      if (fbSourceFilter !== 'all') filters.approval_source = fbSourceFilter
      const res = await downloadFeedbacksJsonl(filters, controller.signal)
      setExportNote(
        res.count === 0
          ? { kind: 'error', text: '当前筛选范围内暂无纠错样本，已导出空文件（0 行 JSONL）' }
          : { kind: 'ok', text: '已下载 ' + res.filename + '（' + res.count + ' 条样本）' },
      )
    } catch (err: unknown) {
      if (controller.signal.aborted) return
      setExportNote({
        kind: 'error',
        text: err instanceof Error ? err.message : String(err),
      })
    } finally {
      if (exportAbortRef.current === controller) {
        exportAbortRef.current = null
        setExporting(false)
      }
    }
  }, [fbActionFilter, fbSourceFilter])

  /** 提交成功：立即重拉纠错列表与计数，并切到纠错记录视图让用户看到新样本 */
  const onFeedbackSubmitted = useCallback((_item: FeedbackItem) => {
    setFeedbackNonce((n) => n + 1)
    setView('feedbacks')
    setExportNote(null)
  }, [])

  /** 工单入口：ticket_id 为唯一提交依据，其余字段仅供只读展示 */
  const feedbackContext = (t: FormalTicket): FeedbackContext => ({
    ticket_id: t.id,
    cve_id: t.cve_id,
    package_name: t.pkg_name,
    installed_version: t.installed_version,
    original_action: t.action,
    approval_source: t.approval_source,
    contextNote: '工单看板入口 · 原判取工单最终处置（后端按 ticket_id 回填）',
  })

  const renderBadge = (meta: { label: string; badge: string } | undefined, fallback: string) => (
    <span
      className={
        'inline-block whitespace-nowrap rounded border px-1.5 py-0.5 text-[10px] font-semibold ' +
        (meta?.badge ?? 'border-slate-200 bg-slate-50 text-slate-600')
      }
    >
      {meta?.label ?? fallback}
    </span>
  )

  const tabs: { key: BoardView; label: string; count: number }[] = [
    { key: 'tickets', label: '正式工单', count: items.length },
    { key: 'feedbacks', label: '误判纠错记录', count: feedbacks.length },
  ]

  return (
    <div className='flex h-full min-h-0 flex-col bg-white'>
      <div className='border-b border-slate-200 px-4 py-2.5'>
        <div className='flex flex-wrap items-center gap-x-3 gap-y-1.5'>
          <h2 className='text-[13px] font-bold text-slate-800'>正式工单结果</h2>
          {/* 二级切换：工单 / 纠错记录（计数来自服务端返回） */}
          <div className='flex items-center gap-1 rounded-lg bg-slate-100 p-0.5'>
            {tabs.map((tab) => (
              <button
                key={tab.key}
                className={
                  'rounded-md px-2.5 py-0.5 text-[11px] font-semibold transition-colors ' +
                  (view === tab.key
                    ? 'bg-white text-slate-800 shadow-sm'
                    : 'text-slate-500 hover:text-slate-700')
                }
                onClick={() => setView(tab.key)}
              >
                {tab.label} ({tab.count})
              </button>
            ))}
          </div>
          <span className='text-[11px] text-slate-400'>
            {view === 'tickets'
              ? '人工审批与护栏自动放行的全部正式工单 · 按生成时间倒序'
              : '误判纠错样本 · 仅沉淀评测集，不改动已生效工单'}
          </span>
          {/* 导出：与纠错视图同筛选口径，旁注当前可导出样本总数 */}
          <div className='ml-auto flex items-center gap-2'>
            {exportNote && (
              <span
                className={
                  'max-w-[260px] truncate text-[10px] ' +
                  (exportNote.kind === 'ok' ? 'text-emerald-600' : 'text-rose-500')
                }
                title={exportNote.text}
              >
                {exportNote.text}
              </span>
            )}
            <span className='whitespace-nowrap text-[10px] text-slate-400'>
              可导出 <span className='font-bold tabular-nums text-indigo-600'>{feedbacks.length}</span> 条样本
            </span>
            <button
              className='shrink-0 rounded border border-indigo-300 bg-indigo-50 px-2.5 py-1 text-[11px] font-semibold text-indigo-700 transition-colors hover:bg-indigo-100 disabled:opacity-50'
              title='导出当前筛选命中的误判纠错样本为 .jsonl 离线评测集（逐行 JSON）'
              disabled={exporting}
              onClick={() => void handleExport()}
            >
              {exporting ? '导出中…' : '导出评测集 (.jsonl)'}
            </button>
          </div>
        </div>

        <div className='mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5'>
          {view === 'tickets' ? (
            <>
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
            </>
          ) : (
            <>
              <div className='flex items-center gap-1'>
                <span className='text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
                  期望动作
                </span>
                {FEEDBACK_ACTION_FILTERS.map((f) => (
                  <button
                    key={f.key}
                    className={
                      'rounded-full px-2.5 py-0.5 text-[11px] ' +
                      (fbActionFilter === f.key
                        ? 'bg-slate-800 text-white'
                        : 'bg-slate-100 text-slate-500 hover:bg-slate-200')
                    }
                    onClick={() => setFbActionFilter(f.key)}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
              <div className='flex items-center gap-1'>
                <span className='text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
                  纠错来源
                </span>
                {FEEDBACK_SOURCE_FILTERS.map((f) => (
                  <button
                    key={f.key}
                    className={
                      'rounded-full px-2.5 py-0.5 text-[11px] ' +
                      (fbSourceFilter === f.key
                        ? 'bg-slate-800 text-white'
                        : 'bg-slate-100 text-slate-500 hover:bg-slate-200')
                    }
                    onClick={() => setFbSourceFilter(f.key)}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </>
          )}
        </div>
      </div>

      {view === 'tickets' ? (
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
                  const fbCount = feedbackCounts.get(t.id) ?? 0
                  return (
                    <tr key={t.id} className='border-b border-slate-100 align-top hover:bg-slate-50'>
                      <td className='px-3 py-2'>
                        <div className='font-mono font-bold text-slate-800'>#{t.id}</div>
                        {fbCount > 0 && (
                          <span
                            className='mt-1 inline-block whitespace-nowrap rounded border border-emerald-300 bg-emerald-50 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700'
                            title={'该工单已累计提交 ' + fbCount + ' 条误判纠错（数据来自 triage_feedbacks）'}
                          >
                            已纠错 ({fbCount})
                          </span>
                        )}
                      </td>
                      <td className='px-2 py-2 font-mono font-semibold text-slate-700'>{t.cve_id}</td>
                      <td className='px-2 py-2 font-mono text-slate-600'>
                        {t.pkg_name}
                        <span className='text-slate-400'>@{t.installed_version ?? '?'}</span>
                      </td>
                      <td className='px-2 py-2'>{renderBadge(action, t.action)}</td>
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
                      <td className='px-2 py-2'>{renderBadge(source, t.approval_source)}</td>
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
                        {/* Day 22：误判纠错（auto_approved / human_approved 均可） */}
                        <button
                          className={
                            'ml-1.5 whitespace-nowrap rounded border px-2 py-1 text-[10px] font-semibold transition-colors ' +
                            (fbCount > 0
                              ? 'border-emerald-300 bg-emerald-50 text-emerald-700'
                              : 'border-slate-300 bg-white text-slate-600 hover:bg-slate-100')
                          }
                          title='报告该工单处置结论误判，入库为 .jsonl 评测样本（不改动工单本身）'
                          onClick={() => setFeedbackTarget(t)}
                        >
                          {fbCount > 0 ? '再次纠错' : '误判纠错'}
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      ) : (
        <div className='min-h-0 flex-1 overflow-y-auto'>
          {fbLoading && <div className='p-6 text-center text-xs text-slate-400'>纠错记录加载中…</div>}
          {fbError && <div className='p-6 text-center text-xs text-rose-500'>{fbError}</div>}
          {!fbLoading && !fbError && feedbacks.length === 0 && (
            <div className='p-10 text-center text-sm text-slate-400'>
              <p>当前筛选条件下暂无误判纠错记录</p>
              <p className='mt-1 text-[11px]'>
                在正式工单行点「误判纠错」，或在右栏研判结果区点「报告误判」即可沉淀样本
              </p>
            </div>
          )}
          {!fbLoading && !fbError && feedbacks.length > 0 && (
            <table className='w-full border-collapse text-left text-[11px]'>
              <thead className='sticky top-0 z-10 bg-slate-50 text-[10px] uppercase tracking-wide text-slate-400'>
                <tr className='border-b border-slate-200'>
                  <th className='px-3 py-2 font-semibold'>纠错 ID</th>
                  <th className='px-2 py-2 font-semibold'>关联工单</th>
                  <th className='px-2 py-2 font-semibold'>CVE / 组件</th>
                  <th className='px-2 py-2 font-semibold'>动作纠正</th>
                  <th className='px-2 py-2 font-semibold'>来源</th>
                  <th className='px-2 py-2 font-semibold'>纠错原因</th>
                  <th className='px-2 py-2 font-semibold'>提交人 / 提交时间</th>
                </tr>
              </thead>
              <tbody>
                {feedbacks.map((f) => {
                  const original = FEEDBACK_ACTION_META[f.original_action]
                  const expected = FEEDBACK_ACTION_META[f.expected_action]
                  const source = FEEDBACK_SOURCE_META[f.approval_source]
                  return (
                    <tr key={f.id} className='border-b border-slate-100 align-top hover:bg-slate-50'>
                      <td className='px-3 py-2 font-mono font-bold text-slate-800'>#{f.id}</td>
                      <td className='px-2 py-2'>
                        {f.ticket_id !== null ? (
                          <span className='font-mono font-semibold text-slate-700'>
                            #{f.ticket_id}
                          </span>
                        ) : (
                          <span className='inline-block whitespace-nowrap rounded border border-cyan-200 bg-cyan-50 px-1.5 py-0.5 text-[10px] font-semibold text-cyan-700'>
                            研判流直报
                          </span>
                        )}
                      </td>
                      <td className='px-2 py-2'>
                        <div className='font-mono font-semibold text-slate-700'>{f.cve_id}</div>
                        <div className='mt-0.5 break-all font-mono text-slate-500'>
                          {f.package_name}
                        </div>
                      </td>
                      <td className='px-2 py-2'>
                        <div className='flex flex-wrap items-center gap-1'>
                          {renderBadge(original, f.original_action)}
                          <span className='text-slate-400'>→</span>
                          {renderBadge(expected, f.expected_action)}
                        </div>
                        {f.expected_fixed_version && (
                          <div className='mt-1 font-mono font-semibold text-slate-700'>
                            目标版本 {f.expected_fixed_version}
                          </div>
                        )}
                      </td>
                      <td className='px-2 py-2'>{renderBadge(source, f.approval_source)}</td>
                      <td className='max-w-[360px] px-2 py-2'>
                        {/* 理由全文可读：不截断，真实换行按原样呈现 */}
                        <div className='whitespace-pre-wrap break-words leading-5 text-slate-600'>
                          {f.reason}
                        </div>
                      </td>
                      <td className='px-2 py-2'>
                        <div className='font-mono text-slate-600'>{f.submitted_by}</div>
                        <div className='mt-0.5 whitespace-nowrap text-slate-400'>
                          {new Date(f.created_at).toLocaleString()}
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      )}

      {feedbackTarget && (
        <FeedbackModal
          context={feedbackContext(feedbackTarget)}
          onClose={() => setFeedbackTarget(null)}
          onSubmitted={onFeedbackSubmitted}
        />
      )}
    </div>
  )
}
