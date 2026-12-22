import { useEffect, useMemo, useRef, useState } from 'react'
import { openTriageStream, TriageStreamError } from '../api/client'
import DispositionDecisionCard from './DispositionDecisionCard'
import HitlApprovalCard from './HitlApprovalCard'
import RedactionAuditModal from './RedactionAuditModal'
import FeedbackModal, { type FeedbackContext } from './FeedbackModal'
import type {
  AutoTicketedFrame,
  Citation,
  FeedbackAction,
  FeedbackItem,
  HitlApproveResponse,
  HitlPendingFrame,
  RedactionAuditPayload,
  SSEErrorFrame,
  TriageDone,
  TriageErrorKind,
  TriageMeta,
  TriageResultFrame,
  TriageStreamPayload,
  VulnItem,
} from '../types/triage'

/** Day 9：研判错误卡片状态（区分 离线断网 / 服务端 HTTP 异常 / 流式传输中断） */
interface StreamErrorCard {
  kind: TriageErrorKind
  title: string
  message: string
}

const ERROR_CARD_STYLE: Record<TriageErrorKind, string> = {
  offline: 'border-amber-300 bg-amber-50 text-amber-800',
  http: 'border-rose-300 bg-rose-50 text-rose-800',
  stream: 'border-orange-300 bg-orange-50 text-orange-800',
}

/** 把捕获到的请求异常归类为错误卡片（fetch 网络异常 / 非 2xx / 读流中断） */
function toErrorCard(err: unknown): StreamErrorCard {
  if (err instanceof TriageStreamError) {
    if (err.kind === 'offline') {
      return {
        kind: 'offline',
        title: '离线断网 — 研判请求未能发出',
        message: err.message + '。已保留本地视图，恢复网络后可重试。',
      }
    }
    if (err.kind === 'http') {
      return {
        kind: 'http',
        title: '服务端 ' + (err.status ?? 'HTTP') + ' 异常',
        message: err.message,
      }
    }
    return { kind: 'stream', title: '流式传输中断', message: err.message }
  }
  // 兜底：navigator.onLine=false 时按离线处理
  if (typeof navigator !== 'undefined' && !navigator.onLine) {
    return {
      kind: 'offline',
      title: '离线断网 — 研判请求未能发出',
      message: err instanceof Error ? err.message : String(err),
    }
  }
  return {
    kind: 'stream',
    title: '研判请求失败',
    message: err instanceof Error ? err.message : String(err),
  }
}

export interface TriageRequest {
  vuln: VulnItem
  nonce: number
  /** 手动提问时携带；一键研判不带（走默认 Prompt） */
  question?: string
}

interface TriagePanelProps {
  request: TriageRequest | null
  selectedVuln: VulnItem | null
  activeIndex: number | null
  onCitationClick: (citation: Citation) => void
  onManualSend: (vuln: VulnItem, question: string) => void
  onRerun: () => void
  /** 闭环：审批成功 / 自动建单后通知父级刷新中栏列表与顶部 Tab 角标 */
  onWorkflowChanged?: () => void
  /** 闭环：绿灯横幅「前往正式工单结果」跳转 */
  onOpenTickets?: () => void
}

/** 一键研判时回填到输入框的默认提示语，方便二次修改后追问 */
function defaultQuestion(vuln: VulnItem): string {
  return (
    '请研判 ' +
    vuln.cve_id +
    '（' +
    vuln.pkg_name +
    '@' +
    vuln.installed_version +
    '，' +
    vuln.severity +
    '，' +
    (vuln.dep_scope ?? 'scope 未知') +
    '）：依据开源组件漏洞处置规范判断风险定级、是否升级至官方修复版本并走人工安全审批（HITL），' +
    '或 dev_only 非运行态依赖 VEX 豁免；给出修复 SLA 时限与升级建议。'
  )
}

/** 把回答文本中的 [n] 角标渲染为可点击按钮，其余按原文渲染 */
function AnswerWithCitations({
  answer,
  citations,
  onCitationClick,
}: {
  answer: string
  citations: Citation[]
  onCitationClick: (citation: Citation) => void
}) {
  const tokens = useMemo(() => answer.split(/(\[\d+\])/g), [answer])
  const byIndex = useMemo(() => {
    const map = new Map<number, Citation>()
    for (const c of citations) map.set(c.index, c)
    return map
  }, [citations])

  return (
    <div className='whitespace-pre-wrap text-[13px] leading-6 text-slate-800'>
      {tokens.map((token, i) => {
        const match = /^\[(\d+)\]$/.exec(token)
        if (match) {
          const citation = byIndex.get(Number(match[1]))
          if (citation) {
            return (
              <button
                key={i}
                className='mx-0.5 inline-flex -translate-y-0.5 items-center rounded bg-indigo-100 px-1 text-[10px] font-bold text-indigo-700 hover:bg-indigo-200'
                title={
                  citation.doc_name +
                  ' 第 ' +
                  citation.page_num +
                  ' 页：' +
                  citation.content_preview
                }
                onClick={() => onCitationClick(citation)}
              >
                {token}
              </button>
            )
          }
        }
        return <span key={i}>{token}</span>
      })}
    </div>
  )
}

/** 右栏：AI 流式研判面板（fetch POST + ReadableStream 消费 SSE） */
export default function TriagePanel({
  request,
  selectedVuln,
  activeIndex,
  onCitationClick,
  onManualSend,
  onRerun,
  onWorkflowChanged,
  onOpenTickets,
}: TriagePanelProps) {
  const [meta, setMeta] = useState<TriageMeta | null>(null)
  const [citations, setCitations] = useState<Citation[]>([])
  const [answer, setAnswer] = useState('')
  const [streamError, setStreamError] = useState<StreamErrorCard | null>(null)
  const [structured, setStructured] = useState<TriageResultFrame | null>(null)
  const [hitlPending, setHitlPending] = useState<HitlPendingFrame | null>(null)
  // 闭环：低危绿灯自动放行帧（auto_ticketed，正式工单已生效待执行）
  const [autoTicketed, setAutoTicketed] = useState<AutoTicketedFrame | null>(null)
  const [done, setDone] = useState<TriageDone | null>(null)
  // Day 15：安全脱敏审计载荷——仅绑定当次研判的内存 State，
  // 绝不写入 localStorage / sessionStorage，绝不 console.log 打印明文
  const [redactionAudit, setRedactionAudit] = useState<RedactionAuditPayload | null>(null)
  const [auditOpen, setAuditOpen] = useState(false)
  // Day 9：仅 DEV 可见的调试开关（故障注入 + 流切换），默认不影响正常请求。
  // 闭环：生产默认走结构化护栏流（triage_result / hitl_pending / auto_ticketed
  // 双轨分流帧的唯一来源）；DEV 可切回 free-text 流对照调试。
  const [devChaos, setDevChaos] = useState<'' | 'http_500' | 'mid_stream_error'>('')
  const [devEndpoint, setDevEndpoint] = useState<'stream' | 'structured-stream'>('structured-stream')
  const [running, setRunning] = useState(false)
  // Day 10：手动停止生成的温和状态标识（绝不复用 Day 9 红色错误降级横幅）
  const [stopped, setStopped] = useState(false)
  const [question, setQuestion] = useState('')
  const [askedQuestion, setAskedQuestion] = useState<string | null>(null)
  const answerRef = useRef<HTMLDivElement | null>(null)
  // Day 10：当前活跃 SSE 请求的 AbortController（新请求/卸载时自动 abort 上一次）
  const abortRef = useRef<AbortController | null>(null)
  // Day 22：右栏「报告误判」弹窗（本次研判结论的纠错入库）
  const [feedbackOpen, setFeedbackOpen] = useState(false)
  const [feedbackSaved, setFeedbackSaved] = useState<FeedbackItem | null>(null)

  useEffect(() => {
    if (!request) return
    // Day 10：发起新请求前先中断上一次未完成的流，防止流式文本串台
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller
    setMeta(null)
    setCitations([])
    setAnswer('')
    setStreamError(null)
    setStructured(null)
    setHitlPending(null)
    setAutoTicketed(null)
    setDone(null)
    setRedactionAudit(null)
    setAuditOpen(false)
    setStopped(false)
    setRunning(true)
    // Day 22：新一轮研判开启时重置上一轮的纠错弹窗与回执
    setFeedbackOpen(false)
    setFeedbackSaved(null)
    if (request.question !== undefined) {
      setQuestion(request.question)
      setAskedQuestion(request.question)
    } else {
      // 一键研判：直接触发，同时把默认提示语回填输入框供二次修改
      setQuestion(defaultQuestion(request.vuln))
      setAskedQuestion(null)
    }

    const vuln = request.vuln
    const payload: TriageStreamPayload = {
      scan_id: vuln.scan_id,
      vuln_id: vuln.id,
      cve_id: vuln.cve_id,
      top_k: 6,
    }
    if (request.question !== undefined) payload.question = request.question
    openTriageStream(
      payload,
      (frame) => {
        // Day 10：已中断/已被替换的请求不再写入任何状态，防止旧流污染新会话
        if (controller.signal.aborted || abortRef.current !== controller) return
        let payload: unknown
        try {
          payload = JSON.parse(frame.data)
        } catch {
          return // 非法 JSON 帧直接丢弃
        }
        switch (frame.event) {
          case 'meta':
            setMeta(payload as TriageMeta)
            break
          case 'citations':
            setCitations((payload as { citations: Citation[] }).citations ?? [])
            break
          case 'delta':
            setAnswer(
              (prev) =>
                prev + ((payload as { content?: string }).content ?? ''),
            )
            break
          case 'error': {
            // SSE 标准错误帧（Day 9 兜底帧带 code/retryable；旧帧仅 message）
            const errFrame = payload as SSEErrorFrame
            setStreamError({
              kind: 'stream',
              title: '流式传输中断',
              message:
                (errFrame.message ?? '未知错误') +
                (errFrame.code ? '（' + errFrame.code + '）' : '') +
                (errFrame.retryable === false ? '' : '，可重新发起研判。'),
            })
            break
          }
          case 'triage_result':
            setStructured(payload as TriageResultFrame)
            break
          case 'hitl_pending':
            setHitlPending(payload as HitlPendingFrame)
            // 闭环：挂起落库即刷新中栏状态徽章与顶部待审角标
            onWorkflowChanged?.()
            break
          case 'auto_ticketed':
            // 闭环：护栏校验全部通过 -> 自动建单（auto_approved）
            setAutoTicketed(payload as AutoTicketedFrame)
            onWorkflowChanged?.()
            break
          case 'redaction_audit':
            // Day 15：与 sources 同级前置推送的精确位置映射审计帧
            setRedactionAudit(payload as RedactionAuditPayload)
            break
          case 'done':
            setDone(payload as TriageDone)
            break
          default:
            break
        }
      },
      controller.signal,
      {
        endpoint: devEndpoint,
        chaosMode: devChaos === '' ? undefined : devChaos,
      },
    )
      .catch((err: unknown) => {
        if (controller.signal.aborted) {
          // AbortError（手动停止 / 新请求替换 / 卸载）：严禁触发 Day 9 错误降级横幅；
          // 仅当本 controller 仍是活跃请求时展示「已手动停止生成」并立即恢复输入
          if (abortRef.current === controller) {
            setStopped(true)
            setRunning(false)
          }
          return
        }
        if (abortRef.current !== controller) return
        // 三类错误（离线断网 / HTTP 500 / 读流中断）统一转错误卡片，绝不清空左侧上下文
        setStreamError(toErrorCard(err))
      })
      .finally(() => {
        if (abortRef.current === controller && !controller.signal.aborted) {
          setRunning(false)
        }
      })

    return () => {
      // Day 10：组件卸载 / request 切换时自动中断未完成请求
      controller.abort()
      if (abortRef.current === controller) abortRef.current = null
    }
  }, [request])

  // 流式输出时自动跟随滚动到底部
  useEffect(() => {
    if (running && answerRef.current) {
      answerRef.current.scrollTop = answerRef.current.scrollHeight
    }
  }, [answer, running])

  // 手动提问：优先用当前研判的漏洞，其次用中栏选中的漏洞作为上下文
  const manualVuln = request?.vuln ?? selectedVuln
  const canSend = !running && manualVuln !== null && question.trim().length > 0
  const handleSend = () => {
    if (!canSend || !manualVuln) return
    onManualSend(manualVuln, question.trim())
  }

  /** Day 22：本次研判是否已产出可纠错的结论（流式中不展示操作栏） */
  const hasConclusion =
    !running && (structured !== null || autoTicketed !== null || hitlPending !== null)

  /** 结果区纠错上下文：已自动建单则绑定 ticket_id（后端按工单行回填），
   *  否则携带 vuln_id / cve_id / package_name / 原判动作 + triage_stream 来源。 */
  const triageFeedbackContext: FeedbackContext | null = hasConclusion
    ? (() => {
        const cveId =
          structured?.result.cve_id ?? autoTicketed?.cve_id ?? hitlPending?.cve_id ?? meta?.cve_id ?? ''
        const pkgName =
          structured?.result.pkg_name ??
          autoTicketed?.package_name ??
          hitlPending?.package_name ??
          meta?.pkg_name ??
          ''
        const originalAction: FeedbackAction =
          structured?.result.action ?? autoTicketed?.final_action ?? 'manual_review'
        const vulnId = meta?.id ?? request?.vuln.id
        if (autoTicketed) {
          return {
            ticket_id: autoTicketed.ticket_id,
            cve_id: cveId,
            package_name: pkgName,
            installed_version: meta?.installed_version,
            original_action: autoTicketed.final_action,
            approval_source: 'auto_approved',
            contextNote: '右栏流式入口 · 本次已自动生成工单，纠错按工单 # 回填落库',
          }
        }
        return {
          ...(vulnId !== undefined ? { vuln_id: vulnId } : {}),
          cve_id: cveId,
          package_name: pkgName,
          installed_version: meta?.installed_version,
          original_action: originalAction,
          approval_source: 'triage_stream',
          contextNote:
            hitlPending ?? structured
              ? '右栏流式入口 · 未生成正式工单，approval_source 记为 triage_stream'
              : '右栏流式入口',
        }
      })()
    : null

  return (
    <div className='flex h-full min-h-0 flex-col bg-white'>
      <div className='flex items-center gap-2 border-b border-slate-200 px-3 py-2'>
        <span className='text-xs font-semibold text-slate-700'>
          AI 合规研判
        </span>
        {running && (
          <span className='flex items-center gap-1 text-[11px] text-indigo-600'>
            <span className='h-1.5 w-1.5 animate-pulse rounded-full bg-indigo-500' />
            研判中…
          </span>
        )}
        {running && (
          <button
            className='ml-auto rounded border border-rose-300 bg-rose-50 px-2 py-0.5 text-[11px] font-semibold text-rose-600 hover:bg-rose-100'
            title='中断当前流式请求（已生成内容与来源角标全部保留）'
            onClick={() => abortRef.current?.abort()}
          >
            ■ 停止生成
          </button>
        )}
        {request && (
          <button
            className={
              (running ? '' : 'ml-auto ') +
              'rounded border border-slate-300 px-2 py-0.5 text-[11px] text-slate-500 hover:bg-slate-100 disabled:opacity-40'
            }
            disabled={running}
            onClick={onRerun}
          >
            重新研判
          </button>
        )}
      </div>

      {!request ? (
        <div className='flex flex-1 items-center justify-center p-6 text-center text-sm text-slate-400'>
          <p>
            在中栏选中一条漏洞，
            <br />
            点击「发起 AI 合规研判」开始流式分析。
          </p>
        </div>
      ) : (
        <div className='flex min-h-0 flex-1 flex-col'>
          {meta && (
            <div className='border-b border-slate-100 bg-slate-50 px-3 py-2'>
              <div className='flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-600'>
                <span className='font-mono font-bold text-slate-800'>
                  {meta.cve_id}
                </span>
                <span className='font-mono'>
                  {meta.pkg_name}@{meta.installed_version}
                </span>
                <span>{meta.severity}</span>
                <span className='text-slate-400'>
                  {meta.dep_scope ?? 'scope 未知'}
                </span>
              </div>
              <div className='mt-1 rounded bg-indigo-50 px-2 py-1 text-[11px] text-indigo-700'>
                {meta.denoise_hint}
              </div>
            </div>
          )}

          {citations.length > 0 && (
            <div className='border-b border-slate-100 px-3 py-2'>
              <div className='mb-1 text-[10px] font-semibold uppercase tracking-wide text-slate-400'>
                溯源标签（点击联动左栏高亮）
              </div>
              <div className='flex flex-wrap gap-1'>
                {citations.map((citation) => (
                  <button
                    key={citation.index}
                    className={
                      'rounded border px-1.5 py-0.5 text-[10px] ' +
                      (activeIndex === citation.index
                        ? 'border-amber-400 bg-amber-50 text-amber-800'
                        : 'border-slate-200 bg-white text-slate-600 hover:border-indigo-300 hover:bg-indigo-50')
                    }
                    title={citation.content_preview}
                    onClick={() => onCitationClick(citation)}
                  >
                    [{citation.index}] {citation.doc_name} · p
                    {citation.page_num}
                    {citation.section_title
                      ? ' · ' + citation.section_title
                      : ''}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div
            ref={answerRef}
            className='min-h-0 flex-1 overflow-y-auto px-3 py-2'
          >
            {redactionAudit && (
              <div className='mb-2'>
                <button
                  className={
                    'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold transition-colors ' +
                    (redactionAudit.total_redactions > 0
                      ? 'border-indigo-300 bg-indigo-50 text-indigo-700 hover:bg-indigo-100'
                      : 'border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100')
                  }
                  title='查看本次外发 LLM 前的安全脱敏左右分栏对比'
                  onClick={() => setAuditOpen(true)}
                >
                  <span aria-hidden='true'>🛡</span>
                  {redactionAudit.total_redactions > 0
                    ? '已脱敏 ' + redactionAudit.total_redactions + ' 处 · 查看对比'
                    : '未检出敏感资产 · 安全放行'}
                </button>
              </div>
            )}
            {askedQuestion && (
              <div className='mb-2 rounded border border-indigo-100 bg-indigo-50/60 px-2 py-1 text-[12px] text-indigo-800'>
                追问：{askedQuestion}
              </div>
            )}
            {streamError && (
              <div
                className={
                  'mb-2 rounded-lg border p-3 ' +
                  ERROR_CARD_STYLE[streamError.kind]
                }
                role='alert'
              >
                <div className='text-[12px] font-bold'>
                  {streamError.kind === 'offline' && '⚠ '}
                  {streamError.title}
                </div>
                <p className='mt-1 break-all text-[11px] leading-5'>
                  {streamError.message}
                </p>
                <button
                  className='mt-2 rounded bg-white/80 px-3 py-1 text-[11px] font-semibold shadow-sm ring-1 ring-current hover:bg-white disabled:opacity-40'
                  disabled={running}
                  onClick={onRerun}
                >
                  重新发起研判
                </button>
              </div>
            )}

            {structured && structured.result.action === 'manual_review' && (
              <div
                className='mb-2 rounded-lg border-2 border-amber-400 bg-amber-50 p-3'
                role='alert'
              >
                <div className='text-[12px] font-bold text-amber-900'>
                  {structured.guardrail === 'retry_exhausted'
                    ? '0-day / 无可用安全版本 — 已安全降级为人工研判'
                    : structured.guardrail === 'prompt_injection'
                      ? '检测到注入攻击 — 已代码级拒答并转人工研判'
                      : '无合规依据 — 已安全降级为人工研判'}
                </div>
                <p className='mt-1 text-[11px] leading-5 text-amber-800'>
                  {structured.result.rationale}
                </p>
                <p className='mt-1 text-[10px] text-amber-700'>
                  校验重试 {structured.retry_count} 次 · 未输出任何未经校验的版本号 ·
                  不会自动建单，请人工处置
                </p>
              </div>
            )}

            {structured && structured.result.action !== 'manual_review' && (
              <div className='mb-2 rounded border border-indigo-200 bg-indigo-50 px-2 py-1.5 text-[11px] text-indigo-800'>
                结构化研判：
                <span className='font-bold'>
                  {structured.result.action === 'upgrade'
                    ? '升级至 ' + (structured.result.recommended_version ?? '?')
                    : 'VEX 豁免'}
                </span>
                {' · 置信度 '}
                {structured.result.confidence.toFixed(2)}
              </div>
            )}

            {/* 闭环：manual_review 降级 + 后端已返回 approval_id ->
                黄色降级提示框下方直接挂载可操作的「人工处置决策卡片」，就地闭环 */}
            {hitlPending && structured?.result.action === 'manual_review' && (
              <div className='mb-2'>
                <DispositionDecisionCard
                  key={hitlPending.approval_id}
                  pending={hitlPending}
                  onResolved={(_res: HitlApproveResponse) => onWorkflowChanged?.()}
                />
              </div>
            )}
            {/* 高危升级 / VEX 豁免挂起：沿用 Day 10 可编辑审批卡片 */}
            {hitlPending && structured?.result.action !== 'manual_review' && (
              <div className='mb-2'>
                <HitlApprovalCard
                  key={hitlPending.approval_id}
                  pending={hitlPending}
                  onResolved={(_res: HitlApproveResponse) => onWorkflowChanged?.()}
                />
              </div>
            )}
            {/* 闭环：低危绿灯自动放行横幅 */}
            {autoTicketed && (
              <div
                className='mb-2 flex flex-wrap items-center gap-x-2 gap-y-1 rounded-lg border-2 border-emerald-400 bg-emerald-50 px-3 py-2'
                role='status'
              >
                <span className='text-[12px] font-bold text-emerald-800'>
                  ✓ 护栏校验全部通过，已自动生成正式工单 #{autoTicketed.ticket_id}
                </span>
                <span className='text-[11px] text-emerald-700'>
                  {autoTicketed.final_action === 'upgrade'
                    ? '升级至 ' + (autoTicketed.final_target_version ?? '?')
                    : autoTicketed.final_action}
                  {' · 审批来源：护栏自动放行（auto_approved）'}
                </span>
                {onOpenTickets && (
                  <button
                    className='ml-auto rounded border border-emerald-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-100'
                    onClick={onOpenTickets}
                  >
                    前往「正式工单结果」查看 →
                  </button>
                )}
              </div>
            )}
            {answer ? (
              <AnswerWithCitations
                answer={answer}
                citations={citations}
                onCitationClick={onCitationClick}
              />
            ) : (
              running && (
                <div className='text-xs text-slate-400'>等待模型输出…</div>
              )
            )}
            {running && answer && (
              <span className='ml-0.5 inline-block h-3.5 w-1.5 animate-pulse bg-indigo-400 align-middle' />
            )}
            {stopped && !running && (
              <div className='mt-2 inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] text-slate-500'>
                ⏹ 已手动停止生成 · 已接收正文与来源角标全部保留，可直接继续提问
              </div>
            )}
          </div>

          {done && (
            <div className='border-t border-slate-100 px-3 py-1.5 text-[10px] text-slate-400'>
              完成 · 证据 {done.citation_count} 条 · 耗时{' '}
              {(done.elapsed_ms / 1000).toFixed(1)}s
              {done.model ? ' · ' + done.model : ''}
            </div>
          )}

          {/* Day 22：结果区操作栏 —— 报告误判（入库为 .jsonl 评测样本） */}
          {hasConclusion && triageFeedbackContext && (
            <div className='flex flex-wrap items-center gap-2 border-t border-slate-100 bg-slate-50/70 px-3 py-1.5'>
              <button
                className={
                  'rounded border px-2 py-0.5 text-[11px] font-semibold transition-colors ' +
                  (feedbackSaved
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-700'
                    : 'border-amber-300 bg-amber-50 text-amber-700 hover:bg-amber-100')
                }
                title='本次研判结论有误？提交纠错样本（POST /api/feedbacks）'
                onClick={() => setFeedbackOpen(true)}
              >
                {feedbackSaved ? '✓ 已报告误判 #' + feedbackSaved.id : '⚠ 报告误判'}
              </button>
              <span className='text-[10px] text-slate-400'>
                纠错样本可在「正式工单结果」页导出为 .jsonl 评测集
              </span>
            </div>
          )}
        </div>
      )}

      <div className='shrink-0 border-t border-slate-200 px-3 py-2'>
        {import.meta.env.DEV && (
          <div className='mb-1.5 flex items-center gap-2 text-[10px] text-slate-400'>
            <span className='font-semibold uppercase tracking-wide'>DEV 调试</span>
            <select
              className='rounded border border-slate-200 bg-slate-50 px-1 py-0.5 text-[10px] text-slate-500'
              value={devEndpoint}
              disabled={running}
              onChange={(e) =>
                setDevEndpoint(e.target.value as 'stream' | 'structured-stream')
              }
              title='切换研判接口：free-text 流 / 结构化护栏流（验证 0-day 降级卡片）'
            >
              <option value='structured-stream'>结构化流（默认）</option>
              <option value='stream'>free-text 流</option>
            </select>
            <select
              className='rounded border border-slate-200 bg-slate-50 px-1 py-0.5 text-[10px] text-slate-500'
              value={devChaos}
              disabled={running}
              onChange={(e) =>
                setDevChaos(e.target.value as '' | 'http_500' | 'mid_stream_error')
              }
              title='故障注入（需后端 ENABLE_FAULT_INJECTION=true）；下次发起研判时生效'
            >
              <option value=''>故障注入：关</option>
              <option value='http_500'>注入 HTTP 500</option>
              <option value='mid_stream_error'>注入流中途中断</option>
            </select>
          </div>
        )}
        <div className='flex items-end gap-2'>
          <textarea
            className='max-h-28 min-h-10 flex-1 resize-none rounded border border-slate-300 px-2 py-1.5 text-[12px] leading-5 focus:border-indigo-400 focus:outline-none disabled:bg-slate-50'
            rows={2}
            placeholder={
              manualVuln
                ? '输入合规/漏洞问题，Enter 发送，Shift+Enter 换行'
                : '先在中栏选中一条漏洞，再输入问题'
            }
            value={question}
            disabled={running}
            onChange={(e) => setQuestion(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault()
                handleSend()
              }
            }}
          />
          <button
            className='shrink-0 rounded bg-indigo-600 px-3 py-2 text-[12px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-40'
            disabled={!canSend}
            onClick={handleSend}
          >
            发送研判
          </button>
        </div>
      </div>

      {auditOpen && redactionAudit && (
        <RedactionAuditModal
          audit={redactionAudit}
          onClose={() => setAuditOpen(false)}
        />
      )}

      {feedbackOpen && triageFeedbackContext && (
        <FeedbackModal
          context={triageFeedbackContext}
          onClose={() => setFeedbackOpen(false)}
          onSubmitted={(item) => {
            setFeedbackSaved(item)
            // 纠错入库同样属于工作区状态变化：通知父级刷新角标/列表
            onWorkflowChanged?.()
          }}
        />
      )}
    </div>
  )
}
