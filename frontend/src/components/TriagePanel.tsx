import { useEffect, useMemo, useRef, useState } from 'react'
import { openTriageStream } from '../api/client'
import type {
  Citation,
  TriageDone,
  TriageMeta,
  TriageStreamPayload,
  VulnItem,
} from '../types/triage'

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
    '）：风险定级、是否可降级豁免、修复 SLA 与升级建议。'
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
}: TriagePanelProps) {
  const [meta, setMeta] = useState<TriageMeta | null>(null)
  const [citations, setCitations] = useState<Citation[]>([])
  const [answer, setAnswer] = useState('')
  const [errors, setErrors] = useState<string[]>([])
  const [done, setDone] = useState<TriageDone | null>(null)
  const [running, setRunning] = useState(false)
  const [question, setQuestion] = useState('')
  const [askedQuestion, setAskedQuestion] = useState<string | null>(null)
  const answerRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!request) return
    const controller = new AbortController()
    setMeta(null)
    setCitations([])
    setAnswer('')
    setErrors([])
    setDone(null)
    setRunning(true)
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
          case 'error':
            setErrors((prev) => [
              ...prev,
              (payload as { message?: string }).message ?? '未知错误',
            ])
            break
          case 'done':
            setDone(payload as TriageDone)
            break
          default:
            break
        }
      },
      controller.signal,
    )
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setErrors((prev) => [
          ...prev,
          err instanceof Error ? err.message : String(err),
        ])
      })
      .finally(() => {
        if (!controller.signal.aborted) setRunning(false)
      })

    return () => controller.abort()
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
        {request && (
          <button
            className='ml-auto rounded border border-slate-300 px-2 py-0.5 text-[11px] text-slate-500 hover:bg-slate-100 disabled:opacity-40'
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
            {askedQuestion && (
              <div className='mb-2 rounded border border-indigo-100 bg-indigo-50/60 px-2 py-1 text-[12px] text-indigo-800'>
                追问：{askedQuestion}
              </div>
            )}
            {errors.map((message, i) => (
              <div
                key={i}
                className='mb-2 rounded border border-rose-200 bg-rose-50 px-2 py-1 text-[12px] text-rose-700'
              >
                {message}
              </div>
            ))}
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
          </div>

          {done && (
            <div className='border-t border-slate-100 px-3 py-1.5 text-[10px] text-slate-400'>
              完成 · 证据 {done.citation_count} 条 · 耗时{' '}
              {(done.elapsed_ms / 1000).toFixed(1)}s
              {done.model ? ' · ' + done.model : ''}
            </div>
          )}
        </div>
      )}

      <div className='shrink-0 border-t border-slate-200 px-3 py-2'>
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
    </div>
  )
}
