import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type {
  RedactionAuditItem,
  RedactionAuditPayload,
  RedactionCategory,
} from '../types/triage'

/** Day 15：安全脱敏审计左右分栏对比弹窗。
 *
 * 红线：
 * - 审计数据仅存在于当次研判的内存 State（本组件 props），绝不写入
 *   localStorage / sessionStorage，绝不 console.log 打印明文；
 * - 两侧文本基于 orig/sanitized 精确区间做单趟切片渲染为纯 React 节点
 *   （禁止 dangerouslySetInnerHTML），XSS 载荷只会以纯文本显示；
 * - 高敏项（AKSK）默认显示 masked_preview，明文需显式打开开关。
 */

/** 分类配色：徽章 / 高亮块 / 表格标签共用（Tailwind 静态类名） */
const CATEGORY_STYLE: Record<
  RedactionCategory,
  { label: string; chip: string; mark: string; markActive: string }
> = {
  AKSK: {
    label: 'AKSK 密钥',
    chip: 'border-rose-300 bg-rose-50 text-rose-700',
    mark: 'bg-rose-100 text-rose-800 ring-rose-300',
    markActive: 'bg-rose-200 text-rose-900 ring-2 ring-rose-500',
  },
  GIT: {
    label: 'Git 仓库',
    chip: 'border-violet-300 bg-violet-50 text-violet-700',
    mark: 'bg-violet-100 text-violet-800 ring-violet-300',
    markActive: 'bg-violet-200 text-violet-900 ring-2 ring-violet-500',
  },
  HOST: {
    label: '私服域名',
    chip: 'border-sky-300 bg-sky-50 text-sky-700',
    mark: 'bg-sky-100 text-sky-800 ring-sky-300',
    markActive: 'bg-sky-200 text-sky-900 ring-2 ring-sky-500',
  },
  IP: {
    label: '内网 IP',
    chip: 'border-amber-300 bg-amber-50 text-amber-800',
    mark: 'bg-amber-100 text-amber-900 ring-amber-300',
    markActive: 'bg-amber-200 text-amber-950 ring-2 ring-amber-500',
  },
}

const CATEGORY_ORDER: RedactionCategory[] = ['AKSK', 'GIT', 'HOST', 'IP']

/** 单趟区间切片：把全文按 items 的 [start,end) 切成 纯文本/高亮 交替节点。
 *  items 已按 start 升序且互不重叠（后端契约保证）；防御性跳过越界区间。 */
function sliceSegments(
  text: string,
  items: RedactionAuditItem[],
  startKey: 'orig_start' | 'sanitized_start',
  endKey: 'orig_end' | 'sanitized_end',
): { plain: string | null; item: RedactionAuditItem | null; key: string }[] {
  const segments: {
    plain: string | null
    item: RedactionAuditItem | null
    key: string
  }[] = []
  let cursor = 0
  items.forEach((item, i) => {
    const start = item[startKey]
    const end = item[endKey]
    if (start < cursor || end > text.length || end <= start) return
    if (start > cursor) {
      segments.push({ plain: text.slice(cursor, start), item: null, key: `t-${i}` })
    }
    segments.push({ plain: null, item, key: item.id })
    cursor = end
  })
  if (cursor < text.length) {
    segments.push({ plain: text.slice(cursor), item: null, key: 't-tail' })
  }
  return segments
}

interface PaneProps {
  title: string
  titleClass: string
  text: string
  items: RedactionAuditItem[]
  startKey: 'orig_start' | 'sanitized_start'
  endKey: 'orig_end' | 'sanitized_end'
  /** 左栏=true：高亮块显示原始片段（AKSK 受高敏开关控制）；右栏显示占位符 */
  originalSide: boolean
  showSensitive: boolean
  activeId: string | null
  onHover: (id: string | null) => void
  onSelect: (id: string) => void
  registerMark: (id: string, el: HTMLElement | null) => void
}

/** 单侧文本面板：等宽 + 保留换行，高亮块带统一编号角标 */
function AuditPane({
  title,
  titleClass,
  text,
  items,
  startKey,
  endKey,
  originalSide,
  showSensitive,
  activeId,
  onHover,
  onSelect,
  registerMark,
}: PaneProps) {
  const segments = useMemo(
    () => sliceSegments(text, items, startKey, endKey),
    [text, items, startKey, endKey],
  )
  const numberById = useMemo(() => {
    const map = new Map<string, number>()
    items.forEach((item, i) => map.set(item.id, i + 1))
    return map
  }, [items])

  return (
    <div className='flex min-h-0 w-1/2 min-w-0 flex-col'>
      <div
        className={
          'shrink-0 border-b px-3 py-1.5 text-[11px] font-semibold ' + titleClass
        }
      >
        {title}
      </div>
      <div className='min-h-0 flex-1 overflow-y-auto px-3 py-2'>
        <pre className='whitespace-pre-wrap break-all font-mono text-[12px] leading-6 text-slate-800'>
          {segments.map((seg) => {
            if (seg.plain !== null) return <span key={seg.key}>{seg.plain}</span>
            const item = seg.item!
            const active = activeId === item.id
            const style = CATEGORY_STYLE[item.category]
            const display = originalSide
              ? item.category === 'AKSK' && !showSensitive
                ? item.masked_preview
                : item.original_value
              : item.placeholder
            return (
              <span
                key={seg.key}
                ref={(el) => registerMark(item.id + (originalSide ? ':l' : ':r'), el)}
                data-audit-id={item.id}
                className={
                  'relative mx-0.5 inline cursor-pointer rounded px-0.5 ring-1 transition-all duration-150 ' +
                  (active ? style.markActive + ' shadow-sm' : style.mark)
                }
                onMouseEnter={() => onHover(item.id)}
                onMouseLeave={() => onHover(null)}
                onClick={() => onSelect(item.id)}
                title={
                  '#' +
                  (numberById.get(item.id) ?? '') +
                  ' ' +
                  style.label +
                  ' · ' +
                  item.placeholder
                }
              >
                <sup
                  className={
                    'mr-0.5 select-none rounded px-0.5 text-[9px] font-bold ' +
                    (active ? 'bg-white/80' : 'bg-white/60')
                  }
                >
                  #{numberById.get(item.id)}
                </sup>
                {display}
              </span>
            )
          })}
        </pre>
      </div>
    </div>
  )
}

export interface RedactionAuditModalProps {
  audit: RedactionAuditPayload
  onClose: () => void
}

export default function RedactionAuditModal({
  audit,
  onClose,
}: RedactionAuditModalProps) {
  // 高敏原文开关：默认隐藏 AKSK 明文（显示 masked_preview）
  const [showSensitive, setShowSensitive] = useState(false)
  // 当前联动高亮的映射 id（悬停临时态 + 点击锁定态合并）
  const [hoverId, setHoverId] = useState<string | null>(null)
  const [pinnedId, setPinnedId] = useState<string | null>(null)
  const activeId = hoverId ?? pinnedId
  // 左右两侧高亮 DOM 注册表（滚动定位用，仅内存 ref）
  const marksRef = useRef(new Map<string, HTMLElement | null>())
  const registerMark = useCallback((key: string, el: HTMLElement | null) => {
    if (el) marksRef.current.set(key, el)
    else marksRef.current.delete(key)
  }, [])

  const items = audit.items
  const numberById = useMemo(() => {
    const map = new Map<string, number>()
    items.forEach((item, i) => map.set(item.id, i + 1))
    return map
  }, [items])

  /** 联动定位：把左右两侧对应高亮块平滑滚动到各自视口中央 */
  const scrollToPair = useCallback((id: string) => {
    for (const side of [':l', ':r']) {
      const el = marksRef.current.get(id + side)
      el?.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' })
    }
  }, [])

  const handleSelect = useCallback(
    (id: string) => {
      setPinnedId((prev) => (prev === id ? null : id))
      scrollToPair(id)
    },
    [scrollToPair],
  )

  // Esc 关闭
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const counts = CATEGORY_ORDER.filter(
    (cat) => (audit.counts_by_type[cat] ?? 0) > 0,
  )

  return (
    <div
      className='fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4'
      role='dialog'
      aria-modal='true'
      aria-label='安全脱敏审计对比'
      onClick={onClose}
    >
      <div
        className='flex max-h-[90vh] w-full max-w-5xl flex-col overflow-hidden rounded-xl bg-white shadow-2xl'
        onClick={(e) => e.stopPropagation()}
      >
        {/* 顶部摘要条 */}
        <div className='shrink-0 border-b border-slate-200 px-4 py-3'>
          <div className='flex flex-wrap items-center gap-2'>
            <span className='text-sm font-bold text-slate-800'>
              🛡 安全脱敏审计
            </span>
            <span
              className={
                'rounded-full px-2 py-0.5 text-[11px] font-bold ' +
                (audit.total_redactions > 0
                  ? 'bg-indigo-100 text-indigo-700'
                  : 'bg-emerald-100 text-emerald-700')
              }
            >
              {audit.total_redactions > 0
                ? '已拦截 ' + audit.total_redactions + ' 处敏感资产'
                : '未检出敏感资产'}
            </span>
            {counts.map((cat) => (
              <span
                key={cat}
                className={
                  'rounded-full border px-2 py-0.5 text-[10px] font-semibold ' +
                  CATEGORY_STYLE[cat].chip
                }
              >
                {CATEGORY_STYLE[cat].label} × {audit.counts_by_type[cat]}
              </span>
            ))}
            <span className='ml-auto flex items-center gap-1 rounded-full border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-[10px] font-bold text-emerald-700'>
              <span className='h-1.5 w-1.5 rounded-full bg-emerald-500' />
              零明文外发已校验
            </span>
            <button
              className='rounded border border-slate-300 px-2 py-0.5 text-[11px] text-slate-500 hover:bg-slate-100'
              onClick={onClose}
              aria-label='关闭审计弹窗'
            >
              ✕ 关闭
            </button>
          </div>
          <div className='mt-2 flex flex-wrap items-center gap-3 text-[11px] text-slate-500'>
            <label className='flex cursor-pointer select-none items-center gap-1.5'>
              <input
                type='checkbox'
                className='h-3.5 w-3.5 accent-rose-600'
                checked={showSensitive}
                onChange={(e) => setShowSensitive(e.target.checked)}
              />
              <span className={showSensitive ? 'font-semibold text-rose-600' : ''}>
                显示高敏原文（AKSK）
              </span>
              {!showSensitive && (
                <span className='text-slate-400'>· 默认掩码预览</span>
              )}
            </label>
            <span className='text-slate-400'>
              悬停/点击任意高亮块或下方明细行，左右分栏同步定位
            </span>
          </div>
        </div>

        {audit.total_redactions === 0 ? (
          /* 零脱敏空态 */
          <div className='flex flex-1 flex-col items-center justify-center gap-2 px-6 py-14 text-center'>
            <span className='text-3xl'>✅</span>
            <p className='text-sm font-semibold text-emerald-700'>
              未检出敏感资产，本次请求安全放行
            </p>
            <p className='max-w-md text-[12px] leading-5 text-slate-400'>
              本次外发 LLM 的文本未命中任何内网 IP / Git 仓库 / 私服域名 /
              AKSK 密钥规则，原文与外发文本一致。
            </p>
          </div>
        ) : (
          <>
            {/* 主体左右分栏 50% / 50% */}
            <div className='flex min-h-0 flex-1 divide-x divide-slate-200'>
              <AuditPane
                title='本地原始输入（仅本机内存可见）'
                titleClass='border-slate-200 bg-slate-50 text-slate-600'
                text={audit.original_text}
                items={items}
                startKey='orig_start'
                endKey='orig_end'
                originalSide={true}
                showSensitive={showSensitive}
                activeId={activeId}
                onHover={setHoverId}
                onSelect={handleSelect}
                registerMark={registerMark}
              />
              <AuditPane
                title='外发 LLM 文本（零明文出境）'
                titleClass='border-emerald-200 bg-emerald-50 text-emerald-700'
                text={audit.sanitized_text}
                items={items}
                startKey='sanitized_start'
                endKey='sanitized_end'
                originalSide={false}
                showSensitive={showSensitive}
                activeId={activeId}
                onHover={setHoverId}
                onSelect={handleSelect}
                registerMark={registerMark}
              />
            </div>

            {/* 底部替换明细对照表 */}
            <div className='max-h-44 shrink-0 overflow-y-auto border-t border-slate-200'>
              <table className='w-full border-collapse text-[11px]'>
                <thead className='sticky top-0 bg-slate-50 text-left text-[10px] uppercase tracking-wide text-slate-400'>
                  <tr>
                    <th className='px-3 py-1.5 font-semibold'>序号</th>
                    <th className='px-3 py-1.5 font-semibold'>敏感类型</th>
                    <th className='px-3 py-1.5 font-semibold'>
                      原始敏感片段{!showSensitive && '（高敏已掩码）'}
                    </th>
                    <th className='px-3 py-1.5 font-semibold'>外发占位符</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => {
                    const active = activeId === item.id
                    const style = CATEGORY_STYLE[item.category]
                    const display =
                      item.category === 'AKSK' && !showSensitive
                        ? item.masked_preview
                        : item.original_value
                    return (
                      <tr
                        key={item.id}
                        className={
                          'cursor-pointer border-t border-slate-100 transition-colors ' +
                          (active ? 'bg-indigo-50' : 'hover:bg-slate-50')
                        }
                        onMouseEnter={() => setHoverId(item.id)}
                        onMouseLeave={() => setHoverId(null)}
                        onClick={() => handleSelect(item.id)}
                      >
                        <td className='px-3 py-1 font-mono font-bold text-slate-500'>
                          #{numberById.get(item.id)}
                        </td>
                        <td className='px-3 py-1'>
                          <span
                            className={
                              'rounded-full border px-1.5 py-0.5 text-[10px] font-semibold ' +
                              style.chip
                            }
                          >
                            {style.label}
                          </span>
                        </td>
                        <td className='max-w-0 truncate px-3 py-1 font-mono text-slate-700' style={{ width: '40%' }}>
                          {display}
                        </td>
                        <td className='px-3 py-1 font-mono text-indigo-700'>
                          {item.placeholder}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
