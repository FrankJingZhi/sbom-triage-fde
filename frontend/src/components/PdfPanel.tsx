import { useEffect, useRef, useState } from 'react';
import { Document, Page } from 'react-pdf';
import { fetchDocumentPdf } from '../api/client';
import type { ActiveSource } from '../types/triage';

interface PdfPanelProps {
  source: ActiveSource | null;
}

const MIN_SCALE = 0.5;
const MAX_SCALE = 2.5;
const SCALE_STEP = 0.25;

function pct(value: number): string {
  return (value * 100).toFixed(3) + '%';
}

/** 左栏：PDF 溯源高亮预览器（归一化 bbox -> 百分比绝对定位高亮层） */
export default function PdfPanel({ source }: PdfPanelProps) {
  const [numPages, setNumPages] = useState(0);
  const [pageNumber, setPageNumber] = useState(1);
  const [scale, setScale] = useState(1.0);
  const [debug, setDebug] = useState(true);
  const [focusKey, setFocusKey] = useState(0);
  const [pageReady, setPageReady] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  // Day 12：PDF 经 authFetch 携带 Bearer Token 拉取为字节流（内存态，绝不落 Storage），
  // react-pdf 以 { data } 渲染，避免裸 URL 请求缺失 Authorization 头
  const [pdfData, setPdfData] = useState<ArrayBuffer | null>(null);
  const highlightRef = useRef<HTMLDivElement | null>(null);

  const docName = source?.doc_name ?? null;

  // 文档切换：鉴权拉取 PDF 字节流；组件卸载 / 换文档时丢弃过期响应
  useEffect(() => {
    if (!docName) {
      setPdfData(null);
      return;
    }
    let cancelled = false;
    setPdfData(null);
    setLoadError(null);
    setNumPages(0);
    fetchDocumentPdf(docName)
      .then((data) => {
        if (!cancelled) setPdfData(data);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setLoadError(err instanceof Error ? err.message : String(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [docName]);

  // 激活溯源变化：切换文档/页码，并触发一次聚焦动效
  useEffect(() => {
    if (!source) return;
    setPageNumber(source.page_num);
    setPageReady(false);
    setFocusKey((k) => k + 1);
  }, [source]);

  // 页面渲染完成后，把高亮框滚动到视口中央
  useEffect(() => {
    if (!pageReady || !source) return;
    highlightRef.current?.scrollIntoView({
      behavior: 'smooth',
      block: 'center',
      inline: 'center',
    });
  }, [pageReady, focusKey, source]);

  const bbox =
    source && source.page_num === pageNumber ? source.bbox : null;

  return (
    <div className="flex h-full min-h-0 flex-col bg-slate-50">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 bg-white px-3 py-2 text-xs">
        <span className="font-semibold text-slate-700">PDF 溯源</span>
        <span className="max-w-40 truncate text-slate-400" title={docName ?? ''}>
          {docName ?? '未选择文档'}
        </span>
        <div className="ml-auto flex items-center gap-1">
          <button
            className="rounded border border-slate-300 px-2 py-0.5 hover:bg-slate-100 disabled:opacity-40"
            disabled={!docName || pageNumber <= 1}
            onClick={() => setPageNumber((p) => Math.max(1, p - 1))}
          >
            上一页
          </button>
          <span className="tabular-nums text-slate-500">
            {docName ? pageNumber : '-'} / {numPages || '-'}
          </span>
          <button
            className="rounded border border-slate-300 px-2 py-0.5 hover:bg-slate-100 disabled:opacity-40"
            disabled={!docName || (numPages > 0 && pageNumber >= numPages)}
            onClick={() => setPageNumber((p) => p + 1)}
          >
            下一页
          </button>
          <button
            className="rounded border border-slate-300 px-2 py-0.5 hover:bg-slate-100 disabled:opacity-40"
            disabled={scale <= MIN_SCALE}
            onClick={() => setScale((s) => Math.max(MIN_SCALE, s - SCALE_STEP))}
          >
            −
          </button>
          <span className="w-10 text-center tabular-nums text-slate-500">
            {Math.round(scale * 100)}%
          </span>
          <button
            className="rounded border border-slate-300 px-2 py-0.5 hover:bg-slate-100 disabled:opacity-40"
            disabled={scale >= MAX_SCALE}
            onClick={() => setScale((s) => Math.min(MAX_SCALE, s + SCALE_STEP))}
          >
            +
          </button>
          <button
            className={
              'rounded border px-2 py-0.5 ' +
              (debug
                ? 'border-amber-400 bg-amber-50 text-amber-700'
                : 'border-slate-300 text-slate-500 hover:bg-slate-100')
            }
            onClick={() => setDebug((d) => !d)}
            title="坐标调试开关"
          >
            调试
          </button>
        </div>
      </div>

      {debug && source && (
        <div className="border-b border-amber-200 bg-amber-50 px-3 py-1 font-mono text-[11px] text-amber-800">
          [{source.index}] {source.doc_name} · p{source.page_num} · bbox=[
          {source.bbox.map((v) => v.toFixed(3)).join(', ')}]
        </div>
      )}

      <div className="min-h-0 flex-1 overflow-auto bg-slate-200/70 p-4">
        {!docName ? (
          <div className="flex h-full items-center justify-center text-center text-sm text-slate-400">
            <p>
              点击右栏回答中的 [n] 角标或溯源标签，
              <br />
              在此定位合规原文并高亮对应条款。
            </p>
          </div>
        ) : loadError ? (
          <div className="py-16 text-center text-sm text-rose-500">
            PDF 加载失败：{loadError}
          </div>
        ) : !pdfData ? (
          <div className="py-16 text-center text-sm text-slate-400">PDF 加载中…</div>
        ) : (
          <Document
            key={docName}
            file={pdfData}
            onLoadSuccess={(pdf) => {
              setNumPages(pdf.numPages);
              setLoadError(null);
            }}
            onLoadError={(err) => setLoadError(err.message)}
            loading={
              <div className="py-16 text-center text-sm text-slate-400">PDF 加载中…</div>
            }
          >
            {loadError ? (
              <div className="py-16 text-center text-sm text-rose-500">
                PDF 加载失败：{loadError}
              </div>
            ) : (
              <div className="relative mx-auto w-fit shadow-lg">
                <Page
                  pageNumber={pageNumber}
                  scale={scale}
                  renderTextLayer={false}
                  renderAnnotationLayer={false}
                  onRenderSuccess={() => setPageReady(true)}
                  loading={
                    <div className="h-96 w-72 animate-pulse bg-white" aria-label="页面渲染中" />
                  }
                />
                {bbox && (
                  <div
                    key={focusKey}
                    ref={highlightRef}
                    className="pointer-events-none absolute rounded-sm border-2 border-amber-500 bg-amber-400/25"
                    style={{
                      left: pct(bbox[0]),
                      top: pct(bbox[1]),
                      width: pct(bbox[2] - bbox[0]),
                      height: pct(bbox[3] - bbox[1]),
                      animation: 'highlight-pop 0.9s ease-out 1',
                    }}
                  />
                )}
              </div>
            )}
          </Document>
        )}
      </div>
    </div>
  );
}
