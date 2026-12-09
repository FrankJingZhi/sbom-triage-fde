import { useCallback, useEffect, useRef, useState } from 'react';
import ErrorBoundary from './components/ErrorBoundary';
import PdfPanel from './components/PdfPanel';
import TriagePanel, { type TriageRequest } from './components/TriagePanel';
import VulnPanel from './components/VulnPanel';
import { API_BASE_URL } from './api/client';
import type { ActiveSource, Citation, VulnItem } from './types/triage';

export default function App() {
  const [selectedVuln, setSelectedVuln] = useState<VulnItem | null>(null);
  const [triageRequest, setTriageRequest] = useState<TriageRequest | null>(null);
  const [activeSource, setActiveSource] = useState<ActiveSource | null>(null);
  const nonceRef = useRef(0);

  // Day 9：监听浏览器 online/offline，离线时顶部横幅提示（保留本地视图不清空）
  const [online, setOnline] = useState<boolean>(() =>
    typeof navigator === 'undefined' ? true : navigator.onLine,
  );
  useEffect(() => {
    const goOnline = () => setOnline(true);
    const goOffline = () => setOnline(false);
    window.addEventListener('online', goOnline);
    window.addEventListener('offline', goOffline);
    return () => {
      window.removeEventListener('online', goOnline);
      window.removeEventListener('offline', goOffline);
    };
  }, []);

  // 角标/溯源标签点击：切换文档 + 跳页 + 高亮；同页重复点击靠 nonce 重放聚焦动效
  const handleCitationClick = useCallback((citation: Citation) => {
    nonceRef.current += 1;
    setActiveSource({
      index: citation.index,
      doc_name: citation.doc_name,
      page_num: citation.page_num,
      bbox: citation.bbox,
      nonce: nonceRef.current,
    });
  }, []);

  const handleTriage = useCallback((vuln: VulnItem) => {
    setSelectedVuln(vuln);
    nonceRef.current += 1;
    setTriageRequest({ vuln, nonce: nonceRef.current });
  }, []);

  const handleRerun = useCallback(() => {
    if (!selectedVuln) return;
    nonceRef.current += 1;
    setTriageRequest({ vuln: selectedVuln, nonce: nonceRef.current });
  }, [selectedVuln]);

  // 手动提问：以选中/当前研判漏洞为上下文，携带 question 发起 SSE
  const handleManualSend = useCallback((vuln: VulnItem, question: string) => {
    setSelectedVuln(vuln);
    nonceRef.current += 1;
    setTriageRequest({ vuln, nonce: nonceRef.current, question });
  }, []);

  return (
    <div className="flex h-screen flex-col bg-slate-100 text-slate-900">
      <header className="flex h-11 shrink-0 items-center gap-3 border-b border-slate-200 bg-white px-4">
        <h1 className="text-sm font-bold tracking-tight">SBOM 合规研判工作台</h1>
        <span className="text-[11px] text-slate-400">
          漏洞去噪 · 依赖传染路径 · SSE 流式研判 · PDF 溯源高亮
        </span>
        <span className="ml-auto font-mono text-[10px] text-slate-300">{API_BASE_URL}</span>
      </header>
      {!online && (
        <div
          className="flex shrink-0 items-center gap-2 border-b border-amber-300 bg-amber-100 px-4 py-1.5 text-[12px] font-semibold text-amber-900"
          role="alert"
        >
          <span className="h-2 w-2 animate-pulse rounded-full bg-amber-500" />
          当前处于离线模式（Offline），已保留本地视图，恢复网络后可重试
        </div>
      )}
      <main className="flex min-h-0 flex-1">
        <section className="w-[38%] min-w-0 border-r border-slate-200">
          <ErrorBoundary label="PDF 溯源面板">
            <PdfPanel source={activeSource} />
          </ErrorBoundary>
        </section>
        <section className="w-[30%] min-w-0 border-r border-slate-200">
          <ErrorBoundary label="漏洞列表面板">
            <VulnPanel
              selectedId={selectedVuln?.id ?? null}
              onSelect={setSelectedVuln}
              onTriage={handleTriage}
            />
          </ErrorBoundary>
        </section>
        <section className="min-w-0 flex-1">
          <ErrorBoundary label="AI 研判面板">
            <TriagePanel
              request={triageRequest}
              selectedVuln={selectedVuln}
              activeIndex={activeSource?.index ?? null}
              onCitationClick={handleCitationClick}
              onManualSend={handleManualSend}
              onRerun={handleRerun}
            />
          </ErrorBoundary>
        </section>
      </main>
    </div>
  );
}
