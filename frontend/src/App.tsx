import { useCallback, useEffect, useRef, useState } from 'react';
import ApprovalCenterPanel from './components/ApprovalCenterPanel';
import BatchUploadPanel from './components/BatchUploadPanel';
import DataImportModal from './components/DataImportModal';
import ErrorBoundary from './components/ErrorBoundary';
import LoginModal from './components/LoginModal';
import MetricsDashboardPanel from './components/MetricsDashboardPanel';
import PdfPanel from './components/PdfPanel';
import TicketsBoardPanel from './components/TicketsBoardPanel';
import TriagePanel, { type TriageRequest } from './components/TriagePanel';
import VulnPanel from './components/VulnPanel';
import { API_BASE_URL, fetchHitlApprovals, fetchTickets } from './api/client';
import { logout, restoreSession, useAuth, type AuthSession } from './lib/auth';
import { purgeLegacyGlobalTask, readActiveBatchTask } from './lib/batchTask';
import type { ActiveSource, Citation, VulnItem } from './types/triage';

/** 闭环：顶部轻量视图切换（工作台 / 审批 / 工单 / 效能看板） */
type WorkspaceView = 'workbench' | 'approvals' | 'tickets' | 'metrics';

const VIEW_TABS: { key: WorkspaceView; label: string }[] = [
  { key: 'workbench', label: '研判工作台' },
  { key: 'approvals', label: '待人工审批' },
  { key: 'tickets', label: '正式工单结果' },
  { key: 'metrics', label: '效能看板' },
];

const ROLE_LABEL: Record<string, string> = {
  dev_team_a: '研发',
  sec_auditor: '安全审计',
};

/** 主工作区：以 session.sessionId 作为 remount key 挂载。
 *  退出登录 / 切换账号 / 401 失效时整树卸载，内存中的对话记录、
 *  当前研判流状态（SSE 由 cleanup abort）与 Day 15 redaction_audit
 *  审计缓存全部销毁，杜绝跨租户残留信息同屏泄露。 */
function Workspace({ session }: { session: AuthSession }) {
  const [selectedVuln, setSelectedVuln] = useState<VulnItem | null>(null);
  const [triageRequest, setTriageRequest] = useState<TriageRequest | null>(null);
  const [activeSource, setActiveSource] = useState<ActiveSource | null>(null);
  // Day 19：批量上传抽屉开关（收起时面板卸载，轮询定时器/在途请求由 cleanup 清理）
  // 刷新恢复：当前租户 localStorage 有活跃任务时自动展开抽屉，
  // 避免「F5 刷新后进度条消失」——任务仍在 Worker 执行，面板挂载即恢复轮询。
  // key 按 tenantId 隔离（sbom_active_batch_task:${tenantId}），切换账号不串单。
  const [batchOpen, setBatchOpen] = useState<boolean>(
    () => readActiveBatchTask(session.user.tenant_id) !== null,
  );
  // 数据导入中心弹窗开关（header 按钮与漏洞列表空态快捷入口共用）
  const [dataImportOpen, setDataImportOpen] = useState(false);
  const nonceRef = useRef(0);

  // 闭环：当前视图 + 数据刷新信号（批量完成 / 审批成功 / SSE 落库后自增，
  // 驱动中栏列表、待审中心、工单看板与顶部角标同步重拉）
  const [view, setView] = useState<WorkspaceView>('workbench');
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [pendingCount, setPendingCount] = useState<number | null>(null);
  const [ticketCount, setTicketCount] = useState<number | null>(null);
  const bumpRefresh = useCallback(() => setRefreshNonce((n) => n + 1), []);

  // Day 19：清理 Day 17 遗留的全局 localStorage key（无租户隔离，防串单）
  useEffect(() => {
    purgeLegacyGlobalTask();
  }, []);

  // 顶部 Tab 角标：pending 待审数（琥珀）与已生效工单数（绿色），
  // 随 refreshNonce 实时重拉；组件卸载 / 会话切换时中止在途请求。
  useEffect(() => {
    const controller = new AbortController();
    fetchHitlApprovals('pending', controller.signal)
      .then((res) => setPendingCount(res.total))
      .catch(() => {
        /* 角标拉取失败静默降级为「–」，不打断主流程 */
      });
    fetchTickets(undefined, controller.signal)
      .then((res) => setTicketCount(res.total))
      .catch(() => {
        /* 同上 */
      });
    return () => controller.abort();
  }, [refreshNonce]);

  // Day 19：批量面板收起（卸载）时若任务已到终态，localStorage 活跃记录已被清除；
  // 此时补一次列表/角标刷新，避免用户在其它视图错过 onTaskFinished 信号。
  useEffect(() => {
    if (batchOpen) return;
    if (readActiveBatchTask(session.user.tenant_id) === null) {
      setRefreshNonce((n) => n + 1);
    }
  }, [batchOpen, session.user.tenant_id]);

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

  const user = session.user;
  const isAuditor = user.role === 'sec_auditor';

  return (
    <div className="flex h-screen flex-col bg-slate-100 text-slate-900">
      <header className="flex h-11 shrink-0 flex-nowrap items-center gap-2 overflow-x-auto whitespace-nowrap border-b border-slate-200 bg-white px-3">
        <h1 className="shrink-0 text-sm font-bold tracking-tight">SBOM 合规研判工作台</h1>
        <span className="hidden text-[11px] text-slate-400 2xl:block">
          漏洞去噪 · 依赖传染路径 · SSE 流式研判 · PDF 溯源高亮
        </span>
        {/* 闭环：轻量视图切换分段导航（待审琥珀角标 / 工单绿色角标实时计数） */}
        <nav className="ml-1 flex shrink-0 items-center rounded-lg border border-slate-200 bg-slate-50 p-0.5">
          {VIEW_TABS.map((t) => (
            <button
              key={t.key}
              className={
                'flex items-center gap-1.5 whitespace-nowrap rounded-md px-2 py-1 text-[11px] font-semibold transition-colors ' +
                (view === t.key
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-500 hover:text-slate-700')
              }
              onClick={() => setView(t.key)}
            >
              {t.label}
              {t.key === 'approvals' && pendingCount !== null && pendingCount > 0 && (
                <span className="rounded-full bg-amber-500 px-1.5 py-px text-[10px] font-bold tabular-nums text-white">
                  {pendingCount}
                </span>
              )}
              {t.key === 'tickets' && ticketCount !== null && ticketCount > 0 && (
                <span className="rounded-full bg-emerald-500 px-1.5 py-px text-[10px] font-bold tabular-nums text-white">
                  {ticketCount}
                </span>
              )}
            </button>
          ))}
        </nav>
        <button
          className={
            'ml-auto shrink-0 whitespace-nowrap rounded border px-2.5 py-0.5 text-[11px] font-semibold transition-colors ' +
            (dataImportOpen
              ? 'border-indigo-300 bg-indigo-50 text-indigo-700'
              : 'border-slate-300 text-slate-600 hover:bg-slate-100')
          }
          title="数据导入中心：一键导入演示基线 / 上传合规文档 / 上传 SBOM 报告"
          onClick={() => setDataImportOpen(true)}
        >
          数据导入
        </button>
        <button
          className={
            'shrink-0 whitespace-nowrap rounded border px-2.5 py-0.5 text-[11px] font-semibold transition-colors ' +
            (batchOpen
              ? 'border-sky-300 bg-sky-50 text-sky-700'
              : 'border-slate-300 text-slate-600 hover:bg-slate-100')
          }
          title="批量 SBOM 上传与分阶段实时研判进度（Celery 异步任务）"
          onClick={() => setBatchOpen((v) => !v)}
        >
          批量上传{batchOpen ? ' ▸' : ' ◂'}
        </button>
        <span className="hidden font-mono text-[10px] text-slate-300 xl:inline">{API_BASE_URL}</span>
        {/* 身份状态条：仅展示后端 /api/auth/login、/api/auth/me 返回的基础信息 */}
        <div className="flex shrink-0 items-center gap-2 border-l border-slate-200 pl-3">
          <span
            className={
              'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ' +
              (isAuditor
                ? 'border-violet-300 bg-violet-50 text-violet-700'
                : 'border-emerald-300 bg-emerald-50 text-emerald-700')
            }
            title={
              '租户：' + user.tenant_id +
              ' · 可见密级：' + user.allowed_classifications.join(' / ')
            }
          >
            <span className={'h-1.5 w-1.5 rounded-full ' + (isAuditor ? 'bg-violet-500' : 'bg-emerald-500')} />
            <span className="font-mono">{user.username}</span>
            <span className="font-normal opacity-75">
              · {user.tenant_id} / {ROLE_LABEL[user.role] ?? user.role}
            </span>
          </span>
          <button
            className="rounded border border-slate-300 px-2 py-0.5 text-[11px] text-slate-500 hover:bg-slate-100"
            title="退出当前账号并回到登录框（对话记录与审计缓存同步清空）"
            onClick={logout}
          >
            切换账号
          </button>
          <button
            className="rounded border border-rose-200 bg-rose-50 px-2 py-0.5 text-[11px] font-semibold text-rose-600 hover:bg-rose-100"
            title="清空登录态与全部会话内存数据"
            onClick={logout}
          >
            退出登录
          </button>
        </div>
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
        {view === 'workbench' && (
          <>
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
                  refreshNonce={refreshNonce}
                  onOpenDataImport={() => setDataImportOpen(true)}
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
                  onWorkflowChanged={bumpRefresh}
                  onOpenTickets={() => setView('tickets')}
                />
              </ErrorBoundary>
            </section>
          </>
        )}
        {view === 'approvals' && (
          <section className="min-w-0 flex-1">
            <ErrorBoundary label="待人工审批中心">
              <ApprovalCenterPanel refreshNonce={refreshNonce} onResolved={bumpRefresh} />
            </ErrorBoundary>
          </section>
        )}
        {view === 'tickets' && (
          <section className="min-w-0 flex-1">
            <ErrorBoundary label="正式工单结果看板">
              <TicketsBoardPanel refreshNonce={refreshNonce} />
            </ErrorBoundary>
          </section>
        )}
        {view === 'metrics' && (
          <section className="min-w-0 flex-1">
            <ErrorBoundary label="研判效能看板">
              <MetricsDashboardPanel refreshNonce={refreshNonce} />
            </ErrorBoundary>
          </section>
        )}
        {batchOpen && (
          <section className="w-[320px] shrink-0 border-l border-slate-200">
            <ErrorBoundary label="批量上传进度面板">
              <BatchUploadPanel tenantId={session.user.tenant_id} onTaskFinished={bumpRefresh} />
            </ErrorBoundary>
          </section>
        )}
      </main>
      {dataImportOpen && (
        <DataImportModal
          user={user}
          onClose={() => setDataImportOpen(false)}
          onImported={bumpRefresh}
        />
      )}
    </div>
  );
}

/** 登录门禁：无会话时只渲染登录框（工作区不挂载，任何业务接口不会被触发）；
 *  会话存在时挂载工作区；任意接口 401 -> session 清空 -> 工作区卸载 + 登录框弹出。 */
export default function App() {
  const { session, expired } = useAuth();

  // 刷新页面后用 sessionStorage 中的 Token 真实调用 GET /api/auth/me 验签
  useEffect(() => {
    void restoreSession();
  }, []);

  if (!session) {
    return (
      <div className="flex h-screen flex-col items-center justify-center bg-slate-100">
        <h1 className="mb-1 text-lg font-bold tracking-tight text-slate-700">
          SBOM 合规研判工作台
        </h1>
        <p className="text-[12px] text-slate-400">请先登录后使用漏洞研判与合规审计功能</p>
        <LoginModal expired={expired} />
      </div>
    );
  }

  return <Workspace key={session.sessionId} session={session} />;
}
