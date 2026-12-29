import { useEffect, useState } from 'react';
import { fetchVulns } from '../api/client';
import type {
  DepScope,
  VulnItem,
  VulnListResponse,
  WorkflowFilter,
  WorkflowStatus,
} from '../types/triage';

interface VulnPanelProps {
  selectedId: number | null;
  onSelect: (vuln: VulnItem) => void;
  onTriage: (vuln: VulnItem) => void;
  /** 闭环：父级刷新信号（批量研判完成 / 人工审批成功后自增，触发列表重拉） */
  refreshNonce?: number;
  /** 数据导入中心：漏洞列表为空时的快捷入口（可选，未传则不渲染按钮） */
  onOpenDataImport?: () => void;
}

type ScopeTab = 'all' | DepScope;

/** 闭环：workflow_status 状态徽章（颜色语义与顶部 Tab / 决策卡片一致） */
const WORKFLOW_META: Record<WorkflowStatus, { label: string; cls: string }> = {
  untriaged: { label: '待研判', cls: 'border-slate-300 bg-slate-100 text-slate-600' },
  pending_approval: { label: '待人工审批', cls: 'border-amber-300 bg-amber-50 text-amber-700' },
  ticketed: { label: '已建工单', cls: 'border-emerald-300 bg-emerald-50 text-emerald-700' },
  ignored_dev: { label: '开发期已去噪', cls: 'border-slate-200 bg-slate-50 text-slate-400' },
};

/** 已建工单徽章细分：自动放行 / 人工审批（approval_source） */
function ticketedLabel(vuln: VulnItem): string {
  if (vuln.workflow_status !== 'ticketed') return WORKFLOW_META[vuln.workflow_status].label;
  return vuln.approval_source === 'auto_approved' ? '已建工单（自动）' : '已建工单（人工）';
}

const WORKFLOW_TABS: { key: WorkflowFilter; label: string }[] = [
  { key: 'todo', label: '待处理' },
  { key: 'done', label: '已处理' },
  { key: 'all', label: '全部' },
];

const SCOPE_META: Record<DepScope, { label: string; short: string; dot: string; badge: string; node: string }> = {
  runtime_direct: {
    label: '运行态直接依赖',
    short: '直接',
    dot: 'bg-rose-500',
    badge: 'bg-rose-50 text-rose-700 border-rose-200',
    node: 'border-rose-300 bg-rose-50 text-rose-700',
  },
  runtime_transitive: {
    label: '运行态传递依赖',
    short: '传递',
    dot: 'bg-amber-500',
    badge: 'bg-amber-50 text-amber-700 border-amber-200',
    node: 'border-amber-300 bg-amber-50 text-amber-700',
  },
  dev_only: {
    label: '仅开发依赖',
    short: '仅开发',
    dot: 'bg-emerald-500',
    badge: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    node: 'border-emerald-300 bg-emerald-50 text-emerald-700',
  },
};

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: 'bg-rose-600 text-white',
  HIGH: 'bg-orange-500 text-white',
  MEDIUM: 'bg-amber-400 text-amber-950',
  LOW: 'bg-sky-100 text-sky-700',
  UNKNOWN: 'bg-slate-200 text-slate-600',
};

function severityBadge(severity: string): string {
  return SEVERITY_BADGE[severity.toUpperCase()] ?? SEVERITY_BADGE.UNKNOWN;
}

/** 依赖传染路径：root -> … -> 漏洞组件，箭头串联，颜色区分依赖范围 */
function ChainView({ vuln }: { vuln: VulnItem }) {
  const scope = vuln.dep_scope;
  const terminalCls = scope ? SCOPE_META[scope].node : 'border-slate-300 bg-slate-50 text-slate-600';
  const chain = vuln.dependency_chain.length > 0 ? vuln.dependency_chain : ['root', vuln.pkg_name];
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {chain.map((node, i) => {
        const isLast = i === chain.length - 1;
        const isRoot = i === 0;
        const cls = isRoot
          ? 'border-slate-300 bg-slate-100 text-slate-600'
          : isLast
            ? terminalCls
            : node === '…'
              ? 'border-dashed border-slate-300 bg-white text-slate-400'
              : 'border-slate-300 bg-white text-slate-600';
        return (
          <span key={i} className="flex items-center gap-1.5">
            {i > 0 && <span className="text-slate-400">→</span>}
            <span
              className={'rounded border px-1.5 py-0.5 font-mono text-[11px] ' + cls}
              title={node === '…' ? '存在未知传递层级（扫描报告未提供完整链路）' : node}
            >
              {node}
            </span>
          </span>
        );
      })}
    </div>
  );
}

/** 中栏：SBOM 漏洞列表 + 去噪统计 + 依赖传染路径 + 闭环工作流状态分流 */
export default function VulnPanel({
  selectedId,
  onSelect,
  onTriage,
  refreshNonce = 0,
  onOpenDataImport,
}: VulnPanelProps) {
  const [tab, setTab] = useState<ScopeTab>('all');
  // 闭环：处理状态筛选，默认「待处理」（workflow_filter=todo）
  const [workflowTab, setWorkflowTab] = useState<WorkflowFilter>('todo');
  const [data, setData] = useState<VulnListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetchVulns(tab === 'all' ? undefined : tab, workflowTab)
      .then((res) => {
        if (!cancelled) setData(res);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [tab, workflowTab, refreshNonce]);

  const selected = data?.items.find((v) => v.id === selectedId) ?? null;
  const counts = data?.scope_counts;

  const tabs: { key: ScopeTab; label: string }[] = [
    { key: 'all', label: '全部' },
    { key: 'runtime_direct', label: '直接' },
    { key: 'runtime_transitive', label: '传递' },
    { key: 'dev_only', label: '仅开发' },
  ];

  return (
    <div className="flex h-full min-h-0 flex-col bg-white">
      <div className="border-b border-slate-200 px-3 py-2">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold text-slate-700">SBOM 漏洞 · 去噪统计</span>
          {data && <span className="text-[11px] text-slate-400">当前 {data.total} 条</span>}
        </div>
        <div className="mt-1.5 grid grid-cols-3 gap-1.5">
          {(Object.keys(SCOPE_META) as DepScope[]).map((scope) => (
            <div
              key={scope}
              className={'rounded border px-2 py-1 ' + SCOPE_META[scope].badge}
              title={SCOPE_META[scope].label}
            >
              <div className="text-[10px] opacity-80">{SCOPE_META[scope].label}</div>
              <div className="text-sm font-bold tabular-nums">{counts ? counts[scope] : '–'}</div>
            </div>
          ))}
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1">
          <div className="flex gap-1">
            {tabs.map((t) => (
              <button
                key={t.key}
                className={
                  'rounded-full px-2.5 py-0.5 text-[11px] ' +
                  (tab === t.key
                    ? 'bg-slate-800 text-white'
                    : 'bg-slate-100 text-slate-500 hover:bg-slate-200')
                }
                onClick={() => setTab(t.key)}
              >
                {t.label}
              </button>
            ))}
          </div>
          {/* 闭环：处理状态筛选（对接后端 workflow_filter=todo|done|all） */}
          <div className="flex items-center gap-1 border-l border-slate-200 pl-3">
            {WORKFLOW_TABS.map((t) => (
              <button
                key={t.key}
                className={
                  'rounded-full px-2.5 py-0.5 text-[11px] ' +
                  (workflowTab === t.key
                    ? 'bg-indigo-600 text-white'
                    : 'bg-indigo-50 text-indigo-500 hover:bg-indigo-100')
                }
                title={
                  t.key === 'todo'
                    ? '待研判 + 待人工审批（workflow_filter=todo）'
                    : t.key === 'done'
                      ? '已建工单 + 开发期已去噪（workflow_filter=done）'
                      : '全部漏洞（workflow_filter=all）'
                }
                onClick={() => setWorkflowTab(t.key)}
              >
                {t.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {loading && <div className="p-4 text-center text-xs text-slate-400">漏洞列表加载中…</div>}
        {error && <div className="p-4 text-center text-xs text-rose-500">{error}</div>}
        {!loading && !error && data?.items.length === 0 && (
          <div className="p-4 text-center text-xs text-slate-400">该筛选条件下暂无漏洞</div>
        )}
        {!loading && !error && data?.total === 0 && onOpenDataImport && (
          <div className="px-4 pb-4 text-center">
            <button
              className="rounded bg-indigo-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-indigo-500"
              title="一键导入演示基线数据，或上传合规文档 / SBOM 扫描报告"
              onClick={onOpenDataImport}
            >
              打开数据导入中心
            </button>
          </div>
        )}
        {data?.items.map((vuln) => {
          const scope = vuln.dep_scope;
          const active = vuln.id === selectedId;
          return (
            <button
              key={vuln.id}
              className={
                'block w-full border-b border-slate-100 px-3 py-2 text-left hover:bg-slate-50 ' +
                (active ? 'bg-indigo-50/70 hover:bg-indigo-50/70' : '')
              }
              onClick={() => onSelect(vuln)}
            >
              <div className="flex items-center gap-2">
                <span
                  className={'h-2 w-2 shrink-0 rounded-full ' + (scope ? SCOPE_META[scope].dot : 'bg-slate-300')}
                  title={scope ? SCOPE_META[scope].label : '依赖范围未知'}
                />
                <span className="truncate font-mono text-xs font-semibold text-slate-800">
                  {vuln.cve_id}
                </span>
                {/* 闭环：workflow_status 状态徽章 */}
                <span
                  className={
                    'shrink-0 rounded border px-1.5 py-px text-[10px] font-semibold ' +
                    WORKFLOW_META[vuln.workflow_status].cls
                  }
                  title={
                    vuln.workflow_status === 'ticketed' && vuln.ticket_id !== null
                      ? '正式工单 #' + vuln.ticket_id +
                        (vuln.final_target_version ? ' · 目标版本 ' + vuln.final_target_version : '')
                      : WORKFLOW_META[vuln.workflow_status].label
                  }
                >
                  {ticketedLabel(vuln)}
                </span>
                <span
                  className={'ml-auto shrink-0 rounded px-1.5 py-px text-[10px] font-bold ' + severityBadge(vuln.severity)}
                >
                  {vuln.severity}
                </span>
              </div>
              <div className="mt-0.5 flex items-center gap-2 pl-4 text-[11px] text-slate-500">
                <span className="truncate font-mono">
                  {vuln.pkg_name}@{vuln.installed_version}
                </span>
                {/* 闭环：明确标注为扫描器原始参考数据（非 AI 研判结论） */}
                <span
                  className="ml-auto shrink-0 text-slate-400"
                  title="扫描器原始数据（仅供参考）；最终处置以 AI 研判 + 人工审批生成的正式工单为准"
                >
                  {vuln.fixed_version ? '参考修复 ' + vuln.fixed_version : '扫描无补丁'}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {selected && (
        <div className="border-t border-slate-200 bg-slate-50 px-3 py-2.5">
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs font-bold text-slate-800">{selected.cve_id}</span>
            {selected.dep_scope && (
              <span
                className={'rounded border px-1.5 py-px text-[10px] ' + SCOPE_META[selected.dep_scope].badge}
              >
                {SCOPE_META[selected.dep_scope].label}
              </span>
            )}
            <button
              className="ml-auto rounded bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-500"
              onClick={() => onTriage(selected)}
            >
              发起 AI 合规研判
            </button>
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            依赖传染路径（{selected.pkg_name}@{selected.installed_version}）：
          </div>
          <div className="mt-1">
            <ChainView vuln={selected} />
          </div>
          <div className="mt-1.5 flex gap-3 text-[10px] text-slate-400">
            <span className="flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-rose-500" /> 直接依赖
            </span>
            <span className="flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-amber-500" /> 传递依赖
            </span>
            <span className="flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" /> 仅开发
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
