import { useEffect, useState } from 'react';
import { fetchVulns } from '../api/client';
import type { DepScope, VulnItem, VulnListResponse } from '../types/triage';

interface VulnPanelProps {
  selectedId: number | null;
  onSelect: (vuln: VulnItem) => void;
  onTriage: (vuln: VulnItem) => void;
}

type ScopeTab = 'all' | DepScope;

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

/** 中栏：SBOM 漏洞列表 + 去噪统计 + 依赖传染路径 */
export default function VulnPanel({ selectedId, onSelect, onTriage }: VulnPanelProps) {
  const [tab, setTab] = useState<ScopeTab>('all');
  const [data, setData] = useState<VulnListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetchVulns(tab === 'all' ? undefined : tab)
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
  }, [tab]);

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
        <div className="mt-2 flex gap-1">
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
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {loading && <div className="p-4 text-center text-xs text-slate-400">漏洞列表加载中…</div>}
        {error && <div className="p-4 text-center text-xs text-rose-500">{error}</div>}
        {!loading && !error && data?.items.length === 0 && (
          <div className="p-4 text-center text-xs text-slate-400">该筛选条件下暂无漏洞</div>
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
                <span className="ml-auto shrink-0 text-slate-400">
                  {vuln.fixed_version ? '修复 ' + vuln.fixed_version : '暂无修复'}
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
