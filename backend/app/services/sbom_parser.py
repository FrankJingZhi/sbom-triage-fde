"""Trivy SBOM JSON 确定性解析器：依赖范围三分类去噪 + 同扫描去重。

职责：
  1. 强制 UTF-8 读取 Trivy JSON，入口 Sanity Check（Results 为空 / 有效漏洞为 0
     时抛 ValueError，绝不静默返回空列表）；
  2. 基于同一 Result 内 Packages[] 建立包索引（ID 与 (Name, Version) 双键），
     将每条 Vulnerability 确定性地分类为三种 dep_scope 之一：
       - dev_only            包元数据 Dev is True（Trivy 已将 Dev 传播到
                             devDependencies 传递链路，indirect 开发包同样带标记）
       - runtime_direct      Relationship == "direct" 的非开发依赖
       - runtime_transitive  Relationship == "indirect" 或其余嵌套传递依赖
  3. 包索引缺失时（部分 Trivy 扫描模式不输出 Packages 级元数据）执行确定性
     回退：基于 PkgPath 中的开发链路标记判定 dev_only，否则保守归为
     runtime_transitive（不冒充 direct），并逐条计入 fallback_count；
  4. 同一扫描内按 (cve_id, pkg_name, installed_version, pkg_path) 去重，
     冲突时按风险优先级保留：runtime_direct > runtime_transitive > dev_only，
     同优先级保留先出现的记录（结果与输入顺序确定相关，可复现）。

字段语义与 backend/db/init.sql 的 sbom_vulns 对齐：
  cve_id / pkg_name / installed_version / fixed_version / severity /
  pkg_path / dep_scope / raw_json（原始漏洞 dict 原样保留）。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# --- dep_scope 枚举与去重优先级 ------------------------------------------
DEP_SCOPE_RUNTIME_DIRECT = "runtime_direct"
DEP_SCOPE_RUNTIME_TRANSITIVE = "runtime_transitive"
DEP_SCOPE_DEV_ONLY = "dev_only"

# 去重冲突时的保留优先级：数值越小风险越高、越优先保留
_SCOPE_PRIORITY: dict[str, int] = {
    DEP_SCOPE_RUNTIME_DIRECT: 0,
    DEP_SCOPE_RUNTIME_TRANSITIVE: 1,
    DEP_SCOPE_DEV_ONLY: 2,
}

# PkgPath 回退判定用的开发链路标记（小写包含匹配，确定性规则）
_DEV_PATH_MARKERS: tuple[str, ...] = (
    "node_modules/.bin",
    "devdependencies",
    "/dev/",
    "/test/",
    "/tests/",
    "/__tests__/",
    ".dev.",
)

# 一条有效漏洞记录必须具备的 Trivy 字段
_REQUIRED_VULN_FIELDS: tuple[str, ...] = (
    "VulnerabilityID",
    "PkgName",
    "InstalledVersion",
    "Severity",
)


@dataclass
class ParsedVuln:
    """一条解析后的漏洞记录，字段与 sbom_vulns 列一一对应（scan_id 由入库侧补充）。"""

    cve_id: str                      # -> cve_id
    pkg_name: str                    # -> pkg_name
    installed_version: str           # -> installed_version
    fixed_version: str | None        # -> fixed_version（Trivy 可能缺省）
    severity: str                    # -> severity（统一大写）
    pkg_path: str | None             # -> pkg_path（Trivy 部分模式无 PkgPath，允许为空）
    dep_scope: str                   # -> dep_scope（三分类枚举）
    raw_json: dict[str, Any]         # -> raw_json（原始漏洞 dict，原样保留）


@dataclass
class ParseStats:
    """解析统计摘要：供入库脚本打印与调用方审计。"""

    raw_count: int = 0                                   # 报告中原始漏洞条目总数
    valid_count: int = 0                                 # 通过字段校验的条目数
    invalid_count: int = 0                               # 缺少必备字段被跳过的条目数
    deduped_count: int = 0                               # 去重后保留的记录数
    dropped_duplicates: int = 0                          # 去重丢弃的条目数
    unique_cve_count: int = 0                            # 去重后唯一 CVE 数
    fallback_count: int = 0                              # 走 PkgPath 回退分类的记录数
    dep_scope_counts: dict[str, int] = field(default_factory=dict)
    severity_counts: dict[str, int] = field(default_factory=dict)


@dataclass
class SbomParseResult:
    """解析产物：结构化记录列表 + 统计摘要。"""

    records: list[ParsedVuln]
    stats: ParseStats


def _build_package_index(packages: list[dict[str, Any]]) -> tuple[
    dict[str, dict[str, Any]], dict[tuple[str, str], dict[str, Any]]
]:
    """同一 Result 内的包索引：ID 主键 + (Name, Version) 备用键。

    同键冲突时保留先出现的包（Trivy 同一 Result 内 ID 唯一，冲突仅可能
    出现在异常报告中，保留策略确保确定性）。
    """
    by_id: dict[str, dict[str, Any]] = {}
    by_name_version: dict[tuple[str, str], dict[str, Any]] = {}
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        pkg_id = pkg.get("ID")
        if isinstance(pkg_id, str) and pkg_id:
            by_id.setdefault(pkg_id, pkg)
        name, version = pkg.get("Name"), pkg.get("Version")
        if isinstance(name, str) and name and isinstance(version, str) and version:
            by_name_version.setdefault((name, version), pkg)
    return by_id, by_name_version


def _classify_scope(pkg: dict[str, Any] | None, vuln: dict[str, Any]) -> tuple[str, bool]:
    """确定性三分类。返回 (dep_scope, 是否走了回退逻辑)。

    主路径：包元数据 Dev / Relationship；
    回退路径：包索引缺失时基于 PkgPath 开发链路标记，无标记则保守归为
    runtime_transitive（宁可高估运行态范围，也不冒充 direct / 静默漏记）。
    """
    if pkg is not None:
        if pkg.get("Dev") is True:
            return DEP_SCOPE_DEV_ONLY, False
        if pkg.get("Relationship") == "direct":
            return DEP_SCOPE_RUNTIME_DIRECT, False
        # indirect 或其余嵌套传递依赖
        return DEP_SCOPE_RUNTIME_TRANSITIVE, False

    # --- 回退：缺少 Packages 级元数据 ---
    pkg_path = vuln.get("PkgPath")
    if isinstance(pkg_path, str) and pkg_path:
        lowered = pkg_path.lower()
        if any(marker in lowered for marker in _DEV_PATH_MARKERS):
            return DEP_SCOPE_DEV_ONLY, True
    return DEP_SCOPE_RUNTIME_TRANSITIVE, True


def _is_valid_vuln(vuln: dict[str, Any]) -> bool:
    """必备字段校验：任一缺失或为空即视为无效条目。"""
    for key in _REQUIRED_VULN_FIELDS:
        value = vuln.get(key)
        if not isinstance(value, str) or not value.strip():
            return False
    return True


def parse_trivy_report(file_path: str | Path) -> SbomParseResult:
    """解析 Trivy JSON 报告：三分类去噪 + 同扫描去重 + 统计摘要。

    Args:
        file_path: Trivy JSON 报告路径。

    Returns:
        SbomParseResult：records 为去重后的结构化记录（保留原始 dict），
        stats 为统计摘要。

    Raises:
        FileNotFoundError: 报告文件不存在。
        ValueError: JSON 非法 / Results 为空 / 有效漏洞记录数为 0。
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Trivy 报告文件不存在：{path}")

    # 强制 UTF-8 读取，避免 Windows 默认 GBK 解码报错
    with path.open("r", encoding="utf-8") as fp:
        report = json.load(fp)
    if not isinstance(report, dict):
        raise ValueError(f"Trivy 报告顶层必须是 JSON 对象：{path}")

    results = report.get("Results")
    if not isinstance(results, list) or not results:
        raise ValueError(f"Trivy 报告 Results 为空，无法解析：{path}")

    stats = ParseStats()
    # 去重表：key -> (优先级, 记录)；同优先级保留先出现者
    dedup: dict[tuple[str, str, str, str | None], tuple[int, ParsedVuln]] = {}

    for result in results:
        if not isinstance(result, dict):
            continue
        packages = result.get("Packages") or []
        by_id, by_name_version = _build_package_index(packages)
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            stats.raw_count += 1
            if not _is_valid_vuln(vuln):
                stats.invalid_count += 1
                continue
            stats.valid_count += 1

            # 先按 PkgID 精确匹配，再按 (PkgName, InstalledVersion) 兜底
            pkg = by_id.get(vuln.get("PkgID")) or by_name_version.get(
                (vuln["PkgName"], vuln["InstalledVersion"])
            )
            dep_scope, used_fallback = _classify_scope(pkg, vuln)
            if used_fallback:
                stats.fallback_count += 1

            fixed = vuln.get("FixedVersion")
            pkg_path = vuln.get("PkgPath")
            record = ParsedVuln(
                cve_id=vuln["VulnerabilityID"],
                pkg_name=vuln["PkgName"],
                installed_version=vuln["InstalledVersion"],
                fixed_version=fixed if isinstance(fixed, str) and fixed else None,
                severity=vuln["Severity"].upper(),
                pkg_path=pkg_path if isinstance(pkg_path, str) and pkg_path else None,
                dep_scope=dep_scope,
                raw_json=vuln,
            )

            key = (
                record.cve_id,
                record.pkg_name,
                record.installed_version,
                record.pkg_path,
            )
            priority = _SCOPE_PRIORITY[dep_scope]
            existing = dedup.get(key)
            if existing is None:
                dedup[key] = (priority, record)
            elif priority < existing[0]:
                # 风险更高的 scope 覆盖低优先级记录
                dedup[key] = (priority, record)
                stats.dropped_duplicates += 1
            else:
                stats.dropped_duplicates += 1

    # 出口 Sanity Check：有效记录为 0 直接报错，严禁静默返回空列表
    if stats.valid_count == 0:
        raise ValueError(
            f"Trivy 报告有效漏洞记录数为 0（原始条目 {stats.raw_count}，"
            f"无效条目 {stats.invalid_count}）：{path}"
        )

    records = [record for _, record in dedup.values()]
    stats.deduped_count = len(records)
    stats.unique_cve_count = len({r.cve_id for r in records})
    stats.dep_scope_counts = {
        scope: sum(1 for r in records if r.dep_scope == scope)
        for scope in _SCOPE_PRIORITY
    }
    severity_counts: dict[str, int] = {}
    for record in records:
        severity_counts[record.severity] = severity_counts.get(record.severity, 0) + 1
    stats.severity_counts = dict(sorted(severity_counts.items()))
    return SbomParseResult(records=records, stats=stats)
