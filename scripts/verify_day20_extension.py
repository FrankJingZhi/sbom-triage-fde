#!/usr/bin/env python3
"""Day 20 验收：跨页面工单字段悬停高亮联动 —— 本地静态 + 逻辑契约校验（标准库）。

用法（仓库根目录）：
    uv --project backend run python scripts/verify_day20_extension.py

检查项：
  1. chrome-extension/manifest.json JSON 合法且为 MV3；
  2. 5 个字段键名 cve_id / pkg_name / action / target_version / rationale
     在侧边栏（HIGHLIGHT_FIELD_META + data-highlight-field）与
     content script（FIELD_DEFS + locateFieldByKey）中均存在映射；
  3. 源码中不存在针对 mock-legacy-vuln-portal 随机 ID（fld_<hex>）的硬编码选择器；
  4. 清理出口（SBOM_CLEAR_HIGHLIGHT、visibilitychange/blur、beforeunload/pagehide）
     与消息发送异常捕获逻辑（chrome.runtime.lastError / try-catch）齐备；
  5. 附加契约：统一消息协议字段、seq/lastSeq 防乱序、40ms 防抖与去重、
     命名空间样式表/类名、scrollIntoView 平滑滚动、徽章、零行内样式残留、
     侧边栏 HTML 无内联事件（MV3 CSP）。

所有文件读写显式 encoding="utf-8"；退出码 0=全部通过 / 1=存在失败。
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXT = ROOT / "chrome-extension"

FIELD_KEYS = ["cve_id", "pkg_name", "action", "target_version", "rationale"]

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  — {detail}" if detail else ""))


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def extract_object(src: str, anchor: str) -> str:
    """截取锚点（如 'const HIGHLIGHT_FIELD_META ='）后第一个花括号对象文本。"""
    idx = src.find(anchor)
    if idx < 0:
        return ""
    start = src.find("{", idx)
    if start < 0:
        return ""
    depth = 0
    for i in range(start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
    return ""


def object_keys(obj_src: str) -> list[str]:
    """提取对象字面量顶层键名（含带引号形式；忽略嵌套对象内的键）。"""
    keys: list[str] = []
    depth = 0
    i = 0
    n = len(obj_src)
    while i < n:
        ch = obj_src[i]
        if ch in "'\"":
            quote = ch
            i += 1
            while i < n and obj_src[i] != quote:
                i += 2 if obj_src[i] == "\\" else 1
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        elif depth == 1:
            m = re.match(r"['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?\s*:", obj_src[i:])
            if m and (i == 0 or obj_src[i - 1] in "{, \n\t\r"):
                keys.append(m.group(1))
                i += m.end()
                continue
        i += 1
    return keys


def main() -> int:
    # ---------- 1. manifest：JSON 合法 + MV3 ----------
    manifest_path = EXT / "manifest.json"
    manifest = None
    try:
        manifest = json.loads(read_text(manifest_path))
        check("1.1 manifest.json JSON 合法", True)
    except (OSError, json.JSONDecodeError) as exc:
        check("1.1 manifest.json JSON 合法", False, str(exc))
    if isinstance(manifest, dict):
        check("1.2 manifest_version == 3（MV3）", manifest.get("manifest_version") == 3,
              f"manifest_version={manifest.get('manifest_version')}")
        cs = manifest.get("content_scripts") or []
        js_files = [f for entry in cs for f in entry.get("js", [])]
        check("1.3 content_scripts 声明 content.js", "content.js" in js_files)
        check("1.4 side_panel.default_path 指向 sidepanel.html",
              (manifest.get("side_panel") or {}).get("default_path") == "sidepanel.html")
    else:
        check("1.2 manifest_version == 3（MV3）", False, "manifest 非对象")

    sidepanel_js = read_text(EXT / "sidepanel.js")
    sidepanel_html = read_text(EXT / "sidepanel.html")
    content_js = read_text(EXT / "content.js")

    # ---------- 2. 5 字段键名双侧映射 ----------
    meta_obj = extract_object(sidepanel_js, "HIGHLIGHT_FIELD_META")
    meta_keys = object_keys(meta_obj)
    check("2.1 侧边栏 HIGHLIGHT_FIELD_META 恰好覆盖 5 字段",
          sorted(meta_keys) == sorted(FIELD_KEYS), f"keys={meta_keys}")

    defs_obj = extract_object(content_js, "var FIELD_DEFS")
    defs_keys = object_keys(defs_obj)
    check("2.2 content FIELD_DEFS 恰好覆盖 5 字段",
          sorted(defs_keys) == sorted(FIELD_KEYS), f"keys={defs_keys}")

    check("2.3 content 暴露统一 5 字段定位器 locateFieldByKey(fieldKey, action)",
          bool(re.search(r"function\s+locateFieldByKey\s*\(\s*fieldKey\s*,\s*action\s*\)", content_js)))
    check("2.4 定位器复用 Day 19 语义锚点 locateFields（单一事实源）",
          "function locateFields()" in content_js
          and bool(re.search(r"locateFieldByKey[\s\S]{0,400}locateFields\(\)", content_js)))

    zone_keys = set(re.findall(r"makeHighlightZone\(\s*t\s*,\s*'([a-z_]+)'", sidepanel_js))
    zone_keys |= set(re.findall(r"addField\([^)]*,\s*t\s*,\s*'([a-z_]+)'\s*\)", sidepanel_js))
    check("2.5 侧边栏为 5 字段区域绑定 data-highlight-field",
          zone_keys == set(FIELD_KEYS)
          and "setAttribute('data-highlight-field', fieldKey)" in sidepanel_js,
          f"zones={sorted(zone_keys)}")
    for key in FIELD_KEYS:
        check(f"2.6 侧边栏源码含字段键 {key}", key in sidepanel_js)
        check(f"2.7 content 源码含字段键 {key}", key in content_js)

    # ---------- 3. 严禁硬编码随机 ID 选择器 ----------
    js_sources = {p.name: read_text(p) for p in sorted(EXT.glob("*.js"))}
    random_id_patterns = [
        (r"fld_[0-9a-fA-F]{4,}", "fld_<hex> 字面量"),
        (r"""["'`]#fld_""", "#fld_ 选择器"),
        (r"""getElementById\(\s*["'`]fld_""", "getElementById('fld_…')"),
        (r"""\[\s*(?:id|name)\s*[\^$*]?=\s*["']?fld_""", "[id/name=fld_…] 属性选择器"),
        (r"""["'`]fld_["'`]""", "'fld_' 前缀字面量"),
    ]
    hits: list[str] = []
    for fname, src in js_sources.items():
        for pattern, desc in random_id_patterns:
            for m in re.finditer(pattern, src):
                hits.append(f"{fname}: {desc} @{m.start()}")
    check("3.1 扩展源码无 mock 平台随机 ID（fld_<hex>）硬编码选择器", not hits, "; ".join(hits[:5]))
    check("3.2 content 定位仅走语义锚点（label/th/htmlFor/closest）",
          all(token in content_js for token in ["labelTexts", "closest('tr')", "label[for="]))

    # ---------- 4. 清理出口 + 消息异常捕获 ----------
    check("4.1 协议：SBOM_HIGHLIGHT_FIELD 双侧存在",
          "SBOM_HIGHLIGHT_FIELD" in sidepanel_js and "SBOM_HIGHLIGHT_FIELD" in content_js)
    check("4.2 协议：SBOM_CLEAR_HIGHLIGHT 双侧存在",
          "SBOM_CLEAR_HIGHLIGHT" in sidepanel_js and "SBOM_CLEAR_HIGHLIGHT" in content_js)
    check("4.3 侧边栏 visibilitychange 出口", "visibilitychange" in sidepanel_js)
    check("4.4 侧边栏 window.blur 出口",
          bool(re.search(r"window\.addEventListener\(\s*['\"]blur['\"]", sidepanel_js)))
    check("4.5 侧边栏 document.documentElement pointerleave 出口",
          bool(re.search(r"document\.documentElement\.addEventListener\(\s*['\"]pointerleave['\"]", sidepanel_js)))
    check("4.6 侧边栏工单列表 pointerleave 出口",
          bool(re.search(r"\$\('sp-ticket-list'\)\.addEventListener\(\s*['\"]pointerleave['\"]", sidepanel_js)))
    check("4.7 字段 pointerenter/pointerleave 绑定",
          "pointerenter" in sidepanel_js and "pointerleave" in sidepanel_js)
    check("4.8 刷新/筛选/清空列表出口调用 forceClearHighlight",
          bool(re.search(r"async function fetchTickets\(\)[\s\S]{0,220}forceClearHighlight\(\)", sidepanel_js))
          and bool(re.search(r"function clearTickets\(\)[\s\S]{0,160}forceClearHighlight\(\)", sidepanel_js)))
    check("4.9 content beforeunload/pagehide 兜底清理",
          bool(re.search(r"addEventListener\(\s*['\"]beforeunload['\"]", content_js))
          and bool(re.search(r"addEventListener\(\s*['\"]pagehide['\"]", content_js)))
    check("4.10 发送前查询当前窗口活跃 Tab",
          bool(re.search(r"chrome\.tabs\.query\(\s*\{\s*active:\s*true\s*,\s*currentWindow:\s*true\s*\}\s*\)", sidepanel_js)))
    check("4.11 消息发送异常捕获：chrome.runtime.lastError 消化",
          "chrome.runtime.lastError" in sidepanel_js)
    check("4.12 sendMessage 包裹 try/catch（Receiving end does not exist 静默降级）",
          bool(re.search(r"function sendTabMessage[\s\S]{0,500}try\s*\{[\s\S]{0,300}chrome\.tabs\.sendMessage[\s\S]{0,400}catch", sidepanel_js)))
    check("4.13 高亮/清除发送链 .catch 静默降级",
          bool(re.search(r"sendHighlightMessage\(\{[\s\S]{0,260}\}\)\s*\.catch", sidepanel_js))
          or bool(re.search(r"sendHighlightMessage\([\s\S]{0,260}\)\s*\.catch", sidepanel_js)))

    # ---------- 5. 附加契约 ----------
    hl_msg_obj = extract_object(sidepanel_js, "sendHighlightMessage({")
    check("5.1 高亮消息携带 fieldKey/ticketId/action/label/seq",
          bool(hl_msg_obj)
          and all(re.search(rf"(?:^|[{{,])\s*{key}\s*:", hl_msg_obj)
                  for key in ["fieldKey", "ticketId", "action", "label", "seq"]),
          f"obj_keys={object_keys(hl_msg_obj)}")
    check("5.2 侧边栏自增 seq + 防抖（30–50ms）+ 重复字段去重",
          "++highlightState.seq" in sidepanel_js
          and bool(re.search(r"HIGHLIGHT_DEBOUNCE_MS\s*=\s*(3[0-9]|4[0-9]|50)\b", sidepanel_js))
          and "lastSentKey" in sidepanel_js)
    check("5.3 content lastSeq 丢弃过期旧序号",
          "lastSeq" in content_js and bool(re.search(r"seq\s*<=\s*lastSeq", content_js)))
    check("5.4 隐藏/不存在安全返回 field_hidden / field_not_found（不抛 TypeError）",
          "'field_hidden'" in content_js and "'field_not_found'" in content_js
          and bool(re.search(r"function locateFieldByKey[\s\S]*?catch\s*\(_e\)\s*\{\s*return\s*\{\s*ok:\s*false", content_js)))
    check("5.5 rationale 按页面激活动作/工单 action 映射可见文本域",
          "detectPageAction" in content_js and "pickRationaleElement" in content_js)
    check("5.6 样式表 id=sbom-fde-highlight-style 幂等注入",
          "sbom-fde-highlight-style" in content_js
          and bool(re.search(r"getElementById\(HIGHLIGHT_STYLE_ID\)\s*\)\s*return", content_js)))
    check("5.7 高亮类 .sbom-fde-field-highlight（outline + box-shadow + transition）",
          "sbom-fde-field-highlight" in content_js
          and bool(re.search(r"\.sbom-fde-field-highlight\s*\{[\s\S]{0,400}outline[\s\S]{0,400}box-shadow[\s\S]{0,400}transition", content_js)))
    check("5.8 高亮前先 clearHighlight（至多 1 个高亮框）",
          bool(re.search(r"function highlightField[\s\S]{0,200}clearHighlight\(\)", content_js)))
    check("5.9 仅切换类名、不改写目标元素行内样式（element.style 仅用于自建徽章）",
          not re.search(r"\bel\.style\.", content_js)
          and not re.search(r"highlightedEl\.style\.", content_js))
    check("5.10 scrollIntoView smooth/center/nearest 且仅在视口外触发",
          bool(re.search(r"scrollIntoView\(\s*\{\s*behavior:\s*['\"]smooth['\"]\s*,\s*block:\s*['\"]center['\"]\s*,\s*inline:\s*['\"]nearest['\"]\s*\}\s*\)", content_js))
          and "fullyVisible" in content_js)
    check("5.11 悬浮徽章 data-sbom-fde-badge 且清除时销毁",
          'data-sbom-fde-badge' in content_js
          and bool(re.search(r"function clearHighlight[\s\S]{0,700}badgeEl\.remove\(\)", content_js)))
    check("5.12 PING 能力标记 backfill:true 保留 + highlight:true 新增",
          bool(re.search(r"backfill:\s*true", content_js)) and bool(re.search(r"highlight:\s*true", content_js)))
    check("5.13 侧边栏 HTML 无内联事件属性（MV3 CSP）",
          not re.search(r"\son[a-z]+\s*=", sidepanel_html))
    check("5.14 侧边栏渲染统一 textContent（无 innerHTML 赋值）",
          not re.search(r"\.innerHTML\s*=", sidepanel_js)
          and "textContent" in sidepanel_js)
    check("5.15 Day 19 回填协议 SBOM_BACKFILL_TICKET 保留",
          "SBOM_BACKFILL_TICKET" in sidepanel_js and "SBOM_BACKFILL_TICKET" in content_js)

    failed = [name for name, ok, _ in RESULTS if not ok]
    total = len(RESULTS)
    print(f"\n{total - len(failed)}/{total} checks passed")
    if failed:
        print("FAILED:", ", ".join(failed))
        return 1
    print("Day 20 extension static/contract verification: ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
