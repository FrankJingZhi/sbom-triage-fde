"""Day 19：老旧靶场随机字段 + MV3 插件无语义 DOM 回填静态契约测试。

零浏览器依赖：校验 HTML/JS/manifest 的关键约束不被回退。
真实浏览器 E2E 见 scripts/verify_day19_dom.mjs（Chrome headless）。

运行：
    backend/.venv/bin/python -m pytest backend/tests/test_day19_extension_dom.py -v
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_PORTAL = _ROOT / "mock-legacy-vuln-portal"
_EXT = _ROOT / "chrome-extension"


@pytest.fixture()
def portal_html() -> str:
    return (_PORTAL / "index.html").read_text(encoding="utf-8")


@pytest.fixture()
def portal_js() -> str:
    return (_PORTAL / "legacy.js").read_text(encoding="utf-8")


@pytest.fixture()
def content_js() -> str:
    return (_EXT / "content.js").read_text(encoding="utf-8")


@pytest.fixture()
def sidepanel_js() -> str:
    return (_EXT / "sidepanel.js").read_text(encoding="utf-8")


@pytest.fixture()
def manifest() -> dict:
    return json.loads((_EXT / "manifest.json").read_text(encoding="utf-8"))


# --- 靶场：随机 id/name + formState 受控 + 三类动作 ---------------------------


def test_portal_no_semantic_field_ids(portal_html):
    """HTML 源码不得写死语义化 id/name/data-field（cve_id/pkg_name/action 等）。"""
    for token in ("cve_id", "pkg_name", "target_version", "rationale"):
        assert f'id="{token}"' not in portal_html
        assert f'name="{token}"' not in portal_html
        assert f'data-field="{token}"' not in portal_html


def test_portal_randomizes_ids_and_names(portal_js):
    assert "fld_" in portal_js
    assert "getRandomValues" in portal_js or "Math.random" in portal_js
    assert "el.id = token" in portal_js and "el.name = token" in portal_js
    assert "setAttribute('for', token)" in portal_js or 'setAttribute("for", token)' in portal_js


def test_portal_formstate_event_driven(portal_js):
    assert "formState" in portal_js
    for evt in ("input", "change", "blur"):
        assert f"addEventListener('{evt}'" in portal_js or f'addEventListener("{evt}"' in portal_js
    # 提交校验只读 formState（onSubmit 内 validateAll 读 formState，不直接读 el.value 做校验）
    assert "function onSubmit" in portal_js
    assert "validateAll()" in portal_js


def test_portal_three_actions_and_conditional(portal_html, portal_js):
    for action in ("upgrade", "exempt_vex", "mitigate"):
        assert f'value="{action}"' in portal_html
    assert "disabled = conditional" in portal_js or "disabled=conditional" in portal_js.replace(" ", "")
    assert "exempt_vex" in portal_js and "mitigate" in portal_js
    assert "receipt-card" in portal_js and "已入库工单回执" in portal_html


def test_portal_receipt_card_fields(portal_js):
    for label in ("提交时间", "CVE", "组件", "处置动作", "目标版本", "理由"):
        assert label in portal_js


# --- 插件：manifest 权限 + content script 无语义锚点 + 原生 setter ------------


def test_manifest_permissions_and_matches(manifest):
    assert manifest["manifest_version"] == 3
    perms = set(manifest["permissions"])
    assert {"sidePanel", "storage", "tabs", "scripting"} <= perms
    hosts = manifest["host_permissions"]
    assert any("127.0.0.1:8090" in h for h in hosts)
    assert any("localhost:8090" in h for h in hosts)
    cs = manifest["content_scripts"][0]
    assert any("127.0.0.1:8090" in m for m in cs["matches"])
    assert any("localhost:8090" in m for m in cs["matches"])
    assert "content.js" in cs["js"]


def test_content_no_hardcoded_ids(content_js):
    """content script 严禁按固定语义 id/name 定位（getElementById('cve_id') 等）。"""
    # 去掉注释后再检查，避免红线说明文字误触
    code = re.sub(r"/\*[\s\S]*?\*/", "", content_js)
    code = re.sub(r"//[^\n]*", "", code)
    for token in ("cve_id", "pkg_name", "target_version", "rationale"):
        assert f"getElementById('{token}')" not in content_js
        assert f'getElementById("{token}")' not in content_js
        assert f"querySelector('#{token}')" not in content_js
    # 允许 payload 字段名（数据契约），但不允许 data-field 语义捷径
    assert "data-field" not in code
    assert "getAttribute('data-field')" not in code


def test_content_semantic_anchor_locator(content_js):
    assert "htmlFor" in content_js or "label[for=" in content_js
    assert "closest" in content_js
    assert "previousElementSibling" in content_js
    for kw in ("CVE", "组件", "处置动作", "目标", "理由"):
        assert kw in content_js


def test_content_native_setter_and_events(content_js):
    assert "HTMLInputElement.prototype" in content_js
    assert "HTMLTextAreaElement.prototype" in content_js
    assert "HTMLSelectElement.prototype" in content_js
    assert "getOwnPropertyDescriptor" in content_js
    for evt in ("input", "change", "blur"):
        assert f"new Event('{evt}'" in content_js or f'new Event("{evt}"' in content_js
    assert "bubbles: true" in content_js


def test_content_action_first_then_frame(content_js):
    assert "selectAction" in content_js
    assert "requestAnimationFrame" in content_js or "setTimeout" in content_js
    # 先 action 再其余字段
    idx_action = content_js.index("selectAction(fields.action")
    idx_rest = content_js.index("['cve_id', 'pkg_name', 'rationale']")
    assert idx_action < idx_rest


def test_content_clears_target_for_conditional(content_js):
    assert "setNativeValue(target, '')" in content_js
    assert "exempt_vex" in content_js and "mitigate" in content_js


def test_content_structured_receipt(content_js):
    for key in ("ok", "filledFields", "missingFields", "message"):
        assert key in content_js
    assert "SBOM_BACKFILL_TICKET" in content_js
    assert "当前页面未检测到漏洞填报表单" in content_js


def test_sidepanel_backfill_button_and_fallback(sidepanel_js):
    assert "一键回填到当前页" in sidepanel_js
    assert "chrome.tabs.query" in sidepanel_js
    assert "chrome.scripting.executeScript" in sidepanel_js
    assert "SBOM_BACKFILL_TICKET" in sidepanel_js
    assert "filledFields" in sidepanel_js and "missingFields" in sidepanel_js


def test_content_ping_capability_marker(content_js):
    """PING 必须带 backfill 能力标记，供侧边栏识别旧版脚本并升级注入。"""
    assert "backfill: true" in content_js
    assert "removeListener" in content_js  # 版本化幂等注入：移除旧监听器


def test_sidepanel_requires_backfill_capability(sidepanel_js):
    """ensureContentScript 不能仅凭 PING ok 就放行（旧版也能答 PING）。"""
    assert "backfill === true" in sidepanel_js
    assert "message port closed" in sidepanel_js or "重新注入" in sidepanel_js or "executeScript" in sidepanel_js


def test_extension_no_inline_scripts():
    html = (_EXT / "sidepanel.html").read_text(encoding="utf-8")
    assert "<script>" not in html.replace('<script src="sidepanel.js"></script>', "")
    assert "onclick=" not in html
