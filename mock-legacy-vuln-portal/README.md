# 模拟老旧内网漏洞平台（Day 19 加固靶场）

纯静态、零构建。本地 HTTP 访问（必须走 HTTP，file:// 不受扩展 content_scripts 匹配）：

```bash
# 仓库根目录
backend/.venv/bin/python -m http.server 8090 --bind 127.0.0.1 --directory mock-legacy-vuln-portal
# 打开 http://127.0.0.1:8090/
```

## 刻意保留的老旧系统痛点（Day 19 验收靶子）
- 每次加载随机重写全部控件 `id`/`name`（`fld_<随机hex>`），同步 `label[for]`；
  DOM 不保留语义化固定 id/name，也不提供 `data-field` 语义捷径。
- 稳定语义锚点只有可见文本：`label` / 表格行文本（CVE、组件、处置动作、目标版本、理由/依据/缓解措施）。
- 内部 `formState` 仅由原生 `input`/`change`/`blur` 事件同步；提交校验只读 formState。
  控制台直塞 `el.value` 不派发事件 => 校验按“未填写”拦截；派发完整事件后才通过。
- 条件字段：`upgrade` 必填目标版本；`exempt_vex` / `mitigate` 清空并禁用目标版本，
  理由标签切换为 VEX 豁免理由 / 缓解措施。
- 提交成功后追加底部“已入库工单回执”卡片并重置表单；数据仅存页面内存，刷新清空。
