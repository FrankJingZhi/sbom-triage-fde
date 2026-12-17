# 模拟老旧内网漏洞平台（Day 18 交付一）

纯静态、零构建。本地 HTTP 访问（必须走 HTTP，file:// 不受扩展 content_scripts 匹配）：

```bash
# 仓库根目录
backend/.venv/bin/python -m http.server 8090 --bind 127.0.0.1 --directory mock-legacy-vuln-portal
# 打开 http://127.0.0.1:8090/
```

## 刻意保留的老旧系统痛点（Day 19/20 的验收靶子）
- 每次 `DOMContentLoaded` 随机重写全部控件 `id`/`name`（`legacy_fld_<随机8位>`），同步 `label[for]`；
  DOM 上不存在任何语义化固定 id。顶部黄色提示条实时展示本次随机 ID，刷新即全变。
- 稳定语义锚点：控件与 label 均带 `data-field="cve_id|pkg_name|action|target_version|rationale"`，
  错误槽位 `data-err`，台账行 `data-ledger-seq`（Day 19 回填请按 data-field 定位，勿依赖 id）。
- 内部 `formState` 仅由原生 `input`/`change`/`blur` 事件同步；校验只读 formState。
  自动化脚本直塞 `el.value` 而不派发事件 => 校验按“未填写”拦截（受控校验坑，属预期行为）。
- 提交成功后写入下方“已回填整改台账”表格；数据仅存页面内存，刷新清空。
