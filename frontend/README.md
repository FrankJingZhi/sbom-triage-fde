# SBOM 合规研判工作台（Day 5 前端）

Vite + React + TypeScript + Tailwind CSS v4 + react-pdf 三栏工作台：

- 左栏：PDF 溯源高亮预览器（归一化 bbox 百分比高亮、翻页/缩放、坐标调试开关）
- 中栏：SBOM 漏洞列表（dep_scope 去噪统计与筛选、依赖传染路径、一键发起研判）
- 右栏：AI 流式研判（fetch POST + ReadableStream 消费 SSE，[n] 角标点击联动左栏）

## 启动

1. 后端（仓库根目录，需先启动 docker-compose 的 pgvector 并完成入库）：

   ```bash
   cd backend && .venv/bin/python -m uvicorn app.main:app --reload --port 8000
   ```

2. 前端：

   ```bash
   cd frontend
   npm install
   npm run dev        # http://localhost:5173
   ```

## 配置

- `VITE_API_BASE_URL`：后端地址，默认 `http://127.0.0.1:8000`（见 `.env.example`，
  可写入 `frontend/.env.local` 覆盖）。
- pdfjs worker 通过 `pdfjs-dist/build/pdf.worker.min.mjs?url` 由 Vite 托管，
  开发与生产构建均无 CORS/404 问题；pdfjs-dist 精确锁定 5.4.296 与 react-pdf 对齐。

## 质量门禁

```bash
npm run typecheck   # tsc --noEmit
npm run build       # 类型检查 + 生产构建
```

## 对接的后端接口（真实契约）

- `GET /api/vulns?dep_scope=...` → `{ items, total, scope_counts }`
- `GET /api/documents/{doc_name}` → application/pdf（只读，路径穿越防护）
- `POST /api/v1/triage/stream` → SSE 帧：`meta -> citations -> delta* -> (error) -> done`；
  citations 每条含 `index`（对应回答 [n] 角标，从 1 起）、`doc_name`、`page_num`、
  归一化 `bbox=[x0,y0,x1,y1]`、`content_preview`。
