"""OpenAI 兼容 Embedding 客户端：批量向量化 + 严格校验 + L2 归一化。

环境变量：
  EMBEDDING_API_KEY   必填，接口密钥
  EMBEDDING_BASE_URL  可选，OpenAI 兼容服务地址（缺省走 OpenAI 官方端点）
  EMBEDDING_MODEL     可选，默认 bge-m3（与 compliance_children 的 vector(1024) 对齐）

输出向量保证：维度 == 1024、无 NaN/Inf、非全零、已 L2 归一化，
因此 pgvector 的余弦距离与内积排序等价（HNSW 索引使用 vector_cosine_ops）。
"""

from __future__ import annotations

import os
import time
from collections.abc import Sequence

import numpy as np
from openai import BadRequestError, OpenAI

# 向量维度：与 backend/db/init.sql 中 embedding vector(1024) 严格一致
EMBEDDING_DIMENSIONS = 1024
# 批量大小：每批最多 16 条文本
DEFAULT_BATCH_SIZE = 16
# 默认模型：1024 维开源多语言模型，可通过 EMBEDDING_MODEL 覆盖
DEFAULT_MODEL = "bge-m3"


class EmbeddingError(RuntimeError):
    """Embedding 调用失败或返回向量未通过校验。"""


class EmbeddingClient:
    """OpenAI 兼容 /embeddings 接口的薄封装，带重试与结果校验。"""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        *,
        dimensions: int = EMBEDDING_DIMENSIONS,
        batch_size: int = DEFAULT_BATCH_SIZE,
        max_retries: int = 3,
        timeout: float = 60.0,
    ) -> None:
        self.api_key = api_key or os.getenv("EMBEDDING_API_KEY", "")
        if not self.api_key:
            raise EmbeddingError(
                "缺少 EMBEDDING_API_KEY 环境变量，无法初始化 Embedding 客户端"
            )
        self.base_url = base_url or os.getenv("EMBEDDING_BASE_URL") or None
        self.model = model or os.getenv("EMBEDDING_MODEL") or DEFAULT_MODEL
        if dimensions != EMBEDDING_DIMENSIONS:
            raise EmbeddingError(
                f"向量维度必须为 {EMBEDDING_DIMENSIONS}"
                f"（compliance_children.embedding vector(1024)），实际传入 {dimensions}"
            )
        self.dimensions = dimensions
        self.batch_size = max(1, batch_size)
        self.max_retries = max(1, max_retries)
        # SDK 内置重试关闭，由本类统一做指数退避，便于控制总重试次数
        self._client = OpenAI(
            api_key=self.api_key,
            base_url=self.base_url,
            timeout=timeout,
            max_retries=0,
        )

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """批量向量化：按 batch_size 分批请求，逐条校验并 L2 归一化。"""
        if not texts:
            return []
        cleaned: list[str] = []
        for i, text in enumerate(texts):
            if not isinstance(text, str) or not text.strip():
                raise EmbeddingError(f"第 {i} 条文本为空，无法向量化")
            cleaned.append(text)
        vectors: list[list[float]] = []
        for begin in range(0, len(cleaned), self.batch_size):
            batch = cleaned[begin : begin + self.batch_size]
            vectors.extend(self._embed_batch(batch, begin))
        return vectors

    def embed_query(self, text: str) -> list[float]:
        """单条查询向量化（检索侧复用同一模型与归一化逻辑）。"""
        return self.embed_texts([text])[0]

    def _embed_batch(self, batch: list[str], offset: int) -> list[list[float]]:
        """请求单批向量，失败时指数退避重试。"""
        resp = None
        for attempt in range(self.max_retries):
            try:
                resp = self._client.embeddings.create(
                    model=self.model,
                    input=batch,
                )
                break
            except BadRequestError as exc:
                raise EmbeddingError(f"Embedding 请求参数非法：{exc}") from exc
            except Exception as exc:  # 网络/限流/服务端错误统一重试
                if attempt + 1 >= self.max_retries:
                    raise EmbeddingError(
                        f"Embedding 请求失败（全局偏移 {offset} 起的批次，"
                        f"已重试 {self.max_retries} 次）：{exc}"
                    ) from exc
                time.sleep(2**attempt)
        # 按 index 排序，确保返回顺序与输入顺序严格一致
        data = sorted(resp.data, key=lambda item: item.index)
        if len(data) != len(batch):
            raise EmbeddingError(
                f"Embedding 返回数量不符：期望 {len(batch)} 条，实际 {len(data)} 条"
            )
        return [
            self._validate_and_normalize(item.embedding, offset + i)
            for i, item in enumerate(data)
        ]

    def _validate_and_normalize(self, raw: Sequence[float], global_index: int) -> list[float]:
        """严格校验维度 / NaN / 全零，并做 L2 归一化。"""
        arr = np.asarray(raw, dtype=np.float64)
        if arr.ndim != 1 or arr.shape[0] != self.dimensions:
            raise EmbeddingError(
                f"第 {global_index} 条向量维度异常："
                f"期望 {self.dimensions} 维，实际 {arr.shape}"
            )
        if not np.all(np.isfinite(arr)):
            raise EmbeddingError(f"第 {global_index} 条向量包含 NaN/Inf")
        norm = float(np.linalg.norm(arr))
        if norm <= 0.0:
            raise EmbeddingError(f"第 {global_index} 条向量为全零向量")
        return (arr / norm).tolist()


# 模块级懒加载单例：避免重复构造客户端
_default_client: EmbeddingClient | None = None


def get_embedding_client() -> EmbeddingClient:
    """获取全局默认 Embedding 客户端（首次调用时按环境变量构造）。"""
    global _default_client
    if _default_client is None:
        _default_client = EmbeddingClient()
    return _default_client
