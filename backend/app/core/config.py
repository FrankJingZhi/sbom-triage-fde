"""应用配置：通过 pydantic-settings 从环境变量 / .env 文件读取。"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """全局配置项，环境变量名不区分大小写（DATABASE_URL -> database_url）。"""

    # 数据库连接串，默认指向本机 docker-compose 启动的 pgvector 实例（宿主端口 5433）
    database_url: str = (
        "postgresql+psycopg://postgres:postgres@127.0.0.1:5433/sbom_triage"
    )

    # Day 19：批量任务心跳超时阈值（秒）。非终态任务 now - updated_at 超过该值
    # 时 GET /api/triage/tasks/{task_id} 返回 is_stale=true；默认 90 秒。
    batch_task_stale_seconds: int = 90

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


# 模块级单例，供全应用复用
settings = Settings()
