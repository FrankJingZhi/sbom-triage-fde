"""SQLAlchemy 引擎与会话工厂初始化。"""

from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings

# pool_pre_ping：取连接前先探活，避免数据库重启后拿到失效连接
engine = create_engine(settings.database_url, pool_pre_ping=True)

# 会话工厂：关闭自动 flush 与提交后过期，行为更可预期
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """FastAPI 依赖注入用的数据库会话生成器，请求结束后自动关闭。"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
