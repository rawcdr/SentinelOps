"""Database connectivity boundary (lazy initialization for Phase 01+)."""

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config.settings import Settings


def build_engine(settings: Settings) -> Engine:
    """Create a SQLAlchemy engine from typed settings without connecting eagerly."""
    return create_engine(settings.database_url, pool_pre_ping=True)


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a SQLAlchemy session factory bound to ``engine``."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
