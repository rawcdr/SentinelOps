"""Database connectivity boundary supporting PostgreSQL and SQLite test engines."""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config.settings import Settings


def build_engine(settings: Settings, *, database_url_override: str | None = None) -> Engine:
    """Create a SQLAlchemy engine from typed settings without connecting eagerly."""
    url = database_url_override or settings.database_url
    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
        if ":memory:" in url:
            eng = create_engine(
                url,
                connect_args=connect_args,
                poolclass=StaticPool,
                future=True,
            )
        else:
            eng = create_engine(url, connect_args=connect_args, future=True)

        @event.listens_for(eng, "connect")
        def _enable_sqlite_fks(dbapi_conn: object, _conn_record: object) -> None:
            cursor = dbapi_conn.cursor()  # type: ignore[attr-defined]
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        return eng

    return create_engine(
        url,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=10,
        pool_timeout=5,
        connect_args={"connect_timeout": 3},
        future=True,
    )


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a SQLAlchemy session factory bound to ``engine``."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


@contextmanager
def transaction_scope(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """Provide an atomic transaction with automatic rollback on any exception."""
    session = session_factory()
    try:
        with session.begin():
            yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
