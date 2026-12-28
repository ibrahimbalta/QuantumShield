"""SQLAlchemy engine and session management (SQLite local default, PostgreSQL ready)."""

from collections.abc import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    pass


def _build_engine():
    settings = get_settings()
    db_url = settings.database_url
    if db_url.startswith("postgres://"):
        db_url = db_url.replace("postgres://", "postgresql://", 1)
    connect_args = {}
    if db_url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
    return create_engine(
        db_url,
        connect_args=connect_args,
        pool_pre_ping=True,
    )


engine = _build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    import app.models  # noqa: F401
    from sqlalchemy import inspect, text

    Base.metadata.create_all(bind=engine)

    # Lightweight additive column migration for existing SQLite dev databases
    inspector = inspect(engine)
    if "partners" in inspector.get_table_names():
        existing_cols = {c["name"] for c in inspector.get_columns("partners")}
        with engine.begin() as conn:
            if "contact_name" not in existing_cols:
                conn.execute(text("ALTER TABLE partners ADD COLUMN contact_name VARCHAR(160) NOT NULL DEFAULT ''"))
            if "contact_phone" not in existing_cols:
                conn.execute(text("ALTER TABLE partners ADD COLUMN contact_phone VARCHAR(40) NOT NULL DEFAULT ''"))
