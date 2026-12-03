from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.configuration.settings import get_settings
from app.db.models import Base


def create_db_engine(database_url: str | None = None) -> Engine:
    url = database_url or get_settings().database_url
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, future=True, connect_args=connect_args)


class DatabaseManager:
    def __init__(self, database_url: str | None = None) -> None:
        self.engine = create_db_engine(database_url)
        self.SessionLocal = sessionmaker(bind=self.engine, autoflush=False, autocommit=False, expire_on_commit=False)

    def init_db(self) -> None:
        Base.metadata.create_all(bind=self.engine)

    @contextmanager
    def session(self) -> Iterator[Session]:
        db = self.SessionLocal()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()


_default_db: DatabaseManager | None = None


def reset_db_manager() -> None:
    global _default_db
    if _default_db is not None:
        _default_db.engine.dispose()
    _default_db = None


def get_db_manager() -> DatabaseManager:
    global _default_db
    if _default_db is None:
        _default_db = DatabaseManager()
        _default_db.init_db()
    return _default_db


def get_db_session() -> Iterator[Session]:
    db = get_db_manager().SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
