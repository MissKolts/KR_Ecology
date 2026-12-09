from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import ForeignKey, String, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.types import LargeBinary


def new_id():
    return uuid4().hex


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    login: Mapped[str] = mapped_column(String(32), unique=True)
    password_hash: Mapped[str]
    role: Mapped[str]


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    revision: Mapped[int]
    metadata_token: Mapped[bytes] = mapped_column(LargeBinary)
    content_token: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)


class Setting(Base):
    __tablename__ = "settings"

    name: Mapped[str] = mapped_column(primary_key=True)
    token: Mapped[bytes]


class Action(Base):
    __tablename__ = "actions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    asset_id: Mapped[str] = mapped_column(index=True)
    owner_id: Mapped[str] = mapped_column(index=True)
    revision: Mapped[int]
    kind: Mapped[str]
    status: Mapped[str]
    created_at: Mapped[str] = mapped_column(default=utc_now)
    description_token: Mapped[bytes]


class Audit(Base):
    __tablename__ = "audit"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    time: Mapped[str] = mapped_column(default=utc_now)
    actor: Mapped[str]
    event: Mapped[str]
    detail_token: Mapped[bytes]


def connect(path):
    engine = create_engine("sqlite:///" + str(path), connect_args={"timeout": 10})

    @event.listens_for(engine, "connect")
    def configure_sqlite(connection, _):
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA secure_delete = ON")

    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA journal_mode = WAL")
    Base.metadata.create_all(engine)
    return sessionmaker(engine, expire_on_commit=False)


@contextmanager
def transaction(sessions, *, write=False):
    with sessions.begin() as db:
        # Снимок при чтении и один писатель при проверке ревизии.
        db.connection().exec_driver_sql("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db
