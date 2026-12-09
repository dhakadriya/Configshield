"""Database models and session handling (SQLite by default, PostgreSQL via database_url)."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import (JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text,
                        UniqueConstraint, create_engine, event)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

from .config import home_dir, load_config


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    type: Mapped[str] = mapped_column(String(20))            # web | linux
    target: Mapped[str] = mapped_column(String(500))         # URL or host
    importance: Mapped[str] = mapped_column(String(20), default="medium")  # low|medium|high|critical
    exposure: Mapped[str] = mapped_column(String(20), default="internet")  # internet|internal
    # Linux connection details. Credentials are never stored: only a key path / env var name.
    ssh_user: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    ssh_key_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    ssh_password_env: Mapped[str | None] = mapped_column(String(100), nullable=True)
    local: Mapped[bool] = mapped_column(Boolean, default=False)  # assess this machine without SSH
    use_sudo: Mapped[bool] = mapped_column(Boolean, default=False)  # run allow-listed reads via `sudo -n`
    tags: Mapped[str] = mapped_column(String(300), default="")
    # history is linked to the address, so a re-registered address finds its old findings
    address_key: Mapped[str] = mapped_column(String(500), default="", index=True)
    archived: Mapped[bool] = mapped_column(Boolean, default=False)   # removed assets are archived, not erased
    archived_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    notify_email: Mapped[str | None] = mapped_column(String(300), nullable=True)  # client to e-mail on changes
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    scans: Mapped[list["Scan"]] = relationship(back_populates="asset", cascade="all, delete-orphan",
                                               order_by="Scan.id")
    findings: Mapped[list["Finding"]] = relationship(back_populates="asset", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="running")  # running|completed|failed
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    kind: Mapped[str] = mapped_column(String(20), default="full")       # full | verify
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # evidence key -> value
    passed: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    unable: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)

    asset: Mapped[Asset] = relationship(back_populates="scans")
    evidence: Mapped[list["Evidence"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    results: Mapped[list["CheckResult"]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class Evidence(Base):
    """Raw output captured by a collector step (the 'proof' behind findings)."""
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    source: Mapped[str] = mapped_column(String(100))     # e.g. "cmd:sshd_config" or "http:GET https://..."
    content: Mapped[str] = mapped_column(Text, default="")
    ok: Mapped[bool] = mapped_column(Boolean, default=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    scan: Mapped[Scan] = relationship(back_populates="evidence")


class CheckResult(Base):
    __tablename__ = "check_results"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    rule_id: Mapped[str] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(10))       # pass | fail | unable
    observed: Mapped[str] = mapped_column(Text, default="")
    expected: Mapped[str] = mapped_column(Text, default="")
    message: Mapped[str] = mapped_column(Text, default="")

    scan: Mapped[Scan] = relationship(back_populates="results")


class Finding(Base):
    """A failed rule on an asset, tracked across scans (open -> verified when it passes again)."""
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("asset_id", "rule_id", name="uq_finding_asset_rule"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    rule_id: Mapped[str] = mapped_column(String(50))
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20), default="open")  # open | verified
    observed: Mapped[str] = mapped_column(Text, default="")
    expected: Mapped[str] = mapped_column(Text, default="")
    evidence_source: Mapped[str] = mapped_column(String(200), default="")
    evidence_excerpt: Mapped[str] = mapped_column(Text, default="")
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    risk_level: Mapped[str] = mapped_column(String(20), default="low")
    risk_breakdown: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    first_seen_scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_seen_scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reopened_count: Mapped[int] = mapped_column(Integer, default=0)
    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    explanation_source: Mapped[str | None] = mapped_column(String(50), nullable=True)
    status_note: Mapped[str | None] = mapped_column(Text, nullable=True)

    asset: Mapped[Asset] = relationship(back_populates="findings")
    events: Mapped[list["FindingEvent"]] = relationship(back_populates="finding", cascade="all, delete-orphan",
                                                        order_by="FindingEvent.id")


# open / acknowledged = still to fix; accepted_risk / false_positive = decided by a person; verified = fixed
FINDING_STATUSES = ("open", "acknowledged", "accepted_risk", "false_positive", "verified")
ACTIVE_STATUSES = ("open", "acknowledged")


class FindingEvent(Base):
    """Timeline of a misconfiguration: detected, changed, fixed, reopened, status set by a person."""
    __tablename__ = "finding_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"))
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    event: Mapped[str] = mapped_column(String(30))       # detected | changed | fixed | reopened | status
    detail: Mapped[str] = mapped_column(Text, default="")
    actor: Mapped[str] = mapped_column(String(64), default="system")

    finding: Mapped[Finding] = relationship(back_populates="events")


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    actor: Mapped[str] = mapped_column(String(64), default="cli")
    action: Mapped[str] = mapped_column(String(100))
    detail: Mapped[str] = mapped_column(Text, default="")


_engine = None
_Session = None


def get_engine():
    global _engine, _Session
    if _engine is None:
        url = load_config().db_url
        if url.startswith("sqlite:///"):
            home_dir().mkdir(parents=True, exist_ok=True)
        _engine = create_engine(url, future=True,
                                connect_args={"check_same_thread": False} if url.startswith("sqlite") else {})
        if url.startswith("sqlite"):
            @event.listens_for(_engine, "connect")
            def _fk_on(dbapi_conn, _):  # enforce ON DELETE CASCADE in SQLite
                dbapi_conn.execute("PRAGMA foreign_keys=ON")
        Base.metadata.create_all(_engine)
        _add_missing_columns(_engine)
        _Session = sessionmaker(bind=_engine, expire_on_commit=False)
        _backfill_address_keys()
    return _engine


def _add_missing_columns(engine) -> None:
    """Tiny schema upgrade: add columns introduced by newer versions to an existing database."""
    from sqlalchemy import inspect, text
    insp = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if not insp.has_table(table.name):
                continue
            have = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in have:
                    continue
                ddl_type = col.type.compile(dialect=engine.dialect)
                default = col.default.arg if col.default is not None and not callable(col.default.arg) else None
                lit = "" if default is None else (" DEFAULT " + (("TRUE" if default else "FALSE") if isinstance(default, bool)
                                                                 and engine.dialect.name != "sqlite" else
                                                                 ("1" if default is True else "0" if default is False else
                                                                  repr(default) if isinstance(default, (int, float)) else
                                                                  "'" + str(default).replace("'", "''") + "'")))
                conn.execute(text(f'ALTER TABLE {table.name} ADD COLUMN {col.name} {ddl_type}{lit}'))


def _backfill_address_keys() -> None:
    from .validate import address_key
    s = _Session()
    try:
        for a in s.query(Asset).filter((Asset.address_key == "") | (Asset.address_key.is_(None))):
            a.address_key = address_key(a.type, a.target, a.ssh_port or 22, bool(a.local))
        s.commit()
    finally:
        s.close()


def reset_engine() -> None:
    """Used by tests when CONFIGSHIELD_HOME changes."""
    global _engine, _Session
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _Session = None


@contextmanager
def session_scope() -> Iterator[Session]:
    get_engine()
    s = _Session()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def audit(s: Session, action: str, detail: str = "", actor: str = "cli") -> None:
    s.add(AuditLog(action=action, detail=detail, actor=actor))
