"""Trusted source registry and monitored accounts, separate from operator users."""
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from .base import utc_now


class AuthenticationNamespace(Base):
    __tablename__ = "authentication_namespaces"
    __table_args__ = (
        CheckConstraint("kind IN ('application', 'synthetic', 'legacy', 'test')", name="ck_namespace_kind"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(128))
    kind: Mapped[str] = mapped_column(String(16))
    is_active: Mapped[bool]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class SourceAlias(Base):
    __tablename__ = "authentication_source_aliases"

    source: Mapped[str] = mapped_column(String(64), primary_key=True)
    namespace_id: Mapped[str] = mapped_column(ForeignKey("authentication_namespaces.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    namespace: Mapped[AuthenticationNamespace] = relationship(lazy="joined")


class MonitoredAccount(Base):
    __tablename__ = "monitored_accounts"
    __table_args__ = (UniqueConstraint("namespace_id", "external_user_id", name="uq_monitored_account"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    namespace_id: Mapped[str] = mapped_column(ForeignKey("authentication_namespaces.id"))
    external_user_id: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    namespace: Mapped[AuthenticationNamespace] = relationship(lazy="joined")


class ProducerQuota(Base):
    __tablename__ = "producer_ingestion_quotas"

    producer_id: Mapped[str] = mapped_column(ForeignKey("event_producers.id", ondelete="CASCADE"), primary_key=True)
    window_start: Mapped[int] = mapped_column(BigInteger)
    count: Mapped[int] = mapped_column(Integer)
