"""Provision, verify, rotate, and revoke source-bound producer keys."""

import hashlib
import hmac
import re
import secrets
from uuid import uuid4

from sqlalchemy.orm import Session

from ..config import settings
from ..models.base import utc_now
from ..models.producer import EventProducer
from ..models.identity import SourceAlias
from .identity_service import application_namespace, internal_namespace
from .audit_service import record_audit_log

_KEY_PATTERN = re.compile(r"^spk_([0-9a-f]{32})\.([A-Za-z0-9_-]{43})$")


def _new_key(producer_id: str) -> str:
    return f"spk_{producer_id}.{secrets.token_urlsafe(32)}"


def _digest(key: str) -> str:
    return hashlib.sha256(key.encode("ascii")).hexdigest()


def provision_producer(db: Session, *, name: str, source: str, namespace: str | None = None) -> tuple[EventProducer, str]:
    if (not name or name != name.strip() or len(name) > 128 or not source
            or source != source.strip() or len(source) > 64):
        raise ValueError("A name and v1-compatible source are required")
    binding = db.get(SourceAlias, source)
    if source == "*" and settings.ENVIRONMENT == "testing" and namespace is None:
        if binding is None:
            binding = SourceAlias(source=source, namespace_id=internal_namespace(db, testing=True))
            db.add(binding)
            db.flush()
    else:
        scope = application_namespace(db, namespace) if namespace is not None else None
        if scope is None or not scope.is_active or binding is None or binding.namespace_id != scope.id:
            raise ValueError("Source alias must belong to the selected active namespace")
    producer_id = uuid4().hex
    key = _new_key(producer_id)
    producer = EventProducer(id=producer_id, name=name, source=source, source_alias=binding.source, key_hash=_digest(key))
    db.add(producer)
    record_audit_log(db, actor="local/operator", action="PROVISION_PRODUCER",
                     resource_type="producer", resource_id=producer.id,
                     details={"source": source}, commit=False)
    db.commit()
    db.refresh(producer)
    return producer, key


def verify_producer_key(db: Session, key: str) -> EventProducer | None:
    match = _KEY_PATTERN.fullmatch(key)
    if match is None:
        return None
    producer = db.get(EventProducer, match.group(1))
    if (producer is None or not producer.is_active or producer.binding is None
            or producer.source != producer.binding.source
            or not producer.binding.namespace.is_active
            or (producer.binding.namespace.kind != "application"
                and not (settings.ENVIRONMENT == "testing" and producer.binding.namespace.kind == "test"))):
        return None
    if not hmac.compare_digest(producer.key_hash, _digest(key)):
        return None
    return producer


def revoke_producer(db: Session, producer_id: str) -> EventProducer | None:
    producer = db.get(EventProducer, producer_id)
    if producer is None:
        return None
    producer.is_active = False
    producer.revoked_at = utc_now()
    record_audit_log(db, actor="local/operator", action="REVOKE_PRODUCER",
                     resource_type="producer", resource_id=producer.id, commit=False)
    db.commit()
    return producer


def rotate_producer(db: Session, producer_id: str) -> tuple[EventProducer, str] | None:
    producer = db.get(EventProducer, producer_id)
    if producer is None or not producer.is_active:
        return None
    key = _new_key(producer_id)
    producer.key_hash = _digest(key)
    record_audit_log(db, actor="local/operator", action="ROTATE_PRODUCER",
                     resource_type="producer", resource_id=producer.id, commit=False)
    db.commit()
    return producer, key
