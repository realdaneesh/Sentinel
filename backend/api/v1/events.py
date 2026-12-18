"""Event ingestion and retrieval API routes."""

from datetime import datetime
import re
import json
from typing import Any
from uuid import uuid4
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from ...config import settings
from ...database import get_db
from ...services.producer_quota import charge_producer
from ...schemas.event import (
    ErrorResponse,
    EventIngestPayload,
    EventIngestResponse,
    LoginEventResponse,
    PaginatedEventListResponse,
)
from ...models.producer import EventProducer
from ...models.identity import AuthenticationNamespace
from ...schemas.identity import NamespaceResponse
from ...security.dependencies import require_producer, require_producer_source, require_role
from ...services.event_service import (
    EventConflictError,
    StorageUnavailableError,
    get_event_by_id,
    ingest_event,
    list_events,
)

router = APIRouter(tags=["Events"])


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON object key")
        value[key] = item
    return value


def _invalid_json() -> JSONResponse:
    return JSONResponse(status_code=400, content={"error": {
        "code": "INVALID_JSON", "message": "Malformed JSON body",
        "details": [{"field": "$", "code": "invalid_json"}],
    }})


def _storage_unavailable() -> JSONResponse:
    return JSONResponse(status_code=503, content={"error": {
        "code": "STORAGE_UNAVAILABLE", "message": "Event storage unavailable; retry with the same event_id",
        "details": [{"field": "$", "code": "storage_unavailable"}],
    }})


def _ingestion_error(status_code: int, code: str, message: str, detail: str,
                     *, field: str = "$", headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(status_code=status_code, headers=headers, content={"error": {
        "code": code, "message": message, "details": [{"field": field, "code": detail}],
    }})


async def _bounded_body(request: Request) -> bytearray | JSONResponse:
    limit = settings.INGESTION_MAX_BODY_BYTES
    lengths = request.headers.getlist("content-length")
    transfers = request.headers.getlist("transfer-encoding")
    bad = _ingestion_error(400, "INVALID_BODY_FRAMING", "Invalid request body framing", "invalid_body_framing")
    large = _ingestion_error(413, "PAYLOAD_TOO_LARGE", "Request body exceeds the configured limit", "body_too_large")
    encoding = request.headers.getlist("content-encoding")
    if encoding and (len(encoding) != 1 or encoding[0].strip().lower() != "identity"):
        return _ingestion_error(415, "UNSUPPORTED_CONTENT_ENCODING", "Only identity encoding is supported",
                                "unsupported_content_encoding")
    if (len(lengths) > 1 or (lengths and transfers)
            or (transfers and (len(transfers) != 1 or transfers[0].lower().strip() != "chunked"))):
        return bad
    declared = None
    if lengths:
        if not re.fullmatch(r"[0-9]+", lengths[0]):
            return bad
        digits = lengths[0].lstrip("0") or "0"
        if len(digits) > len(str(limit)) or int(digits) > limit:
            return large
        declared = int(digits)
    body = bytearray()
    try:
        async for chunk in request.stream():
            size = len(body) + len(chunk)
            if size > limit:
                return large
            if declared is not None and size > declared:
                return bad
            body.extend(chunk)
    except ClientDisconnect:
        return bad
    return bad if declared is not None and len(body) != declared else body


async def _charge(db: Session, producer_id: str) -> JSONResponse | None:
    try:
        retry = await run_in_threadpool(charge_producer, db, producer_id)
    except SQLAlchemyError:
        db.rollback()
        return _storage_unavailable()
    if retry is not None:
        return _ingestion_error(429, "RATE_LIMITED", "Producer quota exceeded", "rate_limited",
                                headers={"Retry-After": str(retry)})
    return None


async def _persist(db: Session, payload: EventIngestPayload, *, producer_id: str,
                   namespace_id: str, source: str) -> Response:
    require_producer_source(source, payload.source)
    try:
        status_code, result_status, detection_result = await run_in_threadpool(
            ingest_event, db, payload, producer_id=producer_id, namespace_id=namespace_id,
        )
    except EventConflictError:
        return _ingestion_error(409, "EVENT_ID_CONFLICT", "event_id already exists with different content",
                                "conflict", field="event_id")
    except StorageUnavailableError:
        return _storage_unavailable()
    return JSONResponse(status_code=status_code, content={
        "schema_version": "1.0", "event_id": payload.event_id,
        "status": result_status, "detection_result": detection_result,
    })


_INGEST_RESPONSES = {
        200: {"model": EventIngestResponse, "description": "Duplicate identical event replayed"},
        201: {"model": EventIngestResponse, "description": "Event accepted and persisted"},
        400: {"model": ErrorResponse, "description": "Invalid JSON or request framing"},
        409: {"model": ErrorResponse, "description": "Conflicting event ID"},
        413: {"model": ErrorResponse, "description": "Request body exceeds the configured limit"},
        429: {"model": ErrorResponse, "description": "Producer quota exceeded",
              "headers": {"Retry-After": {"schema": {"type": "integer"}}}},
        415: {"model": ErrorResponse, "description": "Unsupported media type"},
        422: {"model": ErrorResponse, "description": "Validation error"},
        503: {"model": ErrorResponse, "description": "Storage unavailable"},
    }


@router.post(
    "/events",
    response_model=EventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    responses=_INGEST_RESPONSES,
)
async def post_event(
    request: Request,
    producer: EventProducer = Depends(require_producer),
    db: Session = Depends(get_db),
) -> Response:
    """Ingest a single authentication event adhering to v1 event schema and API contracts."""
    producer_id, namespace_id, source = producer.id, producer.binding.namespace_id, producer.source
    throttled = await _charge(db, producer_id)
    if throttled is not None:
        return throttled
    content_type = request.headers.get("content-type", "")
    if content_type.split(";", 1)[0].strip().lower() != "application/json":
        return JSONResponse(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            content={
                "error": {
                    "code": "UNSUPPORTED_MEDIA_TYPE",
                    "message": "Content-Type must be application/json",
                    "details": [{"field": "$", "code": "unsupported_media_type"}],
                }
            },
        )

    try:
        raw_body = await _bounded_body(request)
        if isinstance(raw_body, JSONResponse):
            return raw_body
        if not raw_body:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "error": {
                        "code": "INVALID_JSON",
                        "message": "Malformed JSON body",
                        "details": [{"field": "$", "code": "empty_body"}],
                    }
                },
            )
        data = json.loads(raw_body, object_pairs_hook=_unique_object)
        if not isinstance(data, dict):
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                content={
                    "error": {
                        "code": "VALIDATION_ERROR",
                        "message": "Request body must be a JSON object",
                        "details": [{"field": "$", "code": "invalid_type"}],
                    }
                },
            )
    except (ValueError, RecursionError):
        return _invalid_json()

    # Validate against EventIngestPayload
    try:
        payload = EventIngestPayload.model_validate(data)
    except Exception as exc:
        details = []
        # Extract validation errors
        if hasattr(exc, "errors"):
            for err in exc.errors():
                loc = ".".join(str(p) for p in err.get("loc", [])) or "$"
                msg = err.get("msg", "")
                err_type = err.get("type", "")
                if "invalid_utc_timestamp" in msg:
                    code = "invalid_utc_timestamp"
                elif "invalid_ip_address" in msg:
                    code = "invalid_ip_address"
                elif "extra_forbidden" in err_type or "unknown" in msg.lower():
                    code = "unknown_field"
                elif "missing" in err_type:
                    code = "required"
                elif "type" in err_type:
                    code = "invalid_type"
                else:
                    code = "invalid_value"
                details.append({"field": loc, "code": code})
        else:
            details.append({"field": "$", "code": "invalid_value"})

        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Event validation failed",
                    "details": details,
                }
            },
        )

    return await _persist(db, payload, producer_id=producer_id, namespace_id=namespace_id, source=source)


@router.post(
    "/events/login",
    response_model=EventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    responses=_INGEST_RESPONSES,
)
async def post_login_event(
    request: Request,
    producer: EventProducer = Depends(require_producer),
    db: Session = Depends(get_db),
) -> Response:
    """Convenience endpoint accepting either canonical v1 events or flexible login formats."""
    producer_id, namespace_id, source = producer.id, producer.binding.namespace_id, producer.source
    throttled = await _charge(db, producer_id)
    if throttled is not None:
        return throttled
    raw_body = await _bounded_body(request)
    if isinstance(raw_body, JSONResponse):
        return raw_body
    try:
        body = json.loads(raw_body, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        return _invalid_json()
    if not isinstance(body, dict):
        return JSONResponse(status_code=422, content={"error": {
            "code": "VALIDATION_ERROR", "message": "Request body must be a JSON object",
            "details": [{"field": "$", "code": "invalid_type"}],
        }})

    # Normalize alternate field names if present
    normalized = dict(body)
    if "schema_version" not in normalized:
        normalized["schema_version"] = "1.0"
    if "event_id" not in normalized:
        normalized["event_id"] = f"evt-{uuid4().hex}"

    if "status" in normalized and "event_type" not in normalized:
        values = {"success": "LOGIN_SUCCESS", "successful": "LOGIN_SUCCESS",
                  "failure": "LOGIN_FAILURE", "failed": "LOGIN_FAILURE"}
        raw_status = normalized.pop("status")
        if not isinstance(raw_status, str) or raw_status.lower() not in values:
            return _ingestion_error(422, "VALIDATION_ERROR", "Event validation failed",
                                    "invalid_value", field="status")
        normalized["event_type"] = values[raw_status.lower()]

    # Map source_ip to ip_address
    if "source_ip" in normalized and "ip_address" not in normalized:
        normalized["ip_address"] = normalized.pop("source_ip")

    # Map device to device_id
    if "device" in normalized and "device_id" not in normalized:
        normalized["device_id"] = normalized.pop("device")

    # Map application to source
    if "application" in normalized and "source" not in normalized:
        normalized["source"] = normalized.pop("application")
    elif "source" not in normalized:
        normalized["source"] = "api-login-endpoint"

    # Validate normalized payload
    try:
        payload = EventIngestPayload.model_validate(normalized)
    except Exception as exc:
        details = []
        if hasattr(exc, "errors"):
            for err in exc.errors():
                loc = ".".join(str(p) for p in err.get("loc", [])) or "$"
                details.append({"field": loc, "code": "invalid_value"})
        else:
            details.append({"field": "$", "code": "invalid_value"})
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Event validation failed",
                    "details": details,
                }
            },
        )

    return await _persist(db, payload, producer_id=producer_id, namespace_id=namespace_id, source=source)


@router.get(
    "/events",
    response_model=PaginatedEventListResponse,
    dependencies=[Depends(require_role(["viewer", "analyst"]))],
)
def get_events(
    user_id: str | None = Query(None, description="Filter by external user ID"),
    namespace_id: str | None = Query(None, description="Filter by namespace ID"),
    start_time: datetime | None = Query(None, description="Filter events after or at UTC timestamp"),
    end_time: datetime | None = Query(None, description="Filter events before or at UTC timestamp"),
    event_type: str | None = Query(None, description="LOGIN_SUCCESS or LOGIN_FAILURE"),
    ip_address: str | None = Query(None, description="Filter by source IP address"),
    source: str | None = Query(None, description="Filter by source producer"),
    limit: int = Query(50, ge=1, le=200, description="Page size limit"),
    offset: int = Query(0, ge=0, description="Page offset"),
    db: Session = Depends(get_db),
) -> PaginatedEventListResponse:
    """Retrieve stored authentication events with optional filters and pagination."""
    total, items = list_events(
        db,
        user_id=user_id,
        namespace_id=namespace_id,
        start_time=start_time,
        end_time=end_time,
        event_type=event_type,
        ip_address=ip_address,
        source=source,
        limit=limit,
        offset=offset,
    )
    return PaginatedEventListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[LoginEventResponse.model_validate(item) for item in items],
    )


@router.get("/authentication-namespaces", response_model=list[NamespaceResponse],
            dependencies=[Depends(require_role(["viewer", "analyst"]))])
def get_namespaces(db: Session = Depends(get_db)) -> list[NamespaceResponse]:
    rows = db.scalars(select(AuthenticationNamespace).order_by(AuthenticationNamespace.slug))
    return [NamespaceResponse.model_validate(row) for row in rows]


@router.get(
    "/events/{event_id}",
    response_model=LoginEventResponse,
    dependencies=[Depends(require_role(["viewer", "analyst"]))],
    responses={404: {"model": ErrorResponse, "description": "Event not found"}},
)
def get_event(
    event_id: str,
    db: Session = Depends(get_db),
) -> LoginEventResponse:
    """Retrieve a single stored authentication event by ID."""
    event = get_event_by_id(db, event_id)
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Event not found: {event_id}",
        )
    return LoginEventResponse.model_validate(event)

