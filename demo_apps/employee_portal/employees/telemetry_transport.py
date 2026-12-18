"""One authenticated HTTP request and a validated Sentinel acknowledgement."""

from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from functools import partial
from http.client import HTTPConnection, HTTPSConnection, HTTPException, HTTPResponse
from io import BufferedReader, RawIOBase
import json
from math import ceil
import ssl
from time import monotonic

from django.views.decorators.debug import sensitive_variables

from .telemetry_config import SentinelConfig

_PATH = "/api/v1/events"
_MAX_RESPONSE_BYTES = 32 * 1024
_ACKNOWLEDGEMENTS = {200: "duplicate", 201: "accepted"}
_FAILURES = {
    400: "bad_request", 401: "invalid_producer", 403: "forbidden_source",
    408: "request_timeout", 409: "event_id_conflict", 413: "payload_too_large",
    415: "unsupported_media_type", 422: "validation_error", 429: "rate_limited",
    503: "storage_unavailable",
}


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    event_id: str
    status: str
    http_status: int | None = None
    detection_available: bool = False
    retryable: bool = False
    retry_after_seconds: int | None = None

    @property
    def delivered(self) -> bool:
        return self.status in {"accepted", "duplicate"}


class _DeadlineReader(RawIOBase):
    """Apply a single deadline across socket reads, including headers and chunks."""

    def __init__(self, sock, deadline: float):
        self._sock = sock
        self._stream = sock.makefile("rb", buffering=0)
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buffer):
        remaining = self._deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError
        self._sock.settimeout(remaining)
        return self._stream.readinto(buffer)

    def close(self):
        try:
            self._stream.close()
        finally:
            super().close()


class _DeadlineResponse(HTTPResponse):
    def __init__(self, sock, *, deadline: float, **kwargs):
        self._reader = BufferedReader(_DeadlineReader(sock, deadline))
        super().__init__(self, **kwargs)

    def makefile(self, mode):
        return self._reader


def _retry_after(value: str | None) -> int | None:
    if not value or len(value) > 64:
        return None
    value = value.strip()
    if value.isascii() and value.isdecimal():
        return int(value)
    try:
        when = parsedate_to_datetime(value)
        if when.tzinfo is not None:
            return max(0, ceil((when - datetime.now(timezone.utc)).total_seconds()))
    except (ValueError, TypeError, OverflowError):
        pass
    return None


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _interpret(response: HTTPResponse, event_id: str) -> DeliveryResult:
    status = response.status
    ack = _ACKNOWLEDGEMENTS.get(status)
    if ack is None:
        retryable = status in {408, 429} or 500 <= status <= 599
        fallback = (
            "redirect_rejected" if 300 <= status <= 399
            else "server_error" if 500 <= status <= 599
            else "unexpected_status"
        )
        return DeliveryResult(
            event_id, _FAILURES.get(status, fallback), http_status=status,
            retryable=retryable,
            retry_after_seconds=_retry_after(response.getheader("Retry-After")) if retryable else None,
        )

    invalid = DeliveryResult(event_id, "invalid_response", http_status=status, retryable=True)
    length = response.length
    content_type = response.getheader("Content-Type", "").partition(";")[0].strip().lower()
    if content_type != "application/json" or (length is not None and length > _MAX_RESPONSE_BYTES):
        return invalid
    raw = response.read(_MAX_RESPONSE_BYTES + 1)
    if len(raw) > _MAX_RESPONSE_BYTES or (length is not None and len(raw) != length):
        return invalid
    try:
        envelope = json.loads(raw, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        return invalid
    if (not isinstance(envelope, dict) or envelope.get("schema_version") != "1.0"
            or envelope.get("event_id") != event_id or envelope.get("status") != ack
            or "detection_result" not in envelope):
        return invalid
    detection = envelope["detection_result"]
    if detection is not None and not isinstance(detection, dict):
        return invalid
    return DeliveryResult(event_id, ack, http_status=status, detection_available=detection is not None)


@sensitive_variables("config", "headers")
def submit_event(config: SentinelConfig, payload: dict[str, str]) -> DeliveryResult:
    event_id = payload["event_id"]
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Sentinel-Producer-Key": config.api_key,
    }
    connection = response = None
    awaiting_response = False
    try:
        if config.scheme == "https":
            context = ssl.create_default_context()
            context.keylog_filename = None
            connection = HTTPSConnection(config.host, config.port, timeout=config.connect_timeout,
                                         context=context)
        else:
            connection = HTTPConnection(config.host, config.port, timeout=config.connect_timeout)
        connection.connect()
        connection.request("POST", _PATH, body=json.dumps(payload).encode("utf-8"), headers=headers)
        awaiting_response = True
        connection.response_class = partial(_DeadlineResponse, deadline=monotonic() + config.read_timeout)
        response = connection.getresponse()
        return _interpret(response, event_id)
    except TimeoutError:
        return DeliveryResult(event_id, "read_timeout" if awaiting_response else "connect_or_write_timeout",
                              retryable=True)
    except ssl.SSLCertVerificationError:
        return DeliveryResult(event_id, "certificate_error")
    except (HTTPException, ValueError):
        return DeliveryResult(event_id, "invalid_response", retryable=True)
    except OSError:
        return DeliveryResult(event_id, "connection_error", retryable=True)
    finally:
        if response is not None:
            response.close()
        if connection is not None:
            connection.close()
