"""Validate the operator-supplied destination and credentials at startup."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from ipaddress import ip_address
import re
import json
from urllib.parse import urlsplit

from django.core.exceptions import ImproperlyConfigured

_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@dataclass(frozen=True, slots=True, kw_only=True)
class SentinelConfig:
    scheme: str
    host: str
    port: int
    api_key: str = field(repr=False)
    source: str
    connect_timeout: float
    read_timeout: float
    installation: str
    namespace: str

    @property
    def binding(self) -> str:
        # The key prefix is the public producer ID, stable during supported rotation.
        return json.dumps([self.scheme, self.host, self.port, self.installation,
                           self.namespace, self.source, self.api_key[4:36]], separators=(",", ":"))


def _timeout(environment: Mapping[str, str], name: str, default: str, maximum: float) -> float:
    try:
        value = float(environment.get(name, default))
    except (ValueError, OverflowError):
        value = 0
    if not 0.05 <= value <= maximum:
        raise ImproperlyConfigured(f"{name} must be a number between 0.05 and {maximum:g} seconds.")
    return value


def _origin(value: str) -> tuple[str, str, int]:
    try:
        origin = urlsplit(value)
        host = origin.hostname or ""
        port = origin.port
        if (not value.isascii() or any(ord(char) <= 32 or ord(char) == 127 for char in value)
                or origin.scheme not in {"http", "https"} or origin.path not in {"", "/"}
                or not host or "@" in origin.netloc or "%" in origin.netloc
                or "?" in value or "#" in value or origin.netloc.endswith(":") or port == 0):
            raise ValueError
        authority = f"[{host}]" if ":" in host else host
        if origin.netloc.lower() not in {authority, f"{authority}:{port}"}:
            raise ValueError
        try:
            address = ip_address(host)
        except ValueError:
            if len(host) > 253 or not all(_HOST_LABEL.fullmatch(label) for label in host.split(".")):
                raise ValueError from None
            is_loopback = host == "localhost"
        else:
            is_loopback = address.is_loopback
        if origin.scheme == "http" and not is_loopback:
            raise ValueError
    except ValueError:
        raise ImproperlyConfigured(
            "PORTAL_SENTINEL_BASE_URL must be an HTTPS origin or a loopback HTTP origin.",
        ) from None
    # Keep localhost HTTP on loopback without depending on the system DNS configuration.
    if origin.scheme == "http" and host == "localhost":
        host = "127.0.0.1"
    return origin.scheme, host, port or (443 if origin.scheme == "https" else 80)


def load_sentinel_config(environment: Mapping[str, str]) -> SentinelConfig | None:
    enabled = environment.get("PORTAL_SENTINEL_ENABLED", "0")
    if enabled == "0":
        return None
    if enabled != "1":
        raise ImproperlyConfigured("PORTAL_SENTINEL_ENABLED must be 0 or 1.")

    scheme, host, port = _origin(environment.get("PORTAL_SENTINEL_BASE_URL", ""))
    key = environment.get("PORTAL_SENTINEL_API_KEY", "")
    if not re.fullmatch(r"spk_[0-9a-f]{32}\.[A-Za-z0-9_-]{43}", key):
        raise ImproperlyConfigured("Set PORTAL_SENTINEL_API_KEY to a validly formatted producer key.")
    source = environment.get("PORTAL_SENTINEL_SOURCE", "")
    try:
        source.encode("utf-8")
    except UnicodeError:
        source = ""
    if not 1 <= len(source) <= 64 or source != source.strip() or "\x00" in source or source == "*":
        raise ImproperlyConfigured("Set PORTAL_SENTINEL_SOURCE to the producer's exact source alias.")
    labels = {}
    for field_name in ("installation", "namespace"):
        name = f"PORTAL_SENTINEL_{field_name.upper()}"
        value = environment.get(name, "")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", value):
            raise ImproperlyConfigured(f"Set {name} to an explicit lowercase binding label.")
        labels[field_name] = value
    return SentinelConfig(
        scheme=scheme, host=host, port=port, api_key=key, source=source,
        connect_timeout=_timeout(environment, "PORTAL_SENTINEL_CONNECT_TIMEOUT", "0.25", 2),
        read_timeout=_timeout(environment, "PORTAL_SENTINEL_READ_TIMEOUT", "0.75", 3),
        **labels,
    )


@dataclass(frozen=True, slots=True)
class QueuePolicy:
    max_active: int = 1000
    max_total: int = 5000
    max_attempts: int = 12
    max_age: int = 86400
    retry_initial: int = 2
    retry_max: int = 900
    delivered_retention: int = 86400
    dead_retention: int = 604800


def load_queue_policy(environment: Mapping[str, str]) -> QueuePolicy:
    defaults = QueuePolicy()
    bounds = {
        "max_active": (1, 100000), "max_total": (1, 100000),
        "max_attempts": (1, 30), "max_age": (1, 2592000),
        "retry_initial": (1, 3600), "retry_max": (1, 86400),
        "delivered_retention": (60, 2592000), "dead_retention": (60, 2592000),
    }
    values = {}
    for field_name, (minimum, maximum) in bounds.items():
        name = f"PORTAL_OUTBOX_{field_name.upper()}"
        try:
            value = int(environment.get(name, str(getattr(defaults, field_name))))
        except ValueError:
            value = 0
        if not minimum <= value <= maximum:
            raise ImproperlyConfigured(f"{name} must be an integer between {minimum} and {maximum}.")
        values[field_name] = value
    if values["max_active"] > values["max_total"] or values["retry_initial"] > values["retry_max"]:
        raise ImproperlyConfigured("Outbox active capacity and initial delay must respect their maximums.")
    return QueuePolicy(**values)
