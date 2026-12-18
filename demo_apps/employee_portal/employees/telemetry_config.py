"""Validate the operator-supplied destination and credentials at startup."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from ipaddress import ip_address
import re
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

    @property
    def failure_response_budget(self) -> float:
        return 2 * self.connect_timeout + self.read_timeout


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
    return SentinelConfig(
        scheme=scheme, host=host, port=port, api_key=key, source=source,
        connect_timeout=_timeout(environment, "PORTAL_SENTINEL_CONNECT_TIMEOUT", "0.25", 2),
        read_timeout=_timeout(environment, "PORTAL_SENTINEL_READ_TIMEOUT", "0.75", 3),
    )
