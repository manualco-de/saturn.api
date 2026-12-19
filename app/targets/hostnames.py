import ipaddress
import re

import idna

MAX_HOSTNAME_LENGTH = 253
MAX_LABEL_LENGTH = 63
RESERVED_SUFFIXES = ("localhost", "local", "internal", "test", "example", "invalid")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
_PORT = re.compile(r":\d*$")
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)


class InvalidHostnameError(ValueError):
    pass


def normalise_hostname(raw: str) -> str:
    """Reduce a hostname or URL to a lower-case ASCII hostname, or raise InvalidHostnameError."""
    host = _authority(raw.strip())
    if host.startswith("["):
        raise InvalidHostnameError("IP addresses are not allowed.")
    host = _PORT.sub("", host).removesuffix(".").lower()
    if not host:
        raise InvalidHostnameError("Enter a hostname.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise InvalidHostnameError("IP addresses are not allowed.")
    host = _to_ascii(host)
    _check_labels(host)
    return host


def _authority(value: str) -> str:
    scheme = _SCHEME.match(value)
    if scheme:
        if scheme.group().lower() not in ("http://", "https://"):
            raise InvalidHostnameError("Only http and https URLs are accepted.")
        value = value[scheme.end() :]
    authority = re.split(r"[/?#]", value, maxsplit=1)[0]
    if "@" in authority:
        raise InvalidHostnameError("User information is not allowed.")
    return authority


def _to_ascii(host: str) -> str:
    try:
        return idna.encode(host).decode("ascii")
    except idna.IDNAError as error:
        raise InvalidHostnameError("The hostname is not valid.") from error


def _check_labels(host: str) -> None:
    labels = host.split(".")
    if len(host) > MAX_HOSTNAME_LENGTH or any(len(label) > MAX_LABEL_LENGTH for label in labels):
        raise InvalidHostnameError("The hostname is too long.")
    if len(labels) < 2:
        raise InvalidHostnameError("Enter a full hostname such as www.example.com.")
    if not all(_LABEL.match(label) for label in labels) or labels[-1].isdigit():
        raise InvalidHostnameError("The hostname is not valid.")
    if labels[-1] in RESERVED_SUFFIXES:
        raise InvalidHostnameError("That hostname cannot be scanned.")
