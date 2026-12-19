from enum import StrEnum


class Category(StrEnum):
    TLS = "tls"
    HEADERS = "headers"
    COOKIES = "cookies"
    EXPOSURE = "exposure"
    SECRETS = "secrets"
    DNS = "dns"
    COMPONENTS = "components"


class CheckKind(StrEnum):
    RULE = "rule"
    CODE = "code"


class Tier(StrEnum):
    PASSIVE = "passive"
    VERIFIED = "verified"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class CheckStatus(StrEnum):
    DRAFT = "draft"
    ENABLED = "enabled"
    DISABLED = "disabled"


FIX_PROMPT_PLACEHOLDERS = frozenset({"url", "hostname", "stack", "evidence"})
