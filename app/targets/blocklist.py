BLOCKED_MESSAGE = "This hostname cannot be scanned with Saturn."


def is_blocked(hostname: str, blocked_hostnames: list[str]) -> bool:
    """True when the hostname is a listed name or a subdomain of one."""
    return any(
        hostname == blocked or hostname.endswith(f".{blocked}")
        for blocked in (name.strip().lower().removesuffix(".") for name in blocked_hostnames)
        if blocked
    )
