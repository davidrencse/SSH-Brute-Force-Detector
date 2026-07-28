from __future__ import annotations

import re
import ipaddress
from datetime import datetime

from .models import AuthEvent, Result

_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2}).*?sshd(?:\[\d+\])?:\s+(?P<body>.*)$"
)
_ISO_PREFIX = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})T(?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?"
    r"(?P<zone>Z|[+-]\d{2}:\d{2})?.*?sshd(?:\[\d+\])?:\s+(?P<body>.*)$"
)
_FAILED = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam) for "
    r"(?:(?:invalid user)\s+)?(?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+)\s"
)
_INVALID = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+)(?:\s|$)"
)
_SUCCESS = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+)\s"
)


def parse_line(line: str, now: datetime | None = None) -> AuthEvent | None:
    """Parse common OpenSSH syslog or ISO/journald lines."""
    now = now or datetime.now().astimezone()
    prefix = _ISO_PREFIX.match(line)
    if prefix:
        zone = prefix["zone"] or ""
        timestamp = datetime.fromisoformat(
            f"{prefix['date']}T{prefix['time']}{zone}"
        )
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=now.tzinfo)
    else:
        prefix = _PREFIX.match(line)
        if not prefix:
            return None
        timestamp = datetime.strptime(
            f"{now.year} {prefix['month']} {prefix['day']} {prefix['time']}",
            "%Y %b %d %H:%M:%S",
        ).replace(tzinfo=now.tzinfo)
        # In early January, a December entry belongs to the previous year.
        if timestamp.timestamp() - now.timestamp() > 7 * 86400:
            timestamp = timestamp.replace(year=timestamp.year - 1)

    body = prefix["body"]
    match = _FAILED.search(body) or _INVALID.search(body)
    result = Result.FAILED
    if not match:
        match = _SUCCESS.search(body)
        result = Result.SUCCESS
    if not match:
        return None
    try:
        source_ip = str(ipaddress.ip_address(match["ip"]))
    except ValueError:
        return None
    return AuthEvent(timestamp, source_ip, match["user"], result, line.rstrip())
