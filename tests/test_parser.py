from datetime import datetime, timezone

from ssh_bfd.models import Result
from ssh_bfd.parser import parse_line


NOW = datetime(2026, 7, 27, tzinfo=timezone.utc)


def test_failed_password():
    event = parse_line(
        "Jul 27 08:12:03 host sshd[123]: Failed password for root "
        "from 203.0.113.9 port 51234 ssh2",
        NOW,
    )
    assert event
    assert event.source_ip == "203.0.113.9"
    assert event.username == "root"
    assert event.result == Result.FAILED


def test_invalid_user_and_ipv6():
    event = parse_line(
        "Jul 27 08:12:04 host sshd[124]: Failed password for invalid user admin "
        "from 2001:db8::99 port 51235 ssh2",
        NOW,
    )
    assert event
    assert event.source_ip == "2001:db8::99"
    assert event.username == "admin"


def test_success_iso_timestamp():
    event = parse_line(
        "2026-07-27T08:13:00-07:00 host sshd[125]: Accepted publickey for david "
        "from 198.51.100.4 port 40000 ssh2",
        NOW,
    )
    assert event
    assert event.result == Result.SUCCESS
    assert event.timestamp.year == 2026


def test_unrelated_line_is_ignored():
    assert parse_line("Jul 27 08:15:00 host cron[1]: job completed", NOW) is None

