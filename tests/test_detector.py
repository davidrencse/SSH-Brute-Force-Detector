from datetime import datetime, timedelta, timezone

from ssh_bfd.config import Config
from ssh_bfd.detector import Detector
from ssh_bfd.models import AuthEvent, Result, Stage
from ssh_bfd.reputation import Reputation
from ssh_bfd.store import Store


def event(ip: str, index: int) -> AuthEvent:
    timestamp = datetime(2026, 7, 27, tzinfo=timezone.utc) + timedelta(seconds=index)
    return AuthEvent(timestamp, ip, f"user{index % 2}", Result.FAILED, "test")


def setup_detector(tmp_path):
    config = Config(
        database_path=str(tmp_path / "state.db"),
        threshold=2,
        window_seconds=60,
        rate_limit_multiplier=2,
        block_multiplier=3,
        cooldown_seconds=0,
    )
    store = Store(config.database_path)
    rep = Reputation(store, ["127.0.0.0/8"], [], [])
    return Detector(config, store, rep), store


def test_escalating_decisions(tmp_path):
    detector, _ = setup_detector(tmp_path)
    assert detector.process(event("203.0.113.2", 0)) is None
    assert detector.process(event("203.0.113.2", 1)).stage == Stage.ALERT
    assert detector.process(event("203.0.113.2", 2)).stage == Stage.ALERT
    assert detector.process(event("203.0.113.2", 3)).stage == Stage.RATE_LIMIT
    detector.process(event("203.0.113.2", 4))
    assert detector.process(event("203.0.113.2", 5)).stage == Stage.BLOCK


def test_whitelist_wins(tmp_path):
    detector, store = setup_detector(tmp_path)
    store.set_reputation("203.0.113.0/24", "whitelist", "office")
    for i in range(10):
        assert detector.process(event("203.0.113.2", i)) is None


def test_blacklist_blocks_immediately(tmp_path):
    detector, store = setup_detector(tmp_path)
    store.set_reputation("198.51.100.8/32", "blacklist")
    assert detector.process(event("198.51.100.8", 0)).stage == Stage.BLOCK

