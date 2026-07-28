from ssh_bfd.alerts import Alerter
from ssh_bfd.config import Config
from ssh_bfd.detector import Detector
from ssh_bfd.firewall import Firewall
from ssh_bfd.monitor import Monitor
from ssh_bfd.reputation import Reputation
from ssh_bfd.store import Store


def make_monitor(tmp_path, log):
    config = Config(
        log_paths=[str(log)],
        database_path=str(tmp_path / "state.db"),
        audit_log=str(tmp_path / "audit.jsonl"),
        threshold=2,
        window_seconds=600,
        firewall_backend="dry-run",
    )
    store = Store(config.database_path)
    rep = Reputation(store, config.whitelist, [], [])
    detector = Detector(config, store, rep)
    return Monitor(config, store, detector, Firewall("dry-run", False), Alerter(config))


def test_offsets_prevent_duplicate_processing(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Jul 27 08:12:03 host sshd[1]: Failed password for root "
        "from 203.0.113.9 port 1 ssh2\n",
        encoding="utf-8",
    )
    monitor = make_monitor(tmp_path, log)
    assert monitor.scan_once() == 1
    assert monitor.scan_once() == 0
    with log.open("a", encoding="utf-8") as handle:
        handle.write(
            "Jul 27 08:12:04 host sshd[2]: Failed password for admin "
            "from 203.0.113.9 port 2 ssh2\n"
        )
    assert monitor.scan_once() == 1
    assert (tmp_path / "audit.jsonl").exists()

