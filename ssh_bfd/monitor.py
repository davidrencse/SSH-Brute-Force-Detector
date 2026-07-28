from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from .alerts import Alerter
from .config import Config
from .detector import Detector
from .firewall import Firewall, FirewallError
from .models import Stage
from .parser import parse_line
from .store import Store


class Monitor:
    def __init__(
        self, config: Config, store: Store, detector: Detector,
        firewall: Firewall, alerter: Alerter,
    ):
        self.config = config
        self.store = store
        self.detector = detector
        self.firewall = firewall
        self.alerter = alerter
        self.log = logging.getLogger("ssh_bfd.monitor")

    @staticmethod
    def _file_id(stat: os.stat_result) -> str:
        return f"{stat.st_dev}:{stat.st_ino}"

    def scan_once(self) -> int:
        processed = 0
        for name in self.config.log_paths:
            path = Path(name)
            try:
                stat = path.stat()
            except FileNotFoundError:
                continue
            file_id = self._file_id(stat)
            state = self.store.get_file_state(str(path))
            offset = state[1] if state and state[0] == file_id else 0
            if stat.st_size < offset:  # copy-truncate rotation
                offset = 0
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                handle.seek(offset)
                for line in handle:
                    event = parse_line(line)
                    if event:
                        processed += 1
                        decision = self.detector.process(event)
                        if decision:
                            self._respond(decision)
                self.store.set_file_state(str(path), file_id, handle.tell())
        self.expire_blocks()
        return processed

    def _respond(self, decision) -> None:
        try:
            if decision.stage == Stage.RATE_LIMIT:
                detail = self.firewall.rate_limit(decision.source_ip)
            elif decision.stage == Stage.BLOCK:
                # A full deny supersedes the earlier rate-limit rule.
                try:
                    self.firewall.remove_rate_limit(decision.source_ip)
                except FirewallError:
                    pass
                detail = self.firewall.block(decision.source_ip)
                expires = datetime.now(timezone.utc).timestamp() + self.config.block_seconds
                self.store.add_block(
                    decision.source_ip, expires, self.config.firewall_backend
                )
            else:
                detail = "alert only"
            self.store.record_action(decision.source_ip, decision.stage.value, detail)
            self.alerter.notify(decision, detail)
        except Exception as exc:
            self.log.exception("response failed for %s: %s", decision.source_ip, exc)

    def expire_blocks(self) -> None:
        now = datetime.now(timezone.utc).timestamp()
        for ip, _backend in self.store.expired_blocks(now):
            try:
                detail = self.firewall.unblock(ip)
                self.store.remove_block(ip)
                self.store.record_action(ip, "unblock", detail)
            except FirewallError as exc:
                self.log.error("could not unblock %s: %s", ip, exc)

    def run(self) -> None:
        self.log.info("monitoring %s", ", ".join(self.config.log_paths))
        while True:
            self.scan_once()
            time.sleep(self.config.poll_interval)
