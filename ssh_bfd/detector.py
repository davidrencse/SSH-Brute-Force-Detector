from __future__ import annotations

from .config import Config
from .models import AuthEvent, Decision, Result, Stage
from .reputation import Reputation
from .store import Store


class Detector:
    def __init__(self, config: Config, store: Store, reputation: Reputation):
        self.config = config
        self.store = store
        self.reputation = reputation

    def process(self, event: AuthEvent) -> Decision | None:
        self.store.add_event(event)
        if event.result != Result.FAILED:
            return None
        kind = self.reputation.kind(event.source_ip)
        if kind in {"whitelist", "protected"}:
            return None
        since = event.timestamp.timestamp() - self.config.window_seconds
        attempts, users = self.store.failures(event.source_ip, since)
        if kind == "blacklist" or attempts >= self.config.threshold * self.config.block_multiplier:
            stage = Stage.BLOCK
        elif attempts >= self.config.threshold * self.config.rate_limit_multiplier:
            stage = Stage.RATE_LIMIT
        elif attempts >= self.config.threshold:
            stage = Stage.ALERT
        else:
            return None
        cooldown = event.timestamp.timestamp() - self.config.cooldown_seconds
        if self.store.recent_action(event.source_ip, stage.value, cooldown):
            return None
        return Decision(
            event.source_ip, stage, attempts, users, self.config.window_seconds
        )

