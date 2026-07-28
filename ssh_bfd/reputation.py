from __future__ import annotations

import ipaddress

from .store import Store


class Reputation:
    def __init__(
        self,
        store: Store,
        whitelist: list[str],
        blacklist: list[str],
        protected: list[str],
    ):
        self.store = store
        self.configured = {
            "whitelist": [ipaddress.ip_network(x, strict=False) for x in whitelist],
            "blacklist": [ipaddress.ip_network(x, strict=False) for x in blacklist],
            "protected": [ipaddress.ip_network(x, strict=False) for x in protected],
        }

    def kind(self, value: str) -> str | None:
        ip = ipaddress.ip_address(value)
        dynamic = self.store.reputation()
        # Protection and allow rules always win over deny rules.
        for kind in ("protected", "whitelist"):
            if any(ip in net for net in self.configured[kind]):
                return kind
            if any(
                entry_kind == kind
                and ip in ipaddress.ip_network(network, strict=False)
                for network, entry_kind in dynamic
            ):
                return kind
        if any(ip in net for net in self.configured["blacklist"]):
            return "blacklist"
        if any(
            kind == "blacklist"
            and ip in ipaddress.ip_network(network, strict=False)
            for network, kind in dynamic
        ):
            return "blacklist"
        return None

