from __future__ import annotations

import configparser
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Config:
    log_paths: list[str] = field(
        default_factory=lambda: ["/var/log/auth.log", "/var/log/secure"]
    )
    database_path: str = "/var/lib/ssh-bfd/state.db"
    audit_log: str = "/var/log/ssh-bfd/audit.jsonl"
    poll_interval: float = 1.0
    threshold: int = 5
    window_seconds: int = 600
    rate_limit_multiplier: int = 2
    block_multiplier: int = 3
    block_seconds: int = 86400
    cooldown_seconds: int = 600
    firewall_backend: str = "dry-run"
    firewall_enabled: bool = False
    whitelist: list[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    blacklist: list[str] = field(default_factory=list)
    protected_ips: list[str] = field(default_factory=list)
    webhook_url: str = ""
    email_host: str = ""
    email_port: int = 25
    email_from: str = ""
    email_to: str = ""

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        parser = configparser.ConfigParser()
        if not parser.read(path):
            raise FileNotFoundError(f"configuration file not found: {path}")
        cfg = cls()
        monitor = parser["monitor"] if parser.has_section("monitor") else {}
        detection = parser["detection"] if parser.has_section("detection") else {}
        response = parser["response"] if parser.has_section("response") else {}
        reputation = parser["reputation"] if parser.has_section("reputation") else {}
        alerts = parser["alerts"] if parser.has_section("alerts") else {}

        def csv(section: object, key: str, default: list[str]) -> list[str]:
            value = section.get(key, "")  # type: ignore[attr-defined]
            return [x.strip() for x in value.split(",") if x.strip()] or default

        cfg.log_paths = csv(monitor, "log_paths", cfg.log_paths)
        cfg.database_path = monitor.get("database_path", cfg.database_path)
        cfg.audit_log = monitor.get("audit_log", cfg.audit_log)
        cfg.poll_interval = float(monitor.get("poll_interval", cfg.poll_interval))
        cfg.threshold = int(detection.get("threshold", cfg.threshold))
        cfg.window_seconds = int(detection.get("window_seconds", cfg.window_seconds))
        cfg.rate_limit_multiplier = int(
            detection.get("rate_limit_multiplier", cfg.rate_limit_multiplier)
        )
        cfg.block_multiplier = int(
            detection.get("block_multiplier", cfg.block_multiplier)
        )
        cfg.block_seconds = int(response.get("block_seconds", cfg.block_seconds))
        cfg.cooldown_seconds = int(response.get("cooldown_seconds", cfg.cooldown_seconds))
        cfg.firewall_backend = response.get("firewall_backend", cfg.firewall_backend)
        cfg.firewall_enabled = str(
            response.get("firewall_enabled", cfg.firewall_enabled)
        ).lower() in {"1", "yes", "true", "on"}
        cfg.whitelist = csv(reputation, "whitelist", cfg.whitelist)
        cfg.blacklist = csv(reputation, "blacklist", cfg.blacklist)
        cfg.protected_ips = csv(reputation, "protected_ips", cfg.protected_ips)
        cfg.webhook_url = alerts.get("webhook_url", cfg.webhook_url)
        cfg.email_host = alerts.get("email_host", cfg.email_host)
        cfg.email_port = int(alerts.get("email_port", cfg.email_port))
        cfg.email_from = alerts.get("email_from", cfg.email_from)
        cfg.email_to = alerts.get("email_to", cfg.email_to)
        cfg.validate()
        return cfg

    def validate(self) -> None:
        if self.threshold < 1 or self.window_seconds < 1:
            raise ValueError("threshold and window_seconds must be positive")
        if not (1 <= self.rate_limit_multiplier <= self.block_multiplier):
            raise ValueError("multipliers must satisfy 1 <= rate_limit <= block")
        if self.firewall_backend not in {"dry-run", "ufw", "iptables"}:
            raise ValueError("firewall_backend must be dry-run, ufw, or iptables")
        for value in self.whitelist + self.blacklist + self.protected_ips:
            ipaddress.ip_network(value, strict=False)

