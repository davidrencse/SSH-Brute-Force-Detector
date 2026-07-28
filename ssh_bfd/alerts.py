from __future__ import annotations

import json
import logging
import smtplib
import urllib.request
from dataclasses import asdict
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

from .config import Config
from .models import Decision


class Alerter:
    def __init__(self, config: Config):
        self.config = config
        self.log = logging.getLogger("ssh_bfd.alerts")

    def notify(self, decision: Decision, detail: str) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **asdict(decision),
            "stage": decision.stage.value,
            "usernames": list(decision.usernames),
            "detail": detail,
        }
        self._audit(record)
        self.log.warning(json.dumps(record, sort_keys=True))
        if self.config.webhook_url:
            self._webhook(record)
        if self.config.email_host and self.config.email_to:
            self._email(record)

    def _audit(self, record: dict) -> None:
        path = Path(self.config.audit_log)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")

    def _webhook(self, record: dict) -> None:
        request = urllib.request.Request(
            self.config.webhook_url,
            data=json.dumps(record).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=10):
            pass

    def _email(self, record: dict) -> None:
        message = EmailMessage()
        message["Subject"] = f"SSH attack: {record['source_ip']} ({record['stage']})"
        message["From"] = self.config.email_from or "ssh-bfd@localhost"
        message["To"] = self.config.email_to
        message.set_content(json.dumps(record, indent=2))
        with smtplib.SMTP(self.config.email_host, self.config.email_port, timeout=10) as smtp:
            smtp.send_message(message)

