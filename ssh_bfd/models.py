from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class Result(str, Enum):
    FAILED = "failed"
    SUCCESS = "success"


class Stage(str, Enum):
    ALERT = "alert"
    RATE_LIMIT = "rate_limit"
    BLOCK = "block"


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    source_ip: str
    username: str
    result: Result
    raw: str


@dataclass(frozen=True)
class Decision:
    source_ip: str
    stage: Stage
    attempts: int
    usernames: tuple[str, ...]
    window_seconds: int

