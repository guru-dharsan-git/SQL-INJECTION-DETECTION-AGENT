from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class InputField:
    location: str
    name: str
    value: str


@dataclass(frozen=True, slots=True)
class DetectionEvidence:
    location: str
    field: str
    rule: str
    score: int
    excerpt: str
    corpus_source: str | None = None


@dataclass(frozen=True, slots=True)
class DetectionResult:
    blocked: bool
    score: int
    evidence: tuple[DetectionEvidence, ...] = field(default_factory=tuple)


@dataclass(slots=True)
class RequestSnapshot:
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: Any
    client_ip: str | None
    content_type: str | None

