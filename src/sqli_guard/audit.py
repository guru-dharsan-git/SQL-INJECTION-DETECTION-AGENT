from __future__ import annotations

import json
import logging
import logging.handlers
import threading
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import GuardConfig
from .models import DetectionResult, RequestSnapshot

REDACTED = "[REDACTED]"
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
}


class AuditLogger:
    def __init__(self, config: GuardConfig) -> None:
        self.config = config
        path = config.audit_log_path.resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        logger_name = f"sqli_guard.audit.{path}.{id(self)}"
        self._logger = logging.getLogger(logger_name)
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        handler = logging.handlers.RotatingFileHandler(
            path,
            maxBytes=config.audit_log_max_bytes,
            backupCount=config.audit_log_backups,
            encoding="utf-8",
            delay=True,
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        self._logger.addHandler(handler)
        self._lock = threading.Lock()

    def emit(
        self,
        snapshot: RequestSnapshot,
        detection: DetectionResult,
        *,
        action: str,
    ) -> str:
        event_id = str(uuid.uuid4())
        event = {
            "event_id": event_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "risk_score": detection.score,
            "client_ip": snapshot.client_ip,
            "request": {
                "method": snapshot.method,
                "path": snapshot.path,
                "query": self._redact_mapping(snapshot.query),
                "headers": self._redact_headers(snapshot.headers),
                "content_type": snapshot.content_type,
                "body": self._redact_value(snapshot.body),
            },
            "evidence": [self._redact_evidence(asdict(item)) for item in detection.evidence],
        }
        with self._lock:
            self._logger.info(
                json.dumps(event, ensure_ascii=False, separators=(",", ":"))
            )
            for handler in self._logger.handlers:
                handler.flush()
        return event_id

    def _is_sensitive(self, key: str) -> bool:
        lowered = key.lower()
        return any(
            sensitive == lowered or sensitive in lowered
            for sensitive in self.config.redact_fields
        )

    def _redact_headers(self, headers: dict[str, str]) -> dict[str, str]:
        return {
            key: REDACTED
            if key.lower() in SENSITIVE_HEADERS or self._is_sensitive(key)
            else self._truncate(value)
            for key, value in headers.items()
        }

    def _redact_evidence(self, evidence: dict[str, Any]) -> dict[str, Any]:
        field_name = str(evidence.get("field", ""))
        location = evidence.get("location")
        if self._is_sensitive(field_name) or (
            location == "header" and field_name.lower() in SENSITIVE_HEADERS
        ):
            evidence["excerpt"] = REDACTED
        return evidence

    def _redact_mapping(self, value: dict[str, Any]) -> dict[str, Any]:
        return {
            key: REDACTED if self._is_sensitive(key) else self._redact_value(child)
            for key, child in value.items()
        }

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, dict):
            return self._redact_mapping(value)
        if isinstance(value, list):
            return [self._redact_value(item) for item in value]
        if isinstance(value, str):
            return self._truncate(value)
        return value

    def _truncate(self, value: str) -> str:
        limit = self.config.log_body_max_chars
        if len(value) <= limit:
            return value
        return f"{value[:limit]}...<truncated>"
