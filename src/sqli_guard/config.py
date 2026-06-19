from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


DEFAULT_REDACT_FIELDS = (
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "authorization",
    "credit_card",
    "card_number",
    "cvv",
)


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_csv(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    value = os.getenv(name)
    if value is None:
        return default
    return tuple(item.strip() for item in value.split(",") if item.strip())


@dataclass(frozen=True, slots=True)
class GuardConfig:
    mode: str = "block"
    block_threshold: int = 70
    audit_threshold: int = 35
    max_body_bytes: int = 1_048_576
    max_field_chars: int = 32_768
    max_evidence: int = 12
    inspect_headers: bool = True
    trust_proxy_headers: bool = False
    excluded_paths: tuple[str, ...] = ("/_sqli_guard/health",)
    audit_log_path: Path = Path("logs/sqli-events.jsonl")
    audit_log_max_bytes: int = 10_485_760
    audit_log_backups: int = 5
    log_body_max_chars: int = 8_192
    redact_fields: tuple[str, ...] = field(default_factory=lambda: DEFAULT_REDACT_FIELDS)
    corpus_dir: Path | None = None

    def __post_init__(self) -> None:
        if self.mode not in {"block", "monitor"}:
            raise ValueError("mode must be 'block' or 'monitor'")
        if not 1 <= self.block_threshold <= 100:
            raise ValueError("block_threshold must be between 1 and 100")
        if not 1 <= self.audit_threshold <= 100:
            raise ValueError("audit_threshold must be between 1 and 100")
        if self.max_body_bytes < 1:
            raise ValueError("max_body_bytes must be positive")

    @classmethod
    def from_env(cls) -> "GuardConfig":
        corpus_value = os.getenv("SQLI_GUARD_CORPUS_DIR")
        return cls(
            mode=os.getenv("SQLI_GUARD_MODE", "block").strip().lower(),
            block_threshold=int(os.getenv("SQLI_GUARD_BLOCK_THRESHOLD", "70")),
            audit_threshold=int(os.getenv("SQLI_GUARD_AUDIT_THRESHOLD", "35")),
            max_body_bytes=int(os.getenv("SQLI_GUARD_MAX_BODY_BYTES", "1048576")),
            max_field_chars=int(os.getenv("SQLI_GUARD_MAX_FIELD_CHARS", "32768")),
            max_evidence=int(os.getenv("SQLI_GUARD_MAX_EVIDENCE", "12")),
            inspect_headers=_env_bool("SQLI_GUARD_INSPECT_HEADERS", True),
            trust_proxy_headers=_env_bool("SQLI_GUARD_TRUST_PROXY_HEADERS", False),
            excluded_paths=_env_csv(
                "SQLI_GUARD_EXCLUDED_PATHS", ("/_sqli_guard/health",)
            ),
            audit_log_path=Path(
                os.getenv("SQLI_GUARD_LOG_PATH", "logs/sqli-events.jsonl")
            ),
            audit_log_max_bytes=int(
                os.getenv("SQLI_GUARD_LOG_MAX_BYTES", "10485760")
            ),
            audit_log_backups=int(os.getenv("SQLI_GUARD_LOG_BACKUPS", "5")),
            log_body_max_chars=int(
                os.getenv("SQLI_GUARD_LOG_BODY_MAX_CHARS", "8192")
            ),
            redact_fields=tuple(
                item.lower()
                for item in _env_csv(
                    "SQLI_GUARD_REDACT_FIELDS", DEFAULT_REDACT_FIELDS
                )
            ),
            corpus_dir=Path(corpus_value) if corpus_value else None,
        )

