from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from .config import GuardConfig
from .corpus import PayloadCorpus
from .models import DetectionEvidence, DetectionResult, InputField
from .normalization import normalize_for_detection, safe_excerpt


@dataclass(frozen=True, slots=True)
class DetectionRule:
    name: str
    score: int
    pattern: re.Pattern[str]


RULES = (
    DetectionRule(
        "union-select",
        70,
        re.compile(r"\bunion(?:\s+all)?\s+select\b", re.IGNORECASE),
    ),
    DetectionRule(
        "tautology",
        55,
        re.compile(
            r"(?:\bor\b|\band\b)\s+(?:['\"`]?[a-z0-9_.-]+['\"`]?\s*=\s*['\"`]?[a-z0-9_.-]+['\"`]?|\d+\s*=\s*\d+)",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        "stacked-query",
        65,
        re.compile(
            r";\s*(?:select|insert|update|delete|drop|alter|create|truncate|exec(?:ute)?|merge)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        "time-delay",
        75,
        re.compile(
            r"\b(?:sleep|pg_sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|\bdbms_pipe\.receive_message\s*\(",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        "schema-enumeration",
        45,
        re.compile(
            r"\b(?:information_schema|pg_catalog|sqlite_master|sysobjects|syscolumns)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        "dangerous-db-function",
        80,
        re.compile(
            r"\b(?:xp_cmdshell|load_file|into\s+outfile|into\s+dumpfile|copy\s+.+\s+to\s+program)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        "boolean-blind",
        55,
        re.compile(
            r"\b(?:ascii|ord|substring|substr|mid|length)\s*\([^)]{0,180}\)\s*(?:=|>|<|between)\s*",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        "sql-comment",
        15,
        re.compile(r"(?:--(?:\s|$)|/\*.*?\*/|(?<!\w)#(?:\s|$))", re.IGNORECASE),
    ),
    DetectionRule(
        "quote-keyword",
        25,
        re.compile(
            r"['\"`]\s*(?:or|and|union|select|insert|update|delete|drop|exec(?:ute)?)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        "encoded-sql-control",
        25,
        re.compile(
            r"(?:%27|%22|%3b|%2d%2d|%23|0x[0-9a-f]{6,}|\bchar\s*\(\s*\d+)",
            re.IGNORECASE,
        ),
    ),
)


class SQLiDetector:
    def __init__(
        self,
        config: GuardConfig | None = None,
        corpus: PayloadCorpus | None = None,
    ) -> None:
        self.config = config or GuardConfig.from_env()
        self.corpus = corpus or PayloadCorpus(self.config.corpus_dir)

    def inspect(self, fields: Iterable[InputField]) -> DetectionResult:
        evidence: list[DetectionEvidence] = []
        strongest_by_rule: dict[str, int] = {}

        for field in fields:
            value = field.value[: self.config.max_field_chars]
            if not value:
                continue
            normalized = normalize_for_detection(value)
            if not normalized:
                continue

            corpus_source = self.corpus.exact_source(normalized)
            if corpus_source:
                evidence.append(
                    DetectionEvidence(
                        location=field.location,
                        field=field.name,
                        rule="payload-corpus-exact",
                        score=35,
                        excerpt=safe_excerpt(value),
                        corpus_source=corpus_source,
                    )
                )
                # Corpus lists intentionally include tiny fuzz strings. Treat an
                # exact hit as supporting evidence and let structural rules push
                # genuinely SQL-shaped values over the blocking threshold.
                strongest_by_rule["payload-corpus-exact"] = 35

            if (
                field.location == "header"
                and field.name.lower() == "user-agent"
                and "sqlmap" in normalized
            ):
                evidence.append(
                    DetectionEvidence(
                        location=field.location,
                        field=field.name,
                        rule="known-scanner",
                        score=100,
                        excerpt=safe_excerpt(value),
                    )
                )
                strongest_by_rule["known-scanner"] = 100

            for rule in RULES:
                if rule.pattern.search(value) or (
                    normalized != value.lower() and rule.pattern.search(normalized)
                ):
                    evidence.append(
                        DetectionEvidence(
                            location=field.location,
                            field=field.name,
                            rule=rule.name,
                            score=rule.score,
                            excerpt=safe_excerpt(value),
                        )
                    )
                    strongest_by_rule[rule.name] = max(
                        strongest_by_rule.get(rule.name, 0), rule.score
                    )

        score = min(100, sum(strongest_by_rule.values()))
        evidence.sort(key=lambda item: item.score, reverse=True)
        limited = tuple(evidence[: self.config.max_evidence])
        return DetectionResult(
            blocked=score >= self.config.block_threshold,
            score=score,
            evidence=limited,
        )
