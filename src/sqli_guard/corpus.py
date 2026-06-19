from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .normalization import normalize_for_detection


@dataclass(frozen=True, slots=True)
class CorpusStats:
    files: int
    signatures: int
    source_commit: str | None


class PayloadCorpus:
    """Normalized exact-match index over the vendored Intruder payload lists."""

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = directory or Path(__file__).parent / "data" / "intruder"
        self._signatures: dict[str, str] = {}
        self.stats = self._load()

    def _load(self) -> CorpusStats:
        if not self.directory.exists():
            return CorpusStats(files=0, signatures=0, source_commit=None)

        file_count = 0
        for path in sorted(self.directory.iterdir()):
            if not path.is_file() or path.name in {
                "MANIFEST.json",
                "THIRD_PARTY_LICENSE.txt",
            }:
                continue
            file_count += 1
            for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.strip().lstrip("\ufeff")
                if not line or line.startswith(("# ", "// ")):
                    continue
                normalized = normalize_for_detection(line)
                if 3 <= len(normalized) <= 2_000:
                    self._signatures.setdefault(normalized, path.name)

        commit = None
        manifest_path = self.directory / "MANIFEST.json"
        if manifest_path.exists():
            try:
                commit = json.loads(
                    manifest_path.read_text(encoding="utf-8")
                ).get("commit")
            except (OSError, json.JSONDecodeError):
                commit = None
        return CorpusStats(
            files=file_count,
            signatures=len(self._signatures),
            source_commit=commit,
        )

    def exact_source(self, normalized_value: str) -> str | None:
        return self._signatures.get(normalized_value)

