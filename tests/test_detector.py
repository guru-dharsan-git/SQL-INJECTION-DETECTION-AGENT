from pathlib import Path

from sqli_guard import GuardConfig, InputField, SQLiDetector
from sqli_guard.corpus import PayloadCorpus


def detector(tmp_path: Path | None = None) -> SQLiDetector:
    config = GuardConfig(
        audit_log_path=(tmp_path or Path(".")) / "audit.jsonl",
        block_threshold=70,
    )
    return SQLiDetector(config)


def test_blocks_classic_tautology() -> None:
    result = detector().inspect(
        [InputField("query", "username", "admin' OR 1=1 --")]
    )
    assert result.blocked
    assert result.score >= 70


def test_blocks_encoded_union_select() -> None:
    result = detector().inspect(
        [InputField("query", "id", "1%2520UNION%2520SELECT%2520password")]
    )
    assert result.blocked
    assert any(item.rule == "union-select" for item in result.evidence)


def test_blocks_time_based_attempt() -> None:
    result = detector().inspect(
        [InputField("body", "name", "x' AND pg_sleep(5)--")]
    )
    assert result.blocked
    assert any(item.rule == "time-delay" for item in result.evidence)


def test_allows_normal_application_input() -> None:
    result = detector().inspect(
        [
            InputField("query", "search", "union square coffee"),
            InputField("body", "note", "Select a delivery time after 5"),
        ]
    )
    assert not result.blocked
    assert result.score < 70


def test_exact_corpus_match_is_high_confidence(tmp_path: Path) -> None:
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    (corpus_dir / "sample.txt").write_text(
        "custom' OR 'agent'='agent' --\n", encoding="utf-8"
    )
    config = GuardConfig(
        corpus_dir=corpus_dir,
        audit_log_path=tmp_path / "audit.jsonl",
    )
    result = SQLiDetector(config, PayloadCorpus(corpus_dir)).inspect(
        [InputField("query", "q", "custom' OR 'agent'='agent' --")]
    )
    assert result.blocked
    assert result.score == 100
    assert any(item.corpus_source == "sample.txt" for item in result.evidence)


def test_short_corpus_fuzz_value_is_not_blocked_by_itself(tmp_path: Path) -> None:
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    (corpus_dir / "sample.txt").write_text("and 1\n", encoding="utf-8")
    config = GuardConfig(
        corpus_dir=corpus_dir,
        audit_log_path=tmp_path / "audit.jsonl",
    )
    result = SQLiDetector(config, PayloadCorpus(corpus_dir)).inspect(
        [InputField("query", "q", "and 1")]
    )
    assert not result.blocked
    assert result.score == 35
