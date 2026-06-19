import json
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from sqli_guard import GuardConfig, SQLiMiddleware


def make_app(tmp_path: Path, *, mode: str = "block") -> tuple[FastAPI, Path]:
    log_path = tmp_path / "events.jsonl"
    config = GuardConfig(
        mode=mode,
        audit_log_path=log_path,
        excluded_paths=("/health",),
    )
    app = FastAPI()
    app.add_middleware(SQLiMiddleware, config=config)

    @app.get("/health")
    async def health() -> dict[str, bool]:
        return {"ok": True}

    @app.api_route("/echo", methods=["GET", "POST"])
    async def echo() -> dict[str, bool]:
        return {"accepted": True}

    return app, log_path


@pytest.mark.asyncio
async def test_blocks_and_audits_query_attack(tmp_path: Path) -> None:
    app, log_path = make_app(tmp_path)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get(
            "/echo", params={"name": "admin' OR 1=1 --"}
        )

    assert response.status_code == 403
    event = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
    assert event["action"] == "blocked"
    assert event["request"]["query"]["name"] == ["admin' OR 1=1 --"]
    assert event["event_id"] == response.json()["event_id"]


@pytest.mark.asyncio
async def test_redacts_sensitive_json_fields(tmp_path: Path) -> None:
    app, log_path = make_app(tmp_path)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/echo",
            json={
                "username": "admin' OR 1=1 --",
                "password": "do-not-store-me",
            },
        )

    assert response.status_code == 403
    event = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
    assert event["request"]["body"]["password"] == "[REDACTED]"
    password_evidence = [
        item for item in event["evidence"] if "password" in item["field"]
    ]
    if password_evidence:
        assert all(item["excerpt"] == "[REDACTED]" for item in password_evidence)


@pytest.mark.asyncio
async def test_monitor_mode_allows_request_and_marks_response(tmp_path: Path) -> None:
    app, log_path = make_app(tmp_path, mode="monitor")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get(
            "/echo", params={"id": "1 UNION SELECT password"}
        )

    assert response.status_code == 200
    assert response.headers["x-sqli-guard"] == "monitored"
    event = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
    assert event["action"] == "monitored"


@pytest.mark.asyncio
async def test_multipart_fields_are_inspected_and_secrets_redacted(
    tmp_path: Path,
) -> None:
    app, log_path = make_app(tmp_path)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            "/echo",
            data={
                "search": "admin' OR 1=1 --",
                "password": "do-not-store-me",
            },
            files={"attachment": ("hello.txt", b"safe file contents")},
        )

    assert response.status_code == 403
    event = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
    assert event["request"]["body"]["password"] == "[REDACTED]"
    assert event["request"]["body"]["attachment"].startswith("<file name=")


@pytest.mark.asyncio
async def test_excluded_health_route_is_not_inspected(tmp_path: Path) -> None:
    app, log_path = make_app(tmp_path)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get(
            "/health", params={"probe": "1 UNION SELECT password"}
        )

    assert response.status_code == 200
    assert not log_path.exists()
