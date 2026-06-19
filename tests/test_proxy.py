from pathlib import Path

import httpx
import pytest

from sqli_guard import GuardConfig
from sqli_guard.proxy import create_proxy_app


@pytest.mark.asyncio
async def test_proxy_app_constructs_and_reports_health(tmp_path: Path) -> None:
    config = GuardConfig(audit_log_path=tmp_path / "audit.jsonl")
    app = create_proxy_app("http://127.0.0.1:9", config=config)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/_sqli_guard/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["corpus"]["signatures"] > 0
