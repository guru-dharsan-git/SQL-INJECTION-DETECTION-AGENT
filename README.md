# SQLi Guard

SQLi Guard is a defensive SQL injection detection layer for Python ASGI
backends. It can run as:

- drop-in middleware for FastAPI or Starlette;
- a standalone reverse proxy in front of any HTTP backend.

It normalizes URL/HTML/Unicode encoding, scores SQL injection indicators,
checks exact values against the
[PayloadsAllTheThings SQL Injection/Intruder corpus](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/SQL%20Injection/Intruder),
blocks high-confidence requests, and writes suspicious request details as
rotating JSON Lines logs.

> This is defense in depth. Keep using parameterized queries, least-privilege
> database accounts, input validation, and a production edge WAF. No request
> filter can prove that arbitrary dynamic SQL is safe.

## Quick start: middleware

Python 3.11 or newer is required.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
uvicorn examples.fastapi_app:app --port 8000
```

Add it to an existing FastAPI/Starlette application:

```python
from fastapi import FastAPI
from sqli_guard import GuardConfig, SQLiMiddleware

app = FastAPI()
app.add_middleware(SQLiMiddleware, config=GuardConfig.from_env())
```

## Quick start: reverse proxy

Start your backend on port `8000`, then:

```powershell
$env:UPSTREAM_URL = "http://127.0.0.1:8000"
sqli-guard-proxy --port 8080
```

Send public traffic to `http://localhost:8080`. Safe requests are forwarded to
the backend. Blocked requests receive HTTP `403`; oversized bodies receive
HTTP `413`. Health information is available at `/_sqli_guard/health`.

Docker is also supported:

```powershell
$env:UPSTREAM_URL = "http://host.docker.internal:8000"
docker compose up --build
```

## Audit records

Suspicious requests are appended to `logs/sqli-events.jsonl` by default. Each
line contains:

- UTC timestamp and event ID;
- action (`blocked` or `monitored`) and risk score;
- source IP, method, path, query, selected headers, and request body;
- matched rules and safe excerpts.

Authorization, cookies, API keys, passwords, tokens, and common payment fields
are redacted by default. Add application-specific sensitive field names with
`SQLI_GUARD_REDACT_FIELDS`. Logs still contain security-sensitive data, so
restrict filesystem access, set a retention policy, and forward them to your
SIEM where appropriate.

Do not enable `SQLI_GUARD_TRUST_PROXY_HEADERS` unless the service is reachable
only through a trusted proxy that overwrites `X-Forwarded-For`.

## Tune before blocking production traffic

Begin in monitor mode:

```powershell
$env:SQLI_GUARD_MODE = "monitor"
```

Review the JSONL events, add health/webhook routes to
`SQLI_GUARD_EXCLUDED_PATHS`, then switch to `block`. The default block score is
`70`; `SQLI_GUARD_BLOCK_THRESHOLD` can be raised to reduce false positives.

See [.env.example](.env.example) for all common settings.

## Payload corpus

The vendored snapshot is pinned to commit
`5443cbde384134094f25b1b440695757a2803d55` for deterministic builds. Its
manifest, source URL, hashes, and upstream license live beside the payload
files under `src/sqli_guard/data/intruder`.

To refresh or select another upstream commit:

```powershell
python scripts/sync_payloads.py
python scripts/sync_payloads.py --commit <full-commit-sha>
```

Review corpus changes and rerun the tests before deployment.

## Test

```powershell
python -m pytest
```

