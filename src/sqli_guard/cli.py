from __future__ import annotations

import argparse
import os

import uvicorn

from .config import GuardConfig
from .proxy import create_proxy_app


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run SQLi Guard as a reverse proxy in front of a backend."
    )
    parser.add_argument(
        "--upstream",
        default=os.getenv("UPSTREAM_URL"),
        help="Backend URL, for example http://127.0.0.1:8000",
    )
    parser.add_argument(
        "--host", default=os.getenv("PROXY_HOST", "0.0.0.0")
    )
    parser.add_argument(
        "--port", type=int, default=int(os.getenv("PROXY_PORT", "8080"))
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=float(os.getenv("PROXY_TIMEOUT_SECONDS", "30")),
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if not args.upstream:
        raise SystemExit("--upstream or UPSTREAM_URL is required")
    app = create_proxy_app(
        upstream_url=args.upstream,
        config=GuardConfig.from_env(),
        timeout_seconds=args.timeout,
    )
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=False)

