from __future__ import annotations

import json
from typing import Any, Awaitable, Callable

from .audit import AuditLogger
from .config import GuardConfig
from .detector import SQLiDetector
from .request_parser import parse_asgi_request

ASGIApp = Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]


class SQLiMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        config: GuardConfig | None = None,
        detector: SQLiDetector | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.app = app
        self.config = config or GuardConfig.from_env()
        self.detector = detector or SQLiDetector(self.config)
        self.audit_logger = audit_logger or AuditLogger(self.config)

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http" or self._is_excluded(scope.get("path", "/")):
            await self.app(scope, receive, send)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            body.extend(message.get("body", b""))
            if len(body) > self.config.max_body_bytes:
                await self._send_json(
                    send,
                    413,
                    {
                        "detail": "Request body exceeds the SQLi Guard inspection limit."
                    },
                )
                return
            if not message.get("more_body", False):
                break

        fields, snapshot = parse_asgi_request(scope, bytes(body), self.config)
        detection = self.detector.inspect(fields)
        event_id = None
        if detection.score >= self.config.audit_threshold:
            action = (
                "blocked"
                if self.config.mode == "block" and detection.blocked
                else "monitored"
            )
            try:
                event_id = self.audit_logger.emit(
                    snapshot, detection, action=action
                )
            except (OSError, ValueError, TypeError):
                event_id = None

        if self.config.mode == "block" and detection.blocked:
            payload = {"detail": "Request blocked by SQL injection protection."}
            if event_id:
                payload["event_id"] = event_id
            await self._send_json(send, 403, payload, event_id=event_id)
            return

        replayed = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {
                    "type": "http.request",
                    "body": bytes(body),
                    "more_body": False,
                }
            return await receive()

        if self.config.mode == "monitor" and detection.blocked:
            async def monitor_send(message: dict[str, Any]) -> None:
                if message["type"] == "http.response.start":
                    headers = list(message.get("headers", []))
                    headers.append((b"x-sqli-guard", b"monitored"))
                    if event_id:
                        headers.append(
                            (b"x-sqli-guard-event", event_id.encode("ascii"))
                        )
                    message = {**message, "headers": headers}
                await send(message)

            await self.app(scope, replay_receive, monitor_send)
            return

        await self.app(scope, replay_receive, send)

    def _is_excluded(self, path: str) -> bool:
        for excluded in self.config.excluded_paths:
            normalized = excluded.rstrip("/") or "/"
            if path == normalized or path.startswith(f"{normalized}/"):
                return True
        return False

    @staticmethod
    async def _send_json(
        send: Callable[[dict[str, Any]], Awaitable[None]],
        status: int,
        payload: dict[str, Any],
        *,
        event_id: str | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"cache-control", b"no-store"),
        ]
        if event_id:
            headers.append((b"x-sqli-guard-event", event_id.encode("ascii")))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

