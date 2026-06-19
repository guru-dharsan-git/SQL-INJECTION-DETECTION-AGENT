from __future__ import annotations

import json
from collections.abc import Iterable
from email import policy
from email.parser import BytesParser
from typing import Any
from urllib.parse import parse_qsl, unquote

from .config import GuardConfig
from .models import InputField, RequestSnapshot


def _decode(value: bytes) -> str:
    return value.decode("utf-8", errors="replace")


def _flatten_json(value: Any, prefix: str = "body") -> Iterable[InputField]:
    if isinstance(value, dict):
        for key, child in value.items():
            child_prefix = f"{prefix}.{key}"
            yield from _flatten_json(child, child_prefix)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _flatten_json(child, f"{prefix}[{index}]")
    elif value is not None:
        yield InputField("body", prefix, str(value))


def _query_dict(pairs: list[tuple[str, str]]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for key, value in pairs:
        result.setdefault(key, []).append(value)
    return result


def _parse_multipart(
    body: bytes, content_type: str
) -> tuple[list[InputField], dict[str, Any]]:
    envelope = (
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode(
            "latin-1"
        )
        + body
    )
    message = BytesParser(policy=policy.default).parsebytes(envelope)
    fields: list[InputField] = []
    logged: dict[str, Any] = {}
    if not message.is_multipart():
        return [InputField("body", "raw", _decode(body))], {
            "_multipart": f"<unparsed multipart body; {len(body)} bytes>"
        }

    for index, part in enumerate(message.iter_parts()):
        name = part.get_param("name", header="content-disposition")
        field_name = str(name or f"part_{index}")
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if filename:
            logged[field_name] = (
                f"<file name={filename!r} size={len(payload)} bytes>"
            )
            continue
        charset = part.get_content_charset() or "utf-8"
        value = payload.decode(charset, errors="replace")
        fields.append(InputField("body", field_name, value))
        existing = logged.get(field_name)
        if existing is None:
            logged[field_name] = value
        elif isinstance(existing, list):
            existing.append(value)
        else:
            logged[field_name] = [existing, value]
    return fields, logged


def parse_asgi_request(
    scope: dict[str, Any],
    body: bytes,
    config: GuardConfig,
) -> tuple[list[InputField], RequestSnapshot]:
    fields: list[InputField] = []
    headers: dict[str, str] = {}
    for raw_name, raw_value in scope.get("headers", []):
        name = raw_name.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        headers[name] = f"{headers[name]}, {value}" if name in headers else value
        if config.inspect_headers and name not in {
            "authorization",
            "proxy-authorization",
            "content-length",
            "content-type",
        }:
            fields.append(InputField("header", name, value))

    raw_query = scope.get("query_string", b"")
    query_pairs = parse_qsl(
        _decode(raw_query), keep_blank_values=True, errors="replace"
    )
    for name, value in query_pairs:
        fields.append(InputField("query", name, value))

    path = scope.get("path", "/")
    for index, segment in enumerate(path.split("/")):
        if segment:
            fields.append(InputField("path", str(index), unquote(segment)))

    raw_content_type = headers.get("content-type", "")
    content_type = raw_content_type.split(";", 1)[0].strip().lower()
    body_for_log: Any = None
    if body:
        decoded_body = _decode(body)
        if content_type == "application/json" or content_type.endswith("+json"):
            try:
                body_for_log = json.loads(decoded_body)
                fields.extend(_flatten_json(body_for_log))
            except json.JSONDecodeError:
                body_for_log = decoded_body
                fields.append(InputField("body", "raw", decoded_body))
        elif content_type == "application/x-www-form-urlencoded":
            form_pairs = parse_qsl(
                decoded_body, keep_blank_values=True, errors="replace"
            )
            body_for_log = _query_dict(form_pairs)
            for name, value in form_pairs:
                fields.append(InputField("body", name, value))
        elif content_type == "multipart/form-data":
            multipart_fields, body_for_log = _parse_multipart(
                body, raw_content_type
            )
            fields.extend(multipart_fields)
        elif (
            content_type.startswith("text/")
            or content_type in {
                "application/graphql",
                "application/sql",
                "application/xml",
            }
            or content_type.endswith("+xml")
        ):
            body_for_log = decoded_body
            fields.append(InputField("body", "raw", decoded_body))
        else:
            body_for_log = f"<{len(body)} bytes; content not logged>"

    client_ip = None
    client = scope.get("client")
    if client:
        client_ip = client[0]
    if config.trust_proxy_headers and headers.get("x-forwarded-for"):
        client_ip = headers["x-forwarded-for"].split(",", 1)[0].strip()

    snapshot = RequestSnapshot(
        method=scope.get("method", ""),
        path=path,
        query=_query_dict(query_pairs),
        headers=headers,
        body=body_for_log,
        client_ip=client_ip,
        content_type=content_type or None,
    )
    return fields, snapshot
