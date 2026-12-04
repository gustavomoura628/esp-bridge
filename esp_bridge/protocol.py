"""Minimal, audited pure-stdlib HTTP/1.1 + RFC 6455 WebSocket implementation.

Zero third-party web framework dependencies to minimize attack surface.
Enforces strict header, request-body, and WebSocket-frame size limits.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import struct
from dataclasses import dataclass
from typing import Dict, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

MAX_HEADER_BYTES = 16 * 1024
MAX_WS_FRAME_BYTES = 256 * 1024

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BIN = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


class ProtocolError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class HttpRequest:
    method: str
    path: str
    query: Dict[str, list[str]]
    headers: Dict[str, str]
    body: bytes
    peer_ip: str


async def read_http_request(
    reader: asyncio.StreamReader,
    peer_ip: str,
    max_body_bytes: int = 24 * 1024 * 1024,
    header_timeout: float = 15.0,
    body_timeout: float = 120.0,
) -> Optional[HttpRequest]:
    """Read a single HTTP/1.1 request with strict size and timeout bounds."""
    try:
        header_raw = await asyncio.wait_for(
            reader.readuntil(b"\r\n\r\n"), timeout=header_timeout
        )
    except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
        return None
    except asyncio.LimitOverrunError:
        raise ProtocolError(431, "Request headers too large")
    except asyncio.TimeoutError:
        raise ProtocolError(408, "Request header timeout")

    if len(header_raw) > MAX_HEADER_BYTES:
        raise ProtocolError(431, "Request headers too large")

    lines = header_raw[:-4].decode("latin-1").split("\r\n")
    if not lines or not lines[0]:
        raise ProtocolError(400, "Empty request line")

    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise ProtocolError(400, "Malformed request line")
    method, target, version = parts
    if method not in ("GET", "POST", "OPTIONS", "HEAD"):
        raise ProtocolError(405, f"Method {method} not allowed")
    if not version.startswith("HTTP/1."):
        raise ProtocolError(505, "HTTP version not supported")

    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            raise ProtocolError(400, "Malformed header")
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()

    if "transfer-encoding" in headers:
        raise ProtocolError(411, "Chunked transfer-encoding not supported; send Content-Length")

    content_len = 0
    if "content-length" in headers:
        try:
            content_len = int(headers["content-length"])
        except ValueError:
            raise ProtocolError(400, "Invalid Content-Length")
        if content_len < 0:
            raise ProtocolError(400, "Negative Content-Length")
        if content_len > max_body_bytes:
            raise ProtocolError(413, f"Payload exceeds limit ({max_body_bytes} bytes)")

    body = b""
    if content_len > 0:
        try:
            body = await asyncio.wait_for(
                reader.readexactly(content_len), timeout=body_timeout
            )
        except asyncio.IncompleteReadError:
            raise ProtocolError(400, "Truncated request body")
        except asyncio.TimeoutError:
            raise ProtocolError(408, "Request body timeout")

    split = urlsplit(target)
    return HttpRequest(
        method=method,
        path=split.path,
        query=parse_qs(split.query, keep_blank_values=True),
        headers=headers,
        body=body,
        peer_ip=peer_ip,
    )


_REASON = {
    101: "Switching Protocols",
    200: "OK",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    408: "Request Timeout",
    409: "Conflict",
    411: "Length Required",
    413: "Payload Too Large",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
    503: "Service Unavailable",
    505: "HTTP Version Not Supported",
}


async def send_http_response(
    writer: asyncio.StreamWriter,
    status: int,
    body: bytes,
    content_type: str = "application/octet-stream",
    extra_headers: Optional[Dict[str, str]] = None,
) -> None:
    reason = _REASON.get(status, "Error")
    hdrs = {
        "Content-Type": content_type,
        "Content-Length": str(len(body)),
        "Connection": "close",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    }
    if extra_headers:
        hdrs.update(extra_headers)
    head = f"HTTP/1.1 {status} {reason}\r\n" + "".join(
        f"{k}: {v}\r\n" for k, v in hdrs.items()
    ) + "\r\n"
    writer.write(head.encode("latin-1") + body)
    await writer.drain()


async def send_json(
    writer: asyncio.StreamWriter,
    status: int,
    payload: dict,
    extra_headers: Optional[Dict[str, str]] = None,
) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    await send_http_response(
        writer, status, body, content_type="application/json; charset=utf-8", extra_headers=extra_headers
    )


def ws_accept_key(client_key: str) -> str:
    digest = hashlib.sha1((client_key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def encode_ws_frame(opcode: int, payload: bytes, masked: bool = False) -> bytes:
    """Encode an RFC 6455 WebSocket frame (FIN=1)."""
    first = 0x80 | (opcode & 0x0F)
    n = len(payload)
    mask_bit = 0x80 if masked else 0x00
    if n < 126:
        header = struct.pack("!BB", first, mask_bit | n)
    elif n < 65536:
        header = struct.pack("!BBH", first, mask_bit | 126, n)
    else:
        header = struct.pack("!BBQ", first, mask_bit | 127, n)

    if not masked:
        return header + payload

    mask = os.urandom(4)
    masked_bytes = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return header + mask + masked_bytes


async def read_ws_frame(
    reader: asyncio.StreamReader,
    expect_masked: bool = True,
    max_bytes: int = MAX_WS_FRAME_BYTES,
) -> Optional[Tuple[int, bytes]]:
    """Read a single (possibly fragmented) RFC 6455 WebSocket message."""
    fragments: list[bytes] = []
    msg_opcode: Optional[int] = None
    total = 0

    while True:
        try:
            hdr = await reader.readexactly(2)
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            return None

        b1, b2 = hdr[0], hdr[1]
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        is_masked = bool(b2 & 0x80)
        length = b2 & 0x7F

        if expect_masked and not is_masked:
            raise ProtocolError(400, "Client WebSocket frames must be masked")

        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await reader.readexactly(8))[0]

        if length > max_bytes or total + length > max_bytes:
            raise ProtocolError(413, "WebSocket frame too large")

        mask = await reader.readexactly(4) if is_masked else None
        data = await reader.readexactly(length) if length > 0 else b""
        if mask is not None and data:
            data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))

        # Control frames (PING/PONG/CLOSE) cannot be fragmented and may interleave
        if opcode >= 0x8:
            return opcode, data

        if opcode == OP_CONT:
            if msg_opcode is None:
                raise ProtocolError(400, "Unexpected continuation frame")
        else:
            if msg_opcode is not None:
                raise ProtocolError(400, "Nested fragmented frame")
            msg_opcode = opcode

        fragments.append(data)
        total += len(data)
        if fin:
            return msg_opcode, b"".join(fragments)
