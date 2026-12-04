"""Hardened pure-stdlib HTTP/1.1 + RFC 6455 WebSocket implementation.

Security properties:
- Splits header reading from body reading so unauthenticated requests never allocate large bodies.
- Strict RFC 9112 parsing: rejects bare CR/LF, control chars, duplicate single-valued headers,
  non-slash request targets, >64 headers, and malformed Content-Length values.
- Preserves multi-valued headers (e.g. X-Forwarded-For) as ordered lists.
- Strict RFC 6455 WebSocket framing: validates RSV bits, opcodes, 125-byte control frames,
  fragment count cap, per-message size cap, timeouts, and interleaved control frames.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

MAX_HEADER_BYTES = 16 * 1024
MAX_HEADERS = 64
MAX_WS_CONTROL_BYTES = 125
MAX_WS_FRAGMENTS = 32
MAX_WS_CLIENT_MSG_BYTES = 16 * 1024
MAX_WS_SERVER_MSG_BYTES = 256 * 1024

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BIN = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA
VALID_OPCODES = frozenset({OP_CONT, OP_TEXT, OP_BIN, OP_CLOSE, OP_PING, OP_PONG})

SINGLE_VALUE_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "authorization",
        "origin",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-version",
        "content-type",
    }
)

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CTL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_CL_RE = re.compile(r"^[0-9]{1,12}$")


class ProtocolError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class HttpHead:
    method: str
    path: str
    query: Dict[str, List[str]]
    headers_multi: Dict[str, List[str]]
    content_length: int
    peer_ip: str

    def header(self, name: str, default: str = "") -> str:
        vals = self.headers_multi.get(name.lower())
        return vals[-1] if vals else default

    def headers_all(self, name: str) -> List[str]:
        return list(self.headers_multi.get(name.lower(), ()))


async def read_http_head(
    reader: asyncio.StreamReader,
    peer_ip: str,
    header_timeout: float = 10.0,
) -> Optional[HttpHead]:
    """Read and strictly validate ONLY HTTP/1.1 request line + headers (no body read)."""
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
    if len(lines) - 1 > MAX_HEADERS:
        raise ProtocolError(431, "Too many HTTP headers")

    req_line = lines[0]
    if "\r" in req_line or "\n" in req_line or _CTL_RE.search(req_line):
        raise ProtocolError(400, "Control characters in request line")

    parts = req_line.split(" ")
    if len(parts) != 3:
        raise ProtocolError(400, "Malformed request line")
    method, target, version = parts
    if method not in ("GET", "POST", "HEAD"):
        raise ProtocolError(405, f"Method {method} not allowed")
    if version not in ("HTTP/1.0", "HTTP/1.1"):
        raise ProtocolError(505, "HTTP version not supported")
    if not target.startswith("/") or target.startswith("//"):
        raise ProtocolError(400, "Request target must be an origin-form path")

    headers_multi: Dict[str, List[str]] = {}
    for line in lines[1:]:
        if "\r" in line or "\n" in line or ":" not in line:
            raise ProtocolError(400, "Malformed header")
        k_raw, v_raw = line.split(":", 1)
        if not k_raw or k_raw != k_raw.strip() or not _HEADER_NAME_RE.match(k_raw):
            raise ProtocolError(400, "Invalid header name")
        k = k_raw.lower()
        v = v_raw.strip()
        if _CTL_RE.search(v):
            raise ProtocolError(400, "Invalid control character in header value")
        if k in SINGLE_VALUE_HEADERS and k in headers_multi:
            raise ProtocolError(400, f"Duplicate {k} header")
        headers_multi.setdefault(k, []).append(v)

    if "transfer-encoding" in headers_multi:
        raise ProtocolError(411, "Chunked transfer-encoding not supported; send Content-Length")

    content_len = 0
    if "content-length" in headers_multi:
        cl_s = headers_multi["content-length"][0]
        if not _CL_RE.match(cl_s):
            raise ProtocolError(400, "Invalid Content-Length")
        content_len = int(cl_s)

    split = urlsplit(target)
    return HttpHead(
        method=method,
        path=split.path,
        query=parse_qs(split.query, keep_blank_values=True),
        headers_multi=headers_multi,
        content_length=content_len,
        peer_ip=peer_ip,
    )


async def read_http_body(
    reader: asyncio.StreamReader,
    content_length: int,
    max_body_bytes: int,
    body_timeout: float = 120.0,
) -> bytes:
    """Read an authenticated HTTP request body under a strict per-route byte cap."""
    if content_length > max_body_bytes:
        raise ProtocolError(413, f"Payload exceeds route limit ({max_body_bytes} bytes)")
    if content_length <= 0:
        return b""
    try:
        return await asyncio.wait_for(reader.readexactly(content_length), timeout=body_timeout)
    except asyncio.IncompleteReadError:
        raise ProtocolError(400, "Truncated request body")
    except asyncio.TimeoutError:
        raise ProtocolError(408, "Request body timeout")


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
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    }
    if extra_headers:
        hdrs.update(extra_headers)
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
        + "\r\n"
    ).encode("latin-1")
    writer.write(head)
    if body:
        writer.write(body)
    await asyncio.wait_for(writer.drain(), timeout=15.0)


async def send_json(
    writer: asyncio.StreamWriter,
    status: int,
    payload: dict,
    extra_headers: Optional[Dict[str, str]] = None,
) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    await send_http_response(
        writer,
        status,
        body,
        content_type="application/json; charset=utf-8",
        extra_headers=extra_headers,
    )


def ws_accept_key(client_key: str) -> str:
    """Validate RFC 6455 Sec-WebSocket-Key (base64-encoded 16 bytes) and compute Accept."""
    k = client_key.strip()
    try:
        raw = base64.b64decode(k.encode("ascii"), validate=True)
    except Exception:
        raise ProtocolError(400, "Invalid Sec-WebSocket-Key")
    if len(raw) != 16:
        raise ProtocolError(400, "Invalid Sec-WebSocket-Key length")
    digest = hashlib.sha1((k + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _xor_mask(data: bytes, mask: bytes) -> bytes:
    """Fast chunked XOR unmasking (avoids slow per-byte Python loop on large buffers)."""
    n = len(data)
    if n == 0:
        return b""
    key = (mask * ((n // 4) + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(key, "big")).to_bytes(n, "big")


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
    return header + mask + _xor_mask(payload, mask)


class WebSocketReader:
    """Stateful RFC 6455 frame reader that preserves fragmented data across interleaved controls."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        expect_masked: bool = True,
        max_msg_bytes: int = MAX_WS_CLIENT_MSG_BYTES,
        idle_timeout: float = 90.0,
    ):
        self.reader = reader
        self.expect_masked = expect_masked
        self.max_msg_bytes = max_msg_bytes
        self.idle_timeout = idle_timeout
        self._frag_opcode: Optional[int] = None
        self._fragments: List[bytes] = []
        self._frag_total = 0

    async def _read_exact(self, n: int, timeout: float) -> Optional[bytes]:
        try:
            return await asyncio.wait_for(self.reader.readexactly(n), timeout=timeout)
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            return None
        except asyncio.TimeoutError:
            raise ProtocolError(408, "WebSocket read timeout")

    async def read_message(self) -> Optional[Tuple[int, bytes]]:
        """Read next control frame or completed data message."""
        while True:
            hdr = await self._read_exact(2, timeout=self.idle_timeout)
            if hdr is None:
                return None

            b1, b2 = hdr[0], hdr[1]
            if b1 & 0x70:
                raise ProtocolError(400, "Non-zero WebSocket RSV bits not supported")
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            if opcode not in VALID_OPCODES:
                raise ProtocolError(400, f"Invalid WebSocket opcode 0x{opcode:x}")

            is_masked = bool(b2 & 0x80)
            if self.expect_masked and not is_masked:
                raise ProtocolError(400, "Client WebSocket frames must be masked")
            if not self.expect_masked and is_masked:
                raise ProtocolError(400, "Server WebSocket frames must not be masked")

            length = b2 & 0x7F
            if length == 126:
                ext = await self._read_exact(2, timeout=10.0)
                if ext is None:
                    return None
                length = struct.unpack("!H", ext)[0]
            elif length == 127:
                ext = await self._read_exact(8, timeout=10.0)
                if ext is None:
                    return None
                length = struct.unpack("!Q", ext)[0]

            is_control = opcode >= 0x8
            if is_control:
                if not fin or length > MAX_WS_CONTROL_BYTES:
                    raise ProtocolError(400, "Invalid WebSocket control frame")
            else:
                if length > self.max_msg_bytes or self._frag_total + length > self.max_msg_bytes:
                    raise ProtocolError(413, "WebSocket message too large")

            mask = None
            if is_masked:
                mask = await self._read_exact(4, timeout=10.0)
                if mask is None:
                    return None

            data = b""
            if length > 0:
                raw = await self._read_exact(length, timeout=15.0)
                if raw is None:
                    return None
                data = _xor_mask(raw, mask) if mask is not None else raw

            if is_control:
                return opcode, data

            if opcode == OP_CONT:
                if self._frag_opcode is None:
                    raise ProtocolError(400, "Unexpected continuation frame")
            else:
                if self._frag_opcode is not None:
                    raise ProtocolError(400, "Nested fragmented frame")
                self._frag_opcode = opcode

            if len(self._fragments) >= MAX_WS_FRAGMENTS:
                raise ProtocolError(413, "Too many WebSocket fragments")
            self._fragments.append(data)
            self._frag_total += len(data)

            if fin:
                op_done = self._frag_opcode
                msg = b"".join(self._fragments)
                self._frag_opcode = None
                self._fragments.clear()
                self._frag_total = 0
                return op_done, msg


async def read_ws_frame(
    reader: asyncio.StreamReader,
    expect_masked: bool = True,
    max_bytes: int = MAX_WS_SERVER_MSG_BYTES,
    idle_timeout: float = 90.0,
) -> Optional[Tuple[int, bytes]]:
    """Convenience single-message wrapper used by client & tests."""
    wsr = WebSocketReader(
        reader,
        expect_masked=expect_masked,
        max_msg_bytes=max_bytes,
        idle_timeout=idle_timeout,
    )
    return await wsr.read_message()
