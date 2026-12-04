"""Hardened ESP32 remote serial & flashing daemon (HTTP + WebSocket) with full audit logging.

Security model:
- Grants FULL access to the single pinned ESP32 serial port and NOTHING else.
- Headers are read & authenticated BEFORE reading request bodies (prevents pre-auth OOM/Slowloris).
- Global concurrent connection cap + WebSocket subscriber cap + per-route body caps.
- Mandatory 256-bit Bearer token (constant-time compare) + bounded per-client-IP rate limiting.
- Trusted reverse-proxy support (--trusted-proxies 127.0.0.1,::1) resolves rightmost non-trusted
  X-Forwarded-For IP so behind ngrok each internet client has an isolated rate-limit bucket & audit IP.
- One-time 15s IP-bound WebSocket tickets (POST /ws-ticket) replace long-lived ?token= in URLs;
  CLI clients continue using Authorization: Bearer on WS upgrade.
- Origin check on WS upgrade, strict per-request nonce CSP on GET /, single-writer WS drain with timeout.
- Structured sanitized audit log for every request and WebSocket session (never logs tokens or queries).
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import collections
import fcntl
import hmac
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import stat
import struct
import sys
import time
from typing import Deque, Dict, FrozenSet, Optional, Tuple
from urllib.parse import urlsplit

from esp_bridge import __version__
from esp_bridge.flasher import (
    ALLOWED_CHIPS,
    ALLOWED_FLASH_BAUDS,
    ALLOWED_FLASH_FREQS,
    ALLOWED_FLASH_MODES,
    ALLOWED_FLASH_SIZES,
    FlashSegment,
    HardenedEsptool,
    ValidationError,
    parse_offset,
)
from esp_bridge.protocol import (
    MAX_HEADER_BYTES,
    MAX_WS_CLIENT_MSG_BYTES,
    OP_BIN,
    OP_CLOSE,
    OP_PING,
    OP_PONG,
    OP_TEXT,
    HttpHead,
    ProtocolError,
    WebSocketReader,
    encode_ws_frame,
    read_http_body,
    read_http_head,
    send_http_response,
    send_json,
    ws_accept_key,
)
from esp_bridge.serial_mgr import ALLOWED_BAUDS, SerialManager
from esp_bridge.web_ui import render_web_ui

_LOG_BAD_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_log(val: str, max_len: int = 160) -> str:
    """Strip control chars & ANSI escapes and cap length to prevent log injection."""
    clean = _LOG_BAD_CHARS.sub("?", val)
    if len(clean) > max_len:
        clean = clean[:max_len] + "..."
    return clean


def get_interface_ipv4(ifname: str) -> str:
    """Resolve IPv4 address of a Linux network interface (e.g., wt0 / tailscale0)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        packed = struct.pack("256s", ifname[:15].encode("utf-8"))
        res = fcntl.ioctl(s.fileno(), 0x8915, packed)  # SIOCGIFADDR
        return socket.inet_ntoa(res[20:24])
    finally:
        s.close()


class AuthRateLimiter:
    """Bounded sliding-window per-client-IP auth failure limiter (prevents brute-force & OOM)."""

    def __init__(self, max_failures: int = 12, window_s: float = 60.0, max_entries: int = 4096):
        self.max_failures = max_failures
        self.window_s = window_s
        self.max_entries = max_entries
        self._hits: "collections.OrderedDict[str, Deque[float]]" = collections.OrderedDict()

    def _prune(self, ip: str, now: float) -> Optional[Deque[float]]:
        dq = self._hits.get(ip)
        if dq is None:
            return None
        cutoff = now - self.window_s
        while dq and dq[0] < cutoff:
            dq.popleft()
        if not dq:
            self._hits.pop(ip, None)
            return None
        self._hits.move_to_end(ip)
        return dq

    def is_blocked(self, ip: str) -> bool:
        now = time.monotonic()
        dq = self._prune(ip, now)
        return dq is not None and len(dq) >= self.max_failures

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        dq = self._prune(ip, now)
        if dq is None:
            while len(self._hits) >= self.max_entries:
                self._hits.popitem(last=False)
            dq = collections.deque()
            self._hits[ip] = dq
        dq.append(now)

    def clear(self, ip: str) -> None:
        self._hits.pop(ip, None)


class WsTicketStore:
    """Single-use, short-lived, client-IP-bound WebSocket upgrade tickets."""

    def __init__(self, ttl_s: float = 15.0, max_tickets: int = 64):
        self.ttl_s = ttl_s
        self.max_tickets = max_tickets
        self._tickets: "collections.OrderedDict[str, Tuple[str, float]]" = collections.OrderedDict()

    def _prune(self, now: float) -> None:
        expired = [k for k, (_, exp) in self._tickets.items() if exp <= now]
        for k in expired:
            self._tickets.pop(k, None)

    def issue(self, client_ip: str) -> str:
        now = time.monotonic()
        self._prune(now)
        while len(self._tickets) >= self.max_tickets:
            self._tickets.popitem(last=False)
        tok = secrets.token_urlsafe(24)
        self._tickets[tok] = (client_ip, now + self.ttl_s)
        return tok

    def consume(self, ticket: str, client_ip: str) -> bool:
        now = time.monotonic()
        self._prune(now)
        # Constant-time lookup across the small active set (<=64 entries)
        matched_key = None
        for k in list(self._tickets.keys()):
            if hmac.compare_digest(k.encode("ascii"), ticket.encode("utf-8", errors="ignore")):
                matched_key = k
        if matched_key is None:
            return False
        bound_ip, exp = self._tickets.pop(matched_key)
        return exp > now and bound_ip == client_ip


class EspBridgeServer:
    def __init__(
        self,
        port: str,
        token: str,
        chip: str = "esp32s3",
        baud: int = 115200,
        flash_baud: int = 460800,
        max_flash_bytes: int = 16 * 1024 * 1024,
        allow_erase: bool = True,
        enable_web_ui: bool = True,
        trusted_proxies: FrozenSet[str] = frozenset(),
        max_conns: int = 32,
        max_ws_clients: int = 8,
        audit_log_path: str = "",
        serial_mgr: Optional[SerialManager] = None,
        flasher: Optional[HardenedEsptool] = None,
    ):
        self.token = token
        self.chip = chip
        self.enable_web_ui = enable_web_ui
        self.trusted_proxies = trusted_proxies
        self.max_conns = max_conns
        self.max_ws_clients = max_ws_clients
        self.max_flash_body_bytes = int(max_flash_bytes * 1.4) + 65536
        self.audit_log_path = audit_log_path
        self.started_at = time.time()

        self.serial = serial_mgr or SerialManager(port=port, baud=baud, on_log=self._log)
        self.flasher = flasher or HardenedEsptool(
            port=port,
            chip=chip,
            flash_baud=flash_baud,
            max_flash_bytes=max_flash_bytes,
            allow_erase=allow_erase,
        )
        self.op_lock = asyncio.Lock()
        self.op_name = ""
        self.rate_limiter = AuthRateLimiter()
        self.ws_tickets = WsTicketStore()
        self._active_conns = 0
        self._active_ws = 0
        self._server: Optional[asyncio.base_events.Server] = None

    def _log(self, msg: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        sys.stderr.write(f"[{ts}] [esp-bridge] {sanitize_log(msg, 400)}\n")
        sys.stderr.flush()

    def _audit(
        self,
        *,
        event: str,
        client_ip: str,
        tcp_ip: str,
        method: str = "",
        path: str = "",
        status: int = 0,
        auth: str = "",
        ua: str = "",
        elapsed_ms: Optional[float] = None,
        detail: Optional[dict] = None,
    ) -> None:
        rec: dict = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "event": event,
            "client_ip": sanitize_log(client_ip, 64),
            "tcp_ip": sanitize_log(tcp_ip, 64),
        }
        if method:
            rec["method"] = sanitize_log(method, 16)
        if path:
            rec["path"] = sanitize_log(path, 128)
        if status:
            rec["status"] = status
        if auth:
            rec["auth"] = auth
        if ua:
            rec["ua"] = sanitize_log(ua, 120)
        if elapsed_ms is not None:
            rec["ms"] = round(elapsed_ms, 1)
        if detail:
            rec["detail"] = detail

        line = json.dumps(rec, separators=(",", ":"))
        sys.stderr.write(f"[AUDIT] {line}\n")
        sys.stderr.flush()
        if self.audit_log_path:
            try:
                with open(self.audit_log_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass

    def _resolve_client_ip(self, tcp_ip: str, head: HttpHead) -> str:
        """Resolve real client IP from rightmost non-trusted X-Forwarded-For only if peer is trusted."""
        if tcp_ip not in self.trusted_proxies:
            return tcp_ip
        xff_vals = head.headers_all("x-forwarded-for")
        if not xff_vals:
            return tcp_ip
        chain = [p.strip() for v in xff_vals for p in v.split(",") if p.strip()]
        for candidate in reversed(chain):
            try:
                ip = str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
            if ip not in self.trusted_proxies:
                return ip
        return tcp_ip

    def _check_auth(self, head: HttpHead, client_ip: str, is_ws: bool = False) -> Tuple[bool, int, str]:
        if not self.token:
            return True, 200, "disabled"
        if self.rate_limiter.is_blocked(client_ip):
            return False, 429, "rate_limited"

        auth = head.header("authorization")
        if auth.lower().startswith("bearer "):
            presented = auth[7:].strip()
            if presented and hmac.compare_digest(presented.encode("utf-8"), self.token.encode("utf-8")):
                self.rate_limiter.clear(client_ip)
                return True, 200, "bearer"

        # One-time short-lived IP-bound ticket for browser WebSockets (never long-lived ?token=)
        if is_ws and "ticket" in head.query:
            ticket = head.query["ticket"][0].strip()
            if ticket and self.ws_tickets.consume(ticket, client_ip):
                self.rate_limiter.clear(client_ip)
                return True, 200, "ticket"

        self.rate_limiter.record_failure(client_ip)
        return False, 401, "fail"

    async def start(self, host: str, tcp_port: int) -> Tuple[str, int]:
        self.serial.start()
        self._server = await asyncio.start_server(
            self._handle_conn,
            host=host,
            port=tcp_port,
            limit=MAX_HEADER_BYTES + 4,
        )
        sock = self._server.sockets[0]
        bound_host, bound_port = sock.getsockname()[:2]
        self._log(
            f"Listening on http://{bound_host}:{bound_port} | port={self.serial.port} | "
            f"chip={self.chip} | auth={'ON' if self.token else 'OFF (INSECURE!)'} | "
            f"trusted_proxies={sorted(self.trusted_proxies) if self.trusted_proxies else 'none'}"
        )
        return bound_host, bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self.serial.stop()
        self._log("Stopped cleanly")

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        tcp_ip = peer[0] if peer else "unknown"
        if self._active_conns >= self.max_conns:
            self._audit(event="conn_rejected", client_ip=tcp_ip, tcp_ip=tcp_ip, status=503, detail={"reason": "max_conns"})
            try:
                await send_json(writer, 503, {"ok": False, "error": "Too many concurrent connections"})
            except Exception:
                pass
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return

        self._active_conns += 1
        keep_open = False
        t0 = time.monotonic()
        client_ip = tcp_ip
        method = ""
        path = ""
        ua = ""
        auth_state = ""

        try:
            head = await read_http_head(reader, peer_ip=tcp_ip, header_timeout=10.0)
            if head is None:
                return

            method = head.method
            path = head.path
            ua = head.header("user-agent")
            client_ip = self._resolve_client_ip(tcp_ip, head)

            # Public minimal endpoints (zero body read, no auth required, never trip rate limit)
            if head.method == "GET" and head.path == "/health":
                if head.content_length > 0:
                    raise ProtocolError(400, "GET /health must not include a body")
                await send_json(writer, 200, {"ok": True, "version": __version__})
                self._audit(
                    event="http", client_ip=client_ip, tcp_ip=tcp_ip, method=method, path=path,
                    status=200, auth="public", ua=ua, elapsed_ms=(time.monotonic() - t0) * 1000,
                )
                return

            if head.method == "GET" and head.path == "/favicon.ico":
                await send_http_response(writer, 404, b"", content_type="text/plain")
                return

            if head.method == "GET" and head.path == "/" and self.enable_web_ui:
                if head.content_length > 0:
                    raise ProtocolError(400, "GET / must not include a body")
                nonce = secrets.token_urlsafe(16)
                html = render_web_ui(nonce)
                await send_http_response(
                    writer,
                    200,
                    html,
                    content_type="text/html; charset=utf-8",
                    extra_headers={
                        "Content-Security-Policy": (
                            f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                            "connect-src 'self'; img-src 'none'; object-src 'none'; "
                            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
                        )
                    },
                )
                self._audit(
                    event="http", client_ip=client_ip, tcp_ip=tcp_ip, method=method, path=path,
                    status=200, auth="public", ua=ua, elapsed_ms=(time.monotonic() - t0) * 1000,
                )
                return

            is_ws = head.path == "/serial" and head.header("upgrade").lower() == "websocket"
            ok, code, auth_state = self._check_auth(head, client_ip, is_ws=is_ws)
            if not ok:
                msg = "Too many failed auth attempts" if code == 429 else "Unauthorized"
                hdrs = {"WWW-Authenticate": 'Bearer realm="esp-bridge"'} if code == 401 else None
                await send_json(writer, code, {"ok": False, "error": msg}, extra_headers=hdrs)
                self._audit(
                    event="auth_denied", client_ip=client_ip, tcp_ip=tcp_ip, method=method, path=path,
                    status=code, auth=auth_state, ua=ua, elapsed_ms=(time.monotonic() - t0) * 1000,
                )
                return

            if is_ws:
                keep_open = True
                await self._handle_ws_serial(head, client_ip, tcp_ip, ua, auth_state, reader, writer)
                return

            status, detail = await self._route_api(head, client_ip, reader, writer)
            self._audit(
                event="http", client_ip=client_ip, tcp_ip=tcp_ip, method=method, path=path,
                status=status, auth=auth_state, ua=ua, elapsed_ms=(time.monotonic() - t0) * 1000,
                detail=detail,
            )
        except ProtocolError as pe:
            self._audit(
                event="protocol_error", client_ip=client_ip, tcp_ip=tcp_ip, method=method, path=path,
                status=pe.status, auth=auth_state, ua=ua, elapsed_ms=(time.monotonic() - t0) * 1000,
                detail={"error": pe.message},
            )
            try:
                await send_json(writer, pe.status, {"ok": False, "error": pe.message})
            except Exception:
                pass
        except ValidationError as ve:
            self._audit(
                event="validation_error", client_ip=client_ip, tcp_ip=tcp_ip, method=method, path=path,
                status=400, auth=auth_state, ua=ua, elapsed_ms=(time.monotonic() - t0) * 1000,
                detail={"error": str(ve)},
            )
            try:
                await send_json(writer, 400, {"ok": False, "error": str(ve)})
            except Exception:
                pass
        except Exception as e:
            self._log(f"Unhandled error ({client_ip} {method} {path}): {e}")
            self._audit(
                event="server_error", client_ip=client_ip, tcp_ip=tcp_ip, method=method, path=path,
                status=500, auth=auth_state, ua=ua, elapsed_ms=(time.monotonic() - t0) * 1000,
            )
            try:
                await send_json(writer, 500, {"ok": False, "error": "Internal server error"})
            except Exception:
                pass
        finally:
            if not keep_open:
                self._active_conns -= 1
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _route_api(
        self,
        head: HttpHead,
        client_ip: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> Tuple[int, Optional[dict]]:
        # POST /ws-ticket — issue single-use 15s IP-bound ticket for browser WS
        if head.method == "POST" and head.path == "/ws-ticket":
            await read_http_body(reader, head.content_length, max_body_bytes=0, body_timeout=5.0)
            ticket = self.ws_tickets.issue(client_ip)
            await send_json(writer, 200, {"ok": True, "ticket": ticket, "ttl_s": 15})
            return 200, {"op": "ws_ticket"}

        if head.method == "GET" and head.path == "/status":
            await read_http_body(reader, head.content_length, max_body_bytes=0, body_timeout=5.0)
            st = self.serial.status()
            st.update(
                {
                    "ok": True,
                    "version": __version__,
                    "chip": self.chip,
                    "busy": self.op_lock.locked(),
                    "current_op": self.op_name,
                    "uptime_s": round(time.time() - self.started_at, 1),
                    "allow_erase": self.flasher.allow_erase,
                    "max_flash_bytes": self.flasher.max_flash_bytes,
                }
            )
            await send_json(writer, 200, st)
            return 200, None

        if head.method == "POST" and head.path == "/baud":
            body = await read_http_body(reader, head.content_length, max_body_bytes=1024, body_timeout=10.0)
            try:
                obj = json.loads(body.decode("utf-8")) if body else {}
                if not isinstance(obj, dict):
                    raise ValueError("JSON root must be an object")
                baud = int(obj.get("baud", 0))
            except Exception:
                raise ValidationError("Expected JSON body {'baud': 115200}")
            if baud not in ALLOWED_BAUDS:
                raise ValidationError(f"Unsupported baud {baud}; allowed: {ALLOWED_BAUDS}")
            self.serial.set_baud(baud)
            await send_json(writer, 200, {"ok": True, "baud": baud})
            return 200, {"baud": baud}

        if head.method == "POST" and head.path == "/serial/write":
            body = await read_http_body(reader, head.content_length, max_body_bytes=16384, body_timeout=15.0)
            try:
                n = await asyncio.to_thread(self.serial.write, body)
            except RuntimeError as e:
                await send_json(writer, 503, {"ok": False, "error": str(e)})
                return 503, {"error": str(e)}
            await send_json(writer, 200, {"ok": True, "written": n})
            return 200, {"written": n}

        if head.method == "POST" and head.path == "/reset":
            await read_http_body(reader, head.content_length, max_body_bytes=0, body_timeout=5.0)
            mode = head.query.get("mode", ["hard"])[0].strip().lower()
            if mode not in ("hard", "bootloader"):
                raise ValidationError("mode must be 'hard' or 'bootloader'")
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return 409, {"busy": self.op_name}
            async with self.op_lock:
                self.op_name = f"reset:{mode}"
                try:
                    res = await asyncio.to_thread(self.serial.reset_board, mode)
                finally:
                    self.op_name = ""
            await send_json(writer, 200, res)
            return 200, {"mode": mode, "reconnected": res.get("reconnected")}

        if head.method == "GET" and head.path == "/chip-info":
            await read_http_body(reader, head.content_length, max_body_bytes=0, body_timeout=5.0)
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return 409, {"busy": self.op_name}
            async with self.op_lock:
                self.op_name = "chip-info"
                await asyncio.to_thread(self.serial.pause, "chip-info")
                try:
                    res = await self.flasher.chip_info()
                finally:
                    await asyncio.to_thread(self.serial.resume, 6.0)
                    self.op_name = ""
            code = 200 if res["ok"] else 500
            await send_json(writer, code, res)
            return code, {"chip_type": res.get("chip_type"), "mac": res.get("mac")}

        if head.method == "POST" and head.path == "/flash":
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return 409, {"busy": self.op_name}
            # Pre-validate query params BEFORE reading potentially multi-MB firmware body!
            ctype = head.header("content-type").split(";")[0].strip().lower()
            if ctype != "application/json":
                self._prevalidate_raw_flash_head(head)
            body = await read_http_body(
                reader, head.content_length, max_body_bytes=self.max_flash_body_bytes, body_timeout=120.0
            )
            segments, opts = self._parse_flash_request(head, body)
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return 409, {"busy": self.op_name}
            async with self.op_lock:
                self.op_name = "flash"
                total = sum(len(s.data) for s in segments)
                await asyncio.to_thread(self.serial.pause, "flash")
                try:
                    res = await self.flasher.write_flash(segments, **opts)
                finally:
                    reconnected = await asyncio.to_thread(self.serial.resume, 6.0)
                    self.op_name = ""
            res["serial_reconnected"] = reconnected
            code = 200 if res["ok"] else 500
            await send_json(writer, code, res)
            return code, {
                "segments": len(segments),
                "total_bytes": total,
                "elapsed_s": res.get("elapsed_s"),
                "ok": res.get("ok"),
            }

        if head.method == "GET" and head.path == "/read-flash":
            await read_http_body(reader, head.content_length, max_body_bytes=0, body_timeout=5.0)
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return 409, {"busy": self.op_name}
            off = parse_offset(head.query.get("offset", ["0x0"])[0])
            size = parse_offset(head.query.get("size", ["4096"])[0])
            baud_s = head.query.get("baud", [""])[0].strip()
            baud = self._parse_opt_baud(baud_s)
            async with self.op_lock:
                self.op_name = "read-flash"
                await asyncio.to_thread(self.serial.pause, "read-flash")
                try:
                    data, meta = await self.flasher.read_flash(off, size, baud=baud)
                finally:
                    await asyncio.to_thread(self.serial.resume, 6.0)
                    self.op_name = ""
            if not meta["ok"]:
                await send_json(writer, 500, meta)
                return 500, {"offset": f"0x{off:x}", "size": size, "ok": False}
            await send_http_response(
                writer,
                200,
                data,
                content_type="application/octet-stream",
                extra_headers={
                    "X-Flash-Offset": meta["offset"],
                    "X-Elapsed-Seconds": str(meta["elapsed_s"]),
                },
            )
            return 200, {"offset": f"0x{off:x}", "size": len(data), "elapsed_s": meta["elapsed_s"]}

        if head.method == "POST" and head.path == "/erase":
            await read_http_body(reader, head.content_length, max_body_bytes=0, body_timeout=5.0)
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return 409, {"busy": self.op_name}
            off_s = head.query.get("offset", [""])[0].strip()
            sz_s = head.query.get("size", [""])[0].strip()
            off = parse_offset(off_s) if off_s else None
            sz = parse_offset(sz_s) if sz_s else None
            async with self.op_lock:
                self.op_name = "erase"
                await asyncio.to_thread(self.serial.pause, "erase")
                try:
                    res = await self.flasher.erase_flash(offset=off, size=sz)
                finally:
                    await asyncio.to_thread(self.serial.resume, 6.0)
                    self.op_name = ""
            code = 200 if res["ok"] else 500
            await send_json(writer, code, res)
            return code, {"offset": off, "size": sz, "ok": res.get("ok")}

        await send_json(writer, 404, {"ok": False, "error": "Not found"})
        return 404, None

    @staticmethod
    def _parse_opt_baud(raw: str) -> Optional[int]:
        if not raw:
            return None
        try:
            b = int(raw)
        except ValueError:
            raise ValidationError(f"Invalid baud rate: {raw!r}")
        if b not in ALLOWED_FLASH_BAUDS:
            raise ValidationError(f"Unsupported flash baud {b}")
        return b

    @staticmethod
    def _validate_flash_opts(opts: dict) -> None:
        if opts["baud"] is not None and opts["baud"] not in ALLOWED_FLASH_BAUDS:
            raise ValidationError(f"Unsupported flash baud {opts['baud']}")
        if opts["flash_mode"] not in ALLOWED_FLASH_MODES:
            raise ValidationError(f"Unsupported flash_mode {opts['flash_mode']!r}")
        if opts["flash_freq"] not in ALLOWED_FLASH_FREQS:
            raise ValidationError(f"Unsupported flash_freq {opts['flash_freq']!r}")
        if opts["flash_size"] not in ALLOWED_FLASH_SIZES:
            raise ValidationError(f"Unsupported flash_size {opts['flash_size']!r}")

    def _prevalidate_raw_flash_head(self, head: HttpHead) -> None:
        _ = parse_offset(head.query.get("offset", ["0x10000"])[0])
        baud = self._parse_opt_baud(head.query.get("baud", [""])[0].strip())
        opts = {
            "baud": baud,
            "flash_mode": head.query.get("flash_mode", ["keep"])[0],
            "flash_freq": head.query.get("flash_freq", ["keep"])[0],
            "flash_size": head.query.get("flash_size", ["detect"])[0],
        }
        self._validate_flash_opts(opts)

    def _parse_flash_request(self, head: HttpHead, body: bytes) -> Tuple[list[FlashSegment], dict]:
        ctype = head.header("content-type").split(";")[0].strip().lower()
        if ctype == "application/json":
            try:
                obj = json.loads(body.decode("utf-8"))
            except Exception as e:
                raise ValidationError(f"Invalid JSON payload: {e}")
            if not isinstance(obj, dict):
                raise ValidationError("JSON root must be an object")
            raw_segs = obj.get("segments")
            if not isinstance(raw_segs, list) or not raw_segs:
                raise ValidationError("JSON must include non-empty 'segments' list")
            segs: list[FlashSegment] = []
            for item in raw_segs:
                if not isinstance(item, dict) or "offset" not in item or "data_b64" not in item:
                    raise ValidationError("Each segment requires 'offset' and 'data_b64'")
                if not isinstance(item["data_b64"], str):
                    raise ValidationError("'data_b64' must be a base64 string")
                off = parse_offset(item["offset"])
                try:
                    data = base64.b64decode(item["data_b64"], validate=True)
                except Exception as e:
                    raise ValidationError(f"Invalid base64 in segment 0x{off:x}: {e}")
                segs.append(FlashSegment(offset=off, data=data))
            raw_baud = obj.get("baud")
            if raw_baud is not None:
                if isinstance(raw_baud, bool):
                    raise ValidationError("Invalid baud type")
                try:
                    baud_val = int(raw_baud)
                except (ValueError, TypeError):
                    raise ValidationError(f"Invalid baud {raw_baud!r}")
            else:
                baud_val = None
            opts = {
                "baud": baud_val,
                "flash_mode": str(obj.get("flash_mode", "keep")),
                "flash_freq": str(obj.get("flash_freq", "keep")),
                "flash_size": str(obj.get("flash_size", "detect")),
                "erase_all": bool(obj.get("erase_all", False)),
                "verify": bool(obj.get("verify", False)),
                "check_magic": bool(obj.get("check_magic", False)),
            }
            self._validate_flash_opts(opts)
            return segs, opts

        off = parse_offset(head.query.get("offset", ["0x10000"])[0])
        if not body:
            raise ValidationError("Empty firmware body")
        baud = self._parse_opt_baud(head.query.get("baud", [""])[0].strip())
        opts = {
            "baud": baud,
            "flash_mode": head.query.get("flash_mode", ["keep"])[0],
            "flash_freq": head.query.get("flash_freq", ["keep"])[0],
            "flash_size": head.query.get("flash_size", ["detect"])[0],
            "erase_all": head.query.get("erase_all", ["0"])[0] in ("1", "true", "yes"),
            "verify": head.query.get("verify", ["0"])[0] in ("1", "true", "yes"),
            "check_magic": head.query.get("check_magic", ["0"])[0] in ("1", "true", "yes"),
        }
        self._validate_flash_opts(opts)
        return [FlashSegment(offset=off, data=body)], opts

    async def _handle_ws_serial(
        self,
        head: HttpHead,
        client_ip: str,
        tcp_ip: str,
        ua: str,
        auth_state: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        t_start = time.monotonic()
        ws_tx_to_esp = 0
        ws_rx_from_esp = 0

        try:
            # 1. Origin check (CSWSH defense-in-depth for browser upgrades)
            origin = head.header("origin")
            if origin:
                host_hdr = head.header("host").lower()
                orig_netloc = urlsplit(origin).netloc.lower()
                if not host_hdr or orig_netloc != host_hdr:
                    await send_json(writer, 403, {"ok": False, "error": "WebSocket Origin mismatch"})
                    self._audit(
                        event="ws_denied", client_ip=client_ip, tcp_ip=tcp_ip, method="GET",
                        path="/serial", status=403, auth=auth_state, ua=ua,
                        detail={"origin": sanitize_log(origin, 120)},
                    )
                    return

            # 2. Enforce subscriber cap
            if self._active_ws >= self.max_ws_clients:
                await send_json(writer, 503, {"ok": False, "error": "Too many active serial monitors"})
                self._audit(
                    event="ws_denied", client_ip=client_ip, tcp_ip=tcp_ip, method="GET",
                    path="/serial", status=503, auth=auth_state, ua=ua, detail={"reason": "max_ws_clients"},
                )
                return

            # 3. Validate RFC 6455 handshake headers strictly
            if head.header("sec-websocket-version") != "13":
                await send_json(writer, 400, {"ok": False, "error": "Unsupported Sec-WebSocket-Version"})
                return
            ws_key = head.header("sec-websocket-key")
            if not ws_key:
                await send_json(writer, 400, {"ok": False, "error": "Missing Sec-WebSocket-Key"})
                return
            accept = ws_accept_key(ws_key)

            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            writer.write(resp.encode("ascii"))
            await asyncio.wait_for(writer.drain(), timeout=10.0)

            self._active_ws += 1
            want_scroll = head.query.get("scrollback", ["1"])[0] not in ("0", "false", "no")
            loop = asyncio.get_running_loop()
            sub = self.serial.subscribe(loop, send_scrollback=want_scroll)
            self._audit(
                event="ws_connect", client_ip=client_ip, tcp_ip=tcp_ip, method="GET",
                path="/serial", status=101, auth=auth_state, ua=ua,
            )

            # Single-writer lock prevents concurrent writer.drain() races!
            write_lock = asyncio.Lock()

            async def ws_send(opcode: int, payload: bytes) -> None:
                async with write_lock:
                    writer.write(encode_ws_frame(opcode, payload))
                    await asyncio.wait_for(writer.drain(), timeout=10.0)

            wsr = WebSocketReader(
                reader,
                expect_masked=True,
                max_msg_bytes=MAX_WS_CLIENT_MSG_BYTES,
                idle_timeout=90.0,
            )
            last_client_activity = time.monotonic()
            last_ping_sent = 0.0
            last_client_ping = 0.0

            async def pump_out() -> None:
                nonlocal ws_rx_from_esp, last_ping_sent
                while True:
                    try:
                        kind, payload = await asyncio.wait_for(sub.queue.get(), timeout=25.0)
                    except asyncio.TimeoutError:
                        now = time.monotonic()
                        if last_ping_sent > 0 and (now - last_client_activity) > 75.0:
                            # Dead/stalled client didn't answer pings
                            return
                        last_ping_sent = now
                        await ws_send(OP_PING, b"ka")
                        continue
                    if kind == "data":
                        data_b: bytes = payload  # type: ignore[assignment]
                        ws_rx_from_esp += len(data_b)
                        await ws_send(OP_BIN, data_b)
                    else:
                        txt = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                        await ws_send(OP_TEXT, txt)

            async def pump_in() -> None:
                nonlocal ws_tx_to_esp, last_client_activity, last_client_ping
                while True:
                    frame = await wsr.read_message()
                    if frame is None:
                        return
                    last_client_activity = time.monotonic()
                    op, data = frame
                    if op == OP_CLOSE:
                        try:
                            await ws_send(OP_CLOSE, b"")
                        except Exception:
                            pass
                        return
                    if op == OP_PONG:
                        continue
                    if op == OP_PING:
                        now = time.monotonic()
                        if now - last_client_ping >= 0.5:
                            last_client_ping = now
                            await ws_send(OP_PONG, data)
                    elif op in (OP_BIN, OP_TEXT):
                        try:
                            n = await asyncio.to_thread(self.serial.write, data)
                            ws_tx_to_esp += n
                        except Exception as e:
                            err = json.dumps({"event": "write_error", "error": str(e)}).encode("utf-8")
                            await ws_send(OP_TEXT, err)

            out_task = asyncio.create_task(pump_out())
            in_task = asyncio.create_task(pump_in())
            try:
                done, pending = await asyncio.wait(
                    {out_task, in_task}, return_when=asyncio.FIRST_COMPLETED
                )
                for t in pending:
                    t.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                for t in done:
                    if not t.cancelled():
                        _ = t.exception()
            finally:
                self.serial.unsubscribe(sub)
                self._active_ws -= 1
                self._audit(
                    event="ws_disconnect", client_ip=client_ip, tcp_ip=tcp_ip, method="GET",
                    path="/serial", auth=auth_state, ua=ua,
                    elapsed_ms=(time.monotonic() - t_start) * 1000,
                    detail={"rx_from_esp_bytes": ws_rx_from_esp, "tx_to_esp_bytes": ws_tx_to_esp},
                )
        except ProtocolError as pe:
            try:
                await send_json(writer, pe.status, {"ok": False, "error": pe.message})
            except Exception:
                pass
        finally:
            self._active_conns -= 1
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


def _load_token(args: argparse.Namespace) -> str:
    if args.insecure_no_auth:
        return ""
    if args.token_file:
        st = os.stat(args.token_file)
        if st.st_mode & 0o077:
            sys.stderr.write(
                f"[esp-bridge] WARNING: token file {args.token_file} has overly permissive mode {oct(st.st_mode & 0o777)}; run chmod 600!\n"
            )
        with open(args.token_file, "r", encoding="utf-8") as f:
            tok = f.read().strip()
        if len(tok) < 16:
            raise SystemExit("ERROR: token file must contain at least 16 characters")
        return tok
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY", "").strip()
    if cred_dir:
        cred_path = os.path.join(cred_dir, "token")
        if os.path.isfile(cred_path):
            with open(cred_path, "r", encoding="utf-8") as f:
                tok = f.read().strip()
            if len(tok) < 16:
                raise SystemExit("ERROR: systemd credential 'token' must be at least 16 characters")
            return tok
    tok = (args.token or os.environ.get("ESP_BRIDGE_TOKEN", "")).strip()
    if not tok:
        raise SystemExit(
            "ERROR: Authentication token is required!\n"
            "Pass --token-file /path/to/token, --token <secret>, or set ESP_BRIDGE_TOKEN.\n"
            "Tip: generate one with:  python3 -c 'import secrets; print(secrets.token_hex(32))'"
        )
    if len(tok) < 16:
        raise SystemExit("ERROR: Token must be at least 16 characters long")
    return tok


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="esp-bridge",
        description="Hardened ESP32 remote serial & flashing daemon over NetBird / Tailscale / ngrok",
    )
    ap.add_argument("--port", required=True, help="Pinned serial device (e.g. /dev/esp32_lora or /dev/serial/by-id/...)")
    ap.add_argument("--host", default="127.0.0.1", help="Bind IP (default: 127.0.0.1; use NetBird IP or --bind-iface)")
    ap.add_argument("--bind-iface", default="", help="Bind to the IPv4 of this interface (e.g. wt0 for NetBird)")
    ap.add_argument("--listen-port", type=int, default=8765, help="TCP listen port (default: 8765)")
    ap.add_argument("--chip", default="esp32s3", choices=sorted(ALLOWED_CHIPS), help="Pinned ESP chip type (default: esp32s3)")
    ap.add_argument("--baud", type=int, default=115200, choices=ALLOWED_BAUDS, help="Initial serial baud (default: 115200)")
    ap.add_argument("--flash-baud", type=int, default=460800, choices=sorted(ALLOWED_FLASH_BAUDS), help="esptool flash baud (default: 460800)")
    ap.add_argument("--max-flash-mb", type=int, default=16, help="Max flash size limit in MB (default: 16)")
    ap.add_argument("--max-conns", type=int, default=32, help="Max concurrent TCP connections (default: 32)")
    ap.add_argument("--max-ws-clients", type=int, default=8, help="Max concurrent WS /serial monitors (default: 8)")
    ap.add_argument(
        "--trusted-proxies",
        default="",
        help="Comma-separated proxy IPs trusted for X-Forwarded-For (e.g. 127.0.0.1,::1 behind ngrok)",
    )
    ap.add_argument("--audit-log", default="", help="Optional JSONL file path for persistent structured audit logs")
    ap.add_argument("--no-erase", action="store_true", help="Disable full/region flash erase endpoint")
    ap.add_argument("--no-web-ui", action="store_true", help="Disable GET / browser console")
    ap.add_argument("--token", default="", help="Bearer auth token (prefer --token-file or ESP_BRIDGE_TOKEN)")
    ap.add_argument("--token-file", default="", help="File containing Bearer auth token (chmod 600)")
    ap.add_argument("--insecure-no-auth", action="store_true", help="Disable auth (local loopback testing only!)")
    ap.add_argument("--print-random-token", action="store_true", help="Generate a 256-bit token and exit")
    args = ap.parse_args(argv)

    if args.print_random_token:
        print(secrets.token_hex(32))
        return 0

    host = args.host
    if args.bind_iface:
        try:
            host = get_interface_ipv4(args.bind_iface)
        except OSError as e:
            raise SystemExit(f"ERROR: Could not resolve IPv4 for interface {args.bind_iface!r}: {e}")

    token = _load_token(args)
    if not token and host not in ("127.0.0.1", "::1", "localhost"):
        raise SystemExit("ERROR: --insecure-no-auth is only permitted on localhost!")

    trusted: set[str] = set()
    for part in args.trusted_proxies.split(","):
        p = part.strip()
        if p:
            try:
                trusted.add(str(ipaddress.ip_address(p)))
            except ValueError:
                raise SystemExit(f"ERROR: Invalid IP in --trusted-proxies: {p!r}")

    srv = EspBridgeServer(
        port=args.port,
        token=token,
        chip=args.chip,
        baud=args.baud,
        flash_baud=args.flash_baud,
        max_flash_bytes=args.max_flash_mb * 1024 * 1024,
        allow_erase=not args.no_erase,
        enable_web_ui=not args.no_web_ui,
        trusted_proxies=frozenset(trusted),
        max_conns=args.max_conns,
        max_ws_clients=args.max_ws_clients,
        audit_log_path=args.audit_log,
    )

    async def runner() -> None:
        stop_ev = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_ev.set)
            except NotImplementedError:
                pass
        await srv.start(host=host, tcp_port=args.listen_port)
        await stop_ev.wait()
        await srv.stop()

    asyncio.run(runner())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
