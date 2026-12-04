"""Hardened ESP32 remote serial & flashing daemon (HTTP + WebSocket).

Security model:
- Grants FULL access to the single pinned ESP32 serial port and NOTHING else.
- Mandatory Bearer token authentication (constant-time comparison + per-IP failure rate limit).
- Defaults to binding 127.0.0.1 unless --host or --bind-iface (e.g. wt0 for NetBird) is specified.
- Zero shell execution: esptool is invoked strictly via execve with allowlisted arguments.
- Exclusive async operation lock prevents concurrent flashes/resets from colliding.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import collections
import fcntl
import hmac
import json
import os
import secrets
import signal
import socket
import struct
import sys
import time
from typing import Deque, Dict, Optional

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
    OP_BIN,
    OP_CLOSE,
    OP_PING,
    OP_PONG,
    OP_TEXT,
    HttpRequest,
    ProtocolError,
    encode_ws_frame,
    read_http_request,
    read_ws_frame,
    send_http_response,
    send_json,
    ws_accept_key,
)
from esp_bridge.serial_mgr import ALLOWED_BAUDS, SerialManager
from esp_bridge.web_ui import WEB_UI_HTML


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
    """Sliding-window per-IP auth failure limiter (prevents brute-force guessing)."""

    def __init__(self, max_failures: int = 12, window_s: float = 60.0):
        self.max_failures = max_failures
        self.window_s = window_s
        self._hits: Dict[str, Deque[float]] = {}

    def _prune(self, ip: str, now: float) -> Deque[float]:
        dq = self._hits.setdefault(ip, collections.deque())
        cutoff = now - self.window_s
        while dq and dq[0] < cutoff:
            dq.popleft()
        return dq

    def is_blocked(self, ip: str) -> bool:
        now = time.monotonic()
        dq = self._prune(ip, now)
        return len(dq) >= self.max_failures

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        dq = self._prune(ip, now)
        dq.append(now)

    def clear(self, ip: str) -> None:
        self._hits.pop(ip, None)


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
        serial_mgr: Optional[SerialManager] = None,
        flasher: Optional[HardenedEsptool] = None,
    ):
        self.token = token
        self.chip = chip
        self.enable_web_ui = enable_web_ui
        self.max_body_bytes = int(max_flash_bytes * 1.4) + 65536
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
        self._server: Optional[asyncio.base_events.Server] = None

    def _log(self, msg: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        sys.stderr.write(f"[{ts}] [esp-bridge] {msg}\n")
        sys.stderr.flush()

    def _check_auth(self, req: HttpRequest, allow_query_token: bool = False) -> tuple[bool, int]:
        if not self.token:
            return True, 200
        if self.rate_limiter.is_blocked(req.peer_ip):
            return False, 429

        presented = ""
        auth = req.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            presented = auth[7:].strip()
        elif allow_query_token and "token" in req.query:
            presented = req.query["token"][0].strip()

        if presented and hmac.compare_digest(presented.encode("utf-8"), self.token.encode("utf-8")):
            self.rate_limiter.clear(req.peer_ip)
            return True, 200

        self.rate_limiter.record_failure(req.peer_ip)
        self._log(f"AUTH FAIL from {req.peer_ip} on {req.method} {req.path}")
        return False, 401

    async def start(self, host: str, tcp_port: int) -> tuple[str, int]:
        self.serial.start()
        self._server = await asyncio.start_server(
            self._handle_conn, host=host, port=tcp_port, limit=65536
        )
        sock = self._server.sockets[0]
        bound_host, bound_port = sock.getsockname()[:2]
        self._log(
            f"Listening on http://{bound_host}:{bound_port} | port={self.serial.port} | "
            f"chip={self.chip} | auth={'ON' if self.token else 'OFF (INSECURE!)'}"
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
        peer_ip = peer[0] if peer else "unknown"
        keep_open = False
        try:
            req = await read_http_request(reader, peer_ip=peer_ip, max_body_bytes=self.max_body_bytes)
            if req is None:
                return

            # Public minimal health check & static web UI shell (no data/actions without token)
            if req.method == "GET" and req.path == "/health":
                await send_json(writer, 200, {"ok": True, "version": __version__})
                return
            if req.method == "GET" and req.path == "/" and self.enable_web_ui:
                await send_http_response(
                    writer,
                    200,
                    WEB_UI_HTML.encode("utf-8"),
                    content_type="text/html; charset=utf-8",
                    extra_headers={
                        "Content-Security-Policy": (
                            "default-src 'self'; script-src 'unsafe-inline'; "
                            "style-src 'unsafe-inline'; connect-src 'self' ws: wss:;"
                        )
                    },
                )
                return

            is_ws = req.path == "/serial" and req.headers.get("upgrade", "").lower() == "websocket"
            ok, code = self._check_auth(req, allow_query_token=is_ws)
            if not ok:
                msg = "Too many failed auth attempts" if code == 429 else "Unauthorized"
                hdrs = {"WWW-Authenticate": 'Bearer realm="esp-bridge"'} if code == 401 else None
                await send_json(writer, code, {"ok": False, "error": msg}, extra_headers=hdrs)
                return

            if is_ws:
                keep_open = True
                await self._handle_ws_serial(req, reader, writer)
                return

            await self._route_api(req, writer)
        except ProtocolError as pe:
            try:
                await send_json(writer, pe.status, {"ok": False, "error": pe.message})
            except Exception:
                pass
        except ValidationError as ve:
            try:
                await send_json(writer, 400, {"ok": False, "error": str(ve)})
            except Exception:
                pass
        except Exception as e:
            self._log(f"Handler error ({peer_ip}): {e}")
            try:
                await send_json(writer, 500, {"ok": False, "error": str(e)})
            except Exception:
                pass
        finally:
            if not keep_open:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _route_api(self, req: HttpRequest, writer: asyncio.StreamWriter) -> None:
        if req.method == "GET" and req.path == "/status":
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
            return

        if req.method == "POST" and req.path == "/baud":
            try:
                body = json.loads(req.body.decode("utf-8")) if req.body else {}
                baud = int(body.get("baud", 0))
            except Exception:
                raise ValidationError("Expected JSON body {'baud': 115200}")
            if baud not in ALLOWED_BAUDS:
                raise ValidationError(f"Unsupported baud {baud}; allowed: {ALLOWED_BAUDS}")
            self.serial.set_baud(baud)
            self._log(f"Baud changed to {baud} by {req.peer_ip}")
            await send_json(writer, 200, {"ok": True, "baud": baud})
            return

        if req.method == "POST" and req.path == "/serial/write":
            if len(req.body) > 65536:
                raise ValidationError("Write payload too large (max 64KB)")
            try:
                n = self.serial.write(req.body)
            except RuntimeError as e:
                await send_json(writer, 503, {"ok": False, "error": str(e)})
                return
            await send_json(writer, 200, {"ok": True, "written": n})
            return

        if req.method == "POST" and req.path == "/reset":
            mode = req.query.get("mode", ["hard"])[0].strip().lower()
            if mode not in ("hard", "bootloader"):
                raise ValidationError("mode must be 'hard' or 'bootloader'")
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return
            async with self.op_lock:
                self.op_name = f"reset:{mode}"
                self._log(f"Reset ({mode}) requested by {req.peer_ip}")
                try:
                    res = await asyncio.to_thread(self.serial.reset_board, mode)
                finally:
                    self.op_name = ""
            await send_json(writer, 200, res)
            return

        if req.method == "GET" and req.path == "/chip-info":
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return
            async with self.op_lock:
                self.op_name = "chip-info"
                self._log(f"Chip info requested by {req.peer_ip}")
                await asyncio.to_thread(self.serial.pause, "chip-info")
                try:
                    res = await self.flasher.chip_info()
                finally:
                    await asyncio.to_thread(self.serial.resume, 6.0)
                    self.op_name = ""
            await send_json(writer, 200 if res["ok"] else 500, res)
            return

        if req.method == "POST" and req.path == "/flash":
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return
            segments, opts = self._parse_flash_request(req)
            async with self.op_lock:
                self.op_name = "flash"
                total = sum(len(s.data) for s in segments)
                self._log(f"Flashing {len(segments)} segment(s), {total}B requested by {req.peer_ip}")
                await asyncio.to_thread(self.serial.pause, "flash")
                try:
                    res = await self.flasher.write_flash(segments, **opts)
                finally:
                    reconnected = await asyncio.to_thread(self.serial.resume, 6.0)
                    self.op_name = ""
            res["serial_reconnected"] = reconnected
            self._log(f"Flash finished ok={res['ok']} in {res['elapsed_s']}s")
            await send_json(writer, 200 if res["ok"] else 500, res)
            return

        if req.method == "GET" and req.path == "/read-flash":
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return
            off = parse_offset(req.query.get("offset", ["0x0"])[0])
            size = parse_offset(req.query.get("size", ["4096"])[0])
            baud_s = req.query.get("baud", [""])[0].strip()
            baud = int(baud_s) if baud_s else None
            async with self.op_lock:
                self.op_name = "read-flash"
                self._log(f"Read flash 0x{off:x}+{size}B requested by {req.peer_ip}")
                await asyncio.to_thread(self.serial.pause, "read-flash")
                try:
                    data, meta = await self.flasher.read_flash(off, size, baud=baud)
                finally:
                    await asyncio.to_thread(self.serial.resume, 6.0)
                    self.op_name = ""
            if not meta["ok"]:
                await send_json(writer, 500, meta)
                return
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
            return

        if req.method == "POST" and req.path == "/erase":
            if self.op_lock.locked():
                await send_json(writer, 409, {"ok": False, "error": f"Busy ({self.op_name})"})
                return
            off_s = req.query.get("offset", [""])[0].strip()
            sz_s = req.query.get("size", [""])[0].strip()
            off = parse_offset(off_s) if off_s else None
            sz = parse_offset(sz_s) if sz_s else None
            async with self.op_lock:
                self.op_name = "erase"
                self._log(f"Erase flash (off={off}, size={sz}) requested by {req.peer_ip}")
                await asyncio.to_thread(self.serial.pause, "erase")
                try:
                    res = await self.flasher.erase_flash(offset=off, size=sz)
                finally:
                    await asyncio.to_thread(self.serial.resume, 6.0)
                    self.op_name = ""
            await send_json(writer, 200 if res["ok"] else 500, res)
            return

        await send_json(writer, 404, {"ok": False, "error": f"Not found: {req.path}"})

    def _parse_flash_request(self, req: HttpRequest) -> tuple[list[FlashSegment], dict]:
        ctype = req.headers.get("content-type", "").split(";")[0].strip().lower()
        if ctype == "application/json":
            try:
                obj = json.loads(req.body.decode("utf-8"))
            except Exception as e:
                raise ValidationError(f"Invalid JSON payload: {e}")
            raw_segs = obj.get("segments")
            if not isinstance(raw_segs, list) or not raw_segs:
                raise ValidationError("JSON must include non-empty 'segments' list")
            segs: list[FlashSegment] = []
            for item in raw_segs:
                if not isinstance(item, dict) or "offset" not in item or "data_b64" not in item:
                    raise ValidationError("Each segment requires 'offset' and 'data_b64'")
                off = parse_offset(item["offset"])
                try:
                    data = base64.b64decode(item["data_b64"], validate=True)
                except Exception as e:
                    raise ValidationError(f"Invalid base64 in segment 0x{off:x}: {e}")
                segs.append(FlashSegment(offset=off, data=data))
            opts = {
                "baud": int(obj["baud"]) if obj.get("baud") is not None else None,
                "flash_mode": str(obj.get("flash_mode", "keep")),
                "flash_freq": str(obj.get("flash_freq", "keep")),
                "flash_size": str(obj.get("flash_size", "detect")),
                "erase_all": bool(obj.get("erase_all", False)),
                "verify": bool(obj.get("verify", False)),
                "check_magic": bool(obj.get("check_magic", False)),
            }
            self._validate_flash_opts(opts)
            return segs, opts

        # Raw single binary upload: POST /flash?offset=0x10000
        off = parse_offset(req.query.get("offset", ["0x10000"])[0])
        if not req.body:
            raise ValidationError("Empty firmware body")
        baud_s = req.query.get("baud", [""])[0].strip()
        opts = {
            "baud": int(baud_s) if baud_s else None,
            "flash_mode": req.query.get("flash_mode", ["keep"])[0],
            "flash_freq": req.query.get("flash_freq", ["keep"])[0],
            "flash_size": req.query.get("flash_size", ["detect"])[0],
            "erase_all": req.query.get("erase_all", ["0"])[0] in ("1", "true", "yes"),
            "verify": req.query.get("verify", ["0"])[0] in ("1", "true", "yes"),
            "check_magic": req.query.get("check_magic", ["0"])[0] in ("1", "true", "yes"),
        }
        self._validate_flash_opts(opts)
        return [FlashSegment(offset=off, data=req.body)], opts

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

    async def _handle_ws_serial(
        self, req: HttpRequest, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        ws_key = req.headers.get("sec-websocket-key", "")
        if not ws_key:
            await send_json(writer, 400, {"ok": False, "error": "Missing Sec-WebSocket-Key"})
            writer.close()
            await writer.wait_closed()
            return

        accept = ws_accept_key(ws_key)
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        )
        writer.write(resp.encode("ascii"))
        await writer.drain()

        want_scroll = req.query.get("scrollback", ["1"])[0] not in ("0", "false", "no")
        loop = asyncio.get_running_loop()
        sub = self.serial.subscribe(loop, send_scrollback=want_scroll)
        self._log(f"WS /serial connected from {req.peer_ip}")

        async def pump_out() -> None:
            while True:
                try:
                    kind, payload = await asyncio.wait_for(sub.queue.get(), timeout=25.0)
                except asyncio.TimeoutError:
                    writer.write(encode_ws_frame(OP_PING, b"ka"))
                    await writer.drain()
                    continue
                if kind == "data":
                    writer.write(encode_ws_frame(OP_BIN, payload))  # type: ignore[arg-type]
                else:
                    txt = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                    writer.write(encode_ws_frame(OP_TEXT, txt))
                await writer.drain()

        async def pump_in() -> None:
            while True:
                frame = await read_ws_frame(reader, expect_masked=True)
                if frame is None:
                    return
                op, data = frame
                if op == OP_CLOSE:
                    try:
                        writer.write(encode_ws_frame(OP_CLOSE, b""))
                        await writer.drain()
                    except Exception:
                        pass
                    return
                if op == OP_PING:
                    writer.write(encode_ws_frame(OP_PONG, data))
                    await writer.drain()
                elif op in (OP_BIN, OP_TEXT):
                    try:
                        await asyncio.to_thread(self.serial.write, data)
                    except Exception as e:
                        err = json.dumps({"event": "write_error", "error": str(e)}).encode("utf-8")
                        writer.write(encode_ws_frame(OP_TEXT, err))
                        await writer.drain()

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
                _ = t.exception() if not t.cancelled() else None
        except Exception:
            pass
        finally:
            self.serial.unsubscribe(sub)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            self._log(f"WS /serial disconnected from {req.peer_ip}")


def _load_token(args: argparse.Namespace) -> str:
    if args.insecure_no_auth:
        return ""
    if args.token_file:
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
            f"Tip: generate one with:  python3 -c 'import secrets; print(secrets.token_hex(32))'"
        )
    if len(tok) < 16:
        raise SystemExit("ERROR: Token must be at least 16 characters long")
    return tok


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="esp-bridge",
        description="Hardened ESP32 remote serial & flashing daemon over NetBird / Tailscale",
    )
    ap.add_argument("--port", required=True, help="Pinned serial device (e.g. /dev/esp32_lora or /dev/serial/by-id/...)")
    ap.add_argument("--host", default="127.0.0.1", help="Bind IP (default: 127.0.0.1; use NetBird IP or --bind-iface)")
    ap.add_argument("--bind-iface", default="", help="Bind to the IPv4 of this interface (e.g. wt0 for NetBird)")
    ap.add_argument("--listen-port", type=int, default=8765, help="TCP listen port (default: 8765)")
    ap.add_argument("--chip", default="esp32s3", choices=sorted(ALLOWED_CHIPS), help="Pinned ESP chip type (default: esp32s3)")
    ap.add_argument("--baud", type=int, default=115200, choices=ALLOWED_BAUDS, help="Initial serial baud (default: 115200)")
    ap.add_argument("--flash-baud", type=int, default=460800, choices=sorted(ALLOWED_FLASH_BAUDS), help="esptool flash baud (default: 460800)")
    ap.add_argument("--max-flash-mb", type=int, default=16, help="Max flash size limit in MB (default: 16)")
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

    srv = EspBridgeServer(
        port=args.port,
        token=token,
        chip=args.chip,
        baud=args.baud,
        flash_baud=args.flash_baud,
        max_flash_bytes=args.max_flash_mb * 1024 * 1024,
        allow_erase=not args.no_erase,
        enable_web_ui=not args.no_web_ui,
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
