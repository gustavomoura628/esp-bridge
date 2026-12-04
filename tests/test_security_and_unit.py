"""Offline unit & security regression tests for esp-bridge (no hardware required)."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import tempfile
import unittest
import urllib.error
import urllib.request

from esp_bridge.flasher import (
    FlashSegment,
    HardenedEsptool,
    MAX_READ_FLASH_BYTES,
    ValidationError,
    parse_offset,
    validate_segments,
)
from esp_bridge.protocol import (
    OP_BIN,
    OP_CLOSE,
    OP_PING,
    OP_PONG,
    OP_TEXT,
    encode_ws_frame,
    read_ws_frame,
    ws_accept_key,
)
from esp_bridge.server import EspBridgeServer


class FakeSerialManager:
    def __init__(self, port: str = "/dev/fake_esp", baud: int = 115200):
        self.port = port
        self.baud = baud
        self.paused = False
        self.written = bytearray()
        self.resets: list[str] = []
        self._subs = set()

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def status(self) -> dict:
        return {
            "port": self.port,
            "device_present": True,
            "serial_open": not self.paused,
            "paused": self.paused,
            "pause_reason": "",
            "baud": self.baud,
            "subscribers": len(self._subs),
            "rx_bytes": 42,
            "tx_bytes": len(self.written),
            "reconnects": 1,
            "scrollback_bytes": 5,
            "last_error": "",
        }

    def subscribe(self, loop, send_scrollback=True):
        from esp_bridge.serial_mgr import SerialSubscriber

        sub = SerialSubscriber(loop)
        if send_scrollback:
            sub.push_threadsafe("data", b"BOOT\n")
        self._subs.add(sub)
        return sub

    def unsubscribe(self, sub) -> None:
        self._subs.discard(sub)

    def write(self, data: bytes) -> int:
        self.written.extend(data)
        for s in list(self._subs):
            s.push_threadsafe("data", b"ECHO:" + data)
        return len(data)

    def set_baud(self, baud: int) -> None:
        self.baud = baud

    def pause(self, reason: str = "test") -> None:
        self.paused = True

    def resume(self, wait_device_s: float = 1.0) -> bool:
        self.paused = False
        return True

    def reset_board(self, mode: str = "hard") -> dict:
        self.resets.append(mode)
        return {"ok": True, "mode": mode, "reconnected": True}


class FakeFlasher(HardenedEsptool):
    def __init__(self):
        super().__init__(
            port="/dev/fake_esp",
            chip="esp32s3",
            max_flash_bytes=4 * 1024 * 1024,
            esptool_cmd=["true"],
        )
        self.flashed: list[tuple[int, bytes]] = []

    async def chip_info(self) -> dict:
        return {
            "ok": True,
            "returncode": 0,
            "elapsed_s": 0.1,
            "chip_type": "ESP32-S3",
            "mac": "aa:bb:cc:dd:ee:ff",
            "flash_size": "4MB",
            "output": "OK",
        }

    async def write_flash(self, segments, **kwargs) -> dict:
        ordered = validate_segments(
            segments,
            max_flash_bytes=self.max_flash_bytes,
            check_esp_magic=kwargs.get("check_magic", False),
        )
        self.flashed = [(s.offset, s.data) for s in ordered]
        return {
            "ok": True,
            "returncode": 0,
            "elapsed_s": 0.2,
            "total_bytes": sum(len(s.data) for s in ordered),
            "output": "Hash verified.",
        }

    async def read_flash(self, offset: int, size: int, baud=None):
        if size > MAX_READ_FLASH_BYTES or offset < 0 or size <= 0 or offset + size > self.max_flash_bytes:
            raise ValidationError("out of bounds")
        return b"\xab" * size, {
            "ok": True,
            "returncode": 0,
            "elapsed_s": 0.1,
            "offset": f"0x{offset:x}",
            "size": size,
            "output": "OK",
        }

    async def erase_flash(self, offset=None, size=None) -> dict:
        if not self.allow_erase:
            raise ValidationError("erase disabled")
        return {"ok": True, "returncode": 0, "elapsed_s": 0.1, "output": "Erased"}


class ValidationTests(unittest.TestCase):
    def test_parse_offset_rejects_injection_and_huge_strings(self):
        self.assertEqual(parse_offset("0x10000"), 0x10000)
        self.assertEqual(parse_offset("4096"), 4096)
        self.assertEqual(parse_offset(0), 0)
        for bad in (
            "0x10000; rm -rf /",
            "-4096",
            "$(whoami)",
            "../../etc/passwd",
            "0x10000 --port /dev/sda",
            "9" * 50,
            True,
        ):
            with self.assertRaises(ValidationError):
                parse_offset(bad)

    def test_validate_segments(self):
        with self.assertRaises(ValidationError):
            validate_segments([], 4 * 1024 * 1024)
        with self.assertRaises(ValidationError):
            validate_segments([FlashSegment(0x1001, b"\xe9\x00")], 4 * 1024 * 1024)
        with self.assertRaises(ValidationError):
            validate_segments(
                [FlashSegment(0x10000, b"\x00" * 8192), FlashSegment(0x11000, b"\x00" * 4096)],
                4 * 1024 * 1024,
            )
        with self.assertRaises(ValidationError):
            validate_segments([FlashSegment(0x3FF000, b"\x00" * 8192)], 4 * 1024 * 1024)
        with self.assertRaises(ValidationError):
            validate_segments([FlashSegment(0x10000, b"\x00\x01\x02")], 4 * 1024 * 1024, check_esp_magic=True)
        ok = validate_segments([FlashSegment(0x10000, b"\xe9\x01\x02")], 4 * 1024 * 1024, check_esp_magic=True)
        self.assertEqual(len(ok), 1)


class ServerSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.token = secrets.token_hex(32)
        self.serial = FakeSerialManager()
        self.flasher = FakeFlasher()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.audit_path = os.path.join(self.tmpdir.name, "audit.jsonl")
        self.srv = EspBridgeServer(
            port="/dev/fake_esp",
            token=self.token,
            trusted_proxies=frozenset({"127.0.0.1", "::1"}),
            audit_log_path=self.audit_path,
            serial_mgr=self.serial,
            flasher=self.flasher,
        )
        host, port = await self.srv.start("127.0.0.1", 0)
        self.base = f"http://{host}:{port}"
        self.host = host
        self.port = port

    async def asyncTearDown(self):
        await self.srv.stop()
        self.tmpdir.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        token: str | None = None,
        body: bytes | None = None,
        ctype: str | None = None,
        extra_headers: dict | None = None,
    ):
        hdrs = dict(extra_headers or {})
        if token is not None:
            hdrs["Authorization"] = f"Bearer {token}"
        if ctype:
            hdrs["Content-Type"] = ctype
        req = urllib.request.Request(self.base + path, data=body, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5.0) as r:
                return r.status, r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    async def test_auth_required_and_web_ui_nonce_csp(self):
        st, body, _ = await asyncio.to_thread(self._req, "GET", "/health")
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)["ok"])

        st, html, hdrs = await asyncio.to_thread(self._req, "GET", "/")
        self.assertEqual(st, 200)
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertIn("script-src 'nonce-", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn(b"sessionStorage", html)

        for method, path in (
            ("GET", "/status"),
            ("GET", "/chip-info"),
            ("POST", "/reset"),
            ("POST", "/ws-ticket"),
            ("POST", "/flash?offset=0x10000"),
            ("GET", "/read-flash?offset=0x0&size=4096"),
            ("POST", "/erase"),
        ):
            st, _, _ = await asyncio.to_thread(self._req, method, path, None, b"" if method == "POST" else None)
            self.assertEqual(st, 401, f"{method} {path} should require auth")

    async def test_preauth_body_not_buffered_for_unauthenticated_post(self):
        """Unauthenticated POST claiming 500MB body must get 401 immediately without waiting for body."""
        r, w = await asyncio.open_connection(self.host, self.port)
        w.write(
            f"POST /flash?offset=0x10000 HTTP/1.1\r\nHost: {self.host}\r\n"
            "Content-Length: 500000000\r\n\r\n".encode()
        )
        await w.drain()
        line = await asyncio.wait_for(r.readline(), timeout=2.0)
        self.assertIn(b"401", line)
        w.close()
        await w.wait_closed()

    async def test_trusted_proxy_rightmost_xff_isolates_rate_limits(self):
        """An internet scanner hitting 429 behind ngrok must NOT lock out the legitimate user."""
        for _ in range(12):
            st, _, _ = await asyncio.to_thread(
                self._req, "GET", "/status", "bad-secret", None, None,
                {"X-Forwarded-For": "1.1.1.1, 198.51.100.99"},  # rightmost = real attacker IP
            )
            self.assertEqual(st, 401)
        # Attacker spoofing leftmost IP still gets blocked because rightmost IP is 198.51.100.99!
        st, _, _ = await asyncio.to_thread(
            self._req, "GET", "/status", "bad-secret", None, None,
            {"X-Forwarded-For": "2.2.2.2, 198.51.100.99"},
        )
        self.assertEqual(st, 429)

        # Legitimate peer from a different IP behind ngrok is NOT affected!
        st, body, _ = await asyncio.to_thread(
            self._req, "GET", "/status", self.token, None, None,
            {"X-Forwarded-For": "203.0.113.55"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["chip"], "esp32s3")

        # Audit log must record real client IPs and NEVER contain the Bearer token
        await asyncio.sleep(0.05)
        with open(self.audit_path, "r", encoding="utf-8") as f:
            audit_text = f.read()
        self.assertIn('"client_ip":"198.51.100.99"', audit_text)
        self.assertIn('"client_ip":"203.0.113.55"', audit_text)
        self.assertNotIn(self.token, audit_text)

    async def test_http_parser_rejects_smuggling_and_duplicate_headers(self):
        for raw_req in (
            f"GET /status HTTP/1.1\r\nHost: {self.host}\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n",
            f"GET http://evil/health HTTP/1.1\r\nHost: {self.host}\r\n\r\n",
            f"GET /status HTTP/1.1\r\nHost: {self.host}\r\nX-Bad: foo\nbar\r\n\r\n",
        ):
            r, w = await asyncio.open_connection(self.host, self.port)
            w.write(raw_req.encode("latin-1"))
            await w.drain()
            line = await asyncio.wait_for(r.readline(), timeout=2.0)
            self.assertIn(b"400", line, f"Expected 400 for {raw_req!r}, got {line!r}")
            w.close()
            await w.wait_closed()

    async def test_flash_validation_and_json_multi_segment(self):
        st, _, _ = await asyncio.to_thread(
            self._req, "POST", "/flash?offset=0x10000;id", self.token, b"\xe9\x00", "application/octet-stream"
        )
        self.assertEqual(st, 400)
        st, _, _ = await asyncio.to_thread(
            self._req, "POST", "/flash?offset=0x10000&flash_mode=--evil", self.token, b"\xe9\x00", "application/octet-stream"
        )
        self.assertEqual(st, 400)
        st, _, _ = await asyncio.to_thread(
            self._req, "POST", "/flash", self.token, b"[1,2,3]", "application/json"
        )
        self.assertEqual(st, 400)

        payload = json.dumps(
            {
                "segments": [
                    {"offset": "0x0", "data_b64": base64.b64encode(b"\xe9\x01\x02\x03").decode()},
                    {"offset": "0x10000", "data_b64": base64.b64encode(b"\xe9\xaa\xbb\xcc").decode()},
                ],
                "check_magic": True,
            }
        ).encode()
        st, body, _ = await asyncio.to_thread(self._req, "POST", "/flash", self.token, payload, "application/json")
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)["ok"])
        self.assertEqual([off for off, _ in self.flasher.flashed], [0x0, 0x10000])

    async def test_ws_rejects_query_token_and_bad_origin_accepts_one_time_ticket(self):
        key = base64.b64encode(secrets.token_bytes(16)).decode()

        # 1. Long-lived ?token= in WS query string MUST be rejected
        r, w = await asyncio.open_connection(self.host, self.port)
        w.write(
            f"GET /serial?token={self.token} HTTP/1.1\r\nHost: {self.host}:{self.port}\r\n"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        await w.drain()
        self.assertIn(b"401", await r.readline())
        w.close()
        await w.wait_closed()

        # 2. Cross-origin WS upgrade MUST be rejected with 403
        r, w = await asyncio.open_connection(self.host, self.port)
        w.write(
            f"GET /serial HTTP/1.1\r\nHost: {self.host}:{self.port}\r\nOrigin: https://evil.example\r\n"
            f"Authorization: Bearer {self.token}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        await w.drain()
        self.assertIn(b"403", await r.readline())
        w.close()
        await w.wait_closed()

        # 3. Single-use IP-bound ticket works ONCE, then replay fails with 401
        st, body, _ = await asyncio.to_thread(
            self._req, "POST", "/ws-ticket", self.token, b"", None, {"X-Forwarded-For": "203.0.113.77"}
        )
        self.assertEqual(st, 200)
        ticket = json.loads(body)["ticket"]

        # Wrong IP cannot use ticket
        r, w = await asyncio.open_connection(self.host, self.port)
        w.write(
            f"GET /serial?ticket={ticket} HTTP/1.1\r\nHost: {self.host}:{self.port}\r\n"
            "X-Forwarded-For: 198.51.100.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        await w.drain()
        self.assertIn(b"401", await r.readline())
        w.close()
        await w.wait_closed()

        # Re-issue for matching IP, connect, test echo & PING/PONG, then confirm replay is rejected
        st, body, _ = await asyncio.to_thread(
            self._req, "POST", "/ws-ticket", self.token, b"", None, {"X-Forwarded-For": "203.0.113.77"}
        )
        ticket2 = json.loads(body)["ticket"]
        r, w = await asyncio.open_connection(self.host, self.port)
        w.write(
            f"GET /serial?ticket={ticket2} HTTP/1.1\r\nHost: {self.host}:{self.port}\r\n"
            f"Origin: http://{self.host}:{self.port}\r\nX-Forwarded-For: 203.0.113.77\r\n"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        await w.drain()
        head = await r.readuntil(b"\r\n\r\n")
        self.assertIn(b"101 Switching Protocols", head)
        self.assertIn(ws_accept_key(key).encode(), head)

        op, data = await read_ws_frame(r, expect_masked=False)
        self.assertEqual((op, data), (OP_BIN, b"BOOT\n"))

        w.write(encode_ws_frame(OP_PING, b"hi", masked=True))
        w.write(encode_ws_frame(OP_TEXT, b"ping\n", masked=True))
        await w.drain()
        f1 = await read_ws_frame(r, expect_masked=False)
        f2 = await read_ws_frame(r, expect_masked=False)
        self.assertIn((OP_PONG, b"hi"), (f1, f2))
        self.assertIn((OP_BIN, b"ECHO:ping\n"), (f1, f2))

        w.write(encode_ws_frame(OP_CLOSE, b"", masked=True))
        await w.drain()
        w.close()
        await w.wait_closed()

        # Replay of ticket2 MUST fail with 401
        r, w = await asyncio.open_connection(self.host, self.port)
        w.write(
            f"GET /serial?ticket={ticket2} HTTP/1.1\r\nHost: {self.host}:{self.port}\r\n"
            "X-Forwarded-For: 203.0.113.77\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        await w.drain()
        self.assertIn(b"401", await r.readline())
        w.close()
        await w.wait_closed()


if __name__ == "__main__":
    unittest.main()
