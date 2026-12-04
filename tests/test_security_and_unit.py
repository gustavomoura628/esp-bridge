"""Offline unit & security tests for esp-bridge (no hardware required)."""
from __future__ import annotations

import asyncio
import base64
import json
import secrets
import unittest
import urllib.error
import urllib.request

from esp_bridge.flasher import FlashSegment, HardenedEsptool, ValidationError, parse_offset, validate_segments
from esp_bridge.protocol import (
    OP_BIN,
    OP_CLOSE,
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
        super().__init__(port="/dev/fake_esp", chip="esp32s3", max_flash_bytes=4 * 1024 * 1024, esptool_cmd=["true"])
        self.flashed: list[tuple[int, bytes]] = []

    async def chip_info(self) -> dict:
        return {"ok": True, "returncode": 0, "elapsed_s": 0.1, "chip_type": "ESP32-S3", "mac": "aa:bb:cc:dd:ee:ff", "flash_size": "4MB", "output": "OK"}

    async def write_flash(self, segments, **kwargs) -> dict:
        ordered = validate_segments(segments, max_flash_bytes=self.max_flash_bytes, check_esp_magic=kwargs.get("check_magic", False))
        self.flashed = [(s.offset, s.data) for s in ordered]
        return {"ok": True, "returncode": 0, "elapsed_s": 0.2, "total_bytes": sum(len(s.data) for s in ordered), "output": "Hash verified."}

    async def read_flash(self, offset: int, size: int, baud=None):
        if offset < 0 or size <= 0 or offset + size > self.max_flash_bytes:
            raise ValidationError("out of bounds")
        return b"\xab" * size, {"ok": True, "returncode": 0, "elapsed_s": 0.1, "offset": f"0x{offset:x}", "size": size, "output": "OK"}

    async def erase_flash(self, offset=None, size=None) -> dict:
        if not self.allow_erase:
            raise ValidationError("erase disabled")
        return {"ok": True, "returncode": 0, "elapsed_s": 0.1, "output": "Erased"}


class ValidationTests(unittest.TestCase):
    def test_parse_offset_rejects_injection(self):
        self.assertEqual(parse_offset("0x10000"), 0x10000)
        self.assertEqual(parse_offset("4096"), 4096)
        self.assertEqual(parse_offset(0), 0)
        for bad in ("0x10000; rm -rf /", "-4096", "$(whoami)", "../../etc/passwd", "0x10000 --port /dev/sda", True):
            with self.assertRaises(ValidationError):
                parse_offset(bad)

    def test_validate_segments(self):
        with self.assertRaises(ValidationError):
            validate_segments([], 4 * 1024 * 1024)
        # Unaligned offset
        with self.assertRaises(ValidationError):
            validate_segments([FlashSegment(0x1001, b"\xe9\x00")], 4 * 1024 * 1024)
        # Overlapping segments
        with self.assertRaises(ValidationError):
            validate_segments([FlashSegment(0x10000, b"\x00" * 8192), FlashSegment(0x11000, b"\x00" * 4096)], 4 * 1024 * 1024)
        # Exceeds max flash size
        with self.assertRaises(ValidationError):
            validate_segments([FlashSegment(0x3FF000, b"\x00" * 8192)], 4 * 1024 * 1024)
        # Magic byte enforcement
        with self.assertRaises(ValidationError):
            validate_segments([FlashSegment(0x10000, b"\x00\x01\x02")], 4 * 1024 * 1024, check_esp_magic=True)
        ok = validate_segments([FlashSegment(0x10000, b"\xe9\x01\x02")], 4 * 1024 * 1024, check_esp_magic=True)
        self.assertEqual(len(ok), 1)


class ServerSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.token = secrets.token_hex(32)
        self.serial = FakeSerialManager()
        self.flasher = FakeFlasher()
        self.srv = EspBridgeServer(
            port="/dev/fake_esp",
            token=self.token,
            serial_mgr=self.serial,
            flasher=self.flasher,
        )
        host, port = await self.srv.start("127.0.0.1", 0)
        self.base = f"http://{host}:{port}"
        self.host = host
        self.port = port

    async def asyncTearDown(self):
        await self.srv.stop()

    def _req(self, method: str, path: str, token: str | None = None, body: bytes | None = None, ctype: str | None = None):
        hdrs = {}
        if token is not None:
            hdrs["Authorization"] = f"Bearer {token}"
        if ctype:
            hdrs["Content-Type"] = ctype
        req = urllib.request.Request(self.base + path, data=body, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5.0) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    async def test_auth_required_and_health_public(self):
        st, body = await asyncio.to_thread(self._req, "GET", "/health")
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)["ok"])

        for method, path in (
            ("GET", "/status"),
            ("GET", "/chip-info"),
            ("POST", "/reset"),
            ("POST", "/flash?offset=0x10000"),
            ("GET", "/read-flash?offset=0x0&size=4096"),
            ("POST", "/erase"),
        ):
            st, _ = await asyncio.to_thread(self._req, method, path, None, b"" if method == "POST" else None)
            self.assertEqual(st, 401, f"{method} {path} should require auth")

        # Wrong token rejected
        st, _ = await asyncio.to_thread(self._req, "GET", "/status", "wrong-token")
        self.assertEqual(st, 401)

        # Valid token succeeds
        st, body = await asyncio.to_thread(self._req, "GET", "/status", self.token)
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["chip"], "esp32s3")

    async def test_rate_limit_blocks_bruteforce(self):
        for _ in range(12):
            st, _ = await asyncio.to_thread(self._req, "GET", "/status", "bad-secret")
            self.assertEqual(st, 401)
        st, _ = await asyncio.to_thread(self._req, "GET", "/status", "bad-secret")
        self.assertEqual(st, 429)

    async def test_flash_validation_and_json_multi_segment(self):
        # Reject shell injection in offset
        st, _ = await asyncio.to_thread(
            self._req, "POST", "/flash?offset=0x10000;id", self.token, b"\xe9\x00", "application/octet-stream"
        )
        self.assertEqual(st, 400)

        # Reject invalid flash_mode
        st, _ = await asyncio.to_thread(
            self._req, "POST", "/flash?offset=0x10000&flash_mode=--evil", self.token, b"\xe9\x00", "application/octet-stream"
        )
        self.assertEqual(st, 400)

        # Multi-segment JSON upload succeeds
        payload = json.dumps(
            {
                "segments": [
                    {"offset": "0x0", "data_b64": base64.b64encode(b"\xe9\x01\x02\x03").decode()},
                    {"offset": "0x10000", "data_b64": base64.b64encode(b"\xe9\xaa\xbb\xcc").decode()},
                ],
                "check_magic": True,
            }
        ).encode()
        st, body = await asyncio.to_thread(self._req, "POST", "/flash", self.token, payload, "application/json")
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)["ok"])
        self.assertEqual([off for off, _ in self.flasher.flashed], [0x0, 0x10000])

    async def test_websocket_serial_echo_and_auth(self):
        # Unauthenticated WS rejected
        r, w = await asyncio.open_connection(self.host, self.port)
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        w.write(
            f"GET /serial HTTP/1.1\r\nHost: {self.host}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        await w.drain()
        line = await r.readline()
        self.assertIn(b"401", line)
        w.close()
        await w.wait_closed()

        # Authenticated WS receives scrollback + echoes write
        r, w = await asyncio.open_connection(self.host, self.port)
        w.write(
            f"GET /serial HTTP/1.1\r\nHost: {self.host}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nAuthorization: Bearer {self.token}\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        await w.drain()
        head = await r.readuntil(b"\r\n\r\n")
        self.assertIn(b"101 Switching Protocols", head)
        self.assertIn(ws_accept_key(key).encode(), head)

        op, data = await read_ws_frame(r, expect_masked=False)
        self.assertEqual(op, OP_BIN)
        self.assertEqual(data, b"BOOT\n")

        w.write(encode_ws_frame(OP_TEXT, b"ping\n", masked=True))
        await w.drain()
        op2, data2 = await read_ws_frame(r, expect_masked=False)
        self.assertEqual(op2, OP_BIN)
        self.assertEqual(data2, b"ECHO:ping\n")

        w.write(encode_ws_frame(OP_CLOSE, b"", masked=True))
        await w.drain()
        w.close()
        await w.wait_closed()


if __name__ == "__main__":
    unittest.main()
