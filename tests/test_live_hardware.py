"""Live, 100% NON-DESTRUCTIVE hardware integration tests against a real ESP32-S3.

Run with:
    ESP_TEST_PORT=/dev/serial/by-id/usb-Espressif_... python3 -m unittest tests/test_live_hardware.py -v
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

from esp_bridge.protocol import OP_BIN, OP_CLOSE, OP_TEXT, encode_ws_frame, read_ws_frame
from esp_bridge.server import EspBridgeServer

TEST_PORT = os.environ.get("ESP_TEST_PORT", "")


@unittest.skipUnless(TEST_PORT and os.path.exists(TEST_PORT), "Set ESP_TEST_PORT to a connected ESP32 serial device")
class LiveEsp32HardwareTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.token = secrets.token_hex(32)
        self.srv = EspBridgeServer(port=TEST_PORT, token=self.token, chip="esp32s3")
        self.host, self.port = await self.srv.start("127.0.0.1", 0)
        self.base = f"http://{self.host}:{self.port}"
        # Give SerialManager a moment to open USB-CDC
        await asyncio.sleep(0.5)

    async def asyncTearDown(self):
        await self.srv.stop()

    def _req(self, method: str, path: str, body: bytes | None = None, ctype: str | None = None, timeout: float = 60.0):
        hdrs = {"Authorization": f"Bearer {self.token}"}
        if ctype:
            hdrs["Content-Type"] = ctype
        req = urllib.request.Request(self.base + path, data=body, headers=hdrs, method=method)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()

    async def test_1_status_and_chip_info(self):
        st, body = await asyncio.to_thread(self._req, "GET", "/status")
        self.assertEqual(st, 200)
        info = json.loads(body)
        self.assertTrue(info["device_present"])
        self.assertTrue(info["serial_open"])

        st, body = await asyncio.to_thread(self._req, "GET", "/chip-info")
        self.assertEqual(st, 200)
        ci = json.loads(body)
        self.assertTrue(ci["ok"], ci)
        self.assertIn("ESP32-S3", ci["chip_type"])
        self.assertTrue(ci["mac"])
        self.assertEqual(ci["flash_size"], "4MB")

        # Serial must automatically resume after chip-info
        st, body = await asyncio.to_thread(self._req, "GET", "/status")
        self.assertTrue(json.loads(body)["serial_open"])

    async def test_2_ws_serial_survives_hard_reset(self):
        r, w = await asyncio.open_connection(self.host, self.port)
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        w.write(
            f"GET /serial?scrollback=1 HTTP/1.1\r\nHost: {self.host}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nAuthorization: Bearer {self.token}\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        await w.drain()
        head = await r.readuntil(b"\r\n\r\n")
        self.assertIn(b"101 Switching Protocols", head)

        # Trigger hard reset while WS viewer stays connected!
        rst_task = asyncio.create_task(asyncio.to_thread(self._req, "POST", "/reset?mode=hard", b""))

        seen_events: list[str] = []
        seen_bytes = 0
        deadline = asyncio.get_running_loop().time() + 10.0
        while asyncio.get_running_loop().time() < deadline:
            try:
                frame = await asyncio.wait_for(read_ws_frame(r, expect_masked=False), timeout=1.5)
            except asyncio.TimeoutError:
                if "resumed" in seen_events and seen_bytes > 0:
                    break
                continue
            if frame is None:
                break
            op, data = frame
            if op == OP_TEXT:
                ev = json.loads(data.decode())
                seen_events.append(ev.get("event", ""))
            elif op == OP_BIN:
                seen_bytes += len(data)
                if "resumed" in seen_events and seen_bytes > 0:
                    break

        st, body = await rst_task
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body)["reconnected"])
        self.assertIn("paused", seen_events)
        self.assertIn("resumed", seen_events)
        self.assertGreater(seen_bytes, 0, "Expected live serial bytes from T3S3 after reset")

        w.write(encode_ws_frame(OP_CLOSE, b"", masked=True))
        await w.drain()
        w.close()
        await w.wait_closed()

    async def test_3_non_destructive_flash_read_write_erase_roundtrip(self):
        """Test POST /flash + GET /read-flash + POST /erase on the last 4KB sector ONLY if blank (0xFF)."""
        sector_off = 0x3FF000
        sector_size = 4096
        st, orig = await asyncio.to_thread(
            self._req, "GET", f"/read-flash?offset=0x{sector_off:x}&size={sector_size}"
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(orig), sector_size)
        if orig != b"\xff" * sector_size:
            self.skipTest("Last 4KB sector 0x3FF000 is not blank (0xFF); skipping write test to avoid touching data")

        pattern = b"ESP-BRIDGE-LIVE-VERIFY:" + secrets.token_bytes(sector_size - 23)
        try:
            st, body = await asyncio.to_thread(
                self._req,
                "POST",
                f"/flash?offset=0x{sector_off:x}&verify=1",
                pattern,
                "application/octet-stream",
            )
            self.assertEqual(st, 200, body)
            res = json.loads(body)
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["serial_reconnected"])

            st, readback = await asyncio.to_thread(
                self._req, "GET", f"/read-flash?offset=0x{sector_off:x}&size={sector_size}"
            )
            self.assertEqual(st, 200)
            self.assertEqual(readback, pattern)
        finally:
            # Restore sector back to clean 0xFF erased state!
            st_e, body_e = await asyncio.to_thread(
                self._req, "POST", f"/erase?offset=0x{sector_off:x}&size={sector_size}", b""
            )
            self.assertEqual(st_e, 200, body_e)
            st_c, after = await asyncio.to_thread(
                self._req, "GET", f"/read-flash?offset=0x{sector_off:x}&size={sector_size}"
            )
            self.assertEqual(st_c, 200)
            self.assertEqual(after, b"\xff" * sector_size)

    async def test_4_cli_client_end_to_end(self):
        env = dict(os.environ, ESP_REMOTE_URL=self.base, ESP_REMOTE_TOKEN=self.token)
        repo_root = str(Path(__file__).resolve().parent.parent)

        def run_cli(*args: str):
            return subprocess.run(
                [sys.executable, "-m", "esp_bridge.client", *args],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=35,
            )

        r_st = await asyncio.to_thread(run_cli, "status")
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertIn('"serial_open": true', r_st.stdout)

        r_info = await asyncio.to_thread(run_cli, "info")
        self.assertEqual(r_info.returncode, 0, r_info.stderr)
        self.assertIn("ESP32-S3", r_info.stdout)

        with tempfile.TemporaryDirectory() as td:
            out_file = os.path.join(td, "part.bin")
            r_rd = await asyncio.to_thread(run_cli, "read-flash", "0x8000", "4096", out_file)
            self.assertEqual(r_rd.returncode, 0, r_rd.stderr)
            self.assertEqual(os.path.getsize(out_file), 4096)


if __name__ == "__main__":
    unittest.main()
