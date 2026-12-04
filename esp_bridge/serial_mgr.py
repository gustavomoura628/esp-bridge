"""Resilient ESP32 serial port manager with USB-CDC re-enumeration recovery.

Owns the single pinned serial device exclusively, broadcasts live UART bytes to
multiple WebSocket subscribers, maintains a scrollback ring buffer, and cleanly
suspends/resumes around esptool flashing or chip resets.
"""
from __future__ import annotations

import asyncio
import collections
import json
import os
import stat
import threading
import time
from typing import Callable, Deque, Optional, Set

import serial

MAX_SINGLE_WRITE_BYTES = 4096


def verify_char_device(port: str) -> None:
    """Verify the target path resolves to a character device under /dev/."""
    real = os.path.realpath(port)
    if not real.startswith("/dev/"):
        raise RuntimeError(f"Refusing to open non-/dev path: {port}")
    st = os.stat(real)
    if not stat.S_ISCHR(st.st_mode):
        raise RuntimeError(f"Refusing to open non-character device: {port}")

ALLOWED_BAUDS = (
    9600,
    19200,
    38400,
    57600,
    74880,
    115200,
    230400,
    460800,
    921600,
    1500000,
    2000000,
)


class SerialSubscriber:
    """Bounded async queue for a connected WebSocket serial viewer."""

    def __init__(self, loop: asyncio.AbstractEventLoop, max_queue: int = 256):
        self.loop = loop
        self.queue: asyncio.Queue[tuple[str, bytes | dict]] = asyncio.Queue(maxsize=max_queue)

    def push_threadsafe(self, kind: str, payload: bytes | dict) -> None:
        def _put() -> None:
            if self.queue.full():
                try:
                    self.queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                self.queue.put_nowait((kind, payload))
            except asyncio.QueueFull:
                pass

        try:
            self.loop.call_soon_threadsafe(_put)
        except RuntimeError:
            pass


class SerialManager:
    def __init__(
        self,
        port: str,
        baud: int = 115200,
        scrollback_bytes: int = 32 * 1024,
        on_log: Optional[Callable[[str], None]] = None,
    ):
        self.port = port
        self.baud = baud
        self.scrollback_max = scrollback_bytes
        self._log = on_log or (lambda msg: None)

        self._lock = threading.RLock()
        self._ser: Optional[serial.Serial] = None
        self._connected = False
        self._paused = False
        self._pause_reason = ""
        self._stop = threading.Event()
        self._pause_ack = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._ring: Deque[bytes] = collections.deque()
        self._ring_size = 0
        self._rx_total = 0
        self._tx_total = 0
        self._reconnects = 0
        self._last_error = ""

        self._subs: Set[SerialSubscriber] = set()
        self._subs_lock = threading.Lock()

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="esp-serial-mgr", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._close_serial()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def status(self) -> dict:
        with self._lock:
            present = os.path.exists(self.port)
            with self._subs_lock:
                n_subs = len(self._subs)
            return {
                "port": self.port,
                "device_present": present,
                "serial_open": self._connected,
                "paused": self._paused,
                "pause_reason": self._pause_reason,
                "baud": self.baud,
                "subscribers": n_subs,
                "rx_bytes": self._rx_total,
                "tx_bytes": self._tx_total,
                "reconnects": self._reconnects,
                "scrollback_bytes": self._ring_size,
                "last_error": self._last_error,
            }

    def subscribe(self, loop: asyncio.AbstractEventLoop, send_scrollback: bool = True) -> SerialSubscriber:
        sub = SerialSubscriber(loop)
        if send_scrollback:
            buf = self.get_scrollback()
            if buf:
                sub.push_threadsafe("data", buf)
        with self._subs_lock:
            self._subs.add(sub)
        st = self.status()
        sub.push_threadsafe(
            "event",
            {
                "event": "status",
                "serial_open": st["serial_open"],
                "paused": st["paused"],
                "baud": st["baud"],
            },
        )
        return sub

    def unsubscribe(self, sub: SerialSubscriber) -> None:
        with self._subs_lock:
            self._subs.discard(sub)

    def get_scrollback(self) -> bytes:
        with self._lock:
            return b"".join(self._ring)

    def clear_scrollback(self) -> None:
        with self._lock:
            self._ring.clear()
            self._ring_size = 0

    def _append_ring(self, data: bytes) -> None:
        with self._lock:
            self._ring.append(data)
            self._ring_size += len(data)
            self._rx_total += len(data)
            while self._ring_size > self.scrollback_max and self._ring:
                old = self._ring.popleft()
                self._ring_size -= len(old)

    def _broadcast(self, kind: str, payload: bytes | dict) -> None:
        with self._subs_lock:
            subs = list(self._subs)
        for s in subs:
            s.push_threadsafe(kind, payload)

    def write(self, data: bytes) -> int:
        if not data:
            return 0
        total = 0
        # Chunk writes so _lock is never held for long durations at 115200 baud
        for i in range(0, len(data), MAX_SINGLE_WRITE_BYTES):
            chunk = data[i : i + MAX_SINGLE_WRITE_BYTES]
            with self._lock:
                if self._paused or self._ser is None or not self._ser.is_open:
                    raise RuntimeError("Serial port is not currently open")
                n = self._ser.write(chunk)
                self._ser.flush()
                self._tx_total += n
                total += n
        return total

    def set_baud(self, baud: int) -> None:
        if baud not in ALLOWED_BAUDS:
            raise ValueError(f"Unsupported baud rate {baud}. Allowed: {ALLOWED_BAUDS}")
        with self._lock:
            self.baud = baud
            if self._ser is not None and self._ser.is_open:
                try:
                    self._ser.baudrate = baud
                except Exception:
                    self._close_serial()
        self._broadcast("event", {"event": "baud", "baud": baud})

    def pause(self, reason: str = "maintenance", timeout: float = 4.0) -> None:
        """Close the serial fd cleanly so esptool can take exclusive ownership."""
        self._pause_ack.clear()
        with self._lock:
            self._paused = True
            self._pause_reason = reason
            self._close_serial()
        self._broadcast("event", {"event": "paused", "reason": reason})
        self._pause_ack.wait(timeout=timeout)
        # Brief settle for Linux CDC-ACM driver release
        time.sleep(0.08)

    def resume(self, wait_device_s: float = 6.0) -> bool:
        """Release pause and wait briefly for ESP32-S3 USB re-enumeration."""
        deadline = time.monotonic() + wait_device_s
        while time.monotonic() < deadline and not os.path.exists(self.port):
            time.sleep(0.1)
        with self._lock:
            self._paused = False
            self._pause_reason = ""
        self._broadcast("event", {"event": "resumed"})
        # Wait up to 2.5s for reader thread to re-open
        open_deadline = time.monotonic() + 2.5
        while time.monotonic() < open_deadline:
            with self._lock:
                if self._connected:
                    return True
            time.sleep(0.08)
        return os.path.exists(self.port)

    def reset_board(self, mode: str = "hard") -> dict:
        """Reset the ESP32 using Espressif's exact USB-Serial/JTAG or classic RTS/DTR timing."""
        if mode not in ("hard", "bootloader"):
            raise ValueError("Reset mode must be 'hard' or 'bootloader'")
        self.pause(reason=f"reset:{mode}")
        try:
            # Wait briefly if port is mid-enumeration
            deadline = time.monotonic() + 3.0
            while not os.path.exists(self.port) and time.monotonic() < deadline:
                time.sleep(0.1)
            if not os.path.exists(self.port):
                raise RuntimeError(f"Serial device {self.port} not present")
            verify_char_device(self.port)

            s = serial.Serial()
            s.port = self.port
            s.baudrate = self.baud
            s.timeout = 0.2
            s.dtr = False
            s.rts = False
            s.open()
            try:
                if mode == "hard":
                    # Matches esptool.reset.HardReset(uses_usb=True)
                    s.rts = True
                    time.sleep(0.2)
                    s.rts = False
                    time.sleep(0.2)
                else:
                    # Matches esptool.reset.USBJTAGSerialReset
                    s.rts = False
                    s.dtr = False
                    time.sleep(0.1)
                    s.dtr = True
                    s.rts = False
                    time.sleep(0.1)
                    s.rts = True
                    s.dtr = False
                    s.rts = True
                    time.sleep(0.1)
                    s.dtr = False
                    s.rts = False
                    time.sleep(0.15)
            finally:
                try:
                    s.close()
                except Exception:
                    pass
        finally:
            reopened = self.resume(wait_device_s=6.0)
        return {"ok": True, "mode": mode, "reconnected": reopened}

    def _close_serial(self) -> None:
        with self._lock:
            was_open = self._connected
            self._connected = False
            ser = self._ser
            self._ser = None
        if ser is not None:
            try:
                ser.close()
            except Exception:
                pass
        if was_open:
            self._broadcast("event", {"event": "disconnected"})

    def _open_serial(self) -> bool:
        if not os.path.exists(self.port):
            return False
        try:
            verify_char_device(self.port)
            s = serial.Serial()
            s.port = self.port
            s.baudrate = self.baud
            s.timeout = 0.1
            s.write_timeout = 1.0
            # Keep DTR/RTS de-asserted on open so we don't accidentally reset the board
            s.dtr = False
            s.rts = False
            s.open()
            with self._lock:
                if self._paused or self._stop.is_set():
                    try:
                        s.close()
                    except Exception:
                        pass
                    return False
                self._ser = s
                self._connected = True
                self._last_error = ""
                self._reconnects += 1
            self._log(f"Serial connected: {self.port} @ {self.baud} baud")
            self._broadcast("event", {"event": "connected", "baud": self.baud})
            return True
        except Exception as e:
            with self._lock:
                self._last_error = str(e)
            return False

    def _run(self) -> None:
        while not self._stop.is_set():
            if self._paused:
                self._close_serial()
                self._pause_ack.set()
                time.sleep(0.05)
                continue

            with self._lock:
                ser = self._ser

            if ser is None or not ser.is_open:
                if not self._open_serial():
                    time.sleep(0.25)
                continue

            try:
                waiting = ser.in_waiting
                chunk = ser.read(max(1, min(waiting, 4096)))
                if chunk:
                    self._append_ring(chunk)
                    self._broadcast("data", chunk)
            except (serial.SerialException, OSError) as e:
                with self._lock:
                    self._last_error = str(e)
                if not self._paused:
                    self._log(f"Serial disconnected ({e}); watching for reconnect...")
                self._close_serial()
                time.sleep(0.25)
            except Exception as e:
                with self._lock:
                    self._last_error = str(e)
                self._close_serial()
                time.sleep(0.25)

        self._close_serial()
