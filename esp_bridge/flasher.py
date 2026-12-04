"""Hardened esptool execution wrapper (zero shell, strict argument allowlists).

Validates every offset, size, baud rate, and flash parameter before running
esptool against the single server-pinned serial port inside an isolated
temporary directory.
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

ALLOWED_CHIPS = frozenset({"auto", "esp32", "esp32s2", "esp32s3", "esp32c3", "esp32c6", "esp32h2"})
ALLOWED_FLASH_BAUDS = frozenset({115200, 230400, 460800, 921600, 1500000, 2000000})
ALLOWED_FLASH_MODES = frozenset({"keep", "qio", "qout", "dio", "dout"})
ALLOWED_FLASH_FREQS = frozenset({"keep", "80m", "40m", "26m", "20m"})
ALLOWED_FLASH_SIZES = frozenset({"detect", "keep", "1MB", "2MB", "4MB", "8MB", "16MB"})
SECTOR_SIZE = 4096
MAX_READ_FLASH_BYTES = 4 * 1024 * 1024
MAX_SUBPROC_OUTPUT_BYTES = 64 * 1024


class ValidationError(ValueError):
    pass


@dataclass
class FlashSegment:
    offset: int
    data: bytes


def parse_offset(val: int | str) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        off = val
    elif isinstance(val, str):
        s = val.strip().lower()
        if len(s) > 16 or not re.fullmatch(r"(0x[0-9a-f]+|[0-9]+)", s):
            raise ValidationError(f"Invalid flash offset: {val!r}")
        off = int(s, 0)
    else:
        raise ValidationError(f"Invalid flash offset type: {type(val).__name__}")
    if off < 0:
        raise ValidationError(f"Negative flash offset: {off}")
    return off


def validate_segments(
    segments: Sequence[FlashSegment],
    max_flash_bytes: int,
    require_sector_aligned: bool = True,
    check_esp_magic: bool = False,
) -> List[FlashSegment]:
    if not segments:
        raise ValidationError("No flash segments provided")
    if len(segments) > 16:
        raise ValidationError("Too many flash segments (max 16)")

    ordered = sorted(segments, key=lambda s: s.offset)
    total_bytes = 0
    prev_end = 0
    for idx, seg in enumerate(ordered):
        if seg.offset < 0 or seg.offset >= max_flash_bytes:
            raise ValidationError(
                f"Segment offset 0x{seg.offset:x} out of bounds (max 0x{max_flash_bytes:x})"
            )
        if require_sector_aligned and (seg.offset % SECTOR_SIZE) != 0:
            raise ValidationError(
                f"Segment offset 0x{seg.offset:x} is not 4KB sector-aligned"
            )
        if not seg.data:
            raise ValidationError(f"Segment at 0x{seg.offset:x} is empty")
        end = seg.offset + len(seg.data)
        if end > max_flash_bytes:
            raise ValidationError(
                f"Segment 0x{seg.offset:x}+0x{len(seg.data):x} exceeds max flash size 0x{max_flash_bytes:x}"
            )
        if idx > 0 and seg.offset < prev_end:
            raise ValidationError(
                f"Overlapping flash segments around 0x{seg.offset:x} (previous ends at 0x{prev_end:x})"
            )
        if check_esp_magic and seg.offset in (0x0, 0x1000, 0x10000) and seg.data[0] != 0xE9:
            raise ValidationError(
                f"Segment at 0x{seg.offset:x} missing ESP32 image magic 0xE9 (got 0x{seg.data[0]:02x})"
            )
        total_bytes += len(seg.data)
        prev_end = end

    if total_bytes > max_flash_bytes:
        raise ValidationError(f"Total flash payload {total_bytes} exceeds limit {max_flash_bytes}")
    return ordered


class HardenedEsptool:
    """Runs esptool strictly via execve (no shell) on a pinned port & chip."""

    def __init__(
        self,
        port: str,
        chip: str = "esp32s3",
        flash_baud: int = 460800,
        max_flash_bytes: int = 16 * 1024 * 1024,
        allow_erase: bool = True,
        esptool_cmd: Optional[List[str]] = None,
    ):
        if chip not in ALLOWED_CHIPS:
            raise ValueError(f"Unsupported chip {chip!r}; allowed: {sorted(ALLOWED_CHIPS)}")
        if flash_baud not in ALLOWED_FLASH_BAUDS:
            raise ValueError(f"Unsupported flash baud {flash_baud}")
        self.port = port
        self.chip = chip
        self.flash_baud = flash_baud
        self.max_flash_bytes = max_flash_bytes
        self.allow_erase = allow_erase
        self.base_cmd = esptool_cmd or self._discover_esptool()
        self._v5: Optional[bool] = None

    @staticmethod
    def _discover_esptool() -> List[str]:
        exe = shutil.which("esptool") or shutil.which("esptool.py")
        if exe:
            return [exe]
        return [sys.executable, "-m", "esptool"]

    async def _detect_v5(self) -> bool:
        if self._v5 is not None:
            return self._v5
        rc, out = await self._exec(["version"], timeout=10.0)
        # esptool v5 uses hyphenated subcommands (chip-id, write-flash, etc.)
        m = re.search(r"esptool\s+v?(\d+)\.", out)
        self._v5 = bool(m and int(m.group(1)) >= 5)
        return self._v5

    def _cmd_name(self, v5_name: str, v4_name: str, is_v5: bool) -> str:
        return v5_name if is_v5 else v4_name

    def _verify_port_device(self) -> None:
        real = os.path.realpath(self.port)
        if not real.startswith("/dev/"):
            raise RuntimeError(f"Refusing to run esptool on non-/dev path: {self.port}")
        st = os.stat(real)
        if not stat.S_ISCHR(st.st_mode):
            raise RuntimeError(f"Refusing to run esptool on non-character device: {self.port}")

    @staticmethod
    def _scrub_output(text: str, tmp_dir: Optional[str] = None) -> str:
        if tmp_dir:
            text = text.replace(tmp_dir, "<tmp>")
        text = re.sub(r"/opt/esp-bridge/[^\s\"']+", "<venv>", text)
        text = re.sub(r"/home/[^/\s\"']+/[^\s\"']+", "<path>", text)
        return text

    async def _exec(
        self,
        args: List[str],
        timeout: float = 120.0,
        tmp_dir: Optional[str] = None,
    ) -> Tuple[int, str]:
        # Minimal allowlisted environment — NEVER inherit ESP_BRIDGE_TOKEN or CREDENTIALS_DIRECTORY!
        safe_env = {
            "PATH": "/opt/esp-bridge/venv/bin:/usr/local/bin:/usr/bin:/bin",
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
            "HOME": tmp_dir or "/tmp",
            "TMPDIR": tmp_dir or "/tmp",
        }
        cmd = [*self.base_cmd, *args]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            stdin=asyncio.subprocess.DEVNULL,
            env=safe_env,
        )
        chunks: List[bytes] = []
        total = 0
        truncated = False
        assert proc.stdout is not None
        try:
            async def _drain() -> None:
                nonlocal total, truncated
                while True:
                    data = await proc.stdout.read(4096)
                    if not data:
                        break
                    if total < MAX_SUBPROC_OUTPUT_BYTES:
                        keep = data[: MAX_SUBPROC_OUTPUT_BYTES - total]
                        chunks.append(keep)
                        total += len(keep)
                    else:
                        truncated = True
                await proc.wait()

            await asyncio.wait_for(_drain(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return 124, f"esptool timed out after {timeout:.0f}s"

        out = b"".join(chunks).decode("utf-8", errors="replace")
        if truncated:
            out += "\n[output truncated]"
        return proc.returncode or 0, self._scrub_output(out, tmp_dir=tmp_dir)

    async def chip_info(self) -> dict:
        self._verify_port_device()
        is_v5 = await self._detect_v5()
        t0 = time.monotonic()
        cmd = [
            "--chip", self.chip,
            "--port", self.port,
            "--baud", str(self.flash_baud),
            self._cmd_name("flash-id", "flash_id", is_v5),
        ]
        rc, out = await self._exec(cmd, timeout=25.0)
        parsed = {
            "ok": rc == 0,
            "returncode": rc,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "chip_type": _grep(out, r"Chip type:\s*(.+)"),
            "mac": _grep(out, r"MAC:\s*([0-9a-fA-F:]+)"),
            "flash_size": _grep(out, r"Detected flash size:\s*(.+)"),
            "features": _grep(out, r"Features:\s*(.+)"),
            "usb_mode": _grep(out, r"USB mode:\s*(.+)"),
            "output": out,
        }
        return parsed

    async def write_flash(
        self,
        segments: Sequence[FlashSegment],
        baud: Optional[int] = None,
        flash_mode: str = "keep",
        flash_freq: str = "keep",
        flash_size: str = "detect",
        erase_all: bool = False,
        verify: bool = False,
        check_magic: bool = False,
    ) -> dict:
        use_baud = baud if baud is not None else self.flash_baud
        if use_baud not in ALLOWED_FLASH_BAUDS:
            raise ValidationError(f"Unsupported flash baud {use_baud}")
        if flash_mode not in ALLOWED_FLASH_MODES:
            raise ValidationError(f"Unsupported flash_mode {flash_mode!r}")
        if flash_freq not in ALLOWED_FLASH_FREQS:
            raise ValidationError(f"Unsupported flash_freq {flash_freq!r}")
        if flash_size not in ALLOWED_FLASH_SIZES:
            raise ValidationError(f"Unsupported flash_size {flash_size!r}")
        if erase_all and not self.allow_erase:
            raise ValidationError("Full flash erase is disabled by server policy")

        ordered = validate_segments(
            segments,
            max_flash_bytes=self.max_flash_bytes,
            require_sector_aligned=True,
            check_esp_magic=check_magic,
        )
        self._verify_port_device()

        is_v5 = await self._detect_v5()
        t0 = time.monotonic()

        with tempfile.TemporaryDirectory(prefix="esp-bridge-flash-") as tmp:
            args = [
                "--chip", self.chip,
                "--port", self.port,
                "--baud", str(use_baud),
                "--before", "default-reset" if is_v5 else "default_reset",
                "--after", "hard-reset" if is_v5 else "hard_reset",
                self._cmd_name("write-flash", "write_flash", is_v5),
                "-z",
                "--flash-mode" if is_v5 else "--flash_mode", flash_mode,
                "--flash-freq" if is_v5 else "--flash_freq", flash_freq,
                "--flash-size" if is_v5 else "--flash_size", flash_size,
            ]
            if erase_all:
                args.append("--erase-all")
            if verify and not is_v5:
                args.append("--verify")

            for i, seg in enumerate(ordered):
                path = os.path.join(tmp, f"seg_{i}.bin")
                with open(path, "wb") as f:
                    f.write(seg.data)
                args.append(f"0x{seg.offset:x}")
                args.append(path)

            rc, out = await self._exec(args, timeout=180.0, tmp_dir=tmp)

        return {
            "ok": rc == 0,
            "returncode": rc,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "segments": [{"offset": f"0x{s.offset:x}", "bytes": len(s.data)} for s in ordered],
            "total_bytes": sum(len(s.data) for s in ordered),
            "output": out,
        }

    async def read_flash(self, offset: int, size: int, baud: Optional[int] = None) -> Tuple[bytes, dict]:
        use_baud = baud if baud is not None else self.flash_baud
        if use_baud not in ALLOWED_FLASH_BAUDS:
            raise ValidationError(f"Unsupported flash baud {use_baud}")
        if size > MAX_READ_FLASH_BYTES:
            raise ValidationError(f"Single read-flash size capped at {MAX_READ_FLASH_BYTES} bytes (paginate for larger dumps)")
        if offset < 0 or size <= 0 or offset + size > self.max_flash_bytes:
            raise ValidationError(
                f"Invalid read range 0x{offset:x}+0x{size:x} (max 0x{self.max_flash_bytes:x})"
            )
        self._verify_port_device()

        is_v5 = await self._detect_v5()
        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="esp-bridge-read-") as tmp:
            out_path = os.path.join(tmp, "dump.bin")
            args = [
                "--chip", self.chip,
                "--port", self.port,
                "--baud", str(use_baud),
                self._cmd_name("read-flash", "read_flash", is_v5),
                f"0x{offset:x}",
                f"0x{size:x}",
                out_path,
            ]
            rc, out = await self._exec(args, timeout=180.0, tmp_dir=tmp)
            data = b""
            if rc == 0 and os.path.exists(out_path):
                with open(out_path, "rb") as f:
                    data = f.read()

        meta = {
            "ok": rc == 0 and len(data) == size,
            "returncode": rc,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "offset": f"0x{offset:x}",
            "size": len(data),
            "output": out,
        }
        return data, meta

    async def erase_flash(self, offset: Optional[int] = None, size: Optional[int] = None) -> dict:
        if not self.allow_erase:
            raise ValidationError("Flash erase is disabled by server policy")
        self._verify_port_device()
        is_v5 = await self._detect_v5()
        t0 = time.monotonic()
        args = [
            "--chip", self.chip,
            "--port", self.port,
            "--baud", str(self.flash_baud),
        ]
        if offset is not None or size is not None:
            if offset is None or size is None:
                raise ValidationError("Region erase requires both offset and size")
            if offset < 0 or size <= 0 or (offset % SECTOR_SIZE) != 0 or (size % SECTOR_SIZE) != 0:
                raise ValidationError("Region erase offset and size must be 4KB sector-aligned")
            if offset + size > self.max_flash_bytes:
                raise ValidationError("Region erase exceeds max flash size")
            args += [
                self._cmd_name("erase-region", "erase_region", is_v5),
                f"0x{offset:x}",
                f"0x{size:x}",
            ]
        else:
            args.append(self._cmd_name("erase-flash", "erase_flash", is_v5))

        rc, out = await self._exec(args, timeout=90.0)
        return {
            "ok": rc == 0,
            "returncode": rc,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "output": out,
        }


def _grep(text: str, pattern: str) -> str:
    m = re.search(pattern, text)
    return m.group(1).strip() if m else ""
