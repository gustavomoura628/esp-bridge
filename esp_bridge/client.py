"""CLI client (`esp-remote`) for interacting with a remote esp-bridge daemon.

Zero third-party dependencies (pure Python stdlib!).
Supports live interactive serial monitoring (with auto-reconnect), single or
multi-segment flashing, PlatformIO / ESP-IDF build-dir auto-flashing, remote
reset/bootloader, chip info, flash dump, and erase.

Config via flags or env vars:
    export ESP_REMOTE_URL=http://<peer-netbird-ip>:8765
    export ESP_REMOTE_TOKEN=<secret>
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import select
import secrets
import ssl
import sys
import termios
import tty
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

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


def _api_request(
    base_url: str,
    token: str,
    method: str,
    path: str,
    body: Optional[bytes] = None,
    content_type: Optional[str] = None,
    timeout: float = 180.0,
) -> Tuple[int, bytes, dict]:
    url = base_url.rstrip("/") + path
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def _parse_json_or_raw(data: bytes) -> dict:
    try:
        return json.loads(data.decode("utf-8"))
    except Exception:
        return {"raw": data.decode("utf-8", errors="replace")}


def _discover_pio_segments(build_dir: Path, chip: str = "esp32s3") -> List[Tuple[str, Path]]:
    """Auto-detect PlatformIO or ESP-IDF flash segments from a build directory."""
    root_resolved = build_dir.resolve()
    # 1. ESP-IDF flasher_args.json
    idf_args = build_dir / "flasher_args.json"
    if idf_args.exists():
        obj = json.loads(idf_args.read_text(encoding="utf-8"))
        files = obj.get("flash_files", {})
        segs: List[Tuple[str, Path]] = []
        for off, rel in sorted(files.items(), key=lambda kv: int(kv[0], 0)):
            p = (build_dir / rel).resolve()
            if not p.is_relative_to(root_resolved):
                raise SystemExit(f"Refusing path outside build_dir in flasher_args.json: {rel!r}")
            if not p.exists():
                raise SystemExit(f"Missing ESP-IDF flash file: {p}")
            segs.append((off, p))
        if segs:
            return segs

    # 2. PlatformIO standard Arduino/ESP-IDF build artifacts
    boot_offset = "0x0" if chip in ("esp32s3", "esp32c3", "esp32c6", "esp32h2") else "0x1000"
    candidates = [
        (boot_offset, build_dir / "bootloader.bin"),
        ("0x8000", build_dir / "partitions.bin"),
        ("0xe000", build_dir / "boot_app0.bin"),
        ("0x10000", build_dir / "firmware.bin"),
    ]
    found = [(off, p) for off, p in candidates if p.exists()]
    if not found:
        raise SystemExit(
            f"No firmware.bin / bootloader.bin / flasher_args.json found in {build_dir}"
        )
    return found


async def _run_monitor(
    base_url: str,
    token: str,
    hex_mode: bool = False,
    no_scrollback: bool = False,
    raw_stdin: bool = False,
) -> int:
    parsed = urllib.parse.urlsplit(base_url)
    use_tls = parsed.scheme == "https"
    host = parsed.hostname or "127.0.0.1"
    default_port = 443 if use_tls else 80
    port = parsed.port or default_port
    host_hdr = host if port == default_port else f"{host}:{port}"
    base_path = parsed.path.rstrip("/")
    qs = "?scrollback=0" if no_scrollback else ""
    ws_path = f"{base_path}/serial{qs}"
    if any(c in ws_path or c in token or c in host_hdr for c in ("\r", "\n")):
        raise SystemExit("ERROR: Invalid control characters in URL or token")

    ssl_ctx = ssl.create_default_context() if use_tls else None
    reader, writer = await asyncio.open_connection(host, port, ssl=ssl_ctx)

    ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    req_lines = [
        f"GET {ws_path} HTTP/1.1",
        f"Host: {host_hdr}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
    ]
    if token:
        req_lines.append(f"Authorization: Bearer {token}")
    writer.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii"))
    await writer.drain()

    resp_raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
    status_line = resp_raw.split(b"\r\n", 1)[0].decode("latin-1")
    if " 101 " not in status_line:
        sys.stderr.write(f"WebSocket handshake failed: {status_line}\n")
        writer.close()
        return 1

    # Verify Sec-WebSocket-Accept
    hdrs: Dict[str, str] = {}
    for ln in resp_raw[:-4].decode("latin-1").split("\r\n")[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    if hdrs.get("sec-websocket-accept") != ws_accept_key(ws_key):
        sys.stderr.write("Invalid Sec-WebSocket-Accept from server\n")
        writer.close()
        return 1

    sys.stderr.write(f"[esp-remote] Connected to {base_url}/serial (Ctrl-] to quit)\n")
    sys.stderr.flush()

    stdin_fd = sys.stdin.fileno() if sys.stdin.isatty() else -1
    old_tty = None
    if stdin_fd >= 0 and raw_stdin:
        old_tty = termios.tcgetattr(stdin_fd)
        tty.setraw(stdin_fd)

    stop_ev = asyncio.Event()

    async def recv_loop() -> None:
        while not stop_ev.is_set():
            frame = await read_ws_frame(reader, expect_masked=False)
            if frame is None:
                stop_ev.set()
                return
            op, data = frame
            if op == OP_CLOSE:
                stop_ev.set()
                return
            if op == OP_PING:
                writer.write(encode_ws_frame(OP_PONG, data, masked=True))
                await writer.drain()
            elif op == OP_BIN:
                if hex_mode:
                    sys.stdout.write(" ".join(f"{b:02x}" for b in data) + " ")
                    sys.stdout.flush()
                else:
                    sys.stdout.buffer.write(data)
                    sys.stdout.buffer.flush()
            elif op == OP_TEXT:
                msg = data.decode("utf-8", errors="replace")
                sys.stderr.write(f"\r\n[bridge] {msg}\r\n")
                sys.stderr.flush()

    async def stdin_loop() -> None:
        if stdin_fd < 0:
            await stop_ev.wait()
            return
        loop = asyncio.get_running_loop()
        while not stop_ev.is_set():
            ready, _, _ = await loop.run_in_executor(None, lambda: select.select([stdin_fd], [], [], 0.15))
            if not ready:
                continue
            chunk = os.read(stdin_fd, 1024)
            if not chunk or b"\x1d" in chunk:  # Ctrl-]
                stop_ev.set()
                try:
                    writer.write(encode_ws_frame(OP_CLOSE, b"", masked=True))
                    await writer.drain()
                except Exception:
                    pass
                return
            writer.write(encode_ws_frame(OP_BIN, chunk, masked=True))
            await writer.drain()

    t_recv = asyncio.create_task(recv_loop())
    t_in = asyncio.create_task(stdin_loop())
    try:
        await asyncio.wait({t_recv, t_in}, return_when=asyncio.FIRST_COMPLETED)
        stop_ev.set()
        for t in (t_recv, t_in):
            t.cancel()
        await asyncio.gather(t_recv, t_in, return_exceptions=True)
    finally:
        if old_tty is not None:
            termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_tty)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
    return 0


def cmd_status(base_url: str, token: str) -> int:
    code, body, _ = _api_request(base_url, token, "GET", "/status", timeout=15.0)
    print(json.dumps(_parse_json_or_raw(body), indent=2))
    return 0 if code == 200 else 1


def cmd_info(base_url: str, token: str) -> int:
    code, body, _ = _api_request(base_url, token, "GET", "/chip-info", timeout=35.0)
    obj = _parse_json_or_raw(body)
    if "output" in obj:
        print(obj["output"].rstrip())
    else:
        print(json.dumps(obj, indent=2))
    return 0 if (code == 200 and obj.get("ok")) else 1


def cmd_reset(base_url: str, token: str, mode: str) -> int:
    code, body, _ = _api_request(base_url, token, "POST", f"/reset?mode={mode}", body=b"", timeout=20.0)
    print(json.dumps(_parse_json_or_raw(body), indent=2))
    return 0 if code == 200 else 1


def cmd_baud(base_url: str, token: str, baud: int) -> int:
    payload = json.dumps({"baud": baud}).encode("utf-8")
    code, body, _ = _api_request(
        base_url, token, "POST", "/baud", body=payload, content_type="application/json", timeout=10.0
    )
    print(json.dumps(_parse_json_or_raw(body), indent=2))
    return 0 if code == 200 else 1


def cmd_flash(base_url: str, token: str, args: argparse.Namespace) -> int:
    segs: List[Tuple[str, Path]] = []
    if args.pio:
        segs = _discover_pio_segments(Path(args.pio), chip=args.chip)
    else:
        pairs = args.segments
        if len(pairs) == 1:
            segs = [("0x10000", Path(pairs[0]))]
        elif len(pairs) >= 2 and len(pairs) % 2 == 0:
            for i in range(0, len(pairs), 2):
                segs.append((pairs[i], Path(pairs[i + 1])))
        else:
            raise SystemExit("Provide either <firmware.bin> OR pairs of <offset> <file.bin> (or --pio <build_dir>)")

    for off, p in segs:
        if not p.exists():
            raise SystemExit(f"File not found: {p}")

    if len(segs) == 1 and not args.verify and not args.erase_all and not args.check_magic and not args.baud:
        off, p = segs[0]
        raw = p.read_bytes()
        print(f"Uploading {p.name} ({len(raw):,} B) -> {off} ...", flush=True)
        q = urllib.parse.urlencode(
            {
                "offset": off,
                "flash_mode": args.flash_mode,
                "flash_freq": args.flash_freq,
                "flash_size": args.flash_size,
            }
        )
        code, body, _ = _api_request(
            base_url, token, "POST", f"/flash?{q}", body=raw, content_type="application/octet-stream", timeout=200.0
        )
    else:
        seg_objs = []
        total = 0
        for off, p in segs:
            raw = p.read_bytes()
            total += len(raw)
            print(f"  segment {off:>8s} <- {p.name} ({len(raw):,} B)", flush=True)
            seg_objs.append({"offset": off, "data_b64": base64.b64encode(raw).decode("ascii")})
        print(f"Flashing {len(seg_objs)} segment(s) ({total:,} B total) ...", flush=True)
        req_obj = {
            "segments": seg_objs,
            "flash_mode": args.flash_mode,
            "flash_freq": args.flash_freq,
            "flash_size": args.flash_size,
            "erase_all": args.erase_all,
            "verify": args.verify,
            "check_magic": args.check_magic,
        }
        if args.baud:
            req_obj["baud"] = args.baud
        code, body, _ = _api_request(
            base_url,
            token,
            "POST",
            "/flash",
            body=json.dumps(req_obj).encode("utf-8"),
            content_type="application/json",
            timeout=200.0,
        )

    obj = _parse_json_or_raw(body)
    if "output" in obj:
        print(obj["output"].rstrip())
    else:
        print(json.dumps(obj, indent=2))
    ok = code == 200 and obj.get("ok")
    if ok:
        print(f"Flash OK in {obj.get('elapsed_s', '?')}s", flush=True)
    if ok and args.monitor:
        return asyncio.run(_run_monitor(base_url, token, hex_mode=False, no_scrollback=False, raw_stdin=True))
    return 0 if ok else 1


def cmd_read_flash(base_url: str, token: str, offset: str, size: str, out_path: Path) -> int:
    q = urllib.parse.urlencode({"offset": offset, "size": size})
    code, body, hdrs = _api_request(base_url, token, "GET", f"/read-flash?{q}", timeout=200.0)
    if code != 200:
        print(json.dumps(_parse_json_or_raw(body), indent=2))
        return 1
    out_path.write_bytes(body)
    print(f"Wrote {len(body):,} bytes from {offset} to {out_path} ({hdrs.get('X-Elapsed-Seconds', '?')}s)")
    return 0


def cmd_erase(base_url: str, token: str, offset: Optional[str], size: Optional[str]) -> int:
    q = ""
    if offset or size:
        q = "?" + urllib.parse.urlencode({"offset": offset or "", "size": size or ""})
    code, body, _ = _api_request(base_url, token, "POST", f"/erase{q}", body=b"", timeout=120.0)
    obj = _parse_json_or_raw(body)
    if "output" in obj:
        print(obj["output"].rstrip())
    else:
        print(json.dumps(obj, indent=2))
    return 0 if (code == 200 and obj.get("ok")) else 1


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="esp-remote",
        description="Remote CLI for esp-bridge (serial monitor, fast flashing, reset, chip info)",
    )
    ap.add_argument("--url", default=os.environ.get("ESP_REMOTE_URL", ""), help="Bridge URL (or ESP_REMOTE_URL)")
    ap.add_argument("--token", default=os.environ.get("ESP_REMOTE_TOKEN", ""), help="Bearer token (or ESP_REMOTE_TOKEN)")
    ap.add_argument("--token-file", default=os.environ.get("ESP_REMOTE_TOKEN_FILE", ""), help="Read token from file")

    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="Show bridge & serial status")
    sub.add_parser("info", help="Query chip ID, MAC, and flash size via esptool")

    p_mon = sub.add_parser("monitor", help="Attach live interactive serial console")
    p_mon.add_argument("--hex", action="store_true", help="Print incoming bytes as hex")
    p_mon.add_argument("--no-scrollback", action="store_true", help="Skip buffered scrollback")
    p_mon.add_argument("--line", action="store_true", help="Line-buffered stdin instead of raw keystrokes")

    p_rst = sub.add_parser("reset", help="Reset remote ESP32")
    p_rst.add_argument("--bootloader", action="store_true", help="Enter ROM download mode instead of hard reset")

    p_baud = sub.add_parser("baud", help="Change serial monitor baud rate")
    p_baud.add_argument("rate", type=int, help="Baud rate (e.g. 115200)")

    p_fl = sub.add_parser("flash", help="Flash firmware binary/segments to remote ESP32")
    p_fl.add_argument("segments", nargs="*", help="<firmware.bin> OR pairs of <offset> <file.bin>")
    p_fl.add_argument("--pio", default="", help="Auto-flash PlatformIO or ESP-IDF build dir (e.g. .pio/build/t3s3)")
    p_fl.add_argument("--chip", default="esp32s3", help="Target chip for --pio bootloader offset (default: esp32s3)")
    p_fl.add_argument("--baud", type=int, default=0, help="Override esptool flash baud")
    p_fl.add_argument("--flash-mode", default="keep")
    p_fl.add_argument("--flash-freq", default="keep")
    p_fl.add_argument("--flash-size", default="detect")
    p_fl.add_argument("--erase-all", action="store_true", help="Erase entire flash before writing")
    p_fl.add_argument("--verify", action="store_true", help="Verify flash after writing")
    p_fl.add_argument("--check-magic", action="store_true", help="Verify 0xE9 ESP32 image header")
    p_fl.add_argument("--monitor", "-m", action="store_true", help="Attach serial monitor right after flashing")

    p_rd = sub.add_parser("read-flash", help="Dump flash region from remote ESP32")
    p_rd.add_argument("offset", help="Start offset (e.g. 0x8000)")
    p_rd.add_argument("size", help="Byte count (e.g. 0x1000 or 4096)")
    p_rd.add_argument("out", type=Path, help="Local output file path")

    p_er = sub.add_parser("erase", help="Erase entire flash or a 4KB-aligned region")
    p_er.add_argument("--offset", default=None, help="Region start offset (optional)")
    p_er.add_argument("--size", default=None, help="Region size in bytes (optional)")

    args = ap.parse_args(argv)
    if not args.url:
        raise SystemExit("ERROR: Specify --url http://<host>:8765 or set ESP_REMOTE_URL")
    token = args.token
    if not token and args.token_file:
        token = Path(args.token_file).read_text(encoding="utf-8").strip()

    if args.cmd == "status":
        return cmd_status(args.url, token)
    if args.cmd == "info":
        return cmd_info(args.url, token)
    if args.cmd == "reset":
        return cmd_reset(args.url, token, "bootloader" if args.bootloader else "hard")
    if args.cmd == "baud":
        return cmd_baud(args.url, token, args.rate)
    if args.cmd == "flash":
        return cmd_flash(args.url, token, args)
    if args.cmd == "read-flash":
        return cmd_read_flash(args.url, token, args.offset, args.size, args.out)
    if args.cmd == "erase":
        return cmd_erase(args.url, token, args.offset, args.size)
    if args.cmd == "monitor":
        return asyncio.run(
            _run_monitor(
                args.url,
                token,
                hex_mode=args.hex,
                no_scrollback=args.no_scrollback,
                raw_stdin=not args.line,
            )
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
