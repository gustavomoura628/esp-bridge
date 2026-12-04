# esp-bridge

Hardened, zero-shell remote **serial + flashing bridge** for sharing an ESP32 (such as a LilyGO T3S3 LoRa board) with a trusted peer over **NetBird** or **Tailscale** — granting **full access to the ESP32** and **zero access to the host PC**.

## Why not SSH / `sudo` / `ser2net` / USB-IP?

| Approach | Host Security | ESP32-S3 USB-CDC Resets | Flash Speed over WAN |
| :--- | :--- | :--- | :--- |
| SSH / `sudo` | Full PC access | Manual | Fast |
| `ser2net` / `socat` | No auth, no DTR/RTS | Drops on reset | Cannot flash |
| `esp_rfc2217_server` | No auth | Drops on native USB re-enum | Slow (~30–45s) |
| USB/IP | Requires root kernel module | Flaky over WAN jitter | Slow |
| **`esp-bridge`** | **Sandboxed unprivileged daemon, pinned device, Bearer auth, zero shell** | **Auto-pauses & auto-reattaches** | **~2 seconds (local `esptool`)** |

## Security Model

Even if your shared token is compromised, a client can **only** interact with the single pinned ESP32 board:

- **Zero shell execution:** `esptool` is invoked strictly via `execve` (`create_subprocess_exec`) with a minimal sanitized environment (never inherits tokens), hardcoded allowlisted flags (`chip`, `baud`, `flash_mode`, `flash_freq`, `flash_size`), validated 4 KB-aligned flash offsets, and scrubbed output.
- **Zero third-party web frameworks:** Pure Python stdlib `asyncio` HTTP/1.1 + RFC 6455 WebSocket with pre-auth header-only parsing, global connection/WebSocket caps, Origin validation, per-request nonce CSP, and single-use IP-bound browser WS tickets (`POST /ws-ticket`).
- **Mandatory authentication & audit logging:** 256-bit Bearer token checked in constant time (`hmac.compare_digest`), bounded per-client-IP rate limiting (with rightmost `X-Forwarded-For` support behind `--trusted-proxies`), and structured JSONL audit logs (`/var/log/esp-bridge/audit.jsonl` + `journald`) recording every connection, real client IP, endpoint, status, auth result, User-Agent, and bytes transferred — never logging tokens or query strings.
- **Strict single-device & network isolation:** Dedicated `esp-bridge` system group (not shared `dialout`) pinned by USB VID:PID + hardware serial number via `udev`, plus a locked-down `systemd` sandbox (`DynamicUser=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `IPAddressDeny=any`, `MemoryMax=256M`, `DevicePolicy=closed`).

## Quick Start (NetBird / Tailscale or `ngrok`)

### 1. Host Side (where the ESP32 is plugged in)

**Option A — Hardened `systemd` install (recommended on Linux):**
```bash
# Over NetBird / Tailscale (bind strictly to VPN interface):
sudo ./scripts/install-linux.sh --iface wt0 --chip esp32s3

# Or behind a local reverse proxy (ngrok / cloudflared — binds 127.0.0.1 + trusts localhost XFF):
sudo ./scripts/install-linux.sh --local --chip esp32s3
# Tip: when using ngrok, pass --inspect=false so localhost:4040 does not retain headers.
```
*(Detects your plugged-in ESP32, pins `/dev/esp32_lora` by USB serial number under the dedicated `esp-bridge` group, generates a 256-bit token in `/etc/esp-bridge/token`, starts the sandboxed `esp-bridge.service`, and logs all activity to `/var/log/esp-bridge/audit.jsonl`.)*

**Option B — Run manually in a terminal (no `sudo` needed):**
```bash
pip install -e .
./scripts/detect-esp.sh
export ESP_BRIDGE_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
esp-bridge \
  --port /dev/serial/by-id/usb-Espressif_USB_JTAG_serial_debug_unit_... \
  --chip esp32s3 \
  --bind-iface wt0 \
  --listen-port 8765
```

### 2. Client Side (your peer's laptop)

Install only the package (the CLI client uses pure Python stdlib!):
```bash
pip install -e .
export ESP_REMOTE_URL="http://<peer-netbird-ip>:8765"
export ESP_REMOTE_TOKEN="<shared-token>"
```

Now control the remote ESP32 like it's plugged into your own USB port:
```bash
# Check bridge status & chip info (MAC, flash size, etc.)
esp-remote status
esp-remote info

# Live interactive serial monitor (multiple viewers can watch simultaneously!)
esp-remote monitor
esp-remote monitor --hex          # hex dump mode for binary protocols

# Flash a single .bin at 0x10000
esp-remote flash firmware.bin --monitor

# Flash multi-segment images
esp-remote flash 0x0 bootloader.bin 0x8000 partitions.bin 0x10000 firmware.bin

# Auto-detect & flash a PlatformIO or ESP-IDF build directory (~2s!) and open monitor
esp-remote flash --pio .pio/build/t3s3 --monitor

# Remote reset / enter ROM bootloader
esp-remote reset
esp-remote reset --bootloader

# Change baud rate, dump flash, or erase
esp-remote baud 115200
esp-remote read-flash 0x8000 0x1000 partitions_backup.bin
esp-remote erase --offset 0x3ff000 --size 0x1000
```

You can also open `http://<peer-netbird-ip>:8765` in a browser for a minimal built-in dark-mode serial monitor + flasher UI.

## API Reference

All endpoints except `GET /health` and `GET /` require `Authorization: Bearer <token>` (browsers call `POST /ws-ticket` first to obtain a single-use 15s IP-bound ticket for `WS /serial?ticket=...`).

| Endpoint | Description |
| :--- | :--- |
| `GET /health` | Minimal liveness check (`{"ok": true}`) |
| `GET /` | Minimal self-contained browser console (strict nonce CSP; disable with `--no-web-ui`) |
| `POST /ws-ticket` | Issue a single-use 15s IP-bound WebSocket upgrade ticket for browsers |
| `GET /status` | Board presence, serial open state, baud, byte counters, active op |
| `GET /chip-info` | Runs `esptool flash-id` and returns MAC, chip type, flash size |
| `WS /serial` | Full-duplex binary WebSocket UART stream (with 32 KB scrollback & auto-reconnect) |
| `POST /serial/write` | Write raw bytes directly to UART |
| `POST /baud` | Change UART baud rate (`{"baud": 115200}`) |
| `POST /reset?mode=hard\|bootloader` | Hard reset or ESP32-S3 native USB-Serial/JTAG bootloader entry |
| `POST /flash` | Flash raw `.bin` (`?offset=0x10000`) or multi-segment JSON (`segments: [{offset, data_b64}]`) |
| `GET /read-flash?offset=...&size=...` | Read raw bytes from flash |
| `POST /erase[?offset=...&size=...]` | Full or 4 KB-aligned region erase (disable with `--no-erase`) |

## ESP32-S3 Remote Flashing Safety Tips

Because the LilyGO T3S3 uses native USB-Serial/JTAG (GPIO 19/20), flashing firmware that immediately crashes before USB init, enters deep sleep in a tight loop, or reconfigures GPIO 19/20 can make `/dev/ttyACM0` vanish until someone physically holds **BOOT** and taps **RST**. To avoid ever needing a physical button press:

1. Never use GPIO 19 or GPIO 20 in firmware.
2. Add a 2-second boot delay before entering deep sleep or risky peripheral init.
3. For LoRa bringup on the **T3S3 (SX1262)**, remember to enable **DIO2 as RF switch** and **DIO3 TCXO (1.8 V)**.

## Running Tests

```bash
# Offline unit & security test suite (auth, rate limit, injection, validation, WebSocket)
PYTHONPATH=. python3 -m unittest discover -s tests -p "test_security_and_unit.py" -v

# Live non-destructive hardware test against a plugged-in ESP32-S3
PYTHONPATH=. ESP_TEST_PORT=/dev/serial/by-id/usb-Espressif_... python3 -m unittest discover -s tests -p "test_live_hardware.py" -v
```
