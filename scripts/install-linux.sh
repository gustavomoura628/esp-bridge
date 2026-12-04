#!/usr/bin/env bash
# 1-command hardened Linux installer for esp-bridge (systemd sandbox + udev device pin + random token).
# Usage:
#   sudo ./scripts/install-linux.sh [--device /dev/ttyACM0] [--iface wt0] [--port 8765] [--chip esp32s3]
set -euo pipefail

DEVICE=""
IFACE="wt0"
LISTEN_PORT="8765"
CHIP="esp32s3"
SYMLINK_NAME="esp32_lora"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --device) DEVICE="$2"; shift 2 ;;
        --iface) IFACE="$2"; shift 2 ;;
        --port) LISTEN_PORT="$2"; shift 2 ;;
        --chip) CHIP="$2"; shift 2 ;;
        --symlink) SYMLINK_NAME="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: sudo $0 [--device /dev/ttyACM0] [--iface wt0] [--port 8765] [--chip esp32s3]"
            exit 0
            ;;
        *) echo "Unknown flag: $1"; exit 1 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run with sudo so udev rules, /etc/esp-bridge/token, and systemd service can be installed."
    exit 1
fi

# Auto-detect Espressif device if --device not passed
if [ -z "$DEVICE" ]; then
    for d in /dev/ttyACM* /dev/ttyUSB*; do
        [ -e "$d" ] || continue
        vid=$(udevadm info -q property -n "$d" | awk -F= '$1=="ID_VENDOR_ID"{print $2}')
        if [ "$vid" = "303a" ] || [ "$vid" = "10c4" ] || [ "$vid" = "1a86" ]; then
            DEVICE="$d"
            break
        fi
    done
fi

if [ -z "$DEVICE" ] || [ ! -e "$DEVICE" ]; then
    echo "ERROR: Could not find ESP32 serial device. Plug it in or pass --device /dev/ttyACM0."
    exit 1
fi

PROPS=$(udevadm info -q property -n "$DEVICE")
VID=$(echo "$PROPS" | awk -F= '$1=="ID_VENDOR_ID"{print $2}')
PID=$(echo "$PROPS" | awk -F= '$1=="ID_MODEL_ID"{print $2}')
SER=$(echo "$PROPS" | awk -F= '$1=="ID_SERIAL_SHORT"{print $2}')

if [ -z "$VID" ] || [ -z "$PID" ] || [ -z "$SER" ]; then
    echo "ERROR: Could not extract VID/PID/serial from $DEVICE."
    exit 1
fi

echo "=== Detected ESP32 device: $DEVICE (VID=$VID PID=$PID SERIAL=$SER) ==="

# 1. Install esp-bridge package into dedicated venv under /opt/esp-bridge
echo "[1/4] Installing esp-bridge into /opt/esp-bridge/venv ..."
mkdir -p /opt/esp-bridge
python3 -m venv /opt/esp-bridge/venv
/opt/esp-bridge/venv/bin/pip install --quiet --upgrade pip
/opt/esp-bridge/venv/bin/pip install --quiet "$REPO_DIR"
ln -sf /opt/esp-bridge/venv/bin/esp-bridge /usr/local/bin/esp-bridge
ln -sf /opt/esp-bridge/venv/bin/esp-remote /usr/local/bin/esp-remote

# 2. Write pinned udev rule
echo "[2/4] Writing /etc/udev/rules.d/99-esp-bridge.rules -> /dev/$SYMLINK_NAME ..."
cat > /etc/udev/rules.d/99-esp-bridge.rules <<EOF
SUBSYSTEM=="tty", ATTRS{idVendor}=="$VID", ATTRS{idProduct}=="$PID", ATTRS{serial}=="$SER", SYMLINK+="$SYMLINK_NAME", GROUP="dialout", MODE="0660"
EOF
udevadm control --reload-rules
udevadm trigger --subsystem-match=tty
sleep 1

# 3. Create 256-bit auth token (keep existing if present)
mkdir -p /etc/esp-bridge
chmod 700 /etc/esp-bridge
if [ ! -f /etc/esp-bridge/token ]; then
    echo "[3/4] Generating random 256-bit Bearer token in /etc/esp-bridge/token ..."
    /opt/esp-bridge/venv/bin/python -c "import secrets; print(secrets.token_hex(32))" > /etc/esp-bridge/token
    chmod 600 /etc/esp-bridge/token
else
    echo "[3/4] Keeping existing /etc/esp-bridge/token"
fi

# 4. Install hardened systemd unit
echo "[4/4] Installing sandboxed systemd service (bound to interface $IFACE:$LISTEN_PORT) ..."
cat > /etc/systemd/system/esp-bridge.service <<EOF
[Unit]
Description=Hardened ESP32 Remote Serial & Flash Bridge
After=network-online.target netbird.service
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
SupplementaryGroups=dialout
LoadCredential=token:/etc/esp-bridge/token
ExecStart=/usr/local/bin/esp-bridge \\
    --port /dev/$SYMLINK_NAME \\
    --chip $CHIP \\
    --bind-iface $IFACE \\
    --listen-port $LISTEN_PORT \\
    --token-file %d/token
Restart=always
RestartSec=2

# Sandbox hardening
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @reboot @swap @module @raw-io
DevicePolicy=closed
DeviceAllow=/dev/$SYMLINK_NAME rw
DeviceAllow=char-ttyACM rw
DeviceAllow=char-ttyUSB rw

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now esp-bridge.service

TOKEN=$(cat /etc/esp-bridge/token)
BIND_IP=$(ip -4 -o addr show dev "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || echo "<$IFACE-ip>")

echo ""
echo "================================================================"
echo "  esp-bridge is LIVE!"
echo "  URL   : http://$BIND_IP:$LISTEN_PORT"
echo "  Device: /dev/$SYMLINK_NAME (serial $SER)"
echo "  Token : $TOKEN"
echo ""
echo "  Share ONLY the URL + Token with your peer over a secure chat:"
echo "    export ESP_REMOTE_URL=http://$BIND_IP:$LISTEN_PORT"
echo "    export ESP_REMOTE_TOKEN=$TOKEN"
echo "    esp-remote info"
echo "    esp-remote monitor"
echo "    esp-remote flash --pio .pio/build/t3s3 --monitor"
echo "================================================================"
