#!/usr/bin/env bash
# 1-command hardened Linux installer for esp-bridge:
#   - Dedicated `esp-bridge` system group (NOT shared `dialout`) pinned to 1 exact USB serial number
#   - Strict systemd sandbox (DynamicUser, IPAddressDeny=any, MemoryMax, ProtectHome, DevicePolicy=closed)
#   - Random 256-bit Bearer token in /etc/esp-bridge/token (0600)
#   - Persistent structured JSONL audit log at /var/log/esp-bridge/audit.jsonl
#
# Usage:
#   VPN mode (NetBird/Tailscale):
#     sudo ./scripts/install-linux.sh --iface wt0 --chip esp32s3
#   Local reverse-proxy mode (ngrok / cloudflared):
#     sudo ./scripts/install-linux.sh --local --chip esp32s3
set -euo pipefail

DEVICE=""
IFACE="wt0"
LOCAL_PROXY=0
LISTEN_PORT="8765"
CHIP="esp32s3"
SYMLINK_NAME="esp32_lora"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --device) DEVICE="$2"; shift 2 ;;
        --iface) IFACE="$2"; LOCAL_PROXY=0; shift 2 ;;
        --local) LOCAL_PROXY=1; shift ;;
        --port) LISTEN_PORT="$2"; shift 2 ;;
        --chip) CHIP="$2"; shift 2 ;;
        --symlink) SYMLINK_NAME="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: sudo $0 [--local | --iface wt0] [--device /dev/ttyACM0] [--port 8765] [--chip esp32s3]"
            exit 0
            ;;
        *) echo "Unknown flag: $1"; exit 1 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run with sudo so udev rules, /etc/esp-bridge/token, and systemd service can be installed."
    exit 1
fi

# Strict validation of all CLI flags before writing root config files
[[ "$SYMLINK_NAME" =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "ERROR: Invalid --symlink name"; exit 1; }
[[ "$CHIP" =~ ^(auto|esp32|esp32s2|esp32s3|esp32c3|esp32c6|esp32h2)$ ]] || { echo "ERROR: Invalid --chip"; exit 1; }
[[ "$LISTEN_PORT" =~ ^[0-9]+$ ]] && (( LISTEN_PORT >= 1 && LISTEN_PORT <= 65535 )) || { echo "ERROR: Invalid --port"; exit 1; }
if [ "$LOCAL_PROXY" -eq 0 ]; then
    [[ "$IFACE" =~ ^[A-Za-z0-9_.:-]+$ ]] || { echo "ERROR: Invalid --iface name"; exit 1; }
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

# Strictly validate hardware-provided USB descriptors before writing udev rules
[[ "$VID" =~ ^[0-9a-fA-F]{4}$ ]] || { echo "ERROR: Invalid USB VID: $VID"; exit 1; }
[[ "$PID" =~ ^[0-9a-fA-F]{4}$ ]] || { echo "ERROR: Invalid USB PID: $PID"; exit 1; }
[[ "$SER" =~ ^[A-Za-z0-9._:-]+$ ]] || { echo "ERROR: Invalid USB serial: $SER"; exit 1; }

DEV_FAMILY="char-ttyACM"
if [[ "$(basename "$DEVICE")" == ttyUSB* ]]; then
    DEV_FAMILY="char-ttyUSB"
fi

echo "=== Detected ESP32 device: $DEVICE (VID=$VID PID=$PID SERIAL=$SER, family=$DEV_FAMILY) ==="

# 1. Install esp-bridge package into dedicated venv under /opt/esp-bridge
echo "[1/5] Installing esp-bridge into /opt/esp-bridge/venv ..."
mkdir -p /opt/esp-bridge
python3 -m venv /opt/esp-bridge/venv
/opt/esp-bridge/venv/bin/pip install --quiet --upgrade pip
/opt/esp-bridge/venv/bin/pip install --quiet "$REPO_DIR"
ln -sf /opt/esp-bridge/venv/bin/esp-bridge /usr/local/bin/esp-bridge
ln -sf /opt/esp-bridge/venv/bin/esp-remote /usr/local/bin/esp-remote

# 2. Dedicated device group + strict single-serial udev pin
# (Named esp-bridge-dev so it never collides with systemd's DynamicUser=yes group name!)
echo "[2/5] Creating dedicated 'esp-bridge-dev' group & udev rule -> /dev/$SYMLINK_NAME ..."
grep -q '^esp-bridge-dev:' /etc/group || groupadd --system esp-bridge-dev
cat > /etc/udev/rules.d/99-esp-bridge.rules <<EOF
SUBSYSTEM=="tty", ATTRS{idVendor}=="$VID", ATTRS{idProduct}=="$PID", ATTRS{serial}=="$SER", SYMLINK+="$SYMLINK_NAME", OWNER:="root", GROUP:="esp-bridge-dev", MODE:="0660"
EOF
udevadm control --reload-rules
udevadm trigger --subsystem-match=tty
sleep 1

# 3. Create 256-bit auth token safely under umask 077 (keep existing if present)
mkdir -p /etc/esp-bridge
chmod 700 /etc/esp-bridge
if [ ! -f /etc/esp-bridge/token ]; then
    echo "[3/5] Generating random 256-bit Bearer token in /etc/esp-bridge/token ..."
    (umask 077 && /opt/esp-bridge/venv/bin/python -c "import secrets; print(secrets.token_hex(32))" > /etc/esp-bridge/token)
else
    echo "[3/5] Keeping existing /etc/esp-bridge/token"
fi
chmod 600 /etc/esp-bridge/token

# 4. Build bind + IP allowlist flags
if [ "$LOCAL_PROXY" -eq 1 ]; then
    BIND_ARGS="--host 127.0.0.1 --trusted-proxies 127.0.0.1,::1"
    IP_ALLOW_LINES="IPAddressAllow=localhost"
    DISPLAY_URL="http://127.0.0.1:$LISTEN_PORT"
    MODE_DESC="localhost (behind ngrok / cloudflared reverse proxy)"
else
    BIND_ARGS="--bind-iface $IFACE"
    IP_ALLOW_LINES=$'IPAddressAllow=localhost\nIPAddressAllow=100.64.0.0/10'
    BIND_IP=$(ip -4 -o addr show dev "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || echo "<$IFACE-ip>")
    DISPLAY_URL="http://$BIND_IP:$LISTEN_PORT"
    MODE_DESC="interface $IFACE:$LISTEN_PORT"
fi

# 5. Install hardened systemd unit
echo "[4/5] Installing sandboxed systemd service ($MODE_DESC) ..."
cat > /etc/systemd/system/esp-bridge.service <<EOF
[Unit]
Description=Hardened ESP32 Remote Serial & Flash Bridge
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
SupplementaryGroups=esp-bridge-dev
LoadCredential=token:/etc/esp-bridge/token
LogsDirectory=esp-bridge
LogsDirectoryMode=0750
ExecStart=/usr/local/bin/esp-bridge \\
    --port /dev/$SYMLINK_NAME \\
    --chip $CHIP \\
    $BIND_ARGS \\
    --listen-port $LISTEN_PORT \\
    --audit-log /var/log/esp-bridge/audit.jsonl
Restart=always
RestartSec=2

# Sandbox hardening
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
ProcSubset=pid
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
IPAddressDeny=any
$IP_ALLOW_LINES
MemoryMax=256M
TasksMax=32
LimitNOFILE=512
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @reboot @swap @module @raw-io
DevicePolicy=closed
DeviceAllow=/dev/$SYMLINK_NAME rw
DeviceAllow=$DEV_FAMILY rw

[Install]
WantedBy=multi-user.target
EOF

echo "[5/5] Reloading systemd and starting esp-bridge.service ..."
systemctl daemon-reload
systemctl enable --now esp-bridge.service
systemctl restart esp-bridge.service

echo ""
echo "================================================================"
echo "  esp-bridge is LIVE! ($MODE_DESC)"
echo "  URL       : $DISPLAY_URL"
echo "  Device    : /dev/$SYMLINK_NAME (serial $SER, group=esp-bridge-dev)"
echo "  Token file: /etc/esp-bridge/token (read with: sudo cat /etc/esp-bridge/token)"
echo "  Audit log : /var/log/esp-bridge/audit.jsonl (or: journalctl -u esp-bridge.service -f)"
echo "================================================================"
