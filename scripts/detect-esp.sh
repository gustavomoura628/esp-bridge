#!/usr/bin/env bash
set -euo pipefail

echo "Scanning USB serial devices..."
found=0
for dev in /dev/ttyACM* /dev/ttyUSB*; do
    [ -e "$dev" ] || continue
    props=$(udevadm info -q property -n "$dev" 2>/dev/null || true)
    vid=$(echo "$props" | awk -F= '$1=="ID_VENDOR_ID"{print $2}')
    pid=$(echo "$props" | awk -F= '$1=="ID_MODEL_ID"{print $2}')
    ser=$(echo "$props" | awk -F= '$1=="ID_SERIAL_SHORT"{print $2}')
    model=$(echo "$props" | awk -F= '$1=="ID_MODEL"{print $2}')
    byid=$(ls -l /dev/serial/by-id/* 2>/dev/null | grep "$(basename "$dev")$" | awk '{print $(NF-2)}' | head -n1 || true)
    echo "  Device : $dev"
    echo "    Model  : ${model:-unknown}"
    echo "    VID:PID: ${vid:-?}:${pid:-?}"
    echo "    Serial : ${ser:-?}"
    [ -n "$byid" ] && echo "    By-ID  : $byid"
    found=1
done

if [ "$found" -eq 0 ]; then
    echo "No /dev/ttyACM* or /dev/ttyUSB* devices found."
    exit 1
fi
