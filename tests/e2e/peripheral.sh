#!/bin/sh
# Peripheral side (run as root in the guest): BlueZ's example GATT server
# and advertisement, plus an auto-accepting pairing agent.
#   CAP=DisplayYesNo ./peripheral.sh     (numeric comparison, MITM-protected)
#   ./peripheral.sh                      (NoInputNoOutput, "Just Works")
HERE=$(cd "$(dirname "$0")" && pwd)
cd /usr/share/doc/bluez-test-scripts/examples || exit 1
pkill -f example-gatt-server; pkill -f example-advertisement; pkill -f "e2e/agent.py"
bluetoothctl pairable on >/dev/null
setsid python3 "$HERE/agent.py" "${CAP:-NoInputNoOutput}" </dev/null >/tmp/agent.log 2>&1 &
setsid python3 example-gatt-server </dev/null >/tmp/gatt.log 2>&1 &
sleep 2
setsid python3 example-advertisement </dev/null >/tmp/adv.log 2>&1 &
sleep 3
cat /tmp/agent.log
