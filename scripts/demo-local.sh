#!/usr/bin/env bash
# Runs rendezvous + drone + pilot on this machine and flies the demo script.
# On real hardware the three run on: a VPS, the drone's companion computer,
# and your laptop — the commands are the same, only addresses change.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --quiet
BIN=./target/release/skylink
DIR=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$DIR"' EXIT

# 1. Pairing: every node makes a key pair; fingerprints are exchanged.
RV_FP=$($BIN keygen --out "$DIR/rendezvous")
DRONE_FP=$($BIN keygen --out "$DIR/drone")
PILOT_FP=$($BIN keygen --out "$DIR/pilot")
echo "rendezvous $RV_FP"
echo "drone      $DRONE_FP"
echo "pilot      $PILOT_FP"

# 2. Rendezvous server (normally on a public VPS).
$BIN rendezvous --id "$DIR/rendezvous" --bind 127.0.0.1:4433 2>"$DIR/rv.log" &
sleep 0.5

# 3. Drone: only accepts the paired pilot, registers with the rendezvous.
$BIN drone --id "$DIR/drone" --bind 0.0.0.0:5000 \
  --allow-pilot "$PILOT_FP" \
  --rendezvous 127.0.0.1:4433 --rendezvous-fp "$RV_FP" \
  --home 47.397742,8.545594 2>"$DIR/drone.log" &
sleep 1

# 4. Pilot: finds the drone through the rendezvous, connects P2P, flies.
$BIN pilot --id "$DIR/pilot" --drone-fp "$DRONE_FP" \
  --rendezvous 127.0.0.1:4433 --rendezvous-fp "$RV_FP" --script demo

echo; echo "---- drone log ----"; cat "$DIR/drone.log"
echo; echo "---- rendezvous log ----"; cat "$DIR/rv.log"
