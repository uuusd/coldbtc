#!/bin/sh
# Interop test: gradle (host) <-> BlueWallet's QR code module (node container without network).
# Usage: tools/interop/run.sh <node_modules parent> <BlueWallet source dir>
# node_modules needs the versions BlueWallet pins: bitcoinjs-lib @keystonehq/bc-ur-registry @ngraveio/bc-ur bs58check
set -e
MODS=$(cd "$1" && pwd); BW=$(cd "$2" && pwd); ROOT=$(cd "$(dirname "$0")/../.." && pwd)
X="$ROOT/app/build/interop"; rm -rf "$X"; mkdir -p "$X"
js() { docker run --rm --network none -v "$MODS":/m:ro -v "$BW/blue_modules":/bw/blue_modules:ro -v "$ROOT/tools/interop":/s:ro -v "$X":/x -e NODE_PATH=/m/node_modules -e NODE_NO_WARNINGS=1 node:22-alpine node /s/interop.js /x /bw "$1"; }
kt() { (cd "$ROOT" && COLDBTC_INTEROP_DIR="$X" ./gradlew --offline -q testDebugUnitTest --tests "org.coldbtc.signer.InteropTest.$1" --rerun); }
kt writeAccount
js phase1
kt signRequests
js phase2
