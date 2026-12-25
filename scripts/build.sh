#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
mkdir -p "$DIST/config" "$DIST/data" "$DIST/scripts"

echo "==> Running unit & integration tests..."
cd "$ROOT"
go test -v ./...

echo "==> Building Windows 64-bit GUI binary (zero console flash)..."
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-H=windowsgui -s -w" -o "$DIST/PCPulseGuard.exe" .

echo "==> Building Linux verification binary..."
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$DIST/pc-pulse-guard-linux" .

cp "$ROOT/config/rules.json" "$DIST/config/rules.json"
cp "$ROOT/scripts/Create-Shortcuts.ps1" "$DIST/scripts/"
cp "$ROOT/scripts/Launch-PCPulseGuard-Silent.vbs" "$DIST/scripts/"
cp "$ROOT/README.md" "$DIST/README.md"

echo "==> Build complete:"
ls -lh "$DIST/PCPulseGuard.exe" "$DIST/pc-pulse-guard-linux"
