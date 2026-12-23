#!/bin/sh
# Builds every version into dist/. Needs only Go.
set -e
cd "$(dirname "$0")"
mkdir -p dist
for t in darwin/arm64 darwin/amd64 windows/amd64 windows/arm64 linux/amd64 linux/arm64; do
  os=${t%/*} arch=${t#*/} ext=
  [ "$os" = windows ] && ext=.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "dist/polinrider-scanner-$os-$arch$ext" ./cmd/polinrider-scanner
done
cd dist && { sha256sum polinrider-scanner-* 2>/dev/null || shasum -a 256 polinrider-scanner-*; } > SHA256SUMS
