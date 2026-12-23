#!/bin/sh
# Packs the files from build.sh for download, into dist/release/.
set -e
cd "$(dirname "$0")"
rm -rf dist/release dist/pack
mkdir -p dist/release dist/pack
for f in dist/polinrider-scanner-*; do
  name=$(basename "$f" .exe)
  cp LICENSE README.md dist/pack/
  case $f in
    *.exe)
      cp "$f" dist/pack/polinrider-scanner.exe
      (cd dist/pack && zip -q "../release/$name.zip" ./*) ;;
    *)
      cp "$f" dist/pack/polinrider-scanner
      chmod 755 dist/pack/polinrider-scanner
      tar -C dist/pack -czf "dist/release/$name.tar.gz" polinrider-scanner LICENSE README.md ;;
  esac
  rm -f dist/pack/*
done
rmdir dist/pack
cd dist/release && { sha256sum polinrider-scanner-* 2>/dev/null || shasum -a 256 polinrider-scanner-*; } > SHA256SUMS
