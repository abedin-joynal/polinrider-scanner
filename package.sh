#!/bin/sh
# Packs the files from build.sh for download, into dist/release/.
set -e
cd "$(dirname "$0")"
rm -rf dist/release dist/pack
mkdir -p dist/release dist/pack
for f in dist/configlantern-*; do
  name=$(basename "$f" .exe)
  cp LICENSE README.md dist/pack/
  case $f in
    *.exe)
      cp "$f" dist/pack/configlantern.exe
      (cd dist/pack && zip -q "../release/$name.zip" ./*) ;;
    *)
      cp "$f" dist/pack/configlantern
      chmod 755 dist/pack/configlantern
      tar -C dist/pack -czf "dist/release/$name.tar.gz" configlantern LICENSE README.md ;;
  esac
  rm -f dist/pack/*
done
rmdir dist/pack
cd dist/release && { sha256sum configlantern-* 2>/dev/null || shasum -a 256 configlantern-*; } > SHA256SUMS
