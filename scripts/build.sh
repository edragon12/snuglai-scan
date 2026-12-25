#!/usr/bin/env bash
# Build static, cgo-free binaries for every target into dist/.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${VERSION:-0.2.10}"
rm -rf dist && mkdir -p dist
export CGO_ENABLED=0
for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do
  os=${t%/*}; arch=${t#*/}
  ext=""; [ "$os" = windows ] && ext=".exe"
  out="dist/snuglai-scan-${os}-${arch}${ext}"
  echo "building $out"
  GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=${VERSION}" -o "$out" ./cmd/snuglai-scan
done
(cd dist && shasum -a 256 snuglai-scan-* > SHA256SUMS 2>/dev/null || sha256sum snuglai-scan-* > SHA256SUMS)
# per-target tarballs/zip with README for easy hand-off
for f in dist/snuglai-scan-*; do
  case "$f" in *SHA256SUMS|*.tar.gz|*.zip) continue;; esac
  name=$(basename "$f"); os=$(echo "$name" | cut -d- -f3)
  tmp=$(mktemp -d); mkdir "$tmp/snuglai-scan"
  if [ "$os" = windows ]; then cp "$f" "$tmp/snuglai-scan/snuglai-scan.exe"; else cp "$f" "$tmp/snuglai-scan/snuglai-scan"; chmod +x "$tmp/snuglai-scan/snuglai-scan"; fi
  cp README.md "$tmp/snuglai-scan/README.md"
  if [ "$os" = windows ]; then (cd "$tmp" && python3 -m zipfile -c "$OLDPWD/dist/${name%.exe}.zip" snuglai-scan); else tar -C "$tmp" -czf "dist/${name}.tar.gz" snuglai-scan; fi
  rm -rf "$tmp"
done
(cd dist && (shasum -a 256 *.tar.gz *.zip snuglai-scan-* 2>/dev/null || sha256sum *.tar.gz *.zip snuglai-scan-*) | sort -u -k2 > SHA256SUMS)
ls -la dist
