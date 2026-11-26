#!/usr/bin/env bash
# Build Scellé for Windows (amd64 + arm64), optionally sign it, and publish checksums.
#
#   VERSION=1.0.0 scripts/release.sh
#
# Code signing (optional, decided 2026-11-26: planned, unsigned until a certificate exists):
#   SIGN_PFX=/path/cert.pfx SIGN_PASS_FILE=/path/pass.txt [SIGN_TS=http://timestamp.digicert.com] scripts/release.sh
# Requires osslsigncode. Signing happens on the build host, never on the analysed machine.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${VERSION:-$(git describe --tags --always --dirty | sed 's/^v//')}"
COMMIT="$(git rev-parse --short HEAD)"
OUT="dist/scelle-${VERSION}"
LDFLAGS="-s -w -X github.com/maxb1906/scelle/internal/version.Version=${VERSION} -X github.com/maxb1906/scelle/internal/version.Commit=${COMMIT}"

echo "==> tests"
go test ./...
GOOS=windows GOARCH=amd64 go vet ./...
GOOS=windows GOARCH=arm64 go vet ./...

echo "==> build ${VERSION} (${COMMIT})"
# -webview2 error: never download the WebView2 runtime (offline principle); the GUI then
# explains how to use the CLI instead.
wails build -platform windows/amd64,windows/arm64 -tags webkit2_41 -clean -trimpath -webview2 error -ldflags "${LDFLAGS}"

rm -rf "${OUT}"
mkdir -p "${OUT}"
cp build/bin/scelle-amd64.exe "${OUT}/scelle-amd64.exe"
cp build/bin/scelle-arm64.exe "${OUT}/scelle-arm64.exe"

if [[ -n "${SIGN_PFX:-}" ]]; then
  echo "==> signing"
  command -v osslsigncode >/dev/null || { echo "osslsigncode missing" >&2; exit 1; }
  TS="${SIGN_TS:-http://timestamp.digicert.com}"
  for exe in "${OUT}"/*.exe; do
    osslsigncode sign -pkcs12 "${SIGN_PFX}" -readpass "${SIGN_PASS_FILE:?SIGN_PASS_FILE required}" \
      -n "Scellé" -i "https://github.com/maxb1906/scelle" -h sha256 -ts "${TS}" \
      -in "${exe}" -out "${exe}.signed"
    mv "${exe}.signed" "${exe}"
    osslsigncode verify -in "${exe}" >/dev/null
  done
else
  echo "==> not signed (SIGN_PFX not set)"
fi

cp LICENSE README.md "${OUT}/"
mkdir -p "${OUT}/docs"
cp -r docs/fr docs/en "${OUT}/docs/"
(cd "${OUT}" && sha256sum scelle-*.exe > SHA256SUMS)
if command -v zip >/dev/null; then
  (cd dist && zip -qr "scelle-${VERSION}-windows.zip" "scelle-${VERSION}")
else
  (cd dist && python3 -m zipfile -c "scelle-${VERSION}-windows.zip" "scelle-${VERSION}")
fi
(cd dist && sha256sum "scelle-${VERSION}-windows.zip" > "scelle-${VERSION}-windows.zip.sha256")

echo "==> ${OUT}"
cat "${OUT}/SHA256SUMS"
