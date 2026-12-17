#!/bin/sh
# Builds the release binaries into dist/, named the way `gh extension install` looks for them
# (gh-ets-iron-<os>-<arch>), with their checksums in SHA256SUMS. The argument is the version the
# binaries report; without one they report "dev".
set -eu
version=${1:-dev}
cd "$(dirname "$0")/.."
rm -rf dist
mkdir dist
for target in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
  echo "building gh-ets-iron-$target ($version)" >&2
  GOOS=${target%-*} GOARCH=${target#*-} CGO_ENABLED=0 \
    go build -trimpath -ldflags "-s -w -X main.version=$version" -o "dist/gh-ets-iron-$target" .
done
(cd dist && sha256sum gh-ets-iron-* > SHA256SUMS)
