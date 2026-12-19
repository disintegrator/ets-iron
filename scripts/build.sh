#!/bin/sh
# Builds the release binaries into dist/, with their checksums in SHA256SUMS. The argument is the
# version the binaries report; without one they report "dev".
#
# Each binary is a bare executable named ets-iron-<os>-<arch>, which is what mise's github backend
# ("github:disintegrator/ets-iron") installs without configuration: it picks the asset whose name
# carries the platform, strips the "-<os>-<arch>" suffix so the installed binary is called
# ets-iron, and checks it against SHA256SUMS.
set -eu
version=${1:-dev}
name=ets-iron
cd "$(dirname "$0")/.."
rm -rf dist
mkdir dist
for target in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
  echo "building $name-$target ($version)" >&2
  GOOS=${target%-*} GOARCH=${target#*-} CGO_ENABLED=0 \
    go build -trimpath -ldflags "-s -w -X main.version=$version" -o "dist/$name-$target" .
done
(cd dist && sha256sum "$name"-* > SHA256SUMS)
