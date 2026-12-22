#!/bin/sh
# Runs all checks, then builds the release archives in dist/.
set -eu
cd "$(dirname "$0")/.."
./scripts/check.sh
version=$(git describe --tags --always --dirty)
rm -rf dist
for arch in amd64 arm64; do
	dir=dist/wireping-$version-linux-$arch
	mkdir -p "$dir"
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$dir/wireping" ./cmd/wireping
	cp deploy/* wireping.example.yaml "$dir/"
	(cd "$dir" && shasum -a 256 wireping ./*.service ./*.path > SHA256SUMS)
	COPYFILE_DISABLE=1 tar --no-xattrs -C dist -czf "$dir.tar.gz" "$(basename "$dir")"
done
ls -lh dist/*.tar.gz
