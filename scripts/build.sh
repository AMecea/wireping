#!/bin/sh
# Runs all checks, then builds the release archives in dist/, and checksums.txt
# with the checksums of all archives. Everything in dist/ is meant for upload.
set -eu
cd "$(dirname "$0")/.."
./scripts/check.sh
version=$(git describe --tags --always --dirty)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rm -rf dist
mkdir dist

build() { # GOOS GOARCH
	name=wireping-$version-$1-$2
	dir=$tmp/$name
	mkdir "$dir"
	# Go's own stamp is off: it is wrong in git worktrees and counts untracked files as changes.
	CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$version" -o "$dir/wireping" ./cmd/wireping
	./scripts/licenses.sh "$1" "$2" > "$dir/THIRD_PARTY_LICENSES.txt"
	cp README.md LICENSE wireping.example.yaml "$dir/"
	if [ "$1" = linux ]; then
		cp deploy/* "$dir/"
		(cd "$dir" && shasum -a 256 wireping ./*.service ./*.path > SHA256SUMS)
	fi
	# Without --owner, root would unpack files that belong to the builder's user id.
	COPYFILE_DISABLE=1 tar --no-xattrs --owner=0 --group=0 --numeric-owner -C "$tmp" -czf "dist/$name.tar.gz" "$name"
}

# Not on 32-bit systems, where the network process refuses to run without its
# sandbox (internal/mesh/restrict_linux.go), and not on Windows, which lacks
# system calls that the program uses.
pids=
for system in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 freebsd/amd64; do
	build "${system%/*}" "${system#*/}" & pids="$pids $!"
done
status=0
for pid in $pids; do wait "$pid" || status=1; done
[ $status = 0 ] || { echo "a build failed" >&2; exit 1; }
(cd dist && shasum -a 256 wireping-*.tar.gz > checksums.txt)
ls -lh dist
