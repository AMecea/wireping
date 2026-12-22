#!/bin/sh
# Runs every check: formatting, vet, tests with the race detector, known
# vulnerabilities. Extra arguments go to "go test".
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

unformatted=$(gofmt -l cmd internal)
[ -z "$unformatted" ] || { echo "not formatted: $unformatted"; exit 1; }

# gVisor compares with the wrong register in ARM builds with the race detector,
# so its goroutines never sleep. Test there with a corrected copy.
mod=
if [ "$(go env GOARCH)" = arm64 ]; then
	cp -R "$(go list -m -f '{{.Dir}}' gvisor.dev/gvisor)" "$tmp/gvisor"
	chmod -R u+w "$tmp/gvisor"
	file=$tmp/gvisor/pkg/sync/race_arm64.s
	sed 's/MOVD new+16(FP), R1$/MOVD new+16(FP), R2/' "$file" > "$tmp/fixed.s"
	mv "$tmp/fixed.s" "$file"
	cp go.mod go.sum "$tmp/"
	go mod edit -replace "gvisor.dev/gvisor=$tmp/gvisor" "$tmp/go.mod"
	mod="-modfile=$tmp/go.mod"
fi

go vet ./... & vet=$!
go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./... > "$tmp/vuln" 2>&1 & vuln=$!
status=0
go test -race $mod "$@" ./... || status=1
wait $vet || status=1
wait $vuln || status=1
cat "$tmp/vuln"
exit $status
