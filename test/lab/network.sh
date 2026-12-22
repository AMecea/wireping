#!/bin/sh
# Builds a small internet inside one Docker container: a public master and two
# nodes, each behind its own NAT router. Shows that a cluster forms and survives
# without its master.
#   network.sh direct   routers that let the two nodes connect directly
#   network.sh relay    routers that do not, so the master has to pass traffic on
set -eu
mode=${1:-direct}
cd "$(dirname "$0")"
tmp=$(mktemp -d)
image=wireping-lab-$mode
trap 'rm -rf "$tmp"; docker image rm "$image" >/dev/null 2>&1 || true' EXIT
arch=$(docker version -f '{{.Server.Arch}}')
for c in ../../cmd/wireping ./server; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$tmp/$(basename "$c")" "$c"
done
cp Dockerfile inside.sh "$tmp/"
docker build -q -t "$image" "$tmp" >/dev/null
# Privileged, because it creates networks. They exist only inside the container.
# With OUT=directory, a failure leaves the logs and the state of every node there.
docker run --rm --privileged --network none ${OUT:+-v "$OUT:/out"} "$image" "$mode"
