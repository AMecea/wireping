#!/bin/sh
# Follows the README with a release archive, on two machines with systemd: a
# single node becomes a cluster, another one joins, is updated and is removed.
set -eu
archive=${1:?use: install.sh ARCHIVE}
p=uptimed-lab-install
clean() { docker rm -f $p-1 $p-2 >/dev/null 2>&1 || true; }
trap clean EXIT
clean
docker build -q -t $p - < "$(dirname "$0")/Dockerfile.systemd" >/dev/null
on() { n=$1; shift; docker exec "$p-$n" sh -c "$*"; }
fail() {
	echo "FAILED: $1"
	for n in 1 2; do echo "--- machine $n"; on $n "uptimed status; journalctl --no-pager -o cat -u uptimed -u uptimed-net | tail -15" || true; done
	exit 1
}
until_ok() { # what, seconds, machine, command
	end=$(($(date +%s) + $2))
	until on "$3" "$4" >/dev/null 2>&1; do
		[ "$(date +%s)" -lt "$end" ] || fail "$1"
		sleep 0.5
	done
	echo "ok: $1"
}
for n in 1 2; do
	docker run -d --name $p-$n --privileged --cgroupns private --tmpfs /run --tmpfs /tmp $p >/dev/null
done
for n in 1 2; do
	until_ok "machine $n is up" 30 $n 'systemctl is-system-running | grep -qE "running|degraded"'
	docker cp -q "$archive" $p-$n:/root/uptimed.tar.gz
	on $n 'cd /root && tar xzf uptimed.tar.gz && mv uptimed-*/ release && release/install.sh'
done
address=$(on 1 'hostname -i | cut -d" " -f1')

on 1 'uptimed init -name master'
until_ok "a single node runs as a service" 20 1 'uptimed status | grep -q CHECK'
docker exec -i $p-1 sh -c 'umask 077; cat > /root/uptimed.yaml' <<-C
	organizations:
	  - id: acme
	    allow_private: [$address/32]
	    destinations: [{name: ops, type: slack, url: "\${env:HOOK}"}]
	    checks: [{name: Gateway, type: tcp, address: "$address:443", interval: 10s}]
C
on 1 'HOOK=https://hooks.slack.com/x uptimed apply -config /root/uptimed.yaml'
until_ok "it checks, and nothing listens on port 443 yet" 60 1 'uptimed status | grep -qE "acme/gateway +ALERT"'
on 1 "uptimed mode cluster -public $address"
until_ok "it became a cluster and kept its data" 30 1 'uptimed status | grep -qE "acme/gateway +up"'
command=$(on 1 'uptimed token' | grep -o 'uptimed join.*')
on 2 "$command -name two"
until_ok "the second machine joined" 30 1 'uptimed status | grep -qE "two .*online"'
until_ok "and has the configuration" 30 2 'uptimed status | grep -q acme/gateway'
on 2 'release=$(ls -d /root/release) && $release/install.sh'
until_ok "it is back after an update" 40 1 'uptimed status | grep -qE "two .*online"'
on 2 'uptimed node rotate-key two'
until_ok "its key was replaced" 30 2 'journalctl -o cat -u uptimed | grep -q "new network key"'
until_ok "and the link works" 30 1 'uptimed status | grep -qE "two .*online"'
on 1 'uptimed node remove two'
until_ok "after its removal it waits" 30 2 'journalctl -o cat -u uptimed | grep -q "does nothing now"'
sleep 5
[ "$(on 2 'systemctl show -p NRestarts --value uptimed; systemctl is-active uptimed' | tr '\n' ' ')" = "0 active " ] || fail "it should not restart again and again"
on 1 'uptimed status'
echo
echo "secrets readable by others: $(on 1 'find /var/lib/uptimed /var/lib/uptimed-net -perm /077 -type f | wc -l')"
