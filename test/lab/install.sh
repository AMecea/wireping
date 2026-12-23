#!/bin/sh
# Follows the README with a release archive, on two machines with systemd: a
# single node becomes a cluster, another one joins, is updated and is removed.
set -eu
archive=${1:?use: install.sh ARCHIVE}
p=wireping-lab-install
clean() { docker rm -f $p-1 $p-2 >/dev/null 2>&1 || true; }
trap clean EXIT
clean
docker build -q -t $p - < "$(dirname "$0")/Dockerfile.systemd" >/dev/null
on() { n=$1; shift; docker exec "$p-$n" sh -c "$*"; }
fail() {
	echo "FAILED: $1"
	for n in 1 2; do echo "--- machine $n"; on $n "wireping status; journalctl --no-pager -o cat -u wireping -u wireping-net | tail -15" || true; done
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
	docker cp -q "$archive" $p-$n:/root/wireping.tar.gz
	on $n 'cd /root && tar xzf wireping.tar.gz && mv wireping-*/ release && release/install.sh'
done
address=$(on 1 'hostname -i | cut -d" " -f1')

on 1 'wireping init -name master'
until_ok "a single node runs as a service" 20 1 'wireping status | grep -q CHECK'
docker exec -i $p-1 sh -c 'umask 077; cat > /root/wireping.yaml' <<-C
	organizations:
	  - id: acme
	    allow_private: [$address/32]
	    destinations: [{name: ops, type: slack, url: "\${env:HOOK}"}]
	    checks:
	      - {name: Gateway, type: tcp, address: "$address:443", interval: 10s}
	      - {name: Ping, type: icmp, address: "$address", interval: 10s}
	      - {name: Echo, type: udp, address: "$address:5353", interval: 10s, send: hello, expect: {reply_contains: hello}}
C
docker exec -d $p-1 perl -MIO::Socket -e '$s = IO::Socket::INET->new(Proto => "udp", LocalPort => 5353); $s->send($b) while $s->recv($b, 99)'
on 1 'sysctl -qw net.ipv4.ping_group_range="1 0"' # what the kernel starts with
on 1 'HOOK=https://hooks.slack.com/x wireping apply -config /root/wireping.yaml'
until_ok "it checks, and nothing listens on port 443 yet" 60 1 'wireping status | grep -qE "acme/gateway +ALERT"'
until_ok "UDP works in the service's sandbox" 30 1 'wireping status | grep -qE "acme/echo +up"'
until_ok "without permission to ping, that is no outage" 30 1 'wireping status | grep -qE "acme/ping +cannot check +- .*ping_group_range"'
on 1 'sysctl -qw net.ipv4.ping_group_range="0 2147483647"'
until_ok "with permission, ping needs no other right" 30 1 'wireping status | grep -qE "acme/ping +up +100"'

# The dashboard: only on this machine, and only for people with an account.
on 1 'echo "example password" | wireping user add root -platform'
until_ok "the dashboard answers on the machine itself" 10 1 'curl -fsS http://127.0.0.1:8080/ | grep -q "<title>WirePing"'
on 2 "curl -m 3 -s http://$address:8080/ >/dev/null" && fail "the dashboard is open to the network"
sign_in='curl -fsS -c /tmp/cookies -H "Origin: http://127.0.0.1:8080" -H "Content-Type: application/json" -d "{\"name\":\"root\",\"password\":\"example password\"}" http://127.0.0.1:8080/api/sign-in'
page='curl -fsS -b /tmp/cookies http://127.0.0.1:8080/api/organizations/acme/overview'
[ "$(on 1 'curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/api/organizations/acme/overview')" = 401 ] || fail "the dashboard shows something without sign-in"
until_ok "after signing in, it shows the checks" 10 1 "$sign_in && $page | grep -q Gateway"

# An assistant: through its own account, and as the service's user.
on 1 'head -c 18 /dev/urandom | base64 | wireping user add claude -org acme -role viewer'
ask='{ echo "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"lab\",\"version\":\"1\"}}}"; echo "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"; echo "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"list_checks\",\"arguments\":{}}}"; sleep 1; }'
until_ok "an assistant sees the checks" 10 1 "$ask | setpriv --reuid wireping --regid wireping --init-groups wireping mcp -user claude | grep -q Gateway"
on 1 'wireping user disable claude'
on 1 "$ask | wireping mcp -user claude" >/dev/null 2>&1 && fail "a disabled assistant still gets in"

on 1 "wireping mode cluster -public $address"
until_ok "it became a cluster and kept its data" 30 1 'wireping status | grep -qE "acme/gateway +up"'
command=$(on 1 'wireping token' | grep -o 'wireping join.*')
on 2 "$command -name two"
until_ok "the second machine joined" 30 1 'wireping status | grep -qE "two .*online"'
until_ok "and has the configuration" 30 2 'wireping status | grep -q acme/gateway'
until_ok "and the same dashboard and accounts" 30 2 "$sign_in && $page | grep -q Gateway"
on 2 'release=$(ls -d /root/release) && $release/install.sh'
until_ok "it is back after an update" 40 1 'wireping status | grep -qE "two .*online"'
on 2 'wireping node rotate-key two'
until_ok "its key was replaced" 30 2 'journalctl -o cat -u wireping | grep -q "new network key"'
until_ok "and the link works" 30 1 'wireping status | grep -qE "two .*online"'
on 1 'wireping node remove two'
until_ok "after its removal it waits" 30 2 'journalctl -o cat -u wireping | grep -q "does nothing now"'
sleep 5
[ "$(on 2 'systemctl show -p NRestarts --value wireping; systemctl is-active wireping' | tr '\n' ' ')" = "0 active " ] || fail "it should not restart again and again"
on 1 'wireping status'
echo
echo "secrets readable by others: $(on 1 'find /var/lib/wireping /var/lib/wireping-net -perm /077 -type f | wc -l')"
