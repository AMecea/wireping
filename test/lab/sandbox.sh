#!/bin/sh
# Installs WirePing on a machine with systemd, then replaces the network process
# with hostile code and shows what it can still do.
set -eu
cd "$(dirname "$0")"
p=wireping-lab-systemd
tmp=$(mktemp -d)
clean() {
	docker rm -f "$p" >/dev/null 2>&1 || true
	rm -rf "$tmp"
}
trap clean EXIT
clean
mkdir -p "$tmp"
arch=$(docker version -f '{{.Server.Arch}}')
export CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
go build -o "$tmp/wireping" ../../cmd/wireping
go build -o "$tmp/hostile" ./hostile
cp ../../deploy/* "$tmp/"
docker build -q -t "$p" -f Dockerfile.systemd . >/dev/null
docker run -d --name "$p" --privileged --cgroupns private --tmpfs /run --tmpfs /tmp "$p" >/dev/null
on() { docker exec "$p" "$@"; }
fail() { echo "FAILED: $1"; on journalctl --no-pager -n 40 || true; exit 1; }
until_ok() {
	what=$1 end=$(($(date +%s) + $2)); shift 2
	until "$@" >/dev/null 2>&1; do
		[ "$(date +%s)" -lt "$end" ] || fail "$what"
		sleep 0.3
	done
	echo "ok: $what"
}
docker cp -q "$tmp/." "$p:/root/wireping"
until_ok "systemd is up" 30 on sh -c 'systemctl is-system-running | grep -qE "running|degraded"' # its login prompt can fail here
on sh -c 'mkdir -p /home/admin && echo secret > /home/admin/secret && chmod 755 /home/admin'
on /root/wireping/install.sh
until_ok "network process runs in its sandbox" 15 on systemctl is-active wireping-net
on wireping init -name master -public 127.0.0.1
until_ok "the node starts by itself after init" 15 on systemctl is-active wireping
until_ok "it leads and answers root's command line" 20 on sh -c 'wireping status | grep -q "master *leader *online"'
until_ok "it accepts joining nodes on port 443" 5 on sh -c 'ss -tln | grep -q ":443 "'
on sh -c 'wireping token | grep -q "wireping join https://127.0.0.1 join-"' || fail "token"
on sh -c 'ps -o user:20,args -C wireping; echo; systemd-analyze security --no-pager wireping-net.service wireping.service 2>/dev/null | grep -i overall'
on sh -c 'stat -c "%A %U %n" /var/lib/wireping /var/lib/wireping/identity.json /var/lib/wireping/admin.sock /var/lib/wireping-net/wireguard.json /run/wireping-net /run/wireping-net/net.sock'
[ "$(on sh -c 'journalctl --no-pager -u wireping -u wireping-net | grep -ciE "error|denied|not permitted" || true')" = 0 ] || fail "the sandbox disturbs the real program"
on ss -ulnp

on sh -c 'mkdir -p /srv/www && echo hello > /srv/www/index.html && busybox httpd -p 0.0.0.0:8081 -h /srv/www'
gateway=$(on hostname -i | cut -d" " -f1)
echo; echo "=== without the sandbox, as the same user (shows that the attacks are real)"
on sh -c "systemctl stop wireping-net && install -m 755 /root/wireping/hostile /usr/local/bin/hostile && (FREE=1 GATEWAY=$gateway timeout 25 setpriv --reuid wireping-net --regid wireping-net --clear-groups /usr/local/bin/hostile || true)" | tee "$tmp/free" | grep WORKED
echo; echo "=== hacked network process inside the sandbox"
on sh -c "install -m 755 /root/wireping/hostile /usr/local/bin/wireping && mkdir -p /etc/systemd/system/wireping-net.service.d && printf '[Service]\nEnvironment=GATEWAY=$gateway\n' > /etc/systemd/system/wireping-net.service.d/test.conf && systemctl daemon-reload && journalctl --rotate -q && systemctl restart wireping-net"
until_ok "all attacks tried" 30 on sh -c 'journalctl --no-pager -u wireping-net | grep -q DONE'
on journalctl --no-pager -o cat -u wireping-net | grep -E '^(WORKED|blocked)' | tee "$tmp/caged"
echo; echo "=== memory"
on sh -c "printf '[Service]\nEnvironment=ATTACK=memory\nRestart=no\n' > /etc/systemd/system/wireping-net.service.d/test.conf && systemctl daemon-reload && systemctl restart wireping-net"
until_ok "stopped by the memory limit" 20 on sh -c 'systemctl show -p Result wireping-net | grep -q oom-kill'
on sh -c 'journalctl --no-pager -o cat -u wireping-net | grep USING | tail -1'
echo
grep -c WORKED "$tmp/free" | sed 's/$/ attacks and needs worked outside/'
[ "$(grep -c '^WORKED needed' "$tmp/caged")" = 2 ] || fail "the sandbox blocks something the program needs"
if grep WORKED "$tmp/caged" | grep -v needed; then fail "attacks worked inside the sandbox"; fi
echo "no attack worked inside"
