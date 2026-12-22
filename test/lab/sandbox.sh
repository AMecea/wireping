#!/bin/sh
# Installs uptimed on a machine with systemd, then replaces the network process
# with hostile code and shows what it can still do.
set -eu
cd "$(dirname "$0")"
p=uptimed-lab-systemd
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
go build -o "$tmp/uptimed" ../../cmd/uptimed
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
docker cp -q "$tmp/." "$p:/root/uptimed"
until_ok "systemd is up" 30 on systemctl is-system-running --wait --quiet || true
on sh -c 'mkdir -p /home/admin && echo secret > /home/admin/secret && chmod 755 /home/admin'
on /root/uptimed/install.sh
until_ok "network process runs in its sandbox" 15 on systemctl is-active uptimed-net
on uptimed init -name master -public 127.0.0.1
until_ok "the node starts by itself after init" 15 on systemctl is-active uptimed
until_ok "it leads and answers root's command line" 20 on sh -c 'uptimed status | grep -q "master *leader *online"'
until_ok "it accepts joining nodes on port 443" 5 on sh -c 'ss -tln | grep -q ":443 "'
on sh -c 'uptimed token | grep -q "uptimed join https://127.0.0.1 join-"' || fail "token"
on sh -c 'ps -o user:20,args -C uptimed; echo; systemd-analyze security --no-pager uptimed-net.service uptimed.service 2>/dev/null | grep -i overall'
on sh -c 'stat -c "%A %U %n" /var/lib/uptimed /var/lib/uptimed/identity.json /var/lib/uptimed/admin.sock /var/lib/uptimed-net/wireguard.json /run/uptimed-net /run/uptimed-net/net.sock'
[ "$(on sh -c 'journalctl --no-pager -u uptimed -u uptimed-net | grep -ciE "error|denied|not permitted" || true')" = 0 ] || fail "the sandbox disturbs the real program"
on ss -ulnp

on sh -c 'mkdir -p /srv/www && echo hello > /srv/www/index.html && busybox httpd -p 0.0.0.0:8080 -h /srv/www'
gateway=$(on hostname -i | cut -d" " -f1)
echo; echo "=== without the sandbox, as the same user (shows that the attacks are real)"
on sh -c "systemctl stop uptimed-net && install -m 755 /root/uptimed/hostile /usr/local/bin/hostile && (FREE=1 GATEWAY=$gateway timeout 25 setpriv --reuid uptimed-net --regid uptimed-net --clear-groups /usr/local/bin/hostile || true)" | tee "$tmp/free" | grep WORKED
echo; echo "=== hacked network process inside the sandbox"
on sh -c "install -m 755 /root/uptimed/hostile /usr/local/bin/uptimed && mkdir -p /etc/systemd/system/uptimed-net.service.d && printf '[Service]\nEnvironment=GATEWAY=$gateway\n' > /etc/systemd/system/uptimed-net.service.d/test.conf && systemctl daemon-reload && journalctl --rotate -q && systemctl restart uptimed-net"
until_ok "all attacks tried" 30 on sh -c 'journalctl --no-pager -u uptimed-net | grep -q DONE'
on journalctl --no-pager -o cat -u uptimed-net | grep -E '^(WORKED|blocked)' | tee "$tmp/caged"
echo; echo "=== memory"
on sh -c "printf '[Service]\nEnvironment=ATTACK=memory\nRestart=no\n' > /etc/systemd/system/uptimed-net.service.d/test.conf && systemctl daemon-reload && systemctl restart uptimed-net"
until_ok "stopped by the memory limit" 20 on sh -c 'systemctl show -p Result uptimed-net | grep -q oom-kill'
on sh -c 'journalctl --no-pager -o cat -u uptimed-net | grep USING | tail -1'
echo
grep -c WORKED "$tmp/free" | sed 's/$/ attacks and needs worked outside/'
[ "$(grep -c '^WORKED needed' "$tmp/caged")" = 2 ] || fail "the sandbox blocks something the program needs"
if grep WORKED "$tmp/caged" | grep -v needed; then fail "attacks worked inside the sandbox"; fi
echo "no attack worked inside"
