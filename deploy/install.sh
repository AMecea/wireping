#!/bin/sh
# Installs or updates WirePing on this machine. Run as root, next to the program.
# Update one node at a time, and wait until "wireping status" shows it online.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
[ -f SHA256SUMS ] && sha256sum -c --quiet SHA256SUMS

for u in wireping-net wireping; do
	id "$u" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$u"
done
usermod -a -G wireping-net wireping
install -d -o wireping -g wireping -m 700 /var/lib/wireping

install -m 755 wireping /usr/local/bin/wireping.new
mv -f /usr/local/bin/wireping.new /usr/local/bin/wireping
install -m 644 wireping.service wireping-net.service wireping.path /etc/systemd/system/
systemctl daemon-reload
systemctl enable --quiet wireping-net.service wireping.service wireping.path
systemctl restart wireping-net.service
systemctl restart wireping.path
systemctl try-restart wireping.service
echo "installed $(/usr/local/bin/wireping version)"
[ -f /var/lib/wireping/identity.json ] || echo "next: wireping init -name NAME -public HOST for a cluster, wireping init -name NAME for a single node, or the join command from another node"
