#!/bin/sh
# Installs or updates uptimed on this machine. Run as root, next to the program.
# Update one node at a time, and wait until "uptimed status" shows it online.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
[ -f SHA256SUMS ] && sha256sum -c --quiet SHA256SUMS

for u in uptimed-net uptimed; do
	id "$u" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$u"
done
usermod -a -G uptimed-net uptimed
install -d -o uptimed -g uptimed -m 700 /var/lib/uptimed

install -m 755 uptimed /usr/local/bin/uptimed.new
mv -f /usr/local/bin/uptimed.new /usr/local/bin/uptimed
install -m 644 uptimed.service uptimed-net.service uptimed.path /etc/systemd/system/
systemctl daemon-reload
systemctl enable --quiet uptimed-net.service uptimed.service uptimed.path
systemctl restart uptimed-net.service
systemctl restart uptimed.path
systemctl try-restart uptimed.service
echo "installed $(/usr/local/bin/uptimed version)"
[ -f /var/lib/uptimed/identity.json ] || echo "next: uptimed init -name NAME -public HOST for a cluster, uptimed init -name NAME for a single node, or the join command from another node"
