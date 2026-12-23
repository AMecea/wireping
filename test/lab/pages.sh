#!/bin/sh
# Shows the dashboard of a cluster of three nodes with example sites and a year
# of history, for screenshots and measurements.
#   pages.sh up      then open http://127.0.0.1:18081, :18082 and :18083
#   pages.sh memory  what each process of the first node uses
#   pages.sh down    removes everything again
# Only for this: a small program makes the pages reachable from outside their
# container. WirePing itself listens on loopback addresses only.
set -eu
cd "$(dirname "$0")"
name=wireping-pages
clean() {
	docker rm -f $name-sites $name-1 $name-2 $name-3 >/dev/null 2>&1 || true
	docker network rm $name >/dev/null 2>&1 || true
	docker volume rm $name >/dev/null 2>&1 || true
	docker image rm $name >/dev/null 2>&1 || true
}
cli() { n=$1; shift; docker exec -i $name-"$n" wireping "$@" -data /m/app; }
case ${1:-} in
down) clean; exit ;;
memory)
	for n in 1 2 3; do
		docker exec $name-$n sh -c 'for p in $(pgrep -x wireping); do echo "node '$n' $(tr "\0" " " < /proc/$p/cmdline | cut -d" " -f2): $(grep -E "VmRSS|VmHWM" /proc/$p/status | tr -s "\t " " " | tr "\n" " ")"; done'
	done
	exit ;;
up) ;;
*) sed -n 2,10p "$0"; exit 2 ;;
esac

clean
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
arch=$(docker version -f '{{.Server.Arch}}')
for c in ../../cmd/wireping ./pages; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -ldflags "-s -w -X main.version=${VERSION:-v0.2.0}" -o "$tmp/$(basename "$c")" "$c"
done
[ -z "${OLD:-}" ] || cp "$OLD" "$tmp/old" # another version, for one of the nodes
cat > "$tmp/start.sh" <<'S'
#!/bin/sh
# start.sh NAME [PROGRAM]
set -eu
bin=${2:-wireping}
install -d -o net -g net -m 750 /m/run
install -d -o net -g net -m 700 /m/net
install -d -o app -g app -m 700 /m/app
su -s /bin/sh net -c "exec $bin net -data /m/net -socket /m/run/s" &
pages forward &
while [ ! -e /m/ready ]; do sleep .1; done
exec su -s /bin/sh app -c "exec env SSL_CERT_FILE=/shared/ca.pem $bin run -data /m/app -socket /m/run/s"
S
sed -e 's/inside.sh/start.sh/; s/server/pages/' -e 's/^COPY .*/COPY . \/usr\/local\/bin\//' Dockerfile > "$tmp/Dockerfile"
chmod +x "$tmp/start.sh"
docker build -q -t $name "$tmp" >/dev/null
docker network create --subnet 203.0.113.0/24 $name >/dev/null
docker volume create $name >/dev/null
docker run -d --name $name-sites --network $name --ip 203.0.113.10 -v $name:/shared --entrypoint pages $name sites /shared/ca.pem >/dev/null
hosts=
for h in shop api portal mail search images wiki router; do hosts="$hosts --add-host $h.example.com:203.0.113.10"; done
hosts="$hosts --add-host warehouse.example.net:203.0.113.10 --add-host hooks.slack.com:203.0.113.10 --add-host events.pagerduty.com:203.0.113.10 --add-host api.telegram.org:203.0.113.10"
nodes="frankfurt virginia singapore"
program() { if [ "$1" = 3 ] && [ -n "${OLD:-}" ]; then echo old; else echo wireping; fi; }
i=0
for node in $nodes; do
	i=$((i + 1))
	# shellcheck disable=SC2086
	docker run -d --name $name-$i --network $name --ip 203.0.113.1$i $hosts -p 127.0.0.1:1808$i:9000 -v $name:/shared:ro \
		--sysctl net.ipv4.ip_unprivileged_port_start=0 --sysctl net.ipv4.ping_group_range="0 2147483647" $name $node "$(program $i)" >/dev/null
	docker exec $name-$i install -d -o app -g app -m 700 /m/data
	docker exec -u app $name-$i pages fill /m/data $node &
done
wait
i=0
for node in $nodes; do
	i=$((i + 1))
	as="docker exec -u app $name-$i $(program $i)"
	if [ $i = 1 ]; then
		$as init -name $node -public 203.0.113.11 -data /m/data >/dev/null
	else
		join=$(cli 1 token | grep 'wireping join' | sed 's/.*wireping join //')
		# shellcheck disable=SC2086
		$as join $join -name $node -data /m/data -socket /m/run/s
	fi
	docker exec $name-$i sh -c 'mv /m/data/* /m/app/ && touch /m/ready'
	until cli $i status >/dev/null 2>&1; do sleep .2; done
done

cat > "$tmp/config.yaml" <<'C'
platform:
  destinations: [{name: infra, type: slack, url: "https://hooks.slack.com/services/example-infra"}]
organizations:
  - id: acme
    name: Acme Retail
    limits: {checks: 50, min_interval: 10s}
    allow_private: [203.0.113.0/24]
    secrets: {api_token: example-token}
    destinations:
      - {name: ops, type: slack, url: "https://hooks.slack.com/services/example-ops"}
      - {name: oncall, type: pagerduty, routing_key: example-key}
    alerts: [ops, oncall]
    tag_alerts: {"team:web": [ops]}
    checks:
      - {name: Checkout, url: "https://shop.example.com/", tags: [prod, "team:payments"], interval: 30s, expect: {max_response_time: 800ms}}
      - name: Public API
        url: https://api.example.com/health
        tags: [prod, "team:payments"]
        interval: 10s
        request: {headers: {Authorization: "Bearer ${secret:api_token}"}}
        expect: {json: {status: ok}}
      - {name: Customer portal, url: "https://portal.example.com/", tags: [prod, "team:web"], interval: 30s, expect: {max_response_time: 900ms}}
      - {name: Mail relay, type: tls, address: "mail.example.com:465", tags: [internal, "team:web"], interval: 30s}
      - {name: Search, url: "https://search.example.com/", tags: [prod, "team:web"], interval: 30s}
      - {name: Image server, url: "https://images.example.com/", tags: [prod, "team:web"], interval: 30s}
      - {name: Intranet wiki, url: "https://wiki.example.com/", tags: [internal], interval: 60s, paused: true}
      - {name: Router, type: icmp, address: router.example.com, tags: [internal], interval: 30s}
      - {name: Warehouse, url: "https://warehouse.example.net/", tags: [internal], interval: 30s}
  - id: globex
    name: Globex
    allow_private: [203.0.113.0/24]
    checks:
C
n=1
while [ $n -le 41 ]; do
	echo "      - {name: Store $n, url: \"http://shop.example.com/$n\", interval: 30s}" >> "$tmp/config.yaml"
	n=$((n + 1))
done
docker cp -q "$tmp/config.yaml" $name-1:/tmp/config.yaml
docker exec $name-1 chmod 644 /tmp/config.yaml
cli 1 apply -config /tmp/config.yaml
if [ -z "${OLD:-}" ]; then
	echo "example password" | cli 1 user add root -platform
	echo "example password" | cli 1 user add ana -org acme -role admin
	echo "example password" | cli 1 user add vic -org acme -role viewer
fi
echo "open http://127.0.0.1:18081 as root, ana or vic, with: example password"
