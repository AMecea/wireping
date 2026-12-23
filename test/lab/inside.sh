#!/bin/sh
# Runs inside the container of network.sh. Every machine is a network namespace.
set -eu
mode=$1
start=$(date +%s)
say() { echo "$(($(date +%s) - start))s  $1"; }
fail() {
	echo "FAILED: $1"
	for n in master two three; do
		echo "--- $n"
		cli "$n" status || true
		tail -20 "/m/$n/log" | cut -c1-250
		cat "/m/$n/app/addresses.json" || true
		echo
	done
	grep GOT /world.log || true
	if [ -d /out ]; then # what every node was doing
		pkill -QUIT -x wireping
		sleep 1
		for n in master two three; do cp "/m/$n/log" "/out/$n.log"; done
	fi
	exit 1
}
until_ok() { # what, seconds, command...
	what=$1 end=$(($(date +%s) + $2)); shift 2
	until "$@" >/dev/null 2>&1; do
		[ "$(date +%s)" -lt "$end" ] || fail "$what"
		sleep 0.3
	done
	say "$what"
}

# --- the networks: a bridge as the internet, and a cable from each router to its node
ip link add wan type bridge
ip link set wan up
public() { # name, address
	ip netns add "$1"
	ip link add "w-$1" type veth peer name eth0 netns "$1"
	ip link set "w-$1" master wan up
	ip -n "$1" link set lo up
	ip -n "$1" addr add "$2/24" dev eth0
	ip -n "$1" link set eth0 up
}
public world 203.0.113.10
public master 203.0.113.2
random=
[ "$mode" = direct ] || random=--random-fully
for i in 1 2; do
	n=$(echo two three | cut -d' ' -f$i)
	public "router$i" 203.0.113.10$i
	ip netns add "$n"
	ip link add eth1 netns "router$i" type veth peer name eth0 netns "$n"
	ip -n "router$i" addr add "192.168.$i.1/24" dev eth1
	ip -n "router$i" link set eth1 up
	ip -n "$n" link set lo up
	ip -n "$n" addr add "192.168.$i.2/24" dev eth0
	ip -n "$n" link set eth0 up
	ip -n "$n" route add default via "192.168.$i.1"
	ip netns exec "router$i" sh -c "
		sysctl -qw net.ipv4.ip_forward=1
		iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE $random
		iptables -A INPUT -i eth0 -j DROP
		iptables -P FORWARD DROP
		iptables -A FORWARD -i eth1 -j ACCEPT
		iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
done

# --- the machines
for n in master two three; do
	mkdir -p "/etc/netns/$n" "/m/$n"
	printf '203.0.113.10 hooks.slack.com events.pagerduty.com api.telegram.org site.lab\n203.0.113.2 master.lab\n' > "/etc/netns/$n/hosts"
	install -d -o net -g net -m 750 "/m/$n/run"
	install -d -o net -g net -m 700 "/m/$n/net"
	install -d -o app -g app -m 700 "/m/$n/app"
done
on() { n=$1; shift; ip netns exec "$n" "$@"; }
as() { on "$1" su -s /bin/sh "$2" -c "exec $3"; }
start_net() { as "$1" net "wireping net -data /m/$1/net -socket /m/$1/run/s" >> "/m/$1/log" 2>&1 & }
start_app() { as "$1" app "env SSL_CERT_FILE=/lab.pem wireping run -data /m/$1/app -socket /m/$1/run/s" >> "/m/$1/log" 2>&1 & }
stop() { # name, signal
	pkill "-$2" -f "data /m/$1/" || true
	while pgrep -f "data /m/$1/" >/dev/null; do sleep 0.1; done
}
up() { start_net "$1"; start_app "$1"; }
cli() { n=$1; shift; on "$n" wireping "$@" -data "/m/$n/app"; }
on world server /lab.pem > /world.log 2>&1 &
sysctl -qw net.ipv4.ip_unprivileged_port_start=0
on master sysctl -qw net.ipv4.ip_unprivileged_port_start=0

shows() { cli "$1" status | grep -qE "$2"; }
online() { [ "$(cli "$1" status | grep -cE '(leader|voter|standby) +online')" = "$2" ]; }
voting() { [ "$(cli master status | grep -cE '(leader|voter) +online')" = 3 ]; }
got() { grep -cE "$1" /world.log || true; }
got_one() { [ "$(got "$1")" -ge 1 ]; }
give() {
	cat > /tmp/config.yaml <<-C
	organizations:
	  - id: acme
	    allow_private: [203.0.113.0/24]
	    destinations:
	      - {name: ops, type: slack, url: "https://hooks.slack.com/x"}
	      - {name: oncall, type: pagerduty, routing_key: k}
	      - {name: phones, type: telegram, bot_token: "1:x", chat_id: -1001}
	    alerts: [ops, oncall, phones]
	    checks: [{name: $2, url: "http://site.lab/", interval: 10s}]
	C
	cli "$1" apply -config /tmp/config.yaml
}

on two ping -c1 -W1 203.0.113.10 >/dev/null || fail "a node behind NAT has no internet"
for way in "master 192.168.1.2" "two 192.168.2.2" "three 192.168.1.2" "two 203.0.113.102"; do
	# shellcheck disable=SC2086
	on ${way% *} ping -c1 -W1 ${way#* } >/dev/null 2>&1 && fail "${way% *} reaches ${way#* } directly, so this proves nothing"
done
say "the two nodes cannot reach each other"
cli master init -name master -public master.lab
up master
until_ok "master leads" 20 shows master 'master +leader'
for n in two three; do
	start_net $n
	until_ok "network process of $n is ready" 5 test -S /m/$n/run/s
	command=$(cli master token | grep -o 'join https.*')
	# shellcheck disable=SC2086
	cli $n $command -name $n -socket /m/$n/run/s
	start_app $n
done
until_ok "three nodes online" 30 online master 3
until_ok "all three vote" 60 voting
give three Shop
until_ok "a change made behind NAT arrived everywhere" 15 shows master 'acme/shop +up'

if [ "$mode" = direct ]; then
	until_ok "direct link between the two nodes behind NAT" 60 shows two 'three .*direct'
	grep -q '"n[23]":"203.0.113.102:' /m/two/app/addresses.json || fail "the link does not go through the routers"
	stop master KILL
	say "MASTER KILLED"
	stop three TERM
	up three
	until_ok "a node restarted without the master and found the other" 60 shows three '(two|three) +leader'
	give two Store
	until_ok "a change without the master" 10 shows three 'acme/store'
	on two wget -qO- http://site.lab/set-down
	until_ok "alert without the master" 60 got_one 'slack.*Store is down'
	until_ok "PagerDuty too" 10 got_one 'pagerduty.*trigger'
	until_ok "and Telegram" 10 got_one 'telegram.*Store is down'
	up master
	until_ok "master is back" 60 online two 3
	on two wget -qO- http://site.lab/set-up
	until_ok "recovery" 60 got_one 'slack.*Store is up again'
	sleep 5
	[ "$(got 'slack.*Store is down')" = 1 ] && [ "$(got trigger)" = 1 ] && [ "$(got 'telegram.*Store is down')" = 1 ] || fail "repeated alerts"
	cli two node remove three
	until_ok "the removed node knows it" 15 grep -q 'does nothing now' /m/three/log
	stop three TERM
	up three
	sleep 3
	[ "$(grep -c 'does nothing now' /m/three/log)" = 2 ] || fail "after a restart, the removed node should wait"
	online two 2 || fail "two nodes should be left"
else
	sleep 10
	shows two 'three .*relayed' || fail "expected a relayed link"
	say "the two nodes use the master as a relay"
	try=0
	until shows master '(two|three) +leader'; do
		[ $((try += 1)) -le 6 ] || fail "a node behind NAT should lead"
		stop master TERM
		up master
		until_ok "all online after restarting the master" 60 online master 3
	done
	say "a node behind NAT leads, so its traffic to the other one is relayed"
	on two wget -qO- http://site.lab/set-down
	until_ok "alert" 60 got_one 'Shop is down'
	give two Store
	until_ok "a change over the relay" 15 shows three 'acme/store'
	shows two 'three .*relayed' || fail "the link should still be relayed"
fi
echo
cli two status
echo
echo "peak memory of two in kB:" $(for p in $(pgrep -x wireping); do tr '\0' ' ' < /proc/$p/cmdline | grep -q /m/two/ && awk '/VmHWM/{print $2}' /proc/$p/status; done)
grep GOT /world.log
grep -hE 'WARN|ERROR' /m/*/log | sed -E 's/^[0-9/]+ [0-9:]+ //' | cut -c1-140 | sort | uniq -c | sort -rn | head -8
