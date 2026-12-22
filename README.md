# WirePing

Uptime and certificate monitoring with Slack and PagerDuty alerts, on one machine or on several that
watch together. The full design is in `docs/plan/index.html`.

**Built so far: phases 1 and 2**, which are the checks and the cluster over WireGuard, both used from
the command line. Users, Google sign-in and the dashboard are later phases.

## A cluster

You need three Linux machines with systemd. Only the first, the master, must be reachable from the
internet: open **TCP 443** and **UDP 51820** on it. The others need no open port at all.

```sh
./scripts/build.sh                        # runs all checks, then builds dist/*.tar.gz
```

Copy the archive to each machine (`arm64` for t4g, `amd64` for t3), unpack it, and as root:

```sh
./install.sh                                               # on every machine

wireping init -name master -public status.example.com      # on the master
wireping token                                             # prints the command for one new node

wireping join https://status.example.com join-... -name two    # on the new node, with a token of its own
```

Then, on any node:

```sh
wireping apply -config wireping.yaml       # gives all nodes the configuration
wireping status                            # nodes, checks, uptime and response times
wireping node remove two
wireping node rotate-key two               # happens by itself every 90 days
```

`${env:...}` and `${file:...}` in the configuration are filled in on the machine where you run `apply`.

**Update** one node at a time: run `install.sh` from the new archive, and wait until `wireping status`
shows the node online before you go on.

## A single node

```sh
cp wireping.example.yaml wireping.yaml     # then edit it
export API_TOKEN=... SLACK_WEBHOOK_URL=... PAGERDUTY_ROUTING_KEY=...

go build -o bin/wireping ./cmd/wireping
bin/wireping validate                      # check the file
bin/wireping test acme/public-api          # run one check now, without alerting
bin/wireping run                           # run everything, restart it after a change
```

As a service on a server: `install.sh`, `wireping init -name master` without `-public`, then
`wireping apply -config wireping.yaml`. WireGuard is not started. Later,
`wireping mode cluster -public HOST` turns the node into the first of a cluster and keeps its data.

## What to expect from a cluster

- **It needs a majority.** Three nodes survive the loss of one, two nodes survive none. Without a
  majority, nodes keep checking but send no alerts and accept no changes. There is no command yet to
  recover from a permanent loss of the majority.
- **It works without the master.** The others elect a leader, alert and accept changes. Only new nodes
  cannot join.
- **Nodes connect directly, even behind most routers.** If a router prevents that, their traffic passes
  through the master, encrypted end to end. `wireping status` then shows the link as `relayed`. Such nodes
  lose each other when the master stops, so give a second node a public address: `-public HOST` when it
  joins, and UDP 51820 open.
- **An alert can repeat on Slack**, if the leader dies after sending and before recording it. PagerDuty
  merges the repeat.
- **Every node holds all secrets.** After removing a machine you no longer trust, also replace the
  webhooks, routing keys and other secrets it knew.
- A failure is confirmed by one retry, on a single node by three, before it counts.
- Slow responses and certificate warnings above 7 days go to Slack only.
- Checks cannot reach private, local or cloud metadata addresses unless `allow_private` lists them.
  Metadata addresses stay blocked even then.
- Requests are not sent to a server whose certificate is invalid, and configured headers are not
  passed on when a redirect leaves the site.
- Every result is kept for 7 days, hourly summaries for a year.

## How WireGuard is contained

It runs inside the program, in a process of its own (`wireping-net`) that has no privileges, cannot read
the main process's data, start programs or open connections, and may use 64 MB. Inside the network only
port 7443 exists, and every connection there needs a node certificate as well. The plan lists each
protection, and the tests below try to break them.

## Test

```sh
./scripts/check.sh                        # format, vet, tests with race detector, known vulnerabilities
./test/lab/network.sh direct              # needs Docker: two nodes behind routers, the master dies
./test/lab/network.sh relay               # the same with routers that prevent direct connections
./test/lab/sandbox.sh                     # attacks from inside the restricted process, under systemd
./test/lab/install.sh dist/FILE.tar.gz    # the steps above on two machines with systemd
```
