# WirePing

[![CI](https://github.com/AMecea/wireping/actions/workflows/ci.yml/badge.svg)](https://github.com/AMecea/wireping/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Uptime and certificate monitoring, on one machine or on several that watch together. The nodes vote
before anyone is alerted, so one node's bad connection does not wake you up, and the others carry on when
a node stops.

![Output of wireping status: four nodes, five checks, two open alerts](docs/images/status.png)

*Real output from the test lab: four nodes on a simulated internet, checking example targets.*

- **Checks:** websites and APIs, TCP and UDP services, TLS certificates and ping. A check can require a
  status, headers, text, JSON values, a reply and a maximum response time.
- **Alerts:** Slack and PagerDuty, chosen for each check or by tag.
- **No other services:** one program per node, with no database server and no message queue.
- **Its own private network:** nodes connect over built-in WireGuard. Only the first needs open ports.
- **Several organizations:** each has its own checks, secrets and alert destinations.

**What works today** are the checks, the alerts and the cluster, all used from the command line. Users,
Google sign-in and the web dashboard do not exist yet. The full design is in `docs/plan/index.html`, and
the dashboard shown there is a mock-up.

## How nodes vote

```mermaid
flowchart LR
    one["Node one"] -->|down| leader
    two["Node two"] -->|down| leader
    three["Node three"] -->|up| leader
    leader{"Leader:<br/>2 of 3 say down"} --> slack["Slack"]
    leader --> pagerduty["PagerDuty"]
```

1. Every node runs every check and repeats a failed one before it counts as down.
2. The nodes report what they see to a leader, which they elect themselves.
3. An incident opens when more than half of the reporting nodes see the problem, and closes when more
   than half see that it is over.
4. A majority saves that decision before the leader sends the alert. If the leader stops, the others
   elect a new one, which sends what is still missing.

An expiring certificate needs only one node to see it.

Saving changes and electing a leader takes more than half of the *voters*. The cluster picks them itself:

| Nodes | Voters | Can lose |
|---|---|---|
| 1 or 2 | 1 | none |
| 3 or 4 | 3 | 1 |
| 5 or more | 5 | 2 |

The other nodes are on standby. They check and report like the rest, and one of them replaces a voter
that has been gone for 10 minutes.

## Run a cluster

You need three Linux machines with systemd. Only the first, the master, must be reachable from the
internet: open **TCP 443** and **UDP 51820** on it. The others need no open port at all.

Released versions are on the [releases page](https://github.com/AMecea/wireping/releases). To build the
archives yourself, with Go installed:

```sh
./scripts/build.sh                        # runs all checks, then builds dist/*.tar.gz
```

Copy the Linux archive to each machine (`arm64` for t4g, `amd64` for t3), unpack it, and as root:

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

**Update** one node at a time: run `install.sh` from the new archive, and wait until `wireping status`
shows the node online before you go on. Add checks with a type or setting that is new in a version only
after all nodes have it: until then the configuration is refused. A node that was offline at that moment
and comes back with the older version cannot read it. It then runs no checks, and sends no alerts if it
becomes the leader, so update it right away.

## Run a single node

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

## Run in containers

The image is `ghcr.io/amecea/wireping`, for Linux on `amd64` and `arm64`. Every released version is there.
To build it yourself: `docker build -t ghcr.io/amecea/wireping .`

**A single node**, with the variables that your configuration uses. The user with id 10001 must be able to
read the file:

```sh
docker run -d --name wireping --restart unless-stopped --read-only --tmpfs /tmp --cap-drop ALL \
  -e API_TOKEN -e SLACK_WEBHOOK_URL -e PAGERDUTY_ROUTING_KEY \
  -v wireping:/var/lib/wireping -v "$PWD/wireping.yaml:/wireping.yaml:ro" \
  ghcr.io/amecea/wireping run -config /wireping.yaml

docker exec wireping wireping status
```

**A cluster**, with [compose.yaml](compose.yaml) on every machine and the same open ports as above:

```sh
docker compose run --rm node init -name master -public status.example.com   # on the master
docker compose up -d
docker compose exec node wireping token

docker compose run --rm node join https://status.example.com join-... -name two   # on the new node
docker compose up -d

docker compose run --rm -e SLACK_WEBHOOK_URL -v ./wireping.yaml:/wireping.yaml:ro \
  node apply -config /wireping.yaml                                          # on any node
```

WireGuard has a container of its own there, without privileges and without access to the node's data.
The systemd services protect the machine better: the containers have no kernel rule against reaching
local and cloud metadata addresses, and do not forbid memory that is both writable and executable.

## Supported platforms

`scripts/build.sh` makes one archive per platform, `dist/wireping-VERSION-SYSTEM-PROCESSOR.tar.gz`, and
`dist/checksums.txt` for all of them.

| System | Processor | Meant for |
|---|---|---|
| Linux | `amd64`, `arm64` | servers; `install.sh` needs systemd |
| macOS 12 or later | `amd64` (Intel), `arm64` (Apple) | development and trying it out |
| FreeBSD | `amd64` | development; it compiles, but has not been tested |

- **Only Linux restricts the WireGuard process**, as described below. On macOS and FreeBSD it runs without
  that sandbox, so do not open it to the internet there. A single node does not use it.
- **macOS and FreeBSD have no service files.** You start `wireping run` yourself.
- **32-bit Linux is not supported**, because the sandbox exists only for the two processors above, and
  the WireGuard process does not start without it.
- **Windows is not supported.** The program does not compile there.

**On macOS**, the program is not notarized by Apple. A copy you built yourself just runs, but macOS blocks
one that a browser downloaded. If you trust where it came from, compare the archive with `checksums.txt`,
unpack it and remove the mark that the browser left:

```sh
shasum -a 256 -c --ignore-missing checksums.txt
xattr -d com.apple.quarantine wireping     # "No such xattr" means that there was no mark
```

Each archive has the licenses of the code in it from others, in `THIRD_PARTY_LICENSES.txt`. That file also
says where to get the source code of the parts under the Mozilla Public License.

## Configuration

```yaml
organizations:
  - id: acme
    name: Acme Retail
    secrets:
      api_token: ${env:API_TOKEN}
    destinations:
      - { name: ops, type: slack, url: "${env:SLACK_WEBHOOK_URL}" }
      - { name: oncall, type: pagerduty, routing_key: "${env:PAGERDUTY_ROUTING_KEY}" }
    alerts: [ops, oncall]              # default for every check
    checks:
      - name: Public API
        url: https://api.example.com/health
        interval: 30s
        request:
          headers: { Authorization: "Bearer ${secret:api_token}" }
        expect:
          status: [200]
          json: { database.status: ok }
          max_response_time: 800ms     # slower three times in a row: warning to Slack
      - { name: Website, url: https://www.example.com, tags: [team:web] }
      - { name: Database port, type: tcp, address: "db.example.com:5432" }
      - { name: Mail certificate, type: tls, address: "mail.example.com:465" }
      - { name: Router, type: icmp, address: router.example.com }
      - name: Cache
        type: tcp                      # or udp
        address: cache.example.com:6379
        send: "PING\r\n"               # \r\n needs double quotes
        expect: { reply_contains: "+PONG" }
```

`${env:...}` and `${file:...}` are filled in on the machine where you run `apply`, or `run` on a single
node. [wireping.example.yaml](wireping.example.yaml) shows the other settings, such as routing alerts by
tag, pausing a tag, logins and client certificates.

### Ping, TCP and UDP

- **`icmp`** sends one ping over IPv4 or IPv6, and the retries make up for a lost packet.
- **`tcp`** only connects, unless `reply_contains` is set. Then it also waits for that text, after sending
  `send` if there is one.
- **`udp`** needs both. UDP has no connection, so silence can mean a stopped service as well as one that
  ignored the packet. Send something that the service answers.
- **`send_hex` and `reply_contains_hex`** are the same for binary data, such as `"00 ff"`. At most 1 KB is
  sent, and the first 16 KB of a reply are read. `send` can use `${secret:...}`. Alerts never show it, nor
  the reply.

Ping needs no privileges, but the system has to permit it. macOS, Debian 13 and Docker containers with a
network of their own do. Many other Linux systems do not, such as Debian 12 and Ubuntu 24.04. FreeBSD cannot.
`wireping status` then shows `cannot check` on that node, which does not count as downtime. The node has
no vote on the check, but an alert still needs more than half of all reporting nodes, so permit ping on
every node. This does it for all programs on the machine:

```sh
echo 'net.ipv4.ping_group_range = 0 2147483647' > /etc/sysctl.d/90-ping.conf
sysctl -p /etc/sysctl.d/90-ping.conf
```

## What to expect from a cluster

- **It needs a majority.** Without one, nodes keep checking but send no alerts and accept no changes.
  There is no command yet to recover from a permanent loss of the majority.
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
./test/lab/install.sh dist/FILE.tar.gz    # the steps above on two machines, with a Linux archive
```

## License

[MIT](LICENSE). The licenses of the code from others are in `THIRD_PARTY_LICENSES.txt`, in every archive and
in the image.
