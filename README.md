# WirePing

[![CI](https://github.com/AMecea/wireping/actions/workflows/ci.yml/badge.svg)](https://github.com/AMecea/wireping/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Uptime and certificate monitoring, on one machine or on several that watch together. The nodes vote
before anyone is alerted, so one node's bad connection does not wake you up, and the others carry on when
a node stops.

![The dashboard: checks with their state, response times and certificates](docs/images/dashboard.png)

*The dashboard of three nodes in the test lab, checking example targets with generated history.*

![Output of wireping status: four nodes, five checks, two open alerts](docs/images/status.png)

*`wireping status` in the test lab: four nodes on a simulated internet, checking example targets.*

- **Checks:** websites and APIs, TCP and UDP services, TLS certificates and ping. A check can require a
  status, headers, text, JSON values, a reply and a maximum response time.
- **Alerts:** Slack, PagerDuty and Telegram, chosen for each check or by tag.
- **Dashboard:** response times for up to a year, certificates, incidents and nodes, on every node. Admins
  edit checks, test them from all nodes before saving, and invite people.
- **AI assistants:** Claude and others can look at checks and incidents, and change checks if you let them.
- **No other services:** one program per node, with no database server and no message queue.
- **Its own private network:** nodes connect over built-in WireGuard. Only the first needs open ports.
- **Several organizations:** each has its own checks, secrets, alert destinations and people.

**Not built yet** are Google sign-in and two-step codes. People sign in with a user name and a password, and
the dashboard is only served on the machine itself. The full design is in `docs/plan/index.html`.

## How nodes vote

```mermaid
flowchart LR
    one["Node one"] -->|down| leader
    two["Node two"] -->|down| leader
    three["Node three"] -->|up| leader
    leader{"Leader:<br/>2 of 3 say down"} --> slack["Slack"]
    leader --> pagerduty["PagerDuty"]
    leader --> telegram["Telegram"]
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

The first account and the first change in the dashboard also need all nodes updated and online. After that,
older versions cannot join, and no node may go back to one.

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

## The dashboard

Every node serves the same dashboard, on its own machine only, at `127.0.0.1:8080`. Create the first account
on any node. The command asks for the password, which needs at least 12 characters:

```sh
wireping user add ana -platform                          # an admin of everything
wireping user add vic -org acme -role viewer             # or somebody of one organization
wireping user grant vic -org globex -role admin          # one person can belong to several
wireping user revoke vic -org globex
```

Then open a tunnel from your computer, and <http://localhost:8080>:

```sh
ssh -L 8080:127.0.0.1:8080 you@a-node
```

**People.** Viewers see their organization. Admins also change its checks, tags, secrets, alert destinations and
people. Platform admins do so everywhere, and only they set limits and the internal networks that checks may
reach. New people get a link from the Members page, which works once and for 7 days. Somebody who has an account
already signs in on that link and joins with it. Platform admins can also give an existing account access to
another organization directly, on the Users page. Admins of one organization cannot, because they would find out who
has an account elsewhere.

**Taking access away** works within seconds on all connected nodes. Disabling somebody, or changing their password or
role, ends their sessions. Whoever only loses one of several organizations stays signed in for the others.
Invitations that a person sent stop working when they are no longer an admin there. You sign in on each node
separately, for at most 12 hours, and again after the node was restarted. The audit log shows who changed what,
without the values.

**From the server.** `wireping user password`, `disable`, `enable`, `remove` and `list` work on every node, also when
nobody can sign in. In scripts, they read the password from standard input. Accounts and the dashboard's changes are
in the shared state, so they work without the master, but changing them needs a majority.

**Files and the dashboard** change the same configuration, and accounts are never in a file:

- `wireping apply` refuses a file that does not have the latest change from the dashboard.
- `wireping config` prints a file that has it. Edit and apply that one, as often as you like until the next change
  in the dashboard. Secrets are written as `${saved:...}` and stay as they are, and so do headers, bodies and
  passwords that are written directly into a check. The comments of your file are lost.
- `wireping apply -force` uses your own file as it is, and undoes the changes from the dashboard. After that, it
  works without `-force` again.
- A single node with `run -config` keeps the changes from the dashboard after a restart, and warns that it does not
  use the file.

**Without a tunnel**, put a reverse proxy with HTTPS on the same machine, and tell the node its address with
`-dashboard-url https://status.example.com:8443`. For the systemd service, use `systemctl edit wireping`:

```ini
[Service]
Environment=WIREPING_DASHBOARD_URL=https://status.example.com:8443
```

The proxy must pass on the `Host` header and set `X-Forwarded-For` to the visitor's address, on which the limits for
wrong passwords depend. Port 443 is only free for it on nodes without a public address, because new nodes join there.
With Caddy, this is all it needs:

```
status.example.com:8443 {
	reverse_proxy 127.0.0.1:8080
}
```

`-dashboard 127.0.0.1:9090` or `WIREPING_DASHBOARD` changes the port, and `off` turns the dashboard off. Addresses
that other machines can reach are refused.

**Worth knowing:**

- Response times are stored on the node that measured them. The dashboard collects them from all nodes, and says
  which ones are missing.
- Nobody can read a saved secret, webhook address, header or body again. But an admin can use a secret in a
  new check, and so send it to a server of their own. Only make people admins whom you trust with the secrets.
- After several wrong passwords, a person has to wait a little: at most 30 seconds for each next try. A stranger
  with many addresses who keeps guessing one name can still hold up its owner in a new browser. A browser that
  somebody signed in with before has a limit of its own, so it always works.
- User names are unique over all organizations. Somebody with a valid invitation can therefore try names, and
  learns which ones are taken. Only a few tries a minute are possible.
- A node that was just started accepts nobody until it hears from the others, because it cannot know yet who lost
  access in the meantime. Nodes that keep running accept people even without the others.
- What a target repeats of a secret is hidden before a result is stored or sent. A target that encodes it in a way
  of its own can still show it: send secrets only to servers that you trust.
- One organization can have 500 members and 256 KB of settings. The audit log keeps 2,000 entries, and when it is
  full, the organization with the most entries loses its oldest one.

## AI assistants

`wireping mcp` is a server for the [Model Context Protocol](https://modelcontextprotocol.io). An assistant can then
answer questions such as "what was down last night, and is it still slow?". It uses an account of its own, so you
decide what it sees as for a person, the audit log shows what it did, and `wireping user disable claude` stops it at
once. Create the account on any node, with a password that nobody needs to know:

```sh
openssl rand -base64 24 | wireping user add claude -org acme -role viewer
```

The assistant starts the server through SSH, so no port is opened. Allow your user on that node this one command,
with `visudo -f /etc/sudoers.d/wireping-mcp`:

```
you ALL=(wireping) NOPASSWD: /usr/local/bin/wireping mcp -user claude
```

Then add it on your computer, here for Claude Code:

```sh
claude mcp add wireping -- ssh you@a-node sudo -n -u wireping wireping mcp -user claude
```

SSH must work without asking for anything. In containers, the command after `ssh you@a-node` is
`docker compose exec -T node wireping mcp -user claude`, in the directory of `compose.yaml`.

| Tools | For |
|---|---|
| `list_organizations`, `list_checks`, `get_check`, `list_incidents`, `list_nodes` | viewers and admins |
| `test_check`, `save_check`, `remove_check` | admins |

**Prefer a viewer.** Errors that the assistant reads can contain text from the sites you watch, and a hostile one
could try to give it orders. As an admin it could then change or delete checks. It cannot read saved secrets or send
them to another address, and has no tools for people, secrets, alert destinations or nodes. This only holds for
assistants that are limited to these tools: one that can also use your terminal can do what you can do there.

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

For the dashboard, add `--network host`, on Linux. Without it, the port exists only inside the container.
Publishing it with `-p` does not work, because WirePing does not listen on addresses that others can reach.
With `compose.yaml`, the dashboard is not reachable from outside the container yet.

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
          max_response_time: 800ms     # slower three times in a row: a warning, but not to PagerDuty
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

### Alerts on Telegram

Create a bot with [@BotFather](https://t.me/BotFather), which gives you its token, and add the bot to a group. Then
open `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser: it shows the `chat` with its `id`.

```yaml
      - { name: phones, type: telegram, bot_token: "${env:TELEGRAM_BOT_TOKEN}", chat_id: -1001234567890 }
```

A public group or channel can also be given by its name, such as `chat_id: "@example_ops"`. In a channel, the bot has
to be an admin. Several destinations can use the same bot.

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
- **An alert can repeat on Slack and Telegram**, if the leader dies after sending and before recording it.
  PagerDuty merges the repeat.
- **Every node holds all secrets** and the hashes of all passwords. After removing a machine you no longer trust,
  also replace the webhooks, routing keys, bot tokens, other secrets and passwords.
- A failure is confirmed by one retry, on a single node by three, before it counts.
- Slow responses and certificate warnings above 7 days go to Slack and Telegram, not to PagerDuty.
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
./scripts/check.sh                        # format, vet, tests with race detector, known vulnerabilities, dashboard
./test/lab/network.sh direct              # needs Docker: two nodes behind routers, the master dies
./test/lab/network.sh relay               # the same with routers that prevent direct connections
./test/lab/sandbox.sh                     # attacks from inside the restricted process, under systemd
./test/lab/install.sh dist/FILE.tar.gz    # the steps above on two machines, with a Linux archive
./test/lab/pages.sh up                    # three nodes with a year of history, to look at the dashboard
./test/lab/browser.sh                     # one person in two organizations, played in a real browser (needs Node.js)
```

The dashboard is compiled into the program, and the result is in the repository. Only changing it needs Node.js:
see [web/README.md](web/README.md).

## License

[MIT](LICENSE). The licenses of the code from others are in `THIRD_PARTY_LICENSES.txt`, in every archive and
in the image.
