# uptimed

Uptime and certificate monitoring with Slack and PagerDuty alerts. The full design is in
`docs/plan/index.html`.

**Built so far: phase 1, a single node configured with a YAML file.** The WireGuard cluster, users,
Google sign-in and the dashboard are later phases.

## Run it

```sh
cp uptimed.example.yaml uptimed.yaml      # then edit it
export API_TOKEN=... SLACK_WEBHOOK_URL=... PAGERDUTY_ROUTING_KEY=...

go build -o bin/uptimed ./cmd/uptimed
bin/uptimed validate                      # check the file
bin/uptimed test acme/public-api          # run one check now, without alerting
bin/uptimed run                           # run everything
bin/uptimed status                        # state, uptime and response times
```

For EC2 (use `arm64` for t4g, `amd64` for t3):

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o bin/uptimed ./cmd/uptimed
```

Restart after changing the configuration. Open incidents are remembered, so a restart does not repeat
alerts.

## Behaviour worth knowing

- A failure is confirmed by 3 retries, 5 s apart, before it alerts. Both are configurable.
- Slow responses and certificate warnings above 7 days go to Slack only.
- An alert that was sent but not recorded before a crash is sent again. PagerDuty merges the repeat,
  Slack shows it twice.
- Checks cannot reach private, local or cloud metadata addresses unless `allow_private` lists them.
  Metadata addresses stay blocked even then.
- Requests are not sent to a server whose certificate is invalid, and configured headers are not
  passed on when a redirect leaves the site.
- Every result is kept for 7 days, hourly summaries and incidents for a year.

## Test

```sh
go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```
