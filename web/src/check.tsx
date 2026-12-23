import type { Detail, NodeHistory, Org, Run, Timing } from './api.ts'
import { inOrg } from './api.ts'
import { Chart, ChartTable, type Line } from './chart.tsx'
import { ago, date, kinds, left, ms, percent, second, span, time } from './format.ts'
import { useData } from './live.ts'
import { IncidentTable } from './incidents.tsx'
import { certificateSoon, isBad, Missing, seenBy, stateText } from './overview.tsx'
import { go, href, type Route } from './route.ts'
import { Choose, Page, Show, scrolls } from './ui.tsx'

const ranges: [string, string][] = [['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days'], ['365d', '1 year']]
const MOST = 7 // colours that everybody can tell apart

export function CheckPage({ org, id, route }: { org: Org; id: string; route: Route }) {
  const range = route.query.get('range') ?? '24h'
  const from = route.query.get('from') ?? ''
  const open = (change: Record<string, string>) => {
    const q = { range, from, ...change }
    go(href([org.id, 'checks', id], { from: q.from, range: q.range === '24h' ? '' : q.range }), true)
  }
  const found = useData<Detail>(inOrg(org.id, `checks/${encodeURIComponent(id)}?range=${encodeURIComponent(range)}`), 'results')
  return (
    <Show from={found}>
      {(d) => {
        const c = d.check
        const answering = d.nodes.filter((n) => !n.missing)
        const one = d.nodes.find((n) => n.name === from)
        const compare = from === '*' && d.nodes.length > 1
        const series = one ?? d.all
        const lines: Line[] = compare
          ? answering.slice(0, MOST).map((n) => ({ name: n.name, points: n.points, what: 0, color: `var(--series${d.nodes.indexOf(n) % MOST + 1})` }))
          : [{ name: 'Median', points: series.points, what: 0, color: 'var(--ink)' }, { name: '95th percentile', points: series.points, what: 1, color: 'var(--grey)' }]
        const split = one ?? answering.find((n) => n.last && !n.last.failure) ?? answering[0]
        return (
          <Page title={c.name} aside={org.role === 'admin' && <a className="button" href={href([org.id, 'edit', id])}>Edit</a>}>
            <p className="sub">{c.target}{c.tags.length > 0 && <><br />{c.tags.map((t, i) => <span key={t}>{i > 0 && ' · '}<a href={href([org.id], { tags: t })}>{t}</a></span>)}</>}</p>
            <p className="now">
              <span className={isBad(c.state) ? 'red bold big' : 'bold big'}>{stateText[c.state]}</span>
              {c.since ? <span>for {span(d.now - c.since)}</span> : null}
              {seenBy(c) && <span>seen from {seenBy(c)}</span>}
              {c.last ? <span className="grey">checked {ago(c.last, d.now)}</span> : null}
            </p>
            {c.detail && <p className={isBad(c.state) ? 'red' : ''}>{c.detail}</p>}
            {c.problems.filter((p) => p.reason !== c.detail).map((p) => <p key={p.kind}><strong>{kinds[p.kind] ?? p.kind}:</strong> {p.reason}</p>)}

            <h2>Response time</h2>
            <div className="filters">
              <Choose label="Time range" options={ranges} on={(r) => r === range} toggle={(r) => open({ range: r })} />
              {d.nodes.length > 1 && (
                <label className="inline">Measured from
                  <select value={one || compare ? from : ''} onChange={(e) => open({ from: e.target.value })}>
                    <option value="">all nodes together</option>
                    <option value="*">each node, to compare</option>
                    {d.nodes.map((n) => <option key={n.name} value={n.name}>only {n.name}</option>)}
                  </select>
                </label>
              )}
            </div>
            <Missing nodes={d.nodes} />
            {compare && answering.length > MOST && <p className="note">The graph shows the first {MOST} nodes, the table below all of them.</p>}
            <div className={d.range === range ? '' : 'loading'}>
              {!compare && (
                <dl className="figures">
                  <div><dt>Successful</dt><dd>{percent(series.good, series.runs)}</dd></div>
                  <div><dt>Median</dt><dd>{series.good ? ms(series.median) : '–'}</dd></div>
                  <div><dt>95th percentile</dt><dd>{series.good ? ms(series.p95) : '–'}</dd></div>
                  <div><dt>Runs</dt><dd>{series.runs.toLocaleString('en-GB')}</dd></div>
                </dl>
              )}
              <Chart title={`Response time of ${c.name}, ${ranges.find(([r]) => r === d.range)?.[1] ?? ''}`} lines={lines} all={compare ? d.all.points : series.points} from={d.from} step={d.step} limit={d.settings.limit} />
              <ChartTable lines={lines} all={compare ? d.all.points : series.points} from={d.from} step={d.step} />
            </div>

            {split?.passed && <Waterfall node={d.nodes.length > 1 ? split.name : ''} run={split.passed} />}
            <NodeTable nodes={d.nodes} now={d.now} alone={d.nodes.length === 1} />

            <h2>Failed runs in the last 24 hours</h2>
            {d.failures.length === 0 ? <p>None.</p> : (
              <div {...scrolls('Failed runs')}>
                <table>
                  <thead><tr><th scope="col">When</th>{d.nodes.length > 1 && <th scope="col">Node</th>}<th scope="col">Reason</th></tr></thead>
                  <tbody>{d.failures.map((f, i) => <tr key={i}><td className="when">{second(f.at)}</td>{d.nodes.length > 1 && <td>{f.node}</td>}<td>{f.failure === 'unable' && 'The node could not run it: '}{f.error}</td></tr>)}</tbody>
                </table>
              </div>
            )}

            <h2>Incidents</h2>
            {d.incidents.length === 0 ? <p>None so far.</p> : <IncidentTable list={d.incidents} now={d.now} />}

            <h2>Settings</h2>
            <dl className="facts">
              <dt>Runs every</dt><dd>{span(d.settings.interval)}, for at most {span(d.settings.timeout)}</dd>
              {d.settings.limit ? <><dt>Slow above</dt><dd>{ms(d.settings.limit)}</dd></> : null}
              <dt>Alerts go to</dt><dd>{d.settings.alerts.join(', ') || 'nobody'}</dd>
              {c.certificate && <><dt>Certificate</dt><dd className={certificateSoon(c, d.now) ? 'red bold' : ''}>{left(c.certificate.expires, d.now)} left, until {time(c.certificate.expires)}{c.certificate.differs && '. Not all nodes see the same one'}</dd></>}
            </dl>
          </Page>
        )
      }}
    </Show>
  )
}

const parts: [keyof Timing, string][] = [['dns', 'DNS lookup'], ['connect', 'Connect'], ['tls', 'TLS handshake'], ['wait', 'Server wait'], ['download', 'Download']]

/** Waterfall shows where the time of one run went. */
function Waterfall({ node, run }: { node: string; run: Run }) {
  const total = Math.max(run.timing.total, parts.reduce((sum, [p]) => sum + run.timing[p], 0), 0.1)
  let start = 0
  return (
    <section>
      <h2>Where the latest {ms(run.timing.total)}{node && ` from ${node}`} went</h2>
      <div className="fall">
        {parts.filter(([p]) => run.timing[p] > 0).map(([p, name]) => {
          const at = start
          start += run.timing[p]
          return (
            <div key={p}>
              <span>{name}</span>
              <span className="track"><i style={{ left: `${(at / total) * 100}%`, width: `max(${(run.timing[p] / total) * 100}%, 2px)` }} /></span>
              <span className="num">{ms(run.timing[p])}</span>
            </div>
          )
        })}
      </div>
    </section>
  )
}

function NodeTable({ nodes, now, alone }: { nodes: NodeHistory[]; now: number; alone: boolean }) {
  if (alone) return null
  const cell = (r: Run | undefined, p: keyof Timing) => <td key={p} className="num">{r && r.timing[p] > 0 ? ms(r.timing[p]) : '–'}</td>
  return (
    <section>
      <h2>The latest run from each node</h2>
      <div {...scrolls('Latest runs')}>
        <table>
          <thead><tr><th scope="col">Node</th><th scope="col">Result</th>{parts.map(([p, name]) => <th scope="col" key={p} className="num">{name}</th>)}<th scope="col" className="num">Total</th><th scope="col">Certificate until</th></tr></thead>
          <tbody>
            {nodes.map((n) => (
              <tr key={n.name}>
                <th scope="row">{n.name}</th>
                <td>{n.missing ?? (!n.last ? 'no results' : n.last.failure ? <span className="red">{n.last.failure === 'unable' ? 'cannot check' : 'failed'} {ago(n.last.at, now)}</span> : `passed ${ago(n.last.at, now)}`)}</td>
                {parts.map(([p]) => cell(n.last, p))}
                {cell(n.last, 'total')}
                <td>{n.certificate ? date(n.certificate) : '–'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}
