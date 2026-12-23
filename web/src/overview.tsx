import type { Check, NodeInfo, Overview as Data, Org, State } from './api.ts'
import { inOrg } from './api.ts'
import { Bars } from './chart.tsx'
import { daysLeft, left, ms, percent, plural, span } from './format.ts'
import { useData } from './live.ts'
import { go, href, type Route } from './route.ts'
import { Choose, Empty, Note, Page, Show } from './ui.tsx'

export const stateText: Record<State, string> = {
  down: 'Down', certificate: 'Invalid certificate', failing: 'Failing', slow: 'Slow', unable: 'Cannot check', unknown: 'No results', up: 'Up', paused: 'Paused',
}
const order: State[] = ['down', 'certificate', 'failing', 'slow', 'unable', 'unknown', 'up', 'paused']
export const isBad = (s: State) => order.indexOf(s) < 3

/** seenBy says how many nodes agree. */
export function seenBy(c: Check): string {
  if (!c.of || c.of < 2 || !c.seen) return ''
  return `${c.seen} of ${c.of} nodes`
}

export function certificateSoon(c: Check, now: number): boolean {
  return !!c.certificate && daysLeft(c.certificate.expires, now) <= Math.max(c.certificate.warn ?? 0, 7)
}

export function Missing({ nodes }: { nodes: NodeInfo[] }) {
  const gone = nodes.filter((n) => n.missing)
  if (gone.length === 0) return null
  return <Note>Without the results of {gone.map((n) => `${n.name} (${n.missing})`).join(', ')}.</Note>
}

export function Overview({ org, route }: { org: Org; route: Route }) {
  const all = useData<Data>(inOrg(org.id, 'overview'), 'results')
  const tags = (route.query.get('tags') ?? '').split(',').filter(Boolean)
  const find = route.query.get('find') ?? ''
  const filter = (change: { tags?: string[]; find?: string }) =>
    go(href([org.id], { tags: (change.tags ?? tags).join(','), find: change.find ?? find }), true)
  return (
    <Page title="Overview" aside={org.role === 'admin' && <a className="button" href={href([org.id, 'new'])}>Add a check</a>}>
      <Show from={all}>
        {(d) => {
          const shown = d.checks.filter((c) => tags.every((t) => c.tags.includes(t)) && `${c.name} ${c.target}`.toLowerCase().includes(find.toLowerCase()))
          const sorted = shown.toSorted((a, b) => order.indexOf(a.state) - order.indexOf(b.state))
          const count = (...s: State[]) => shown.filter((c) => s.includes(c.state)).length
          const soon = shown.filter((c) => certificateSoon(c, d.now)).length
          const bad = count('down', 'certificate', 'failing')
          const summary = [
            bad > 0 && <strong className="red" key="bad">{plural(bad, 'check')} failing</strong>,
            count('slow') > 0 && <strong key="slow">{count('slow')} slow</strong>,
            count('up') > 0 && <span key="up">{count('up')} up</span>,
            count('unknown', 'unable') > 0 && <span key="unknown">{count('unknown', 'unable')} without results</span>,
            count('paused') > 0 && <span key="paused">{count('paused')} paused</span>,
            soon > 0 && <a key="soon" href={href([org.id, 'certificates'])}>{plural(soon, 'certificate')} ending soon</a>,
          ].filter(Boolean)
          if (d.checks.length === 0) return <Empty>There are no checks yet.{org.role === 'admin' && <> <a href={href([org.id, 'new'])}>Add the first one</a>.</>}</Empty>
          return (
            <>
              <p className="summary">{summary}</p>
              <div className="filters">
                {d.tags.some((t) => t.checks > 0) && (
                  <Choose label="Show only these tags" options={[['', 'All checks'], ...d.tags.filter((t) => t.checks > 0).map((t): [string, string] => [t.name, t.paused ? `${t.name} (paused)` : t.name])]}
                    on={(t) => (t === '' ? tags.length === 0 : tags.includes(t))}
                    toggle={(t) => filter({ tags: t === '' ? [] : tags.includes(t) ? tags.filter((o) => o !== t) : [...tags, t] })} />
                )}
                {(d.checks.length > 8 || find) && <input type="search" aria-label="Find a check" placeholder="Find a check" value={find} onChange={(e) => filter({ find: e.target.value })} />}
              </div>
              <Missing nodes={d.nodes} />
              {d.waiting > 0 && <Note>{plural(d.waiting, 'message')} not delivered yet.</Note>}
              {sorted.length === 0 && <Empty>No check has all of these.</Empty>}
              <ul className="checks">{sorted.map((c) => <Row key={c.id} check={c} data={d} org={org.id} />)}</ul>
              <p className="grey">The bars show the response times of the last 24 hours, with failed runs in red.</p>
            </>
          )
        }}
      </Show>
    </Page>
  )
}

function Row({ check: c, data, org }: { check: Check; data: Data; org: string }) {
  return (
    <li>
      <div className="what">
        <a href={href([org, 'checks', c.id])}>{c.name}</a>
        <small>{c.target}</small>
        {c.tags.length > 0 && <small>{c.tags.join(' · ')}</small>}
      </div>
      <div className="how">
        <span className={isBad(c.state) ? 'red bold' : c.state === 'slow' ? 'bold' : ''}>{stateText[c.state]}</span>
        <small>{c.state === 'up' || c.state === 'slow' ? ms(c.median) : isBad(c.state) ? seenBy(c) : ''}</small>
        {c.since ? <small>for {span(data.now - c.since)}</small> : c.runs > 0 && c.state !== 'paused' && <small>{percent(c.good, c.runs)}</small>}
      </div>
      <Bars check={c} from={data.from} step={data.step} />
      <div className="until">
        {c.certificate && <span className={certificateSoon(c, data.now) ? 'red bold' : ''}>Certificate: {left(c.certificate.expires, data.now)}</span>}
      </div>
      {c.detail && <p className={isBad(c.state) ? 'why red' : 'why'}>{c.detail}</p>}
    </li>
  )
}
