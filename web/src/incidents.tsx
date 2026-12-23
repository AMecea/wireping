import type { Incident, Incidents as Data, Org } from './api.ts'
import { inOrg } from './api.ts'
import { kinds, span, time } from './format.ts'
import { useData } from './live.ts'
import { go, href, type Route } from './route.ts'
import { Empty, Page, Show, scrolls } from './ui.tsx'

export function Incidents({ org, route }: { org: Org; route: Route }) {
  const limit = Number(route.query.get('limit')) || 50
  const found = useData<Data>(inOrg(org.id, `incidents?limit=${limit}`))
  const link = org.id === '_platform' ? undefined : org.id
  return (
    <Page title="Incidents">
      <Show from={found}>
        {(d) => (
          <>
            <h2>Open</h2>
            {d.open.length === 0 ? <Empty>No open problems.</Empty> : <IncidentTable list={d.open} now={d.now} org={link} named />}
            <h2>Resolved</h2>
            {d.closed.length === 0 ? <Empty>None in the last 90 days.</Empty> : <IncidentTable list={d.closed} now={d.now} org={link} named />}
            {d.more && <button type="button" onClick={() => go(href([org.id, 'incidents'], { limit: String(limit + 100) }), true)}>Show more</button>}
          </>
        )}
      </Show>
    </Page>
  )
}

export function IncidentTable({ list, now, org, named }: { list: Incident[]; now: number; org?: string | undefined; named?: boolean }) {
  return (
    <div {...scrolls('Incidents')}>
      <table>
        <thead><tr>{named && <th scope="col">{org ? 'Check' : 'Node'}</th>}<th scope="col">Problem</th><th scope="col">Since</th><th scope="col">Lasted</th><th scope="col">Told</th></tr></thead>
        <tbody>
          {list.map((i) => (
            <tr key={i.id}>
              {named && <th scope="row">{org ? <a href={href([org, 'checks', i.check])}>{i.name}</a> : i.name}</th>}
              <td className="wide"><span className={i.resolved ? '' : 'red bold'}>{kinds[i.kind] ?? i.kind}</span><small>{i.reason}</small></td>
              <td className="when">{time(i.opened)}</td>
              <td className="when">{i.resolved ? span(i.resolved - i.opened) : `${span(now - i.opened)} so far`}</td>
              <td>{i.told.join(', ') || '–'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
