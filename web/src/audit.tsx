import { type Audit, inOrg, type Org } from './api.ts'
import { second } from './format.ts'
import { useData } from './live.ts'
import { go, href, type Route } from './route.ts'
import { Empty, Page, Show, scrolls } from './ui.tsx'

export function AuditLog({ org, platform, route }: { org: Org; platform: boolean; route: Route }) {
  const limit = Number(route.query.get('limit')) || 50
  const found = useData<Audit>(inOrg(org.id, `audit?limit=${limit}`))
  return (
    <Page title="Audit log">
      <p>Who changed what. Values are left out, because they can be secret.</p>
      <Show from={found}>
        {(d) => d.entries.length === 0 ? <Empty>Nothing yet.</Empty> : (
          <>
            <div {...scrolls('Audit log')}>
              <table>
                <thead><tr><th scope="col">When</th><th scope="col">Who</th>{platform && <th scope="col">Where</th>}<th scope="col">What</th></tr></thead>
                <tbody>
                  {d.entries.map((e, i) => <tr key={d.entries.length - i}><td className="when">{second(e.at)}</td><td>{e.who}</td>{platform && <td>{e.organization === '_platform' ? 'platform' : e.organization}</td>}<td className="wide">{e.what}</td></tr>)}
                </tbody>
              </table>
            </div>
            {d.more && <button type="button" onClick={() => go(href([org.id, 'audit'], { limit: String(limit + 200) }), true)}>Show more</button>}
          </>
        )}
      </Show>
    </Page>
  )
}
