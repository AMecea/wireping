import type { Org, Overview } from './api.ts'
import { inOrg } from './api.ts'
import { left, time } from './format.ts'
import { useData } from './live.ts'
import { certificateSoon, Missing } from './overview.tsx'
import { href } from './route.ts'
import { Empty, Page, Show, scrolls } from './ui.tsx'

export function Certificates({ org }: { org: Org }) {
  const all = useData<Overview>(inOrg(org.id, 'overview'), 'results')
  return (
    <Page title="Certificates">
      <Show from={all}>
        {(d) => {
          const list = d.checks.filter((c) => c.certificate).sort((a, b) => a.certificate!.expires - b.certificate!.expires)
          return (
            <>
              <Missing nodes={d.nodes} />
              {list.length === 0 ? <Empty>No check has seen a certificate yet.</Empty> : (
                <div {...scrolls('Certificates')}>
                  <table>
                    <thead><tr><th scope="col">Check</th><th scope="col">Time left</th><th scope="col">Expires</th><th scope="col">Warns before the end</th></tr></thead>
                    <tbody>
                      {list.map((c) => {
                        const broken = c.problems.find((p) => p.kind === 'certificate')
                        return (
                          <tr key={c.id}>
                            <th scope="row" className="wide"><a href={href([org.id, 'checks', c.id])}>{c.name}</a><small>{c.target}</small></th>
                            <td className={certificateSoon(c, d.now) ? 'red bold when' : 'when'}>{left(c.certificate!.expires, d.now)}</td>
                            <td className="when">{time(c.certificate!.expires)}{c.certificate!.differs && <small>Nodes see different ones, this is the first to end</small>}{broken && <small className="red">{broken.reason}</small>}</td>
                            <td>{c.certificate!.warn ? `${c.certificate!.warn} days` : 'never'}</td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )
        }}
      </Show>
    </Page>
  )
}
