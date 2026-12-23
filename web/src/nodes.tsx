import type { Nodes as Data, Org } from './api.ts'
import { inOrg } from './api.ts'
import { date, plural, span } from './format.ts'
import { useData } from './live.ts'
import { Note, Page, Problem, Show, scrolls } from './ui.tsx'

const roles: Record<string, string> = { leader: 'leader, sends the alerts', voter: 'takes part in decisions', standby: 'takes over when another is gone' }

export function Nodes({ org }: { org: Org }) {
  const found = useData<Data>(inOrg(org.id, 'nodes'), 'results')
  return (
    <Page title="Nodes">
      <Show from={found}>
        {(d) => (
          <>
            {d.single ? <p>This node works alone. With two more, alerts continue when one is gone, and a problem has to be seen by most of them.</p>
              : !d.leader ? <Problem>There is no leader: more than half of the deciding nodes have to be online before anybody can send alerts or change something.</Problem>
              : d.voters - d.online > 0 ? <Problem>{plural(d.voters - d.online, 'deciding node')} offline. {d.online - 1 > d.voters / 2 ? 'Alerts still work.' : 'If one more is lost, nobody can send alerts.'}</Problem>
              : d.voters < 3 ? <Note>With fewer than three nodes, losing one stops the alerts.</Note> : null}
            <div {...scrolls('Nodes')}>
              <table>
                <thead><tr><th scope="col">Node</th><th scope="col">State</th>{!d.single && <th scope="col">Role</th>}{!d.single && <th scope="col">Connection from here</th>}<th scope="col">Version</th><th scope="col">Joined</th></tr></thead>
                <tbody>
                  {d.nodes.map((n) => (
                    <tr key={n.name}>
                      <th scope="row">{n.name}</th>
                      <td className="when">{!n.known ? 'not known' : n.online ? 'online' : <span className="red bold">offline{n.silent ? ` for ${span(n.silent)}` : ''}</span>}</td>
                      {!d.single && <td>{roles[n.role] ?? n.role}</td>}
                      {!d.single && <td>{n.this ? 'this node' : n.link ?? '–'}</td>}
                      <td>{n.version}</td>
                      <td className="when">{n.joined ? date(n.joined) : '–'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="grey">Nodes are added and removed on the command line, with wireping token and wireping node remove.</p>
          </>
        )}
      </Show>
    </Page>
  )
}
