import { useState } from 'react'
import { call, inOrg, type Me } from './api.ts'
import { useData } from './live.ts'
import { go, href } from './route.ts'
import { Empty, Page, Problem, Show, Text, useAction } from './ui.tsx'

/** Organizations is the first page of the platform. */
export function Organizations() {
  const me = useData<Me>('me')
  const [id, setId] = useState('')
  const [name, setName] = useState('')
  const act = useAction()
  return (
    <Page title="Organizations">
      <Show from={me}>
        {(d) => (
          <>
            {d.organizations.length === 0 && <Empty>There is none yet.</Empty>}
            <ul className="list">
              {d.organizations.map((o) => <li key={o.id}><div><a href={href([o.id])}>{o.name}</a><small>{o.id}</small></div><div className="row"><a href={href([o.id, 'members'])}>Members</a><a href={href([o.id, 'settings'])}>Settings</a></div></li>)}
            </ul>
          </>
        )}
      </Show>
      <h2>Add an organization</h2>
      <form className="inline-form" onSubmit={(e) => {
        e.preventDefault()
        act.run(async () => {
          await call('POST', inOrg('_platform', 'edit'), { org: id, create: name })
          go(href([id, 'settings']))
        })
      }}>
        <Text label="Name" value={name} onChange={setName} required />
        <Text label="ID" hint="Lowercase letters, digits and dashes. It cannot change later" value={id} onChange={setId} required pattern="[a-z0-9\-]+" />
        <button className="main" disabled={act.busy}>Add</button>
      </form>
      {act.error && <Problem>{act.error}</Problem>}
      <p className="grey">An organization is removed with wireping apply, together with everything in it.</p>
    </Page>
  )
}
