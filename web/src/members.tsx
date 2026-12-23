import { useState } from 'react'
import { call, inOrg, type Member, type Members as Data, type Org, type Role } from './api.ts'
import { left } from './format.ts'
import { useData } from './live.ts'
import { Confirm, Page, Problem, Select, Show, Text, useAction } from './ui.tsx'

const roleNames: [Role, string][] = [['viewer', 'viewer: sees everything here'], ['admin', 'admin: also changes it']]

export function Members({ org, platform, orgs }: { org: Org; platform: boolean; orgs: Org[] }) {
  const found = useData<Data>(inOrg(org.id, 'members'))
  const change = async (method: string, path: string, body?: unknown) => {
    await call(method, inOrg(org.id, path), body)
    found.reload()
  }
  return (
    <Page title={platform ? 'Users' : 'Members'}>
      {platform && <p>Everybody who can sign in. Platform admins see and change all organizations.</p>}
      <Show from={found}>
        {(d) => (
          <>
            <ul className="list">
              {d.members.map((m) => <Person key={m.id} m={m} platform={platform} orgs={orgs} change={change} reload={found.reload} />)}
              {d.members.length === 0 && <li className="grey">Nobody yet. Platform admins are not in this list.</li>}
            </ul>
            <Invite org={org} platform={platform} done={found.reload} />
            {d.invitations.length > 0 && (
              <>
                <h2>Open invitations</h2>
                <ul className="list">
                  {d.invitations.map((i) => (
                    <li key={i.id}>
                      <div><strong>{i.note}</strong><small>{i.role}, invited by {i.by}, still valid for {left(i.until, Date.now())}</small></div>
                      <div className="row"><Confirm button="Cancel invitation" title={`Cancel the invitation for ${i.note}?`} action={() => change('DELETE', `invitations/${i.id}`)}><p>The link stops working.</p></Confirm></div>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </>
        )}
      </Show>
    </Page>
  )
}

function Person({ m, platform, orgs, change, reload }: { m: Member; platform: boolean; orgs: Org[]; change: (method: string, path: string, body?: unknown) => Promise<void>; reload: () => void }) {
  const act = useAction()
  const set = (role: string, disabled: boolean) => act.run(() => change('PUT', `members/${m.id}`, { role, disabled }))
  const where = platform ? (m.organizations ?? []).map((o) => `${o.name} (${o.role})`).join(', ') : ''
  return (
    <li>
      <div>
        <strong>{m.name}</strong>{m.you && ' (you)'}{m.disabled && <span className="red bold"> disabled</span>}
        {platform && <small>{m.role === 'admin' ? 'platform admin' : where || 'in no organization'}</small>}
        {act.error && <Problem>{act.error}</Problem>}
      </div>
      {m.you ? <small>{platform ? '' : m.role}</small> : (
        <div className="row">
          {!platform && (
            <select aria-label={`Role of ${m.name}`} value={m.role} disabled={act.busy} onChange={(e) => set(e.target.value, m.disabled)}>
              {roleNames.map(([r]) => <option key={r} value={r}>{r}</option>)}
            </select>
          )}
          {platform && m.role !== 'admin' && <Grant m={m} orgs={orgs.filter((o) => !m.organizations?.some((x) => x.id === o.id))} done={reload} />}
          {platform && (
            <Confirm danger={false} button={m.role === 'admin' ? 'Not a platform admin' : 'Make platform admin'} title={m.role === 'admin' ? `Take the rights on the platform from ${m.name}?` : `Make ${m.name} a platform admin?`} action={() => change('PUT', `members/${m.id}`, { role: m.role === 'admin' ? '' : 'admin', disabled: m.disabled })}>
              <p>{m.role === 'admin' ? 'Memberships in organizations stay.' : 'They can then see and change every organization, and which internal addresses the nodes may reach.'}</p>
            </Confirm>
          )}
          <button type="button" disabled={act.busy} onClick={() => set(m.role, !m.disabled)}>{m.disabled ? 'Enable' : 'Disable'}</button>
          <Confirm button="Remove" title={`Remove ${m.name}?`} action={() => change('DELETE', `members/${m.id}`)}>
            <p>{platform ? 'The account is deleted and signed out everywhere, and invitations that they sent stop working.' : 'They no longer see this organization, and invitations that they sent stop working. An account without any organization is deleted.'}</p>
          </Confirm>
        </div>
      )}
    </li>
  )
}

/** Grant gives somebody who has an account access to one more organization. */
function Grant({ m, orgs, done }: { m: Member; orgs: Org[]; done: () => void }) {
  const [picked, setPicked] = useState('')
  const [role, setRole] = useState<string>('viewer')
  const org = orgs.some((o) => o.id === picked) ? picked : orgs[0]?.id
  if (!org) return null
  return (
    <Confirm danger={false} button="Give access" title={`Give ${m.name} access to another organization`} action={async () => {
      await call('PUT', inOrg(org, `members/${m.id}`), { role, grant: true })
      done()
    }}>
      <Select label="Organization" value={org} onChange={setPicked} options={orgs.map((o) => [o.id, o.name])} />
      <Select label="Role" value={role} onChange={setRole} options={roleNames} />
      <p className="grey">It works at once, without a link. To take it back, remove {m.name} on the Members page of that organization.</p>
    </Confirm>
  )
}

function Invite({ org, platform, done }: { org: Org; platform: boolean; done: () => void }) {
  const [note, setNote] = useState('')
  const [role, setRole] = useState<string>(platform ? 'admin' : 'viewer')
  const [link, setLink] = useState({ url: '', who: '' })
  const [copied, setCopied] = useState(false)
  const act = useAction()
  return (
    <>
      <h2>{platform ? 'Invite a platform admin' : 'Invite somebody'}</h2>
      {link.url && (
        <div className="once">
          <p><strong>Send this link to {link.who}.</strong> It works once, within 7 days, and is not shown again.</p>
          <div className="row">
            <input readOnly aria-label="Invitation link" value={link.url} onFocus={(e) => e.target.select()} />
            <button type="button" onClick={async () => { await navigator.clipboard.writeText(link.url); setCopied(true) }}>{copied ? 'Copied' : 'Copy'}</button>
          </div>
          {/^(127\.|localhost|\[::1\])/.test(location.host) && <p className="grey">The address in it is that of your tunnel. The other person needs one with the same port, or has to change that part.</p>}
        </div>
      )}
      <form className="inline-form" onSubmit={(e) => {
        e.preventDefault()
        act.run(async () => {
          const { token } = await call<{ token: string }>('POST', inOrg(org.id, 'invitations'), { role, note })
          setLink({ url: `${location.origin}/#/invite/${token}`, who: note })
          setCopied(false)
          setNote('')
          done()
        })
      }}>
        <Text label="Who is it for?" hint="Only for this list and the audit log" value={note} onChange={setNote} required maxLength={100} />
        {!platform && <Select label="Role" value={role} onChange={setRole} options={roleNames} />}
        <button className="main" disabled={act.busy}>Create a link</button>
      </form>
      {act.error && <Problem>{act.error}</Problem>}
    </>
  )
}

