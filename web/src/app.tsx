import { useCallback, useEffect, useState } from 'react'
import { Account, Invited, SignIn, Starting } from './account.tsx'
import { call, type Me, type Org, signedOut } from './api.ts'
import { AuditLog } from './audit.tsx'
import { Certificates } from './certificates.tsx'
import { CheckPage } from './check.tsx'
import { Editor } from './editor.tsx'
import { Incidents } from './incidents.tsx'
import { LiveContext, useEvents } from './live.ts'
import { Members } from './members.tsx'
import { Nodes } from './nodes.tsx'
import { Organizations } from './organizations.tsx'
import { Overview } from './overview.tsx'
import { go, href, parse, useHash } from './route.ts'
import { Settings } from './settings.tsx'
import { Empty, Page, Problem } from './ui.tsx'

export const PLATFORM: Org = { id: '_platform', name: 'Platform', role: 'admin' }

export function App() {
  const route = parse(useHash())
  const [me, setMe] = useState<Me | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    call<Me>('GET', 'me').then((m) => { setMe(m); setError('') }, (e: Error) => setError(e.message))
  }, [])
  useEffect(() => {
    load()
    signedOut.addEventListener('end', load)
    return () => signedOut.removeEventListener('end', load)
  }, [load])

  const orgs = !me || me.signIn ? [] : [...me.organizations, ...(me.platform ? [PLATFORM] : [])]
  const [first = '', page = '', id = ''] = route.path
  const org = orgs.find((o) => o.id === first) ?? orgs[0]
  const live = useEvents(org?.id ?? null)
  // Names and roles can change while the page is open.
  useEffect(() => {
    if (live.state > 0) load()
  }, [live.state, load])

  if (!me) return <main className="alone">{error ? <><Problem>{error}</Problem><button type="button" onClick={load}>Try again</button></> : <p role="status">Loading…</p>}</main>
  if (me.starting) return <main className="alone"><Starting me={me} done={setMe} /></main>
  if (first === 'invite') return <main className="alone"><Invited key={page} token={page} me={me} change={setMe} done={(m) => { setMe(m); go('#/', true) }} /></main>
  if (me.signIn) return <main className="alone"><SignIn me={me} done={setMe} /></main>

  const platform = org?.id === PLATFORM.id
  const pages: [string, string][] = !org ? []
    : platform ? [['', 'Organizations'], ['members', 'Users'], ['incidents', 'Incidents'], ['nodes', 'Nodes'], ['audit', 'Audit log']]
    : [['', 'Overview'], ['certificates', 'Certificates'], ['incidents', 'Incidents'], ['nodes', 'Nodes'],
        ...(org.role === 'admin' ? [['members', 'Members'], ['settings', 'Settings'], ['audit', 'Audit log']] as [string, string][] : [])]
  const known = orgs.some((o) => o.id === first) || first === ''
  const here = first === 'account' ? 'account' : page
  return (
    <LiveContext value={live}>
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.querySelector<HTMLElement>('main h1')?.focus() }}>Skip to the content</a>
      <header>
        <div className="bar">
          <a className="brand" href={org ? href([org.id]) : '#/'}>WirePing</a>
          {orgs.length > 1 && org ? (
            <select aria-label="Organization" value={org.id} onChange={(e) => go(href([e.target.value]))}>
              {orgs.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
            </select>
          ) : <span>{org?.name}</span>}
          <a className="me" href="#/account" aria-current={here === 'account' ? 'page' : undefined}>{me.name}</a>
        </div>
        <nav aria-label="Pages">
          {pages.map(([p, name]) => <a key={p} href={href(p ? [org!.id, p] : [org!.id])} aria-current={known && here === p || p === '' && known && ['checks', 'edit', 'new'].includes(here) ? 'page' : undefined}>{name}</a>)}
        </nav>
      </header>
      <main id="main">
        {first === 'account' ? <Account me={me} done={setMe} />
          : !org ? <Page title="No organization"><Empty>You do not belong to an organization. Ask an admin for an invitation.</Empty></Page>
          : !known ? <NotFound />
          : <Content key={org.id + '/' + page + '/' + id} org={org} page={page} id={id} platform={platform} canLimit={me.platform} orgs={me.organizations} route={route} />}
      </main>
      <footer>WirePing {me.version}, shown by node {me.node}</footer>
    </LiveContext>
  )
}

function NotFound() {
  return <Page title="Not found"><Empty>There is no such page, or you may not see it.</Empty></Page>
}

function Content({ org, page, id, platform, canLimit, orgs, route }: { org: Org; page: string; id: string; platform: boolean; canLimit: boolean; orgs: Org[]; route: ReturnType<typeof parse> }) {
  const admin = org.role === 'admin'
  switch (page) {
    case '': return platform ? <Organizations /> : <Overview org={org} route={route} />
    case 'incidents': return <Incidents org={org} route={route} />
    case 'nodes': return <Nodes org={org} />
    case 'certificates': if (!platform) return <Certificates org={org} />; break
    case 'checks': if (!platform && id) return <CheckPage org={org} id={id} route={route} />; break
    case 'new': if (!platform && admin) return <Editor org={org} id="" />; break
    case 'edit': if (!platform && admin && id) return <Editor org={org} id={id} />; break
    case 'settings': if (!platform && admin) return <Settings org={org} canLimit={canLimit} />; break
    case 'members': if (admin) return <Members org={org} platform={platform} orgs={orgs} />; break
    case 'audit': if (admin) return <AuditLog org={org} platform={platform} route={route} />; break
  }
  return <NotFound />
}
