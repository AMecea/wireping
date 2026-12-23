import { type FormEvent, useEffect, useState } from 'react'
import { call, type Me } from './api.ts'
import { date } from './format.ts'
import { Note, Page, Problem, Text, useAction } from './ui.tsx'

const submit = (f: () => void) => (e: FormEvent) => { e.preventDefault(); f() }

export function SignIn({ me, done }: { me: Me; done: (m: Me) => void }) {
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const act = useAction()
  if (!me.users) return (
    <Page title="Create the first user">
      <p>Nobody can sign in yet. On the server that runs this node, add an admin:</p>
      <pre>sudo wireping user add NAME -platform</pre>
      <p>It asks for a password. Everybody else gets an invitation from this dashboard.</p>
      <button type="button" className="main" onClick={() => location.reload()}>I have done that</button>
    </Page>
  )
  return (
    <Page title="Sign in">
      <p className="grey">WirePing on node {me.node}</p>
      <form onSubmit={submit(() => act.run(async () => done(await call<Me>('POST', 'sign-in', { name, password }))).then((ok) => { if (!ok) setPassword('') }))}>
        <Text label="User name" value={name} onChange={setName} autoComplete="username" required />
        <Text label="Password" type="password" value={password} onChange={setPassword} autoComplete="current-password" required />
        {act.error && <Problem>{act.error}</Problem>}
        <button className="main" disabled={act.busy}>Sign in</button>
      </form>
      <p className="grey">Password forgotten? Somebody with access to the server can set a new one with wireping user password.</p>
    </Page>
  )
}

const LEAST = 12

function NewPassword({ value, onChange, again, onAgain }: { value: string; onChange: (v: string) => void; again: string; onAgain: (v: string) => void }) {
  return (
    <>
      <Text label="New password" hint={`At least ${LEAST} characters. A few random words are easy to remember.`} type="password" value={value} onChange={onChange} autoComplete="new-password" minLength={LEAST} required />
      <Text label="The same again" type="password" value={again} onChange={onAgain} autoComplete="new-password" required />
    </>
  )
}

interface Invitation { organization: string; role: string; until: number }

export function Invited({ token, me, done }: { token: string; me: Me; done: (m: Me) => void }) {
  const [invitation, setInvitation] = useState<Invitation | null>(null)
  const [error, setError] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [again, setAgain] = useState('')
  const act = useAction()
  useEffect(() => {
    call<Invitation>('POST', 'invitation', { token }).then(setInvitation, (e: Error) => setError(e.message))
  }, [token])
  if (error) return <Page title="Invitation"><Problem>{error}</Problem><p>Ask for a new one, or <a href="#/">sign in</a>.</p></Page>
  if (!invitation) return <p role="status">Loading…</p>
  const accept = (body: object) => act.run(async () => done(await call<Me>('POST', 'invitation/accept', { token, ...body })))
  return (
    <Page title={`Join ${invitation.organization}`}>
      <p>You are invited as {invitation.role === 'admin' ? 'an admin' : 'a viewer'}. This link works once, until {date(invitation.until)}.</p>
      {!me.signIn ? (
        <>
          <p>You are signed in as {me.name}.</p>
          {act.error && <Problem>{act.error}</Problem>}
          <button type="button" className="main" disabled={act.busy} onClick={() => accept({ signedIn: true })}>Join as {me.name}</button>
          <p className="grey">For somebody else, sign out first.</p>
        </>
      ) : (
        <form onSubmit={submit(() => { if (password === again) accept({ name, password }) })}>
          <Text label="User name" hint="Lowercase letters, digits and . _ @ + -" value={name} onChange={setName} autoComplete="username" required />
          <NewPassword value={password} onChange={setPassword} again={again} onAgain={setAgain} />
          {again !== '' && again !== password && <Problem>These are two different passwords.</Problem>}
          {act.error && <Problem>{act.error}</Problem>}
          <button className="main" disabled={act.busy || password !== again}>Create my account</button>
          <p className="grey">You already have an account? <a href="#/">Sign in</a>, then open this link again.</p>
        </form>
      )}
    </Page>
  )
}

export function Account({ me, done }: { me: Me; done: (m: Me) => void }) {
  const [current, setCurrent] = useState('')
  const [password, setPassword] = useState('')
  const [again, setAgain] = useState('')
  const [saved, setSaved] = useState(false)
  const act = useAction()
  return (
    <Page title={me.name} aside={<button type="button" onClick={async () => { await call('POST', 'sign-out'); location.hash = ''; location.reload() }}>Sign out</button>}>
      <dl className="facts">
        {me.platform && <><dt>Platform</dt><dd>admin of everything</dd></>}
        {!me.platform && me.organizations.map((o) => <div key={o.id}><dt>{o.name}</dt><dd>{o.role}</dd></div>)}
      </dl>
      <h2>Change your password</h2>
      <form className="narrow" onSubmit={submit(async () => {
        if (password !== again) return
        setSaved(false)
        if (await act.run(async () => done(await call<Me>('POST', 'password', { current, new: password })))) {
          setSaved(true)
          setCurrent(''); setPassword(''); setAgain('')
        }
      })}>
        <input type="text" autoComplete="username" value={me.name} readOnly hidden />
        <Text label="Current password" type="password" value={current} onChange={setCurrent} autoComplete="current-password" required />
        <NewPassword value={password} onChange={setPassword} again={again} onAgain={setAgain} />
        {again !== '' && again !== password && <Problem>These are two different passwords.</Problem>}
        {act.error && <Problem>{act.error}</Problem>}
        {saved && <Note>Saved. You were signed out everywhere else.</Note>}
        <button className="main" disabled={act.busy || password !== again}>Change password</button>
      </form>
    </Page>
  )
}
