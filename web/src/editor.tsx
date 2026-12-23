import { type ReactNode, useEffect, useState } from 'react'
import { call, type Form, type Hidden, inOrg, type Org, type Pair, type Settings, type Trial } from './api.ts'
import { left, ms, plural } from './format.ts'
import { useData } from './live.ts'
import { go, href } from './route.ts'
import { Choose, Confirm, Page, Problem, Select, Show, Text, Tick, useAction } from './ui.tsx'

const none: Hidden = { set: false, value: null }
const empty: Form = {
  id: '', rev: '', name: '', type: 'http', target: '', tags: [], interval: '', timeout: '', retries: null, paused: false, alerts: [], maxResponseTime: '',
  method: '', headers: [], body: none, username: none, password: none, bearerToken: none, noRedirects: false, status: '', expectHeaders: [], bodyContains: '', bodyMatches: '', json: [],
  warnDays: null, serverName: '', send: none, sendHex: false, reply: '', replyHex: false, other: [],
}

export function Editor({ org, id }: { org: Org; id: string }) {
  const settings = useData<Settings>(inOrg(org.id, 'settings'))
  const [form, setForm] = useState<Form | null>(id ? null : empty)
  const [error, setError] = useState('')
  useEffect(() => {
    if (id) call<Form>('GET', inOrg(org.id, `checks/${encodeURIComponent(id)}/form`)).then(setForm, (e: Error) => setError(e.message))
  }, [org.id, id])
  if (error) return <Page title="Edit a check"><Problem>{error}</Problem></Page>
  if (!form) return <p role="status">Loading…</p>
  return <Show from={settings}>{(s) => <Fields org={org} first={form} settings={s} />}</Show>
}

function Fields({ org, first, settings }: { org: Org; first: Form; settings: Settings }) {
  const [f, setF] = useState<Form>(() => ({ ...empty, ...Object.fromEntries(Object.entries(first).filter(([, v]) => v !== null)) })) // empty lists arrive as null
  const [tags, setTags] = useState((first.tags ?? []).join(', '))
  const [days, setDays] = useState((first.warnDays ?? []).join(', '))
  const [saved, setSaved] = useState(false)
  const act = useAction()
  const set = (change: Partial<Form>) => setF((old) => ({ ...old, ...change }))
  const list = (s: string) => s.split(/[\s,]+/).filter(Boolean)
  const complete = (): Form => ({ ...f, tags: list(tags), warnDays: f.warnDays?.length === 0 ? [] : days.trim() === '' ? null : list(days).map(Number) })
  const [start] = useState(() => JSON.stringify(complete()))
  const changed = JSON.stringify(complete()) !== start

  // Closing the page by accident should not lose the work.
  useEffect(() => {
    if (!changed || saved) return
    const warn = (e: BeforeUnloadEvent) => e.preventDefault()
    addEventListener('beforeunload', warn)
    return () => removeEventListener('beforeunload', warn)
  }, [changed, saved])

  const http = f.type === 'http'
  const encrypted = f.type === 'tls' || http && !f.target.startsWith('http://')
  const exchange = f.type === 'tcp' || f.type === 'udp'
  const back = first.id ? href([org.id, 'checks', first.id]) : href([org.id])
  return (
    <Page title={first.id ? `Edit ${first.name}` : 'Add a check'}>
      <form className="editor" onSubmit={(e) => {
        e.preventDefault()
        act.run(async () => {
          await call('POST', inOrg(org.id, 'edit'), { check: complete() })
          setSaved(true)
          go(back)
        })
      }}>
        <Text label="Name" value={f.name} onChange={(name) => set({ name })} required maxLength={100} />
        <Select label="Type" value={f.type} onChange={(type) => set({ type })} options={[['http', 'Web page or API'], ['tls', 'Certificate and connection (TLS)'], ['tcp', 'TCP port'], ['udp', 'UDP port'], ['icmp', 'Ping']]} />
        <Text label={http ? 'Address of the page' : f.type === 'icmp' ? 'Host' : 'Host and port'} value={f.target} onChange={(target) => set({ target })} required
          placeholder={http ? 'https://shop.example.com/health' : f.type === 'icmp' ? 'router.example.com' : `mail.example.com:${f.type === 'udp' ? 53 : 465}`}
          hint={http ? 'Members and alerts show it, so keep secrets out of it' : undefined} />
        <Text label="Tags" hint="Separated by commas, such as prod, team:web" value={tags} onChange={setTags} />
        <div className="pair">
          <Text label="Interval" hint={`Empty for 1 minute, at least ${settings.limits.minInterval}`} placeholder="1m" value={f.interval} onChange={(interval) => set({ interval })} />
          <Text label="Slow above" hint="Empty for never, such as 800ms" value={f.maxResponseTime} onChange={(maxResponseTime) => set({ maxResponseTime })} />
        </div>

        {http && (
          <Group title="Request" open={!!f.method || f.headers.length > 0 || f.body.set || f.username.set || f.bearerToken.set || f.noRedirects}>
            <Select label="Method" value={f.method} onChange={(method) => set({ method })} options={[['', 'GET'], ['HEAD', 'HEAD'], ['POST', 'POST'], ['PUT', 'PUT'], ['PATCH', 'PATCH'], ['DELETE', 'DELETE'], ['OPTIONS', 'OPTIONS']]} />
            <Headers list={f.headers} change={(headers) => set({ headers })} />
            <Secret label="Body" lines={4} value={f.body} change={(body) => set({ body })} />
            <div className="pair">
              <Secret label="User name" value={f.username} change={(username) => set({ username })} />
              <Secret label="Password" value={f.password} change={(password) => set({ password })} />
            </div>
            <Secret label="Bearer token" value={f.bearerToken} change={(bearerToken) => set({ bearerToken })} />
            <p className="grey">What is saved here is never shown again. {'${secret:name}'} inserts a secret from the settings.</p>
            <Tick label="Do not follow redirects" checked={f.noRedirects} onChange={(noRedirects) => set({ noRedirects })} />
          </Group>
        )}
        {http && (
          <Group title="Expected answer" open={!!(f.status || f.bodyContains || f.bodyMatches || f.json.length || f.expectHeaders.length)}>
            <Text label="Status" hint="Empty for 200 to 399. Such as 200, 204, 3xx" value={f.status} onChange={(status) => set({ status })} />
            <Text label="Contains the text" value={f.bodyContains} onChange={(bodyContains) => set({ bodyContains })} />
            <Text label="Matches the pattern" hint="A regular expression" value={f.bodyMatches} onChange={(bodyMatches) => set({ bodyMatches })} />
            <Pairs title="JSON values" names="Path, such as status.db" list={f.json} change={(json) => set({ json })} />
            <Pairs title="Headers" names="Name" list={f.expectHeaders} change={(expectHeaders) => set({ expectHeaders })} />
          </Group>
        )}
        {exchange && (
          <Group title="Message" open={f.send.set || !!f.reply || f.type === 'udp'}>
            <Secret label="Send" value={f.send} change={(send) => set({ send })} />
            <Tick label="Written as hexadecimal bytes" checked={f.sendHex} onChange={(sendHex) => set({ sendHex, send: { set: false, value: '' } })} />
            <Text label="The reply contains" hint={f.type === 'udp' ? 'Without a reply, nothing tells whether a UDP service works' : undefined} value={f.reply} onChange={(reply) => set({ reply })} />
            <Tick label="The reply is written as hexadecimal bytes" checked={f.replyHex} onChange={(replyHex) => set({ replyHex })} />
          </Group>
        )}
        {encrypted && (
          <Group title="Certificate" open={f.warnDays !== null || !!f.serverName}>
            {f.warnDays?.length !== 0 && <Text label="Warn this many days before it ends" hint="Separated by commas. Empty for the usual ones" value={days} onChange={setDays} />}
            <Tick label="Do not warn before it ends" checked={f.warnDays?.length === 0} onChange={(never) => { set({ warnDays: never ? [] : null }); setDays('') }} />
            <Text label="Name in the certificate" hint="Only if it is not the host above" value={f.serverName} onChange={(serverName) => set({ serverName })} />
          </Group>
        )}
        <Group title="Alerts and timing" open={f.alerts.length > 0 || f.retries !== null || !!f.timeout}>
          {settings.destinations.length > 0 && (
            <div className="field"><span className="label">Alerts go to</span>
              <Choose label="Alerts go to" options={[['', 'Usual destinations'], ...settings.destinations.map((d): [string, string] => [d.name, d.name])]} on={(v) => (v === '' ? f.alerts.length === 0 : f.alerts.includes(v))}
                toggle={(v) => set({ alerts: v === '' ? [] : f.alerts.includes(v) ? f.alerts.filter((o) => o !== v) : [...f.alerts, v] })} />
            </div>
          )}
          <div className="pair">
            <Text label="Give up after" hint="Empty for 10s" value={f.timeout} onChange={(timeout) => set({ timeout })} />
            <Text label="Tries again" type="number" hint="Before a failure counts. Empty for the usual" value={f.retries === null ? '' : String(f.retries)} onChange={(v) => set({ retries: v === '' ? null : Number(v) })} />
          </div>
        </Group>
        <Tick label="Paused" checked={f.paused} onChange={(paused) => set({ paused })} />
        {f.other.length > 0 && <p className="grey">This check also has a {f.other.join(', ')}. That stays as it is, and can be changed in a file with wireping apply.</p>}

        <Try org={org} form={complete} />
        {act.error && <Problem>{act.error}</Problem>}
        <div className="row">
          <button className="main" disabled={act.busy}>Save</button>
          <a className="button" href={back}>Cancel</a>
          {first.id && (
            <Confirm button="Delete" title={`Delete ${first.name}?`} action={async () => {
              await call('POST', inOrg(org.id, 'edit'), { removeCheck: { id: first.id, rev: first.rev } })
              setSaved(true)
              go(href([org.id]))
            }}><p>It is no longer checked. Its open incidents end.</p></Confirm>
          )}
        </div>
      </form>
    </Page>
  )
}

function Group({ title, open, children }: { title: string; open: boolean; children: ReactNode }) {
  const [first] = useState(open)
  return <details className="group" open={first}><summary>{title}</summary><div>{children}</div></details>
}

/** Secret is a value that can be replaced or removed, but not read. */
function Secret({ label, value, change, lines }: { label: string; value: Hidden; change: (v: Hidden) => void; lines?: number }) {
  if (value.set && value.value === null) return (
    <div className="field">
      <span className="label">{label}</span>
      <div className="row"><span className="grey">saved, not shown</span>
        <button type="button" aria-label={`Replace ${label}`} onClick={() => change({ set: true, value: '' })}>Replace</button>
        <button type="button" aria-label={`Remove ${label}`} onClick={() => change({ set: false, value: null })}>Remove</button>
      </div>
    </div>
  )
  return <Text label={label} {...(lines ? { lines } : {})} value={value.value ?? ''} onChange={(v) => change({ set: v !== '', value: v })} />
}

function Headers({ list, change }: { list: Form['headers']; change: (l: Form['headers']) => void }) {
  const at = (i: number, h: Form['headers'][number]) => change(list.map((o, n) => (n === i ? h : o)))
  return (
    <fieldset>
      <legend>Headers</legend>
      {list.map((h, i) => (
        <div className="row" key={i}>
          <input aria-label={`Name of header ${i + 1}`} placeholder="Name" value={h.name} readOnly={h.value === null} onChange={(e) => at(i, { ...h, name: e.target.value })} />
          {h.value === null ? <><span className="grey">saved, not shown</span><button type="button" aria-label={`Replace ${h.name}`} onClick={() => at(i, { ...h, value: '' })}>Replace</button></>
            : <input aria-label={`Value of header ${i + 1}`} placeholder="Value" value={h.value} onChange={(e) => at(i, { ...h, value: e.target.value })} />}
          <button type="button" aria-label={`Remove header ${h.name || i + 1}`} onClick={() => change(list.filter((_, n) => n !== i))}>Remove</button>
        </div>
      ))}
      <button type="button" onClick={() => change([...list, { name: '', value: '' }])}>Add a header</button>
    </fieldset>
  )
}

function Pairs({ title, names, list, change }: { title: string; names: string; list: Pair[]; change: (l: Pair[]) => void }) {
  const at = (i: number, p: Pair) => change(list.map((o, n) => (n === i ? p : o)))
  return (
    <fieldset>
      <legend>{title}</legend>
      {list.map((p, i) => (
        <div className="row" key={i}>
          <input aria-label={`${title}: ${names} ${i + 1}`} placeholder={names} value={p.name} onChange={(e) => at(i, { ...p, name: e.target.value })} />
          <input aria-label={`${title}: value ${i + 1}`} placeholder="Value" value={p.value} onChange={(e) => at(i, { ...p, value: e.target.value })} />
          <button type="button" aria-label={`Remove ${p.name || i + 1}`} onClick={() => change(list.filter((_, n) => n !== i))}>Remove</button>
        </div>
      ))}
      <button type="button" onClick={() => change([...list, { name: '', value: '' }])}>Add</button>
    </fieldset>
  )
}

/** Try runs the check from every node before it is saved. */
function Try({ org, form }: { org: Org; form: () => Form }) {
  const [results, setResults] = useState<Trial[] | null>(null)
  const act = useAction()
  return (
    <section className="try" aria-live="polite">
      <button type="button" disabled={act.busy} onClick={() => act.run(async () => {
        setResults(null)
        setResults((await call<{ results: Trial[] }>('POST', inOrg(org.id, 'test'), form())).results)
      })}>{act.busy ? 'Testing…' : 'Test now'}</button>
      <span className="grey">Runs it once from every node, without saving or alerting.</span>
      {act.error && <Problem>{act.error}</Problem>}
      {results && (
        <ul className="list">
          {results.map((r) => (
            <li key={r.node}>
              <div><strong>{r.node}</strong>
                <span className={r.run?.failure ? 'red bold' : 'bold'}> {r.missing ?? (r.refused ? 'not tested' : r.run?.failure ? (r.run.failure === 'unable' ? 'could not test' : 'failed') : r.slow ? 'passed, but slow' : 'passed')}</span>
                <small>{r.refused ?? r.run?.error}</small>
              </div>
              {r.run && <small>{[r.run.status ? `status ${r.run.status}` : '', ms(r.run.timing.total), r.certificate ? `certificate from ${r.certificate.issuer}, ${left(r.certificate.expires, r.run.at)} left` : ''].filter(Boolean).join(' · ')}</small>}
            </li>
          ))}
        </ul>
      )}
      {results && <p className="grey">{plural(results.filter((r) => r.run && !r.run.failure).length, 'node')} of {results.length} passed.</p>}
    </section>
  )
}
