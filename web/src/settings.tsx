import { type ReactNode, useState } from 'react'
import { call, inOrg, type Org, type Settings as Data } from './api.ts'
import { plural } from './format.ts'
import { useData } from './live.ts'
import { Choose, Confirm, Page, Problem, Select, Show, Text, useAction } from './ui.tsx'

type Change = (edit: object) => Promise<void>

export function Settings({ org, canLimit }: { org: Org; canLimit: boolean }) {
  const found = useData<Data>(inOrg(org.id, 'settings'))
  const change: Change = async (edit) => {
    await call('POST', inOrg(org.id, 'edit'), edit)
    found.reload()
  }
  return (
    <Page title="Settings">
      <Show from={found}>
        {(d) => {
          const all = d.destinations.map((x): [string, string] => [x.name, x.name])
          return (
            <>
              <Destinations d={d} change={change} />
              {all.length > 0 && <Saved title="Where alerts go" key={'alerts' + d.alerts} value={d.alerts} save={(alerts) => change({ alerts })}
                about="For checks without destinations of their own, unless a tag says otherwise.">
                {(value, set) => <Choose label="Destinations" options={all} on={(v) => value.includes(v)} toggle={(v) => set(value.includes(v) ? value.filter((o) => o !== v) : [...value, v])} />}
              </Saved>}
              <Tags d={d} all={all} change={change} />
              <Secrets d={d} change={change} />
              <Saved title="Name of the organization" key={'name' + d.name} value={d.name} save={(name) => change({ name })}>
                {(value, set) => <Text label="Name" value={value} onChange={set} required />}
              </Saved>
              <Limits d={d} canLimit={canLimit} change={change} />
            </>
          )
        }}
      </Show>
    </Page>
  )
}

/** Saved is a part of the page with a save button of its own. */
function Saved<T>({ title, about, value, save, children }: { title: string; about?: ReactNode; value: T; save: (v: T) => Promise<unknown>; children: (value: T, set: (v: T) => void) => ReactNode }) {
  const [now, set] = useState(value)
  const act = useAction()
  const changed = JSON.stringify(now) !== JSON.stringify(value)
  return (
    <section>
      <h2>{title}</h2>
      {about && <p>{about}</p>}
      <form onSubmit={(e) => { e.preventDefault(); act.run(() => save(now)) }}>
        {children(now, set)}
        {act.error && <Problem>{act.error}</Problem>}
        {changed && <div className="row"><button className="main" disabled={act.busy}>Save</button><button type="button" onClick={() => { act.clear(); set(value) }}>Undo</button></div>}
      </form>
    </section>
  )
}

const types: [string, string][] = [['slack', 'Slack'], ['pagerduty', 'PagerDuty'], ['telegram', 'Telegram']]
const secrets: Record<string, [string, string]> = {
  slack: ['Webhook address', 'From an incoming webhook in Slack, such as https://hooks.slack.com/services/…'],
  pagerduty: ['Integration key', 'From an Events API v2 integration'],
  telegram: ['Bot token', 'From @BotFather in Telegram, such as 123456:ABC-DEF…'],
}

function Destinations({ d, change }: { d: Data; change: Change }) {
  const empty = { name: '', type: 'slack', region: '', chat: '', value: '' }
  const [form, setForm] = useState<typeof empty | null>(null)
  const act = useAction()
  const known = form && d.destinations.find((x) => x.name === form.name && x.type === form.type)
  const [secret, hint] = secrets[form?.type ?? 'slack']!
  return (
    <section>
      <h2>Alert destinations</h2>
      <ul className="list">
        {d.destinations.map((x) => (
          <li key={x.name}>
            <div><strong>{x.name}</strong><small>{types.find(([t]) => t === x.type)?.[1] ?? x.type}{x.region && `, ${x.region}`}{x.chat && `, ${x.chat}`}</small></div>
            <div className="row">
              <button type="button" onClick={() => { act.clear(); setForm({ name: x.name, type: x.type, region: x.region ?? '', chat: x.chat ?? '', value: '' }) }}>Change</button>
              <Confirm button="Remove" title={`Remove ${x.name}?`} action={() => change({ destination: { name: x.name, type: x.type, region: '', chat: '', value: null, remove: true } })}><p>Nothing may use it any more.</p></Confirm>
            </div>
          </li>
        ))}
        {d.destinations.length === 0 && <li className="grey">None yet, so nobody gets alerts.</li>}
      </ul>
      {!form ? <button type="button" onClick={() => { act.clear(); setForm(empty) }}>Add a destination</button> : (
        <form className="card" onSubmit={async (e) => {
          e.preventDefault()
          if (await act.run(() => change({ destination: { ...form, region: form.type === 'pagerduty' ? form.region : '', chat: form.type === 'telegram' ? form.chat : '', value: form.value || null, remove: false } }))) setForm(null)
        }}>
          <Text label="Name" value={form.name} onChange={(name) => setForm({ ...form, name })} required />
          <Select label="Type" value={form.type} onChange={(type) => setForm({ ...form, type })} options={types} />
          <Text label={secret} type="password" autoComplete="new-password" value={form.value} onChange={(value) => setForm({ ...form, value })} required={!known}
            hint={known ? 'Leave this empty to keep the current one. It cannot be shown.' : hint} />
          {form.type === 'telegram' && <Text label="Chat ID" value={form.chat} onChange={(chat) => setForm({ ...form, chat })} required hint="Such as -1001234567890, or the @name of a public group or channel. The bot has to be in it." />}
          {form.type === 'pagerduty' && <Select label="Region" value={form.region} onChange={(region) => setForm({ ...form, region })} options={[['', 'US'], ['eu', 'EU']]} />}
          {act.error && <Problem>{act.error}</Problem>}
          <div className="row"><button className="main" disabled={act.busy}>Save</button><button type="button" onClick={() => setForm(null)}>Cancel</button></div>
        </form>
      )}
    </section>
  )
}

function Tags({ d, all, change }: { d: Data; all: [string, string][]; change: Change }) {
  if (d.tags.length === 0) return null
  return (
    <section>
      <h2>Tags</h2>
      <p>Pausing a tag stops all its checks. A check gets its tags on its own page.</p>
      <ul className="list">
        {d.tags.map((t) => <TagRow key={t.tag} t={t} all={all} change={change} />)}
      </ul>
    </section>
  )
}

function TagRow({ t, all, change }: { t: Data['tags'][number]; all: [string, string][]; change: Change }) {
  const act = useAction()
  const save = (alerts: string[], paused: boolean) => act.run(() => change({ tag: { tag: t.tag, alerts, paused } }))
  return (
    <li>
      <div><strong>{t.tag}</strong>{t.paused && <span className="bold"> paused</span>}<small>{plural(t.checks, 'check')}</small>{act.error && <Problem>{act.error}</Problem>}</div>
      <div className="row">
        {all.length > 0 && <Choose label={`Alerts of ${t.tag} go to`} options={[['', 'Usual alerts'], ...all]} on={(v) => (v === '' ? t.alerts.length === 0 : t.alerts.includes(v))}
          toggle={(v) => save(v === '' ? [] : t.alerts.includes(v) ? t.alerts.filter((o) => o !== v) : [...t.alerts, v], t.paused)} />}
        <button type="button" disabled={act.busy} onClick={() => save(t.alerts, !t.paused)}>{t.paused ? 'Resume' : 'Pause'}</button>
      </div>
    </li>
  )
}

function Secrets({ d, change }: { d: Data; change: Change }) {
  const [name, setName] = useState('')
  const [value, setValue] = useState('')
  const act = useAction()
  return (
    <section>
      <h2>Secrets</h2>
      <p>Checks use them as <code>{'${secret:name}'}</code> in headers, sign-in data and the body. They can be replaced, but never shown again.</p>
      <ul className="list">
        {d.secrets.map((s) => (
          <li key={s}>
            <div><strong>{s}</strong></div>
            <div className="row">
              <button type="button" onClick={() => { setName(s); setValue(''); document.getElementById('secret')?.querySelector<HTMLInputElement>('input[type=password]')?.focus() }}>Replace</button>
              <Confirm button="Remove" title={`Remove the secret ${s}?`} action={() => change({ secret: { name: s, value: null } })}><p>No check may use it any more.</p></Confirm>
            </div>
          </li>
        ))}
      </ul>
      <form id="secret" className="inline-form" onSubmit={async (e) => {
        e.preventDefault()
        if (await act.run(() => change({ secret: { name, value } }))) { setName(''); setValue('') }
      }}>
        <Text label="Name" value={name} onChange={setName} required pattern="[A-Za-z0-9_\-]+" />
        <Text label={d.secrets.includes(name) ? 'New value' : 'Value'} type="password" autoComplete="new-password" value={value} onChange={setValue} required />
        <button className="main" disabled={act.busy}>{d.secrets.includes(name) ? 'Replace' : 'Add'}</button>
      </form>
      {act.error && <Problem>{act.error}</Problem>}
    </section>
  )
}

function Limits({ d, canLimit, change }: { d: Data; canLimit: boolean; change: Change }) {
  if (!canLimit) return (
    <section>
      <h2>Limits</h2>
      <dl className="facts">
        <dt>Checks</dt><dd>{d.count} of {d.limits.checks}</dd>
        <dt>Shortest interval</dt><dd>{d.limits.minInterval}</dd>
        <dt>Internal networks</dt><dd>{d.limits.allowPrivate.join(', ') || 'none'}</dd>
      </dl>
      <p className="grey">Only a platform admin can change these, because they decide what the nodes can reach.</p>
    </section>
  )
  const value = { checks: String(d.limits.checks), minInterval: d.limits.minInterval, allowPrivate: d.limits.allowPrivate.join('\n') }
  return (
    <Saved title="Limits" key={'limits' + JSON.stringify(value)} value={value} about={`Set by platform admins. There are ${plural(d.count, 'check')} now.`}
      save={(v) => change({ limits: { checks: Number(v.checks) || 0, minInterval: v.minInterval, allowPrivate: v.allowPrivate.split(/[\s,]+/).filter(Boolean) } })}>
      {(v, set) => (
        <>
          <Text label="Checks" type="number" value={v.checks} onChange={(checks) => set({ ...v, checks })} required />
          <Text label="Shortest interval" hint="Such as 30s or 5m" value={v.minInterval} onChange={(minInterval) => set({ ...v, minInterval })} />
          <Text label="Internal networks that checks may reach" hint="One in each line, such as 10.0.5.0/24. Its admins can then send requests to everything in there from all nodes." lines={3} value={v.allowPrivate} onChange={(allowPrivate) => set({ ...v, allowPrivate })} />
        </>
      )}
    </Saved>
  )
}
