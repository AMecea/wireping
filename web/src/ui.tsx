import { type ReactNode, useEffect, useId, useRef, useState } from 'react'
import type { Loaded } from './live.ts'

/** Page is the frame of every page. Opening one moves the focus to its title, so
 * that screen readers notice. */
export function Page({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  const h1 = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    document.title = `${title} – WirePing`
    h1.current?.focus({ preventScroll: true })
    scrollTo(0, 0)
  }, [title])
  return (
    <>
      <div className="head"><h1 ref={h1} tabIndex={-1}>{title}</h1>{aside}</div>
      {children}
    </>
  )
}

/** Show waits for data. After that it stays, even when the node cannot be reached. */
export function Show<T>({ from, children }: { from: Loaded<T>; children: (data: T) => ReactNode }) {
  if (from.data === undefined) return from.error ? <Problem>{from.error}</Problem> : <p className="grey" role="status">Loading…</p>
  return (
    <>
      {from.error && <Problem>{from.error} This page may be out of date.</Problem>}
      {children(from.data)}
    </>
  )
}

export function Problem({ children }: { children: ReactNode }) {
  return <p className="problem" role="alert">{children}</p>
}

export function Note({ children }: { children: ReactNode }) {
  return <p className="note">{children}</p>
}

/** useAction runs a change, and keeps the reason when it is refused. */
export function useAction(): { busy: boolean; error: string; run: (f: () => Promise<unknown>) => Promise<boolean>; clear: () => void } {
  const [state, set] = useState({ busy: false, error: '' })
  return {
    ...state,
    clear: () => set({ busy: false, error: '' }),
    run: async (f) => {
      set({ busy: true, error: '' })
      try {
        await f()
        set({ busy: false, error: '' })
        return true
      } catch (e) {
        set({ busy: false, error: (e as Error).message })
        return false
      }
    },
  }
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: (id: string, describe: string | undefined) => ReactNode }) {
  const id = useId()
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children(id, hint ? id + 'h' : undefined)}
      {hint && <small id={id + 'h'}>{hint}</small>}
    </div>
  )
}

interface TextProps {
  label: string; hint?: ReactNode; value: string; onChange: (v: string) => void
  type?: string; placeholder?: string; autoComplete?: string; required?: boolean; minLength?: number; maxLength?: number; lines?: number; pattern?: string
}

export function Text({ label, hint, value, onChange, lines, type = 'text', autoComplete = 'off', ...rest }: TextProps) {
  return (
    <Field label={label} hint={hint}>
      {(id, describe) => lines
        ? <textarea id={id} aria-describedby={describe} rows={lines} value={value} spellCheck={false} onChange={(e) => onChange(e.target.value)} {...rest} />
        : <input id={id} aria-describedby={describe} type={type} value={value} autoComplete={autoComplete} spellCheck={false} autoCapitalize="none" onChange={(e) => onChange(e.target.value)} {...rest} />}
    </Field>
  )
}

export function Select({ label, hint, value, onChange, options }: { label: string; hint?: ReactNode; value: string; onChange: (v: string) => void; options: [value: string, text: string][] }) {
  return (
    <Field label={label} hint={hint}>
      {(id, describe) => (
        <select id={id} aria-describedby={describe} value={value} onChange={(e) => onChange(e.target.value)}>
          {options.map(([v, text]) => <option key={v} value={v}>{text}</option>)}
        </select>
      )}
    </Field>
  )
}

export function Tick({ label, checked, onChange }: { label: ReactNode; checked: boolean; onChange: (v: boolean) => void }) {
  return <label className="tick"><input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} /> <span>{label}</span></label>
}

/** Choose is a row of buttons of which one or several are on. */
export function Choose({ label, options, on, toggle }: { label: string; options: [value: string, text: string][]; on: (v: string) => boolean; toggle: (v: string) => void }) {
  return (
    <div className="choose" role="group" aria-label={label}>
      {options.map(([v, text]) => <button key={v} type="button" aria-pressed={on(v)} onClick={() => toggle(v)}>{text}</button>)}
    </div>
  )
}

/** Confirm asks before something that cannot be undone. */
export function Confirm({ button, title, children, action, danger = true }: { button: string; title: string; children: ReactNode; action: () => Promise<unknown>; danger?: boolean }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const act = useAction()
  const id = useId()
  return (
    <>
      <button type="button" className={danger ? 'danger' : ''} onClick={() => { act.clear(); dialog.current?.showModal() }}>{button}</button>
      <dialog ref={dialog} aria-labelledby={id}>
        <h2 id={id}>{title}</h2>
        {children}
        {act.error && <Problem>{act.error}</Problem>}
        <div className="row">
          <button type="button" className={danger ? 'danger' : 'main'} disabled={act.busy} onClick={async () => { if (await act.run(action)) dialog.current?.close() }}>{button}</button>
          <button type="button" onClick={() => dialog.current?.close()}>Cancel</button>
        </div>
      </dialog>
    </>
  )
}

/** scrolls is for around a wide table: phones scroll it sideways, and so do the arrow keys. */
export const scrolls = (what: string) => ({ className: 'scroll', role: 'region', tabIndex: 0, 'aria-label': what })

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>
}
