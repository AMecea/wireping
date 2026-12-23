// How numbers and times are written.

export function ms(n: number): string {
  if (n >= 10_000) return `${(n / 1000).toFixed(0)} s`
  if (n >= 1000) return `${+(n / 1000).toFixed(1)} s`
  if (n < 10) return `${+n.toFixed(1)} ms`
  return `${Math.round(n)} ms`
}

/** percent never rounds a failure away: 100% means that every run was good. */
export function percent(good: number, runs: number): string {
  if (runs === 0) return 'no data'
  if (good === runs) return '100%'
  if (good === 0) return '0%'
  const p = Math.floor((good / runs) * 10_000) / 100
  return `${p.toFixed(p >= 99 ? 2 : 1)}%`
}

/** span writes a duration with its two largest units. */
export function span(n: number): string {
  const s = Math.max(Math.round(n / 1000), 0)
  if (s < 60) return `${s} s`
  const m = Math.floor(s / 60)
  if (m < 60) return s % 60 && m < 10 ? `${m} min ${s % 60} s` : `${m} min`
  const h = Math.floor(m / 60)
  if (h < 48) return m % 60 ? `${h} h ${m % 60} min` : `${h} h`
  return `${Math.floor(h / 24)} days`
}

export function ago(at: number, now: number): string {
  return now - at < 5000 ? 'just now' : `${span(now - at)} ago`
}

const format = (o: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat('en-GB', o)
const full = format({ day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })
const withSeconds = format({ day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' })
const dateOnly = format({ day: 'numeric', month: 'short', year: 'numeric' })
const short = format({ day: 'numeric', month: 'short' })
const clock = format({ hour: '2-digit', minute: '2-digit' })

export const time = (at: number) => full.format(at)
export const second = (at: number) => withSeconds.format(at)
export const date = (at: number) => dateOnly.format(at)
export const day = (at: number) => short.format(at)
export const hour = (at: number) => clock.format(at)

const DAY = 86_400_000

/** slot names the part of a graph that begins at a time. */
export function slot(at: number, step: number): string {
  if (step >= DAY) return `${short.format(at)} – ${short.format(at + step)}`
  return `${short.format(at)}, ${clock.format(at)} – ${clock.format(at + step)}`
}

export function daysLeft(expires: number, now: number): number {
  return Math.floor((expires - now) / DAY)
}

export function left(expires: number, now: number): string {
  if (expires <= now) return 'expired'
  const n = daysLeft(expires, now)
  return n === 0 ? 'less than a day' : n === 1 ? '1 day' : `${n} days`
}

export const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`

export const kinds: Record<string, string> = {
  down: 'Down', certificate: 'Invalid certificate', certificate_expiry: 'Certificate ends soon', slow: 'Slow', offline: 'Node offline',
}
