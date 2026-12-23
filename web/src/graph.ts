import type { Point } from './api.ts'

/** ticks returns round numbers from 0 to at least max, few enough to read. */
export function ticks(max: number): number[] {
  const top = Math.max(max, 1)
  const size = 10 ** Math.floor(Math.log10(top / 4))
  const step = [1, 2, 2.5, 5, 10].map((n) => n * size).find((n) => top / n <= 4) ?? 10 * size
  const out: number[] = []
  for (let n = 0; ; n++) {
    out.push(+(n * step).toPrecision(12))
    if (n * step >= top) return out
  }
}

/** line draws a series and leaves a gap where there is no value. */
export function line(values: (number | null)[], x: (slot: number) => number, y: (value: number) => number): string {
  let out = ''
  let open = false
  values.forEach((v, i) => {
    if (v === null) {
      open = false
      return
    }
    const at = `${x(i).toFixed(1)} ${y(v).toFixed(1)}`
    const alone = !open && (values[i + 1] ?? null) === null
    out += open ? `L${at}` : alone ? `M${at}h.01` : `M${at}` // a round dot for a single value
    open = true
  })
  return out
}

/** values of a graph: 0 the median, 1 the 95th percentile. Without a good run there is none. */
export const pick = (points: Point[], what: 0 | 1) => points.map((p) => (p && p[3] > 0 ? p[what] : null))

export interface Band { from: number; to: number }

/** bands joins neighbouring slots in which every run failed. */
export function bands(points: Point[]): Band[] {
  const out: Band[] = []
  points.forEach((p, i) => {
    if (!p || p[2] === 0 || p[3] > 0) return
    const last = out.at(-1)
    if (last && last.to === i) last.to = i + 1
    else out.push({ from: i, to: i + 1 })
  })
  return out
}

/** marks picks slots for labels below a graph, at round local times. */
export function marks(from: number, step: number, slots: number, most: number): number[] {
  const HOUR = 3_600_000
  const total = (step * slots) / HOUR
  const every = [1, 2, 3, 4, 6, 12, 24, 48, 72, 120, 168, 336, 720, 1440, 2160].find((h) => total / h <= most) ?? 4320
  const out: number[] = []
  let last = ''
  for (let i = 0; i < slots; i++) {
    const t = new Date(from + i * step)
    const hours = Math.floor((t.getTime() - t.getTimezoneOffset() * 60_000) / HOUR)
    const group = String(Math.floor(hours / every))
    if (last !== '' && group !== last) out.push(i)
    last = group
  }
  return out
}

/** spread moves labels apart that would overlap, and keeps their order. */
export function spread(at: number[], gap: number, max: number): number[] {
  const order = at.map((_, i) => i).sort((a, b) => at[a]! - at[b]!)
  const out = [...at]
  order.forEach((n, i) => {
    if (i > 0) out[n] = Math.max(out[n]!, out[order[i - 1]!]! + gap)
  })
  for (let i = order.length - 1, limit = max; i >= 0; i--, limit -= gap) out[order[i]!] = Math.min(out[order[i]!]!, limit)
  return out
}
