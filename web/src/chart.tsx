import { type KeyboardEvent, type PointerEvent, useEffect, useRef, useState } from 'react'
import type { Check, Point } from './api.ts'
import { day, hour, ms, percent, plural, slot } from './format.ts'
import { bands, line, marks, pick, spread, ticks } from './graph.ts'
import { scrolls } from './ui.tsx'

export interface Line { name: string; points: Point[]; color: string; what: 0 | 1 }

const TOP = 12
const HEIGHT = 230
const FAILS = 26 // the lane below, for failed runs
const LEFT = 52

/** Chart shows response times. Failed runs have a lane of their own, because they have none. */
export function Chart({ lines, all, from, step, limit, title }: { lines: Line[]; all: Point[]; from: number; step: number; limit?: number | undefined; title: string }) {
  const box = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(800)
  const [at, setAt] = useState<number | null>(null)
  useEffect(() => {
    const o = new ResizeObserver(([e]) => setWidth(Math.max(e!.contentRect.width, 240)))
    o.observe(box.current!)
    return () => o.disconnect()
  }, [])

  const slots = all.length
  const right = width < 560 ? 12 : 116
  const plot = width - LEFT - right
  const highest = Math.max(0, ...lines.flatMap((l) => pick(l.points, l.what).map((v) => v ?? 0)))
  const showLimit = limit !== undefined && limit > 0 && limit < Math.max(highest, 1) * 4
  const scale = ticks(Math.max(highest * 1.05, showLimit ? limit * 1.05 : 0))
  const top = scale.at(-1)!
  const x = (i: number) => LEFT + ((i + 0.5) / slots) * plot
  const edge = (i: number) => LEFT + (i / slots) * plot
  const y = (v: number) => TOP + HEIGHT * (1 - v / top)
  const base = TOP + HEIGHT
  const lane = base + 8
  const labels = marks(from, step, slots, Math.max(Math.floor(plot / 90), 2))
  const failed = bands(all)
  const anyFailed = all.some((p) => p && p[3] < p[2])

  // Names beside the last values, if there is room. The legend has them too.
  const ends = right > 50 ? lines.flatMap((l) => {
    const v = pick(l.points, l.what).findLast((v) => v !== null)
    return v === undefined || v === null ? [] : [{ name: l.name, at: y(v) }]
  }) : []
  if (right > 50 && showLimit) ends.push({ name: 'Slow limit', at: y(limit) })
  const places = spread(ends.map((e) => e.at), 16, base)

  const move = (e: PointerEvent<SVGSVGElement>) => {
    const i = Math.floor(((e.clientX - e.currentTarget.getBoundingClientRect().left - LEFT) / plot) * slots)
    setAt(Math.min(Math.max(i, 0), slots - 1))
  }
  const key = (e: KeyboardEvent) => {
    const by = { ArrowLeft: -1, ArrowRight: 1, PageUp: -10, PageDown: 10, Home: -slots, End: slots }[e.key]
    if (e.key === 'Escape') setAt(null)
    if (by === undefined) return
    e.preventDefault()
    setAt((n) => Math.min(Math.max(n === null ? (by > 0 ? 0 : slots - 1) : n + by, 0), slots - 1))
  }
  const now = at === null ? null : all[at] ?? null
  return (
    <figure className="chart" ref={box}>
      {lines.length > 1 && (
        <ul className="legend">
          {lines.map((l) => <li key={l.name}><svg width="18" height="10" aria-hidden="true"><path d="M1 5h16" stroke={l.color} strokeWidth="3" /></svg>{l.name}</li>)}
        </ul>
      )}
      <div className="plot" tabIndex={0} role="group" aria-label={`${title}. Use the arrow keys to read the values.`} onKeyDown={key} onBlur={() => setAt(null)}>
        <svg width={width} height={lane + FAILS + 24} aria-hidden="true" onPointerMove={move} onPointerDown={move} onPointerLeave={() => setAt(null)}>
          {scale.map((v) => (
            <g key={v}>
              <path d={`M${LEFT} ${y(v)}h${plot}`} stroke="var(--line)" />
              <text x={LEFT - 8} y={y(v) + 4} textAnchor="end">{v === top ? ms(v) : v >= 1000 ? ms(v) : +v.toFixed(2)}</text>
            </g>
          ))}
          {failed.map((b) => <rect key={b.from} x={edge(b.from)} width={Math.max(edge(b.to) - edge(b.from), 2)} y={TOP} height={HEIGHT} fill="var(--red)" opacity=".16" />)}
          {showLimit && <path d={`M${LEFT} ${y(limit)}h${plot}`} stroke="var(--red)" strokeWidth="1.5" strokeDasharray="5 5" />}
          {[...lines].reverse().map((l) => <path key={l.name} d={line(pick(l.points, l.what), x, y)} fill="none" stroke={l.color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />)}
          {ends.map((e, i) => <text key={e.name} x={width - right + 10} y={places[i]! + 4} className="name">{e.name}</text>)}
          <path d={`M${LEFT} ${lane + FAILS}h${plot}`} stroke="var(--line)" />
          {all.map((p, i) => p && p[3] < p[2] && (
            <rect key={i} x={edge(i)} width={Math.max(plot / slots - (plot / slots > 4 ? 1 : 0), 1.5)} height={Math.max((1 - p[3] / p[2]) * FAILS, 3)} y={lane + FAILS - Math.max((1 - p[3] / p[2]) * FAILS, 3)} fill="var(--red)" />
          ))}
          <text x={LEFT - 8} y={lane + FAILS - 6} textAnchor="end">Failed</text>
          {!anyFailed && <text x={LEFT + 6} y={lane + FAILS - 6}>none</text>}
          {labels.map((i) => {
            const t = from + i * step
            const midnight = new Date(t).getHours() === 0
            return <text key={i} x={edge(i)} y={lane + FAILS + 18} textAnchor="middle">{step * slots > 90_000_000 || midnight ? day(t) : hour(t)}</text>
          })}
          {at !== null && (
            <g>
              <path d={`M${x(at)} ${TOP}V${lane + FAILS}`} stroke="var(--ink)" />
              {lines.map((l) => {
                const v = pick(l.points, l.what)[at]
                return v !== null && v !== undefined && <circle key={l.name} cx={x(at)} cy={y(v)} r="4.5" fill={l.color} stroke="var(--bg)" strokeWidth="2" />
              })}
            </g>
          )}
        </svg>
        <div className="tip" role="status" hidden={at === null} style={at === null ? {} : x(at) > width / 2 ? { right: width - x(at) + 12 } : { left: x(at) + 12 }}>
          {at !== null && (
            <>
              <strong>{slot(from + at * step, step)}</strong>
              {!now ? <div>no results</div> : lines.map((l) => {
                const v = pick(l.points, l.what)[at]
                return <div key={l.name}><i style={{ background: l.color }} />{l.name} <b>{v === null || v === undefined ? '–' : ms(v)}</b></div>
              })}
              {now && <div>{now[2] === now[3] ? `${plural(now[2], 'run')}, none failed` : `${now[2] - now[3]} of ${plural(now[2], 'run')} failed`}</div>}
            </>
          )}
        </div>
      </div>
    </figure>
  )
}

/** ChartTable has the same numbers as text. */
export function ChartTable({ lines, all, from, step }: { lines: Line[]; all: Point[]; from: number; step: number }) {
  const [open, setOpen] = useState(false)
  return (
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>Show these numbers as a table</summary>
      {open && (
        <div {...scrolls('Response times')}>
          <table>
            <thead><tr><th scope="col">Time</th>{lines.map((l) => <th scope="col" key={l.name} className="num">{l.name}</th>)}<th scope="col" className="num">Successful runs</th></tr></thead>
            <tbody>
              {all.map((p, i) => p && (
                <tr key={i}>
                  <th scope="row">{slot(from + i * step, step)}</th>
                  {lines.map((l) => {
                    const v = pick(l.points, l.what)[i]
                    return <td key={l.name} className="num">{v === null || v === undefined ? '–' : ms(v)}</td>
                  })}
                  <td className="num">{percent(p[3], p[2])}</td>
                </tr>
              )).reverse()}
            </tbody>
          </table>
        </div>
      )}
    </details>
  )
}

/** Bars shows the last 24 hours of a check in a list, one bar for each hour. */
export function Bars({ check, from, step }: { check: Check; from: number; step: number }) {
  const W = 12
  const H = 32
  const top = Math.max(1, ...check.points.map((p) => (p && p[3] > 0 ? p[0] : 0)))
  const failed = check.points.filter((p) => p && p[3] < p[2]).length
  const label = check.runs === 0 ? 'No results in the last 24 hours'
    : `Last 24 hours: ${percent(check.good, check.runs)} successful, median ${ms(check.median)}` + (failed ? `, failures in ${plural(failed, 'hour')}` : '')
  return (
    <svg className="bars" viewBox={`0 0 ${check.points.length * W} ${H}`} preserveAspectRatio="none" role="img" aria-label={label}>
      {check.points.map((p, i) => {
        if (!p) return <rect key={i} x={i * W} y={H - 1.5} width={W - 2} height="1.5" fill="var(--line)" />
        const bad = 1 - p[3] / p[2]
        const height = p[3] > 0 ? Math.max((p[0] / top) * H * 0.62, 3) : 0
        const red = bad > 0 ? Math.max(bad * H, 5) : 0
        return (
          <g key={i}>
            <title>{`${slot(from + i * step, step)}: ${p[3] ? `median ${ms(p[0])}, ` : ''}${bad ? `${p[2] - p[3]} of ${p[2]} runs failed` : `${plural(p[2], 'run')}, none failed`}`}</title>
            <rect x={i * W} y="0" width={W} height={H} fill="transparent" />
            <rect x={i * W} y={H - height} width={W - 2} height={height} fill="var(--ink)" />
            {red > 0 && <rect x={i * W} y={bad === 1 ? 0 : Math.max(H - height - red - 1, 0)} width={W - 2} height={bad === 1 ? H : Math.min(red, H - height - 1)} fill="var(--red)" />}
          </g>
        )
      })}
    </svg>
  )
}
