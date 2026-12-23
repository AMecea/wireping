import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Point } from '../src/api.ts'
import { bands, line, marks, pick, spread, ticks } from '../src/graph.ts'
import { href, parse } from '../src/route.ts'

test('ticks are round, start at 0 and cover everything', () => {
  assert.deepEqual(ticks(870), [0, 250, 500, 750, 1000])
  assert.deepEqual(ticks(0), [0, 0.25, 0.5, 0.75, 1])
  for (const max of [0.3, 7, 42, 199, 200, 201, 5400, 61_000]) {
    const t = ticks(max)
    assert.ok(t.at(-1)! >= max && t.length >= 3 && t.length <= 6, `${max}: ${t}`)
  }
})

const good = (median: number): Point => [median, median * 2, 10, 10]
const failed: Point = [0, 0, 10, 0]
const partly: Point = [50, 60, 10, 4]

test('a line has gaps where there is no result', () => {
  const values = pick([good(1), good(2), null, failed, good(3), partly], 0)
  assert.deepEqual(values, [1, 2, null, null, 3, 50])
  const id = (n: number) => n
  assert.equal(line(values, id, id), 'M0.0 1.0L1.0 2.0M4.0 3.0L5.0 50.0')
  assert.equal(line([null, 4, null], id, id), 'M1.0 4.0h.01') // a single value is still visible
  assert.equal(line([], id, id), '')
})

test('failed slots are joined, gaps without runs are not failures', () => {
  assert.deepEqual(bands([failed, failed, good(1), null, failed, partly]), [{ from: 0, to: 2 }, { from: 4, to: 5 }])
})

test('labels below a graph', () => {
  const HOUR = 3_600_000
  const from = new Date(2026, 11, 22, 14, 15).getTime()
  const day = marks(from, HOUR / 4, 96, 6)
  assert.ok(day.length >= 4 && day.length <= 7)
  for (const i of day) assert.equal(new Date(from + (i * HOUR) / 4).getMinutes(), 0)
  assert.ok(marks(from, 24 * HOUR, 365, 6).length <= 7)
  assert.ok(marks(from, HOUR, 168, 8).every((i) => new Date(from + i * HOUR).getHours() === 0 || i > 0))
})

test('labels beside a graph do not overlap', () => {
  assert.deepEqual(spread([10, 12, 100], 14, 200), [10, 24, 100])
  assert.deepEqual(spread([198, 199], 14, 200), [186, 200])
  assert.deepEqual(spread([50, 40], 14, 200), [54, 40])
})

test('addresses', () => {
  const to = href(['acme', 'checks', 'a/b c'], { range: '7d', from: '' })
  assert.equal(to, '#/acme/checks/a%2Fb%20c?range=7d')
  const r = parse(to)
  assert.deepEqual(r.path, ['acme', 'checks', 'a/b c'])
  assert.equal(r.query.get('range'), '7d')
  assert.deepEqual(parse('').path, [])
  assert.deepEqual(parse('#/%E0%A4%A').path, ['%E0%A4%A']) // broken, but no reason to fail
})
