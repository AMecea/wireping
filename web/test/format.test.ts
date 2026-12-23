import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ago, daysLeft, left, ms, percent, slot, span } from '../src/format.ts'

test('response times', () => {
  const want: [number, string][] = [[0.5, '0.5 ms'], [3, '3 ms'], [3.4, '3.4 ms'], [184.4, '184 ms'], [999.6, '1000 ms'], [1234, '1.2 s'], [2000, '2 s'], [12_345, '12 s']]
  for (const [n, text] of want) assert.equal(ms(n), text)
})

test('uptime never rounds a failure away', () => {
  assert.equal(percent(0, 0), 'no data')
  assert.equal(percent(2880, 2880), '100%')
  assert.equal(percent(999_999, 1_000_000), '99.99%')
  assert.equal(percent(2879, 2880), '99.96%')
  assert.equal(percent(1, 3), '33.3%')
  assert.equal(percent(0, 3), '0%')
})

test('durations', () => {
  const want: [number, string][] = [[-5, '0 s'], [59_000, '59 s'], [61_000, '1 min 1 s'], [600_000, '10 min'], [3_600_000, '1 h'], [5_400_000, '1 h 30 min'], [49 * 3_600_000, '2 days']]
  for (const [n, text] of want) assert.equal(span(n), text)
  assert.equal(ago(1000, 2000), 'just now')
  assert.equal(ago(0, 60_000), '1 min ago')
})

test('certificates', () => {
  const day = 86_400_000
  assert.equal(left(10 * day - 1, 0), '9 days')
  assert.equal(left(day, 0), '1 day')
  assert.equal(left(day - 1, 0), 'less than a day')
  assert.equal(left(5, 5), 'expired')
  assert.equal(daysLeft(-1, 0), -1)
})

test('parts of a graph', () => {
  const at = new Date(2026, 11, 23, 14, 15).getTime()
  assert.equal(slot(at, 15 * 60_000), '23 Dec, 14:15 – 14:30')
  assert.equal(slot(at, 86_400_000), '23 Dec – 24 Dec')
})
