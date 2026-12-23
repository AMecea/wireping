import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import { call, inOrg, signedOut } from './api.ts'

/** Live counts reasons to load data again: changes for everybody, and new results. */
export interface Live { state: number; results: number }
export const LiveContext = createContext<Live>({ state: 0, results: 0 })

const POLL = 30_000

/** useEvents listens to the node while the page can be seen. Hidden pages cost nothing. */
export function useEvents(org: string | null): Live {
  const [live, setLive] = useState<Live>({ state: 0, results: 0 })
  useEffect(() => {
    if (!org) return
    let source: EventSource | null = null
    const all = () => setLive((l) => ({ state: l.state + 1, results: l.results + 1 }))
    const open = () => {
      source?.close()
      source = new EventSource('/api/' + inOrg(org, 'events'))
      source.addEventListener('state', all)
      source.addEventListener('results', () => setLive((l) => ({ ...l, results: l.results + 1 })))
      source.addEventListener('ended', () => {
        source?.close()
        signedOut.dispatchEvent(new Event('end'))
      })
    }
    const visible = () => {
      if (document.hidden) {
        source?.close()
        source = null
      } else if (!source) {
        open()
        all()
      }
    }
    // Without a connection, such as when too many pages are open, look now and then.
    const poll = setInterval(() => {
      if (document.hidden || source?.readyState === EventSource.OPEN) return
      all()
      if (!source || source.readyState === EventSource.CLOSED) open()
    }, POLL)
    if (!document.hidden) open()
    document.addEventListener('visibilitychange', visible)
    return () => {
      clearInterval(poll)
      document.removeEventListener('visibilitychange', visible)
      source?.close()
    }
  }, [org])
  return live
}

export interface Loaded<T> { data: T | undefined; error: string; reload: () => void }

/** useData loads something and keeps it current. Until there is something newer, or if
 * loading fails, the last data stays. */
export function useData<T>(path: string, on: keyof Live = 'state'): Loaded<T> {
  const tick = useContext(LiveContext)[on]
  const [got, setGot] = useState<{ data?: T; error: string }>({ error: '' })
  const run = useRef<() => void>(() => {})
  useEffect(() => {
    const stop = new AbortController()
    let busy = false
    let again = false
    run.current = async () => {
      if (busy) { // the answer on its way can be too old
        again = true
        return
      }
      busy = true
      try {
        const data = await call<T>('GET', path, undefined, stop.signal)
        if (!stop.signal.aborted) setGot({ data, error: '' })
      } catch (e) {
        if (!stop.signal.aborted) setGot((g) => ({ ...g, error: (e as Error).message }))
      }
      busy = false
      if (again && !stop.signal.aborted) {
        again = false
        run.current()
      }
    }
    run.current()
    return () => stop.abort()
  }, [path])
  const first = useRef(tick)
  useEffect(() => {
    if (tick !== first.current) run.current()
    first.current = tick
  }, [tick])
  return { data: got.data, error: got.error, reload: useCallback(() => run.current(), []) }
}
