import { useSyncExternalStore } from 'react'

export interface Route { path: string[]; query: URLSearchParams }

/** parse reads the part of the address after #, such as #/acme/checks/shop?range=7d. */
export function parse(hash: string): Route {
  const [path = '', query = ''] = hash.replace(/^#\/?/, '').split('?', 2)
  return {
    path: path.split('/').filter(Boolean).map((s) => {
      try {
        return decodeURIComponent(s)
      } catch {
        return s
      }
    }),
    query: new URLSearchParams(query),
  }
}

export function href(path: string[], query: Record<string, string> = {}): string {
  const q = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== '')).toString()
  return '#/' + path.map(encodeURIComponent).join('/') + (q ? '?' + q : '')
}

/** go opens a page. With replace, "back" does not return to this one. */
export function go(to: string, replace = false) {
  if (replace) {
    history.replaceState(null, '', to)
    dispatchEvent(new HashChangeEvent('hashchange'))
  } else location.hash = to
}

const subscribe = (f: () => void) => {
  addEventListener('hashchange', f)
  return () => removeEventListener('hashchange', f)
}

export const useHash = () => useSyncExternalStore(subscribe, () => location.hash)
