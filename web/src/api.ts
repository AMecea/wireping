// What the server sends, see internal/dashboard. Times are Unix times in
// milliseconds, durations are in milliseconds.

export type Role = 'viewer' | 'admin'
export interface Org { id: string; name: string; role: Role }
export interface Me {
  signIn?: true // nobody is signed in
  starting?: boolean // the node does not know yet who can
  users?: boolean // somebody can sign in
  least?: number // characters in a password
  name: string
  platform: boolean
  organizations: Org[]
  version: string
  node: string
}

export interface NodeInfo { name: string; missing?: string }
export type Point = [median: number, p95: number, runs: number, good: number] | null
export interface Series { runs: number; good: number; median: number; p95: number; points: Point[] }
export interface Problem { kind: string; reason: string; since: number }
export type State = 'down' | 'certificate' | 'failing' | 'slow' | 'unable' | 'unknown' | 'up' | 'paused'
export interface Check extends Series {
  id: string; name: string; type: string; target: string; tags: string[]
  state: State; detail?: string; since?: number; seen?: number; of?: number
  problems: Problem[]
  certificate?: { expires: number; differs?: boolean; warn?: number }
  last?: number
}
export interface Tag { name: string; paused: boolean; checks: number }
export interface Overview { now: number; from: number; step: number; checks: Check[]; tags: Tag[]; nodes: NodeInfo[]; waiting: number }

export interface Timing { dns: number; connect: number; tls: number; wait: number; download: number; total: number }
export interface Run { at: number; failure?: string; error?: string; status?: number; timing: Timing }
export interface NodeHistory extends NodeInfo, Series { last?: Run; passed?: Run; certificate?: number }
export interface Incident { id: string; check: string; name: string; kind: string; reason: string; opened: number; resolved?: number; told: string[] }
export interface Detail {
  check: Check
  settings: { interval: number; timeout: number; limit?: number; retries: number; alerts: string[] }
  range: string; now: number; from: number; step: number
  all: Series; nodes: NodeHistory[]; failures: (Run & { node: string })[]; incidents: Incident[]
}
export interface Incidents { now: number; open: Incident[]; closed: Incident[]; more: boolean }
export interface Node { name: string; role: string; online: boolean; known: boolean; silent?: number; link?: string; version: string; this?: boolean; joined: number }
export interface Nodes { now: number; nodes: Node[]; single: boolean; leader: boolean; voters: number; online: number }

export interface Member { id: string; name: string; role: Role | ''; disabled: boolean; you: boolean; organizations?: Org[] }
export interface Invitation { id: string; note: string; role: Role; by: string; until: number }
export interface Members { members: Member[]; invitations: Invitation[] }
export interface Settings {
  name: string; count: number; secrets: string[]
  destinations: { name: string; type: string; region?: string; chat?: string }[]
  alerts: string[]
  tags: { tag: string; paused: boolean; alerts: string[]; checks: number }[]
  limits: { checks: number; minInterval: string; allowPrivate: string[] }
}
export interface Audit { entries: { at: number; who: string; organization: string; what: string }[]; more: boolean }

export interface Hidden { set: boolean; value: string | null }
export interface Pair { name: string; value: string }
export interface Form {
  id: string; rev: string; name: string; type: string; target: string; tags: string[]
  interval: string; timeout: string; retries: number | null; paused: boolean; alerts: string[]; maxResponseTime: string
  method: string; headers: { name: string; value: string | null }[]
  body: Hidden; username: Hidden; password: Hidden; bearerToken: Hidden; noRedirects: boolean
  status: string; expectHeaders: Pair[]; bodyContains: string; bodyMatches: string; json: Pair[]
  warnDays: number[] | null; serverName: string
  send: Hidden; sendHex: boolean; reply: string; replyHex: boolean; other: string[]
}
export interface Trial { node: string; missing?: string; refused?: string; run?: Run; slow?: boolean; certificate?: { issuer: string; expires: number } }

export class Refused extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export const signedOut = new EventTarget()

/** call sends a request to the API. A refusal becomes an error with the server's reason. */
export async function call<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const init: RequestInit = { method, cache: 'no-store', credentials: 'same-origin' }
  if (body !== undefined) init.body = JSON.stringify(body)
  if (signal) init.signal = signal
  let res: Response
  try {
    res = await fetch('/api/' + path, init)
  } catch (e) {
    if (signal?.aborted) throw e
    throw new Refused(0, 'The node cannot be reached. Is it running, and the tunnel to it open?')
  }
  if (res.status === 204) return undefined as T
  const answer = await res.json().catch(() => ({ error: 'The answer cannot be read.' }))
  if (!res.ok) {
    if (res.status === 401) signedOut.dispatchEvent(new Event('end'))
    throw new Refused(res.status, capital(String(answer.error ?? 'Something went wrong.')))
  }
  return answer as T
}

export const inOrg = (org: string, path: string) => `organizations/${encodeURIComponent(org)}/${path}`

export function capital(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1)
}
