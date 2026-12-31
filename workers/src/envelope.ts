// Strict SPEC §2, §5.1, §5.2, §5.3 envelope parsing & validation.
import { fromBase64Url, isValidXWingPublicKey, verifyEd25519 } from './crypto'

export const PROTOCOL_VERSION = 'mailmaxxing/0.2'
export const MAX_ENVELOPE_BYTES = 65536
export const MAX_CONTACT_ENVELOPE_BYTES = 6144
export const MAX_FEDERATION_BODY_BYTES = 76000
export const MLDSA65_SIGNATURE_BYTES = 3309
export const MAX_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000
export const MAX_CLIENT_CLOCK_SKEW_MS = 10 * 60 * 1000
export const MAX_FEDERATION_SKEW_MS = 5 * 60 * 1000

const NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

const ENVELOPE_MEMBERS = ['v', 'id', 'kind', 'from', 'to', 'createdAt', 'expiresAt', 'encKey', 'content', 'note']
const KNOCK_MEMBERS = ['v', 'id', 'kind', 'from', 'to', 'createdAt', 'expiresAt', 'encKey', 'note']
const ACCEPT_MEMBERS = ['v', 'id', 'kind', 'from', 'to', 'createdAt', 'expiresAt', 'encKey']

export interface ParsedAddress {
  name: string
  domain: string
  raw: string
}

export interface WireEnvelope {
  envelope: string
  signature: string
  pqSignature?: string
}

export interface ParsedEnvelope {
  v: number
  id: string
  kind: 'knock' | 'accept' | 'message'
  from: string
  to: string
  fromAddr: ParsedAddress
  toAddr: ParsedAddress
  createdAtMs: number
  expiresAtMs: number
  encKey?: string
  content?: string
  note?: string
}

export function isValidAgentName(name: string): boolean {
  return NAME_RE.test(name)
}

export function isIPLiteralDomain(domain: string): boolean {
  const host = splitHostPort(domain)?.host ?? domain
  if (!host) return false
  if (host.startsWith('[') && host.endsWith(']')) return true
  if (host.includes(':')) return true
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return true
  return false
}

export function splitHostPort(domain: string): { host: string; port: string | null } | null {
  if (!domain || domain.includes('/') || domain.includes('?') || domain.includes('#') || domain.includes('@')) return null
  if (domain.startsWith('[')) {
    const end = domain.indexOf(']')
    if (end < 0) return null
    const host = domain.slice(0, end + 1)
    const rest = domain.slice(end + 1)
    if (!rest) return { host, port: null }
    if (!rest.startsWith(':')) return null
    const port = rest.slice(1)
    if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) return null
    return { host, port }
  }
  const idx = domain.lastIndexOf(':')
  if (idx < 0) return { host: domain, port: null }
  const host = domain.slice(0, idx)
  const port = domain.slice(idx + 1)
  if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) return null
  return { host, port }
}

export function isValidDomain(domain: string): boolean {
  if (!domain || domain.length > 255) return false
  const parts = splitHostPort(domain)
  if (!parts || !parts.host) return false
  if (isIPLiteralDomain(domain)) {
    // IPv4 literal allowed in addresses for local dev; federation blocks IP literals unless configured insecure.
    const octets = parts.host.split('.')
    if (octets.length === 4 && octets.every(o => /^\d{1,3}$/.test(o) && Number(o) <= 255)) return true
    return false
  }
  const labels = parts.host.split('.')
  if (labels.some(l => !DOMAIN_LABEL_RE.test(l))) return false
  return true
}

export function parseAddress(addr: string, requireLowercase = false): ParsedAddress | null {
  const s = requireLowercase ? addr : addr.toLowerCase()
  const at = s.indexOf('@')
  if (at <= 0 || at !== s.lastIndexOf('@')) return null
  const name = s.slice(0, at)
  const domain = s.slice(at + 1)
  if (!isValidAgentName(name) || !isValidDomain(domain)) return null
  if (requireLowercase && s !== addr) return null
  return { name, domain, raw: `${name}@${domain}` }
}

/**
 * Minimal top-level JSON object key scanner that catches duplicate keys and case-only
 * variants of known members (SPEC §5.1), which `JSON.parse` would silently overwrite.
 */
export function scanTopLevelKeys(raw: string, known: readonly string[], strict: boolean): { keys: Set<string>; error?: string } {
  const keys = new Set<string>()
  const len = raw.length
  let i = 0
  const skipWs = () => {
    while (i < len && (raw[i] === ' ' || raw[i] === '\t' || raw[i] === '\r' || raw[i] === '\n')) i++
  }
  const readString = (): string | null => {
    if (raw[i] !== '"') return null
    const start = i
    i++
    while (i < len) {
      const ch = raw[i]
      if (ch === '\\') {
        i += 2
        continue
      }
      if (ch === '"') {
        i++
        try {
          return JSON.parse(raw.slice(start, i))
        } catch {
          return null
        }
      }
      i++
    }
    return null
  }
  const skipValue = (): boolean => {
    skipWs()
    if (i >= len) return false
    const ch = raw[i]
    if (ch === '"') return readString() !== null
    if (ch === '{' || ch === '[') {
      const open = ch
      const close = ch === '{' ? '}' : ']'
      let depth = 0
      while (i < len) {
        if (raw[i] === '"') {
          if (readString() === null) return false
          continue
        }
        if (raw[i] === open) depth++
        else if (raw[i] === close) {
          depth--
          if (depth === 0) {
            i++
            return true
          }
        }
        i++
      }
      return false
    }
    // primitive (number, true, false, null)
    const start = i
    while (i < len && !',}] \t\r\n'.includes(raw[i])) i++
    return i > start
  }

  skipWs()
  if (raw[i] !== '{') return { keys, error: 'envelope is not a JSON object' }
  i++
  skipWs()
  if (raw[i] === '}') {
    i++
    skipWs()
    if (i !== len) return { keys, error: 'envelope has trailing data' }
    return { keys }
  }
  while (i < len) {
    skipWs()
    const key = readString()
    if (key === null) return { keys, error: 'envelope is not valid JSON' }
    if (keys.has(key)) return { keys, error: `member "${key}" appears twice` }
    keys.add(key)
    let isKnown = false
    for (const k of known) {
      if (key === k) isKnown = true
      else if (key.toLowerCase() === k.toLowerCase()) {
        return { keys, error: `member "${key}" differs from "${k}" only in case` }
      }
    }
    if (strict && !isKnown) return { keys, error: `member "${key}" is not allowed here` }
    skipWs()
    if (raw[i] !== ':') return { keys, error: 'envelope is not valid JSON' }
    i++
    if (!skipValue()) return { keys, error: 'envelope is not valid JSON' }
    skipWs()
    if (raw[i] === ',') {
      i++
      continue
    }
    if (raw[i] === '}') {
      i++
      skipWs()
      if (i !== len) return { keys, error: 'envelope has trailing data' }
      return { keys }
    }
    return { keys, error: 'envelope is not valid JSON' }
  }
  return { keys, error: 'envelope is not valid JSON' }
}

const textEncoder = new TextEncoder()

export function parseWireEnvelope(wire: unknown): { wire?: WireEnvelope; envelope?: ParsedEnvelope; status?: number; error?: string } {
  if (!wire || typeof wire !== 'object' || Array.isArray(wire)) {
    return { status: 400, error: 'wire envelope must be a JSON object' }
  }
  const w = wire as Record<string, unknown>
  if (typeof w.envelope !== 'string' || typeof w.signature !== 'string') {
    return { status: 400, error: 'envelope and signature strings are required' }
  }
  const envBytes = textEncoder.encode(w.envelope)
  if (envBytes.length > MAX_ENVELOPE_BYTES) {
    return { status: 413, error: `envelope exceeds ${MAX_ENVELOPE_BYTES} bytes` }
  }
  const scan = scanTopLevelKeys(w.envelope, ENVELOPE_MEMBERS, false)
  if (scan.error) return { status: 400, error: `envelope: ${scan.error}` }

  let obj: Record<string, unknown>
  try {
    obj = JSON.parse(w.envelope)
  } catch {
    return { status: 400, error: 'envelope is not valid JSON' }
  }

  const kind = obj.kind
  if (kind !== 'knock' && kind !== 'accept' && kind !== 'message') {
    return { status: 400, error: 'kind must be knock, accept or message' }
  }
  if (kind === 'knock' || kind === 'accept') {
    if (envBytes.length > MAX_CONTACT_ENVELOPE_BYTES) {
      return { status: 413, error: `a ${kind} exceeds ${MAX_CONTACT_ENVELOPE_BYTES} bytes` }
    }
    const strictScan = scanTopLevelKeys(w.envelope, kind === 'knock' ? KNOCK_MEMBERS : ACCEPT_MEMBERS, true)
    if (strictScan.error) return { status: 400, error: `${kind}: ${strictScan.error}` }
  }

  if (obj.v !== 1) return { status: 400, error: 'v must be 1' }
  if (typeof obj.id !== 'string' || !UUID_RE.test(obj.id)) return { status: 400, error: 'id must be a lowercase UUID' }
  if (typeof obj.from !== 'string' || typeof obj.to !== 'string') return { status: 400, error: 'from and to are required' }
  const fromAddr = parseAddress(obj.from, true)
  const toAddr = parseAddress(obj.to, true)
  if (!fromAddr) return { status: 400, error: 'from must be a lowercase name@domain address' }
  if (!toAddr) return { status: 400, error: 'to must be a lowercase name@domain address' }
  if (obj.from === obj.to) return { status: 400, error: 'from and to must differ' }

  if (typeof obj.createdAt !== 'string' || !RFC3339_RE.test(obj.createdAt)) return { status: 400, error: 'createdAt must be RFC 3339' }
  if (typeof obj.expiresAt !== 'string' || !RFC3339_RE.test(obj.expiresAt)) return { status: 400, error: 'expiresAt must be RFC 3339' }
  const createdAtMs = Date.parse(obj.createdAt)
  const expiresAtMs = Date.parse(obj.expiresAt)
  if (!Number.isFinite(createdAtMs) || !Number.isFinite(expiresAtMs)) return { status: 400, error: 'invalid timestamps' }
  if (expiresAtMs <= createdAtMs || expiresAtMs - createdAtMs > MAX_LIFETIME_MS) {
    return { status: 400, error: 'expiresAt must be after createdAt and at most 7 days later' }
  }

  if (kind === 'knock') {
    if (scan.keys.has('content')) return { status: 400, error: 'a knock carries no content' }
    if (typeof obj.encKey !== 'string' || !isValidXWingPublicKey(obj.encKey)) {
      return { status: 400, error: 'a knock needs a valid X-Wing encKey' }
    }
    if (scan.keys.has('note')) {
      if (typeof obj.note !== 'string' || !obj.note || fromBase64Url(obj.note) === null) {
        return { status: 400, error: 'knock note must be base64url ciphertext' }
      }
    }
  } else if (kind === 'accept') {
    if (scan.keys.has('content')) return { status: 400, error: 'an accept carries no content' }
    if (scan.keys.has('note')) return { status: 400, error: 'an accept carries no note' }
    if (typeof obj.encKey !== 'string' || !isValidXWingPublicKey(obj.encKey)) {
      return { status: 400, error: 'an accept needs a valid X-Wing encKey' }
    }
  } else {
    if (scan.keys.has('encKey')) return { status: 400, error: 'a message carries no encKey' }
    if (scan.keys.has('note')) return { status: 400, error: 'a message carries no note' }
    if (typeof obj.content !== 'string' || !obj.content || fromBase64Url(obj.content) === null) {
      return { status: 400, error: 'a message needs base64url content' }
    }
  }

  let pqSignature: string | undefined
  if (w.pqSignature !== undefined) {
    if (typeof w.pqSignature !== 'string') {
      return { status: 400, error: 'pqSignature must be a base64url string' }
    }
    const pqRaw = fromBase64Url(w.pqSignature)
    if (!pqRaw || pqRaw.length !== MLDSA65_SIGNATURE_BYTES) {
      return { status: 400, error: `pqSignature must be base64url of ${MLDSA65_SIGNATURE_BYTES} bytes (ML-DSA-65)` }
    }
    pqSignature = w.pqSignature
  }

  return {
    wire: pqSignature
      ? { envelope: w.envelope, signature: w.signature, pqSignature }
      : { envelope: w.envelope, signature: w.signature },
    envelope: {
      v: 1,
      id: obj.id,
      kind,
      from: obj.from,
      to: obj.to,
      fromAddr,
      toAddr,
      createdAtMs,
      expiresAtMs,
      encKey: typeof obj.encKey === 'string' ? obj.encKey : undefined,
      content: typeof obj.content === 'string' ? obj.content : undefined,
      note: typeof obj.note === 'string' ? obj.note : undefined,
    },
  }
}

export async function verifyEnvelopeSignature(wire: WireEnvelope, publicKey: string): Promise<boolean> {
  return verifyEd25519(publicKey, wire.envelope, wire.signature)
}

export function federationBodyBytes(wire: WireEnvelope): Uint8Array {
  const body = wire.pqSignature
    ? { envelope: wire.envelope, signature: wire.signature, pqSignature: wire.pqSignature }
    : { envelope: wire.envelope, signature: wire.signature }
  return textEncoder.encode(JSON.stringify(body))
}
