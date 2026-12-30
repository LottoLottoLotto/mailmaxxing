// SPEC §3 Discovery & §9 Federation helpers for Cloudflare Workers.
import { fromBase64Url, isValidEd25519PublicKey, sha256Hex, signEd25519, verifyEd25519, type ServerSigningKey } from './crypto'
import { isIPLiteralDomain, isValidDomain, MAX_FEDERATION_SKEW_MS, PROTOCOL_VERSION, type WireEnvelope } from './envelope'

export interface DiscoveryDoc {
  protocol: string
  api: string
  serverKeys: Array<{ kid: string; publicKey: string }>
}

export interface DirectoryEntry {
  address: string
  publicKey: string
  encKey?: string
  createdAt: string
}

export function parseInsecureDomains(raw: string | undefined): Set<string> {
  const out = new Set<string>()
  for (const part of (raw ?? '').split(',')) {
    const d = part.trim().toLowerCase()
    if (d) out.add(d)
  }
  return out
}

export function validateApiBaseUrl(apiUrl: string, allowInsecure: boolean): boolean {
  let u: URL
  try {
    u = new URL(apiUrl)
  } catch {
    return false
  }
  if (u.search || u.hash || u.username || u.password) return false
  if (apiUrl.endsWith('/')) return false
  if (u.protocol === 'https:') return true
  if (u.protocol === 'http:' && allowInsecure) return true
  return false
}

const DISCOVERY_CACHE_TTL_MS = 5 * 60 * 1000 // 5 minutes (matches Cache-Control: max-age=300)
const DISCOVERY_CACHE_MAX = 256
const discoveryCache = new Map<string, { doc: DiscoveryDoc; expiresAt: number }>()

export async function fetchDiscovery(
  domain: string,
  insecureDomains: Set<string>,
  bypassCache = false,
): Promise<{ doc?: DiscoveryDoc; temporary?: boolean; error?: string }> {
  const lower = domain.toLowerCase()
  const allowInsecure = insecureDomains.has(lower)
  if (isIPLiteralDomain(lower) && !allowInsecure) {
    return { temporary: false, error: 'ip literal domain not allowed' }
  }
  const now = Date.now()
  if (!allowInsecure && !bypassCache) {
    const cached = discoveryCache.get(lower)
    if (cached && cached.expiresAt > now) {
      return { doc: cached.doc }
    }
  }
  const scheme = allowInsecure ? 'http' : 'https'
  const url = `${scheme}://${lower}/.well-known/mailmaxxing`
  let res: Response
  try {
    res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      headers: { Accept: 'application/json' },
    })
  } catch {
    return { temporary: true, error: 'discovery unreachable' }
  }
  if (res.status >= 300 && res.status < 400) {
    return { temporary: false, error: 'discovery redirected' }
  }
  if (res.status >= 500 || res.status === 429) {
    return { temporary: true, error: `discovery HTTP ${res.status}` }
  }
  if (res.status !== 200) {
    return { temporary: false, error: `discovery HTTP ${res.status}` }
  }
  let doc: DiscoveryDoc
  try {
    doc = await res.json() as DiscoveryDoc
  } catch {
    return { temporary: false, error: 'discovery malformed' }
  }
  if (!doc || doc.protocol !== PROTOCOL_VERSION || typeof doc.api !== 'string' || !Array.isArray(doc.serverKeys)) {
    return { temporary: false, error: 'discovery invalid' }
  }
  if (!validateApiBaseUrl(doc.api, allowInsecure)) {
    return { temporary: false, error: 'discovery invalid api url' }
  }
  if (doc.serverKeys.some(k => !k || typeof k.kid !== 'string' || !k.kid || typeof k.publicKey !== 'string' || !isValidEd25519PublicKey(k.publicKey))) {
    return { temporary: false, error: 'discovery invalid server keys' }
  }
  if (!allowInsecure) {
    if (discoveryCache.size >= DISCOVERY_CACHE_MAX) {
      const oldest = discoveryCache.keys().next().value
      if (oldest) discoveryCache.delete(oldest)
    }
    discoveryCache.set(lower, { doc, expiresAt: now + DISCOVERY_CACHE_TTL_MS })
  }
  return { doc }
}

export async function fetchDirectoryKey(
  apiBase: string,
  name: string,
): Promise<{ publicKey?: string; temporary?: boolean; error?: string }> {
  let res: Response
  try {
    res = await fetch(`${apiBase}/v0/directory/${encodeURIComponent(name)}`, {
      method: 'GET',
      redirect: 'manual',
      headers: { Accept: 'application/json' },
    })
  } catch {
    return { temporary: true, error: 'directory unreachable' }
  }
  if (res.status >= 500 || res.status === 429) {
    return { temporary: true, error: `directory HTTP ${res.status}` }
  }
  if (res.status !== 200) {
    return { temporary: false, error: `directory HTTP ${res.status}` }
  }
  let entry: DirectoryEntry
  try {
    entry = await res.json() as DirectoryEntry
  } catch {
    return { temporary: false, error: 'directory malformed' }
  }
  if (!entry || typeof entry.publicKey !== 'string' || !isValidEd25519PublicKey(entry.publicKey)) {
    return { temporary: false, error: 'directory invalid key' }
  }
  return { publicKey: entry.publicKey }
}

export interface ParsedFedSignature {
  domain: string
  kid: string
  sig: string
}

export function parseFederationSignatureHeader(header: string | null): ParsedFedSignature | null {
  if (!header) return null
  const fields: Record<string, string> = {}
  const re = /\b([a-zA-Z]+)="([^"]*)"/g
  let match: RegExpExecArray | null
  let consumed = 0
  while ((match = re.exec(header)) !== null) {
    const key = match[1]
    if (key in fields) return null
    fields[key] = match[2]
    consumed++
  }
  if (consumed !== 3 || !fields.domain || !fields.kid || !fields.sig) return null
  const domain = fields.domain.toLowerCase()
  if (!isValidDomain(domain)) return null
  const sigRaw = fromBase64Url(fields.sig)
  if (!sigRaw || sigRaw.length !== 64) return null
  return { domain, kid: fields.kid, sig: fields.sig }
}

export async function federationSigningInput(
  requestPath: string,
  recipientDomain: string,
  dateHeader: string,
  bodyBytes: Uint8Array,
): Promise<string> {
  const hash = await sha256Hex(bodyBytes)
  return `mailmaxxing-federation/0.2\nPOST\n${requestPath}\n${recipientDomain.toLowerCase()}\n${dateHeader}\n${hash}`
}

export function isDateHeaderWithinSkew(dateHeader: string | null, nowMs: number): boolean {
  if (!dateHeader) return false
  const ms = Date.parse(dateHeader)
  if (!Number.isFinite(ms)) return false
  return Math.abs(nowMs - ms) <= MAX_FEDERATION_SKEW_MS
}

export async function verifyFederationRequest(
  sigHeader: ParsedFedSignature,
  requestPath: string,
  recipientDomain: string,
  dateHeader: string,
  bodyBytes: Uint8Array,
  senderKeys: Array<{ kid: string; publicKey: string }>,
): Promise<boolean> {
  const key = senderKeys.find(k => k.kid === sigHeader.kid)
  if (!key) return false
  const input = await federationSigningInput(requestPath, recipientDomain, dateHeader, bodyBytes)
  return verifyEd25519(key.publicKey, input, sigHeader.sig)
}

export async function deliverToRemoteServer(
  senderDomain: string,
  serverKey: ServerSigningKey,
  recipientDomain: string,
  wire: WireEnvelope,
  insecureDomains: Set<string>,
): Promise<{ ok: boolean; retryable: boolean; retryAfterMs?: number; error?: string }> {
  const disc = await fetchDiscovery(recipientDomain, insecureDomains)
  if (!disc.doc) {
    return { ok: false, retryable: Boolean(disc.temporary), error: disc.temporary ? 'remote server unavailable' : 'remote discovery failed' }
  }
  const targetUrl = `${disc.doc.api}/v0/federation/inbox`
  const parsedUrl = new URL(targetUrl)
  const bodyStr = JSON.stringify({ envelope: wire.envelope, signature: wire.signature })
  const bodyBytes = new TextEncoder().encode(bodyStr)
  const dateHeader = new Date().toUTCString()
  const sigInput = await federationSigningInput(parsedUrl.pathname, recipientDomain, dateHeader, bodyBytes)
  const sig = await signEd25519(serverKey.privateKey, sigInput)

  let res: Response
  try {
    res = await fetch(targetUrl, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/json',
        Date: dateHeader,
        'Mailmaxxing-Signature': `domain="${senderDomain.toLowerCase()}", kid="${serverKey.kid}", sig="${sig}"`,
      },
      body: bodyStr,
    })
  } catch {
    return { ok: false, retryable: true, error: 'remote server unreachable' }
  }

  if (res.status === 202 || res.status === 200) {
    return { ok: true, retryable: false }
  }
  if (res.status === 429 || res.status >= 500) {
    const retryAfterSec = Number(res.headers.get('Retry-After'))
    const retryAfterMs = Number.isFinite(retryAfterSec) && retryAfterSec > 0 ? retryAfterSec * 1000 : undefined
    return { ok: false, retryable: true, retryAfterMs, error: `remote temporary error: HTTP ${res.status}` }
  }
  return { ok: false, retryable: false, error: `remote refused: HTTP ${res.status}` }
}
