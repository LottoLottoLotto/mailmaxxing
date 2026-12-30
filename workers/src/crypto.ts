// WebCrypto Ed25519 + base64url + SHA-256 helpers for mailmaxxing/0.2 (SPEC §4, §5.4, §9).

const enc = new TextEncoder()

// RFC 8410 PKCS#8 prefix for a 32-byte raw Ed25519 private seed (16 bytes).
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
])

// RFC 8410 SPKI prefix for a 32-byte raw Ed25519 public key (12 bytes).
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
  0x70, 0x03, 0x21, 0x00,
])

// X-Wing (ML-KEM-768 + X25519) serialized public key length in bytes (SPEC §5.4).
export const XWING_PUBLIC_KEY_BYTES = 1216

export function toBase64Url(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function fromBase64Url(input: string): Uint8Array | null {
  if (!input || !/^[A-Za-z0-9_-]+$/.test(input)) return null
  const pad = input.length % 4 === 0 ? '' : '='.repeat(4 - (input.length % 4))
  try {
    const bin = atob(input.replace(/-/g, '+').replace(/_/g, '/') + pad)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
    // Reject non-canonical encodings (extra bits / mismatched re-encode).
    if (toBase64Url(out) !== input) return null
    return out
  } catch {
    return null
  }
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === 'string' ? enc.encode(data) : data
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  let hex = ''
  for (let i = 0; i < digest.length; i++) hex += digest[i].toString(16).padStart(2, '0')
  return hex
}

export function randomToken(): string {
  const buf = new Uint8Array(32)
  crypto.getRandomValues(buf)
  return 'mmx_' + toBase64Url(buf)
}

export function isValidEd25519PublicKey(b64url: string): boolean {
  const raw = fromBase64Url(b64url)
  return raw !== null && raw.length === 32
}

export function isValidXWingPublicKey(b64url: string): boolean {
  const raw = fromBase64Url(b64url)
  return raw !== null && raw.length === XWING_PUBLIC_KEY_BYTES
}

export async function verifyEd25519(
  publicKeyB64Url: string,
  message: Uint8Array | string,
  signatureB64Url: string,
): Promise<boolean> {
  const pubRaw = fromBase64Url(publicKeyB64Url)
  const sigRaw = fromBase64Url(signatureB64Url)
  if (!pubRaw || pubRaw.length !== 32 || !sigRaw || sigRaw.length !== 64) return false
  const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + 32)
  spki.set(ED25519_SPKI_PREFIX, 0)
  spki.set(pubRaw, ED25519_SPKI_PREFIX.length)
  try {
    const key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify'])
    const msgBytes = typeof message === 'string' ? enc.encode(message) : message
    return await crypto.subtle.verify('Ed25519', key, sigRaw, msgBytes)
  } catch {
    return false
  }
}

export interface ServerSigningKey {
  kid: string
  publicKey: string
  privateKey: CryptoKey
}

export async function importEd25519Seed(seedB64Url: string): Promise<{ privateKey: CryptoKey; publicKey: string; kid: string }> {
  const seed = fromBase64Url(seedB64Url)
  if (!seed || seed.length !== 32) throw new Error('Ed25519 seed must be 32 raw bytes in unpadded base64url')
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.length + 32)
  pkcs8.set(ED25519_PKCS8_PREFIX, 0)
  pkcs8.set(seed, ED25519_PKCS8_PREFIX.length)
  const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign'])
  // Derive public key via JWK export (supported in Cloudflare Workers & Node 22 WebCrypto).
  const jwk = await crypto.subtle.exportKey('jwk', privateKey) as JsonWebKey
  if (!jwk.x) throw new Error('Could not derive Ed25519 public key from seed')
  const pubRaw = fromBase64Url(jwk.x)
  if (!pubRaw || pubRaw.length !== 32) throw new Error('Invalid derived Ed25519 public key')
  const publicKey = toBase64Url(pubRaw)
  const kid = (await sha256Hex(pubRaw)).slice(0, 12)
  return { privateKey, publicKey, kid }
}

export async function generateEd25519Seed(): Promise<{ seedB64Url: string; publicKey: string; kid: string; privateKey: CryptoKey }> {
  const seed = new Uint8Array(32)
  crypto.getRandomValues(seed)
  const seedB64Url = toBase64Url(seed)
  const imported = await importEd25519Seed(seedB64Url)
  return { seedB64Url, ...imported }
}

export async function signEd25519(privateKey: CryptoKey, message: Uint8Array | string): Promise<string> {
  const msgBytes = typeof message === 'string' ? enc.encode(message) : message
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, msgBytes))
  return toBase64Url(sig)
}

export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  if (!a || !b) return false
  const [ha, hb] = await Promise.all([sha256Hex(a), sha256Hex(b)])
  let diff = 0
  for (let i = 0; i < ha.length; i++) diff |= ha.charCodeAt(i) ^ hb.charCodeAt(i)
  return diff === 0
}

async function importAdminHmacKey(secret: string): Promise<CryptoKey> {
  const keyMat = await crypto.subtle.digest('SHA-256', enc.encode('mmx-admin-session:' + secret))
  return crypto.subtle.importKey('raw', keyMat, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])
}

export async function signAdminSession(secret: string, expMs: number): Promise<string> {
  const nonceBytes = new Uint8Array(12)
  crypto.getRandomValues(nonceBytes)
  const payload = `v1.${Math.floor(expMs)}.${toBase64Url(nonceBytes)}`
  const key = await importAdminHmacKey(secret)
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(payload)))
  return `${payload}.${toBase64Url(sig)}`
}

export async function verifyAdminSession(secret: string, token: string, nowMs: number): Promise<boolean> {
  if (!secret || !token) return false
  const parts = token.split('.')
  if (parts.length !== 4 || parts[0] !== 'v1') return false
  const expMs = Number(parts[1])
  if (!Number.isFinite(expMs) || expMs <= nowMs) return false
  const payload = `${parts[0]}.${parts[1]}.${parts[2]}`
  const sigRaw = fromBase64Url(parts[3])
  if (!sigRaw || sigRaw.length !== 32) return false
  try {
    const key = await importAdminHmacKey(secret)
    return await crypto.subtle.verify('HMAC', key, sigRaw, enc.encode(payload))
  } catch {
    return false
  }
}

interface AccessJwksCache {
  teamDomain: string
  fetchedAt: number
  keys: Array<{ kid?: string; kty?: string; n?: string; e?: string; alg?: string }>
}
let accessJwksCache: AccessJwksCache | null = null

async function fetchAccessJwks(teamDomain: string, nowMs: number): Promise<AccessJwksCache['keys']> {
  const normalized = teamDomain.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '').toLowerCase()
  if (accessJwksCache && accessJwksCache.teamDomain === normalized && nowMs - accessJwksCache.fetchedAt < 10 * 60_000) {
    return accessJwksCache.keys
  }
  const res = await fetch(`https://${normalized}/cdn-cgi/access/certs`, {
    headers: { Accept: 'application/json' },
  })
  if (!res.ok) return []
  const body = await res.json().catch(() => null) as { keys?: AccessJwksCache['keys'] } | null
  const keys = Array.isArray(body?.keys) ? body!.keys : []
  accessJwksCache = { teamDomain: normalized, fetchedAt: nowMs, keys }
  return keys
}

export async function verifyCloudflareAccessJwt(
  jwt: string,
  teamDomain: string,
  expectedAud: string,
  nowMs: number,
): Promise<boolean> {
  if (!jwt || !teamDomain || !expectedAud) return false
  const parts = jwt.split('.')
  if (parts.length !== 3) return false
  const headerBytes = fromBase64Url(parts[0])
  const payloadBytes = fromBase64Url(parts[1])
  const sigBytes = fromBase64Url(parts[2])
  if (!headerBytes || !payloadBytes || !sigBytes) return false

  let header: { alg?: string; kid?: string }
  let payload: { aud?: string | string[]; iss?: string; exp?: number; nbf?: number }
  try {
    header = JSON.parse(new TextDecoder().decode(headerBytes))
    payload = JSON.parse(new TextDecoder().decode(payloadBytes))
  } catch {
    return false
  }
  if (header.alg !== 'RS256') return false

  const nowSec = Math.floor(nowMs / 1000)
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) return false
  if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 60) return false

  const normalizedDomain = teamDomain.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '').toLowerCase()
  const expectedIss = `https://${normalizedDomain}`
  if ((payload.iss ?? '').replace(/\/+$/, '').toLowerCase() !== expectedIss) return false

  const audList = Array.isArray(payload.aud) ? payload.aud : (typeof payload.aud === 'string' ? [payload.aud] : [])
  if (!audList.includes(expectedAud.trim())) return false

  const keys = await fetchAccessJwks(normalizedDomain, nowMs)
  const candidates = header.kid ? keys.filter(k => k.kid === header.kid) : keys
  const signingInput = enc.encode(`${parts[0]}.${parts[1]}`)

  for (const jwk of candidates) {
    if (jwk.kty !== 'RSA' || !jwk.n || !jwk.e) continue
    try {
      const cryptoKey = await crypto.subtle.importKey(
        'jwk',
        { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify'],
      )
      const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, sigBytes, signingInput)
      if (ok) return true
    } catch {
      continue
    }
  }
  return false
}
