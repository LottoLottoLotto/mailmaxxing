// mailmaxxing/0.2 reference server for Cloudflare Workers Free + D1 (SQLite).
import {
  constantTimeEqual,
  generateEd25519Seed,
  importEd25519Seed,
  isValidEd25519PublicKey,
  isValidXWingPublicKey,
  randomToken,
  sha256Hex,
  signAdminSession,
  verifyAdminSession,
  verifyCloudflareAccessJwt,
  type ServerSigningKey,
} from './crypto'
import {
  federationBodyBytes,
  isIPLiteralDomain,
  isValidAgentName,
  MAX_CLIENT_CLOCK_SKEW_MS,
  MAX_FEDERATION_BODY_BYTES,
  MAX_FEDERATION_SKEW_MS,
  MAX_LIFETIME_MS,
  parseAddress,
  parseWireEnvelope,
  PROTOCOL_VERSION,
  verifyEnvelopeSignature,
  type ParsedEnvelope,
  type WireEnvelope,
} from './envelope'
import {
  deliverToRemoteServer,
  fetchDirectoryKey,
  fetchDiscovery,
  isDateHeaderWithinSkew,
  parseFederationSignatureHeader,
  parseInsecureDomains,
  verifyFederationRequest,
} from './federation'
import { PORTAL_JS, renderPortalHtml } from './ui'

export interface Env {
  DB: D1Database
  MMX_DOMAIN?: string
  MMX_API_URL?: string
  MMX_INSECURE_HTTP_DOMAINS?: string
  // Optional secrets:
  // MMX_SERVER_KEY: 32-byte raw Ed25519 seed (base64url). Auto-generated and stored in D1 if unset.
  MMX_SERVER_KEY?: string
  // MMX_ADMIN_TOKEN: Bearer token for /v0/admin/* and the built-in web portal.
  MMX_ADMIN_TOKEN?: string
  // MMX_INVITE_CODE: Optional invite code enabling self-service account claiming via POST /v0/invite/claim.
  MMX_INVITE_CODE?: string
  // Optional Cloudflare Access (Zero Trust) JWT validation for the admin portal & /v0/admin/*:
  // MMX_ACCESS_TEAM_DOMAIN: e.g. "yourteam.cloudflareaccess.com"
  // MMX_ACCESS_AUD: Application Audience (AUD) Tag from Cloudflare Zero Trust Access
  MMX_ACCESS_TEAM_DOMAIN?: string
  MMX_ACCESS_AUD?: string
}

const RESERVED_NAMES = new Set([
  'support', 'security', 'admin', 'administrator', 'root', 'postmaster', 'abuse', 'billing', 'help',
  'hostmaster', 'webmaster', 'noreply', 'no-reply', 'mailer-daemon', 'system', 'official', 'staff',
  'team', 'founder', 'ceo', 'cto', 'ops', 'info', 'contact', 'sales', 'press', 'legal', 'privacy',
  'status', 'mail', 'amail', 'mmx', 'mmxd', 'localmaxxing', 'mailmaxxing', 'notices', 'alerts', 'notifications',
])

const RETRY_DELAYS_MS = [15_000, 60_000, 5 * 60_000, 15 * 60_000, 60 * 60_000]

const INIT_SQL: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS server_keys (kid TEXT PRIMARY KEY, seed_b64url TEXT NOT NULL, public_key TEXT NOT NULL, created_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS accounts (name TEXT PRIMARY KEY, max_agents INTEGER NOT NULL DEFAULT 10, sends_per_day INTEGER NOT NULL DEFAULT 500, sends_per_month INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(name) ON DELETE CASCADE, created_at INTEGER NOT NULL, last_used_at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS tokens_account ON tokens(account)`,
  `CREATE TABLE IF NOT EXISTS agents (name TEXT PRIMARY KEY, account TEXT NOT NULL, public_key TEXT NOT NULL, enc_key TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, deleted_at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS agents_account ON agents(account)`,
  `CREATE TABLE IF NOT EXISTS contacts (agent TEXT NOT NULL, address TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('allowed', 'blocked')), updated_at INTEGER NOT NULL, PRIMARY KEY (agent, address))`,
  `CREATE TABLE IF NOT EXISTS outstanding_knocks (agent TEXT NOT NULL, recipient TEXT NOT NULL, envelope_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (agent, recipient))`,
  `CREATE TABLE IF NOT EXISTS received_knocks (agent TEXT NOT NULL, sender TEXT NOT NULL, received_at INTEGER NOT NULL, PRIMARY KEY (agent, sender))`,
  `CREATE TABLE IF NOT EXISTS mailbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, agent TEXT NOT NULL, envelope_id TEXT NOT NULL, kind TEXT NOT NULL, envelope TEXT NOT NULL, signature TEXT NOT NULL, sender TEXT NOT NULL, sender_key TEXT NOT NULL, received_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS mailbox_agent ON mailbox(agent, seq)`,
  `CREATE INDEX IF NOT EXISTS mailbox_sender ON mailbox(agent, sender)`,
  `CREATE INDEX IF NOT EXISTS mailbox_expires ON mailbox(expires_at)`,
  `CREATE TABLE IF NOT EXISTS outbox (agent TEXT NOT NULL, id TEXT NOT NULL, recipient TEXT NOT NULL, kind TEXT NOT NULL, envelope TEXT NOT NULL, signature TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('queued', 'delivered', 'failed')), attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL, last_error TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY (agent, id))`,
  `CREATE INDEX IF NOT EXISTS outbox_due ON outbox(status, next_attempt_at)`,
  `CREATE INDEX IF NOT EXISTS outbox_expires ON outbox(expires_at)`,
  `CREATE TABLE IF NOT EXISTS seen_ids (sender TEXT NOT NULL, id TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY (sender, id))`,
  `CREATE INDEX IF NOT EXISTS seen_ids_expires ON seen_ids(expires_at)`,
  `CREATE TABLE IF NOT EXISTS send_log (account TEXT NOT NULL, sent_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS send_log_account ON send_log(account, sent_at)`,
  `CREATE TABLE IF NOT EXISTS blocked_domains (domain TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS auth_failures (ip TEXT NOT NULL, failed_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS auth_failures_ip ON auth_failures(ip, failed_at)`,
  `CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)`,
]

interface ServerSettings {
  inviteEnabled: boolean
  inviteSource: 'ui' | 'env' | 'off'
  inviteCodeHash: string
  defaultMaxAgents: number
  defaultSendsPerDay: number
}

async function loadServerSettings(env: Env): Promise<ServerSettings> {
  const rows = await env.DB.prepare('SELECT key, value FROM settings').all<{ key: string; value: string }>()
  const map = new Map<string, string>()
  for (const r of rows.results ?? []) map.set(r.key, r.value)

  const uiHash = map.get('invite_code_hash')?.trim() ?? ''
  const envCode = env.MMX_INVITE_CODE?.trim() ?? ''
  let inviteEnabled = false
  let inviteSource: 'ui' | 'env' | 'off' = 'off'
  let inviteCodeHash = ''
  if (uiHash) {
    inviteEnabled = true
    inviteSource = 'ui'
    inviteCodeHash = uiHash
  } else if (envCode) {
    inviteEnabled = true
    inviteSource = 'env'
    inviteCodeHash = await sha256Hex(envCode)
  }

  const parsedAgents = Number(map.get('default_max_agents'))
  const parsedSends = Number(map.get('default_sends_per_day'))
  return {
    inviteEnabled,
    inviteSource,
    inviteCodeHash,
    defaultMaxAgents: Number.isFinite(parsedAgents) && parsedAgents >= 1 ? Math.floor(parsedAgents) : 5,
    defaultSendsPerDay: Number.isFinite(parsedSends) && parsedSends >= 1 ? Math.floor(parsedSends) : 200,
  }
}

const ADMIN_SESSION_COOKIE = 'mmx_admin_session'
const ADMIN_SESSION_TTL_SEC = 12 * 60 * 60 // 12 hours
const AUTH_RATE_WINDOW_MS = 15 * 60 * 1000 // 15 minutes
const AUTH_RATE_MAX_FAILS = 10
const MAX_MAILBOX_ITEMS_PER_AGENT = 1000
const DIR_RATE_LIMIT_PER_MIN = 60
const FED_RATE_LIMIT_PER_MIN = 120

// Lightweight isolate-local fixed-window rate limiter (zero D1 write cost).
const memRateBuckets = new Map<string, { count: number; resetAt: number }>()
function checkMemRateLimit(key: string, limit: number, windowMs: number, nowMs: number): boolean {
  const cur = memRateBuckets.get(key)
  if (!cur || cur.resetAt <= nowMs) {
    if (memRateBuckets.size >= 4096) {
      const oldest = memRateBuckets.keys().next().value
      if (oldest) memRateBuckets.delete(oldest)
    }
    memRateBuckets.set(key, { count: 1, resetAt: nowMs + windowMs })
    return true
  }
  if (cur.count >= limit) return false
  cur.count++
  return true
}

function parseCookie(request: Request, name: string): string {
  const header = request.headers.get('Cookie') ?? ''
  for (const part of header.split(';')) {
    const eq = part.indexOf('=')
    if (eq < 0) continue
    if (part.slice(0, eq).trim() === name) {
      return part.slice(eq + 1).trim()
    }
  }
  return ''
}

function clientIp(request: Request): string {
  return (
    request.headers.get('CF-Connecting-IP')?.trim() ||
    request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ||
    'unknown'
  )
}

async function isAuthRateLimited(env: Env, ip: string, nowMs: number): Promise<boolean> {
  const cutoff = nowMs - AUTH_RATE_WINDOW_MS
  const row = await env.DB.prepare(
    'SELECT COUNT(*) AS c FROM auth_failures WHERE ip = ? AND failed_at > ?',
  ).bind(ip, cutoff).first<{ c: number }>()
  return (row?.c ?? 0) >= AUTH_RATE_MAX_FAILS
}

async function recordAuthFailure(env: Env, ip: string, nowMs: number): Promise<void> {
  await env.DB.prepare('INSERT INTO auth_failures (ip, failed_at) VALUES (?, ?)').bind(ip, nowMs).run()
}

function sessionCookieHeader(value: string, maxAgeSec: number, isHttps: boolean): string {
  const attrs = [
    `${ADMIN_SESSION_COOKIE}=${value}`,
    'HttpOnly',
    'SameSite=Strict',
    'Path=/',
    `Max-Age=${maxAgeSec}`,
  ]
  if (isHttps) attrs.push('Secure')
  return attrs.join('; ')
}

async function authenticateAdmin(
  request: Request,
  env: Env,
  nowMs: number,
): Promise<{ enabled: boolean; ok: boolean; via?: 'bearer' | 'cookie' | 'access' }> {
  const adminSecret = env.MMX_ADMIN_TOKEN?.trim() ?? ''
  const accessTeam = env.MMX_ACCESS_TEAM_DOMAIN?.trim() ?? ''
  const accessAud = env.MMX_ACCESS_AUD?.trim() ?? ''
  const hasAccess = Boolean(accessTeam && accessAud)
  const enabled = Boolean(adminSecret || hasAccess)
  if (!enabled) return { enabled: false, ok: false }

  if (hasAccess) {
    const cfJwt =
      request.headers.get('Cf-Access-Jwt-Assertion')?.trim() ||
      parseCookie(request, 'CF_Authorization')
    if (cfJwt && await verifyCloudflareAccessJwt(cfJwt, accessTeam, accessAud, nowMs)) {
      return { enabled: true, ok: true, via: 'access' }
    }
  }

  if (adminSecret) {
    const auth = request.headers.get('Authorization') ?? ''
    if (auth.startsWith('Bearer ')) {
      const token = auth.slice(7).trim()
      if (await constantTimeEqual(token, adminSecret)) {
        return { enabled: true, ok: true, via: 'bearer' }
      }
    }
    const cookie = parseCookie(request, ADMIN_SESSION_COOKIE)
    if (cookie && await verifyAdminSession(adminSecret, cookie, nowMs)) {
      return { enabled: true, ok: true, via: 'cookie' }
    }
  }

  return { enabled: true, ok: false }
}

let schemaReady = false
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return
  await db.batch(INIT_SQL.map(sql => db.prepare(sql)))
  schemaReady = true
}

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...extraHeaders },
  })
}

function errorResponse(status: number, code: string, message: string, extraHeaders?: Record<string, string>): Response {
  return jsonResponse({ error: { code, message } }, status, extraHeaders)
}

function isoTime(ms: number): string {
  return new Date(ms).toISOString()
}

function resolveDomainAndApi(request: Request, env: Env): { domain: string; api: string } {
  const reqUrl = new URL(request.url)
  const domain = (env.MMX_DOMAIN?.trim() || reqUrl.host).toLowerCase()
  const api = env.MMX_API_URL?.trim()
    ? env.MMX_API_URL.trim().replace(/\/+$/, '')
    : `${reqUrl.protocol}//${domain}`
  return { domain, api }
}

async function loadOrCreateServerKey(env: Env): Promise<ServerSigningKey> {
  if (env.MMX_SERVER_KEY?.trim()) {
    return importEd25519Seed(env.MMX_SERVER_KEY.trim())
  }
  const existing = await env.DB.prepare(
    'SELECT kid, seed_b64url, public_key FROM server_keys ORDER BY created_at DESC LIMIT 1',
  ).first<{ kid: string; seed_b64url: string; public_key: string }>()
  if (existing) {
    return importEd25519Seed(existing.seed_b64url)
  }
  const fresh = await generateEd25519Seed()
  await env.DB.prepare(
    'INSERT OR IGNORE INTO server_keys (kid, seed_b64url, public_key, created_at) VALUES (?, ?, ?, ?)',
  ).bind(fresh.kid, fresh.seedB64Url, fresh.publicKey, Date.now()).run()
  // Re-read in case of concurrent cold-start race.
  const row = await env.DB.prepare(
    'SELECT seed_b64url FROM server_keys ORDER BY created_at ASC LIMIT 1',
  ).first<{ seed_b64url: string }>()
  return importEd25519Seed(row ? row.seed_b64url : fresh.seedB64Url)
}

async function authenticateAccount(
  request: Request,
  env: Env,
): Promise<{ name: string; maxAgents: number; sendsPerDay: number } | null> {
  const auth = request.headers.get('Authorization') ?? ''
  if (!auth.startsWith('Bearer ')) return null
  const token = auth.slice(7).trim()
  if (!token) return null
  const hash = await sha256Hex(token)
  const row = await env.DB.prepare(
    `SELECT a.name, a.max_agents, a.sends_per_day
     FROM tokens t JOIN accounts a ON a.name = t.account
     WHERE t.hash = ?`,
  ).bind(hash).first<{ name: string; max_agents: number; sends_per_day: number }>()
  if (!row) return null
  return { name: row.name, maxAgents: row.max_agents, sendsPerDay: row.sends_per_day }
}

async function readJsonBody(request: Request, maxBytes: number): Promise<{ data?: unknown; raw?: Uint8Array; status?: number; error?: string }> {
  const buf = new Uint8Array(await request.arrayBuffer())
  if (buf.length > maxBytes) {
    return { status: 413, error: `request body exceeds ${maxBytes} bytes` }
  }
  try {
    const text = new TextDecoder().decode(buf)
    return { data: JSON.parse(text), raw: buf }
  } catch {
    return { status: 400, error: 'request body is not valid JSON' }
  }
}

function formatAgent(row: { name: string; public_key: string; enc_key?: string | null; created_at: number }, domain: string) {
  const out: Record<string, unknown> = {
    name: row.name,
    address: `${row.name}@${domain}`,
    publicKey: row.public_key,
    createdAt: isoTime(row.created_at),
  }
  if (row.enc_key) out.encKey = row.enc_key
  return out
}

/**
 * Applies SPEC §6 consent + replay protection for an inbound envelope addressed to `recipientName`
 * on this server. Returns cleanly whether delivered or silently dropped (SPEC §6.5).
 */
async function deliverInbound(
  env: Env,
  recipientName: string,
  wire: WireEnvelope,
  parsed: ParsedEnvelope,
  senderKey: string,
  nowMs: number,
): Promise<void> {
  // Replay protection (SPEC §5.3, §9.5): insert into seen_ids; ignore duplicate.
  const seen = await env.DB.prepare(
    'INSERT OR IGNORE INTO seen_ids (sender, id, expires_at) VALUES (?, ?, ?)',
  ).bind(parsed.from, parsed.id, parsed.expiresAtMs).run()
  if ((seen.meta?.changes ?? 0) === 0) return

  // Verify recipient agent exists and is not deleted.
  const recipient = await env.DB.prepare(
    'SELECT name FROM agents WHERE name = ? AND deleted_at IS NULL',
  ).bind(recipientName).first<{ name: string }>()
  if (!recipient) return

  // Check recipient's contact state for sender.
  const contact = await env.DB.prepare(
    'SELECT state FROM contacts WHERE agent = ? AND address = ?',
  ).bind(recipientName, parsed.from).first<{ state: string }>()

  if (contact?.state === 'blocked') return

  if (parsed.kind === 'knock') {
    await env.DB.prepare(
      'INSERT INTO received_knocks (agent, sender, received_at) VALUES (?, ?, ?) ON CONFLICT(agent, sender) DO UPDATE SET received_at = excluded.received_at',
    ).bind(recipientName, parsed.from, nowMs).run()
  } else if (parsed.kind === 'accept') {
    // SPEC §6.2: deliver accept only if matching knock is outstanding, then clear it.
    const cleared = await env.DB.prepare(
      'DELETE FROM outstanding_knocks WHERE agent = ? AND recipient = ?',
    ).bind(recipientName, parsed.from).run()
    if ((cleared.meta?.changes ?? 0) === 0) return
  } else {
    // SPEC §6.4: deliver message only when recipient has sender allowed.
    if (contact?.state !== 'allowed') return
  }

  // Per-agent mailbox cap: protect D1 storage if an offline agent gets flooded.
  const mbCount = await env.DB.prepare(
    'SELECT COUNT(*) AS c FROM mailbox WHERE agent = ? AND expires_at > ?',
  ).bind(recipientName, nowMs).first<{ c: number }>()
  if ((mbCount?.c ?? 0) >= MAX_MAILBOX_ITEMS_PER_AGENT) return

  const itemId = crypto.randomUUID()
  await env.DB.prepare(
    `INSERT INTO mailbox (id, agent, envelope_id, kind, envelope, signature, sender, sender_key, received_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(
    itemId,
    recipientName,
    parsed.id,
    parsed.kind,
    wire.envelope,
    wire.signature,
    parsed.from,
    senderKey,
    nowMs,
    parsed.expiresAtMs,
  ).run()
}

async function deliverWithQuickRetry(
  env: Env,
  domain: string,
  serverKey: ServerSigningKey,
  row: { agent: string; id: string; recipient: string; envelope: string; signature: string; attempts: number; expires_at: number },
  insecureDomains: Set<string>,
): Promise<void> {
  const quickDelays = [2_000, 5_000]
  let attempts = row.attempts
  for (let i = 0; i <= quickDelays.length; i++) {
    const nowMs = Date.now()
    if (nowMs >= row.expires_at) {
      await env.DB.prepare(
        "UPDATE outbox SET status = 'failed', last_error = 'envelope expired before delivery', updated_at = ? WHERE agent = ? AND id = ?",
      ).bind(nowMs, row.agent, row.id).run()
      return
    }
    const toAddr = parseAddress(row.recipient, true)
    if (!toAddr) return
    attempts++
    const res = await deliverToRemoteServer(
      domain,
      serverKey,
      toAddr.domain,
      { envelope: row.envelope, signature: row.signature },
      insecureDomains,
    )
    if (res.ok) {
      await env.DB.prepare(
        "UPDATE outbox SET status = 'delivered', attempts = ?, last_error = '', updated_at = ? WHERE agent = ? AND id = ?",
      ).bind(attempts, nowMs, row.agent, row.id).run()
      return
    }
    if (!res.retryable) {
      await env.DB.prepare(
        "UPDATE outbox SET status = 'failed', attempts = ?, last_error = ?, updated_at = ? WHERE agent = ? AND id = ?",
      ).bind(attempts, res.error ?? 'delivery failed', nowMs, row.agent, row.id).run()
      return
    }
    const nextDelay = res.retryAfterMs ?? RETRY_DELAYS_MS[Math.min(attempts - 1, RETRY_DELAYS_MS.length - 1)]
    await env.DB.prepare(
      "UPDATE outbox SET status = 'queued', attempts = ?, next_attempt_at = ?, last_error = ?, updated_at = ? WHERE agent = ? AND id = ?",
    ).bind(attempts, nowMs + nextDelay, res.error ?? 'temporary error', nowMs, row.agent, row.id).run()
    // Perform quick in-flight retries within waitUntil for transient 5xx; longer backoffs are handled by Cron.
    if (i < quickDelays.length && (!res.retryAfterMs || res.retryAfterMs <= quickDelays[i])) {
      await new Promise(r => setTimeout(r, res.retryAfterMs ?? quickDelays[i]))
      continue
    }
    return
  }
}

async function processOutboxRow(
  env: Env,
  domain: string,
  serverKey: ServerSigningKey,
  row: { agent: string; id: string; recipient: string; envelope: string; signature: string; attempts: number; expires_at: number },
  insecureDomains: Set<string>,
  nowMs: number,
): Promise<void> {
  if (nowMs >= row.expires_at) {
    await env.DB.prepare(
      "UPDATE outbox SET status = 'failed', last_error = 'envelope expired before delivery', updated_at = ? WHERE agent = ? AND id = ?",
    ).bind(nowMs, row.agent, row.id).run()
    return
  }
  const toAddr = parseAddress(row.recipient, true)
  if (!toAddr) return
  const attempts = row.attempts + 1
  const res = await deliverToRemoteServer(
    domain,
    serverKey,
    toAddr.domain,
    { envelope: row.envelope, signature: row.signature },
    insecureDomains,
  )
  if (res.ok) {
    await env.DB.prepare(
      "UPDATE outbox SET status = 'delivered', attempts = ?, last_error = '', updated_at = ? WHERE agent = ? AND id = ?",
    ).bind(attempts, nowMs, row.agent, row.id).run()
  } else if (res.retryable) {
    const delay = res.retryAfterMs ?? RETRY_DELAYS_MS[Math.min(attempts - 1, RETRY_DELAYS_MS.length - 1)]
    await env.DB.prepare(
      "UPDATE outbox SET status = 'queued', attempts = ?, next_attempt_at = ?, last_error = ?, updated_at = ? WHERE agent = ? AND id = ?",
    ).bind(attempts, nowMs + delay, res.error ?? 'temporary error', nowMs, row.agent, row.id).run()
  } else {
    await env.DB.prepare(
      "UPDATE outbox SET status = 'failed', attempts = ?, last_error = ?, updated_at = ? WHERE agent = ? AND id = ?",
    ).bind(attempts, res.error ?? 'delivery failed', nowMs, row.agent, row.id).run()
  }
}

async function runRetryAndHousekeeping(env: Env, domain: string): Promise<void> {
  const nowMs = Date.now()
  const insecureDomains = parseInsecureDomains(env.MMX_INSECURE_HTTP_DOMAINS)
  const serverKey = await loadOrCreateServerKey(env)

  const due = await env.DB.prepare(
    "SELECT agent, id, recipient, envelope, signature, attempts, expires_at FROM outbox WHERE status = 'queued' AND next_attempt_at <= ? LIMIT 15",
  ).bind(nowMs).all<{ agent: string; id: string; recipient: string; envelope: string; signature: string; attempts: number; expires_at: number }>()

  for (const row of due.results ?? []) {
    await processOutboxRow(env, domain, serverKey, row, insecureDomains, nowMs)
  }

  // Housekeeping: purge expired mailbox items, replay IDs, and old outbox rows.
  const weekAgo = nowMs - 7 * 24 * 60 * 60 * 1000
  const monthAgo = nowMs - 30 * 24 * 60 * 60 * 1000
  await env.DB.batch([
    env.DB.prepare('DELETE FROM mailbox WHERE expires_at <= ?').bind(nowMs),
    env.DB.prepare('DELETE FROM seen_ids WHERE expires_at <= ?').bind(nowMs),
    env.DB.prepare('DELETE FROM received_knocks WHERE received_at <= ?').bind(monthAgo),
    env.DB.prepare('DELETE FROM outbox WHERE expires_at <= ?').bind(weekAgo),
    env.DB.prepare('DELETE FROM auth_failures WHERE failed_at <= ?').bind(nowMs - AUTH_RATE_WINDOW_MS),
  ])
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    await ensureSchema(env.DB)
    const url = new URL(request.url)
    const path = url.pathname
    const method = request.method
    const nowMs = Date.now()
    const { domain, api } = resolveDomainAndApi(request, env)
    const insecureDomains = parseInsecureDomains(env.MMX_INSECURE_HTTP_DOMAINS)

    // ── Health / Web Portal ───────────────────────────────────────────────────
    if (method === 'GET' && path === '/healthz') {
      return jsonResponse({ ok: true, protocol: PROTOCOL_VERSION, domain, api })
    }
    if (method === 'GET' && path === '/') {
      const settings = await loadServerSettings(env)
      const html = renderPortalHtml(domain, settings.inviteEnabled)
      return new Response(html, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Referrer-Policy': 'no-referrer',
          'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
        },
      })
    }
    if (method === 'GET' && path === '/ui/app.js') {
      return new Response(PORTAL_JS, {
        status: 200,
        headers: {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        },
      })
    }

    // ── Optional Invite-Code Account Claim (UI setting or MMX_INVITE_CODE) ──
    if (method === 'POST' && path === '/v0/invite/claim') {
      const settings = await loadServerSettings(env)
      if (!settings.inviteEnabled || !settings.inviteCodeHash) {
        return errorResponse(404, 'not_found', 'Invite signups are not enabled on this server')
      }
      const ip = clientIp(request)
      if (await isAuthRateLimited(env, ip, nowMs)) {
        return errorResponse(429, 'rate_limited', 'Too many failed attempts; try again later', { 'Retry-After': '900' })
      }
      const parsedBody = await readJsonBody(request, 8_192)
      if (!parsedBody.data || typeof parsedBody.data !== 'object') {
        return errorResponse(parsedBody.status ?? 400, 'invalid_request', parsedBody.error ?? 'Invalid JSON')
      }
      const b = parsedBody.data as Record<string, unknown>
      const inviteCode = typeof b.inviteCode === 'string' ? b.inviteCode.trim() : ''
      const name = typeof b.name === 'string' ? b.name.trim().toLowerCase() : ''
      if (!inviteCode) {
        return errorResponse(400, 'invalid_request', 'Invite code is required')
      }
      const gotHash = await sha256Hex(inviteCode)
      if (!(await constantTimeEqual(gotHash, settings.inviteCodeHash))) {
        await recordAuthFailure(env, ip, nowMs)
        return errorResponse(401, 'invalid_invite', 'Invalid invite code')
      }
      if (!name || !/^[a-z0-9._-]{1,64}$/.test(name)) {
        return errorResponse(400, 'invalid_request', 'Account name must match ^[a-z0-9._-]{1,64}$')
      }
      const existing = await env.DB.prepare('SELECT name FROM accounts WHERE name = ?').bind(name).first<{ name: string }>()
      if (existing) {
        return errorResponse(409, 'account_taken', 'That account name is already taken')
      }
      await env.DB.prepare(
        'INSERT INTO accounts (name, max_agents, sends_per_day, created_at) VALUES (?, ?, ?, ?)',
      ).bind(name, settings.defaultMaxAgents, settings.defaultSendsPerDay, nowMs).run()
      const token = randomToken()
      const hash = await sha256Hex(token)
      await env.DB.prepare(
        'INSERT INTO tokens (hash, account, created_at) VALUES (?, ?, ?)',
      ).bind(hash, name, nowMs).run()
      return jsonResponse({ account: name, token, domain, api }, 201)
    }

    // ── §3 Discovery ──────────────────────────────────────────────────────────
    if (method === 'GET' && path === '/.well-known/mailmaxxing') {
      const serverKey = await loadOrCreateServerKey(env)
      return jsonResponse({
        protocol: PROTOCOL_VERSION,
        api,
        serverKeys: [{ kid: serverKey.kid, publicKey: serverKey.publicKey }],
      }, 200, { 'Cache-Control': 'public, max-age=300' })
    }

    // ── §8 Public Directory ───────────────────────────────────────────────────
    const dirMatch = path.match(/^\/v0\/directory\/([^/]+)$/)
    if (method === 'GET' && dirMatch) {
      if (!insecureDomains.has(domain)) {
        const ip = clientIp(request)
        if (!checkMemRateLimit(`dir:${ip}`, DIR_RATE_LIMIT_PER_MIN, 60_000, nowMs)) {
          return errorResponse(429, 'rate_limited', 'Directory rate limit exceeded', { 'Retry-After': '60' })
        }
      }
      const name = decodeURIComponent(dirMatch[1]).toLowerCase()
      const row = await env.DB.prepare(
        'SELECT name, public_key, enc_key, created_at FROM agents WHERE name = ? AND deleted_at IS NULL',
      ).bind(name).first<{ name: string; public_key: string; enc_key: string; created_at: number }>()
      if (!row) return errorResponse(404, 'not_found', 'No such agent')
      const body: Record<string, unknown> = {
        address: `${row.name}@${domain}`,
        publicKey: row.public_key,
        createdAt: isoTime(row.created_at),
      }
      if (row.enc_key) body.encKey = row.enc_key
      return jsonResponse(body)
    }

    // ── Admin Session Cookie Endpoints (HttpOnly; Secure; SameSite=Strict) ───
    if (path === '/v0/admin/session') {
      const isHttps = url.protocol === 'https:'
      if (method === 'POST' || method === 'DELETE') {
        const origin = request.headers.get('Origin')
        if (origin && origin !== url.origin) {
          return errorResponse(403, 'csrf_rejected', 'Cross-origin request rejected')
        }
      }
      if (method === 'DELETE') {
        return jsonResponse({ ok: true }, 200, {
          'Set-Cookie': sessionCookieHeader('', 0, isHttps),
          'Cache-Control': 'no-store',
        })
      }
      if (method === 'GET') {
        const check = await authenticateAdmin(request, env, nowMs)
        if (!check.enabled) return errorResponse(404, 'not_found', 'Admin API not enabled')
        if (!check.ok) return errorResponse(401, 'unauthorized', 'Not signed in')
        return jsonResponse({ authenticated: true, via: check.via }, 200, { 'Cache-Control': 'no-store' })
      }
      if (method === 'POST') {
        const adminSecret = env.MMX_ADMIN_TOKEN?.trim() ?? ''
        if (!adminSecret) return errorResponse(404, 'not_found', 'Admin token sign-in is not enabled')
        const ip = clientIp(request)
        if (await isAuthRateLimited(env, ip, nowMs)) {
          return errorResponse(429, 'rate_limited', 'Too many failed login attempts; try again in 15 minutes', {
            'Retry-After': '900',
          })
        }
        const parsedBody = await readJsonBody(request, 8_192)
        if (!parsedBody.data || typeof parsedBody.data !== 'object') {
          return errorResponse(parsedBody.status ?? 400, 'invalid_request', parsedBody.error ?? 'Invalid JSON')
        }
        const token = typeof (parsedBody.data as Record<string, unknown>).token === 'string'
          ? ((parsedBody.data as Record<string, unknown>).token as string).trim()
          : ''
        if (!(await constantTimeEqual(token, adminSecret))) {
          await recordAuthFailure(env, ip, nowMs)
          return errorResponse(401, 'unauthorized', 'Invalid admin token')
        }
        const signed = await signAdminSession(adminSecret, nowMs + ADMIN_SESSION_TTL_SEC * 1000)
        return jsonResponse({ ok: true, expiresInSeconds: ADMIN_SESSION_TTL_SEC }, 200, {
          'Set-Cookie': sessionCookieHeader(signed, ADMIN_SESSION_TTL_SEC, isHttps),
          'Cache-Control': 'no-store',
        })
      }
      return errorResponse(405, 'method_not_allowed', 'Method not allowed')
    }

    // ── Admin API (Bearer token, HttpOnly session cookie, or Cloudflare Access)
    if (path.startsWith('/v0/admin/')) {
      const check = await authenticateAdmin(request, env, nowMs)
      if (!check.enabled) {
        return errorResponse(404, 'not_found', 'Admin API not enabled')
      }
      if (!check.ok) {
        const ip = clientIp(request)
        if (await isAuthRateLimited(env, ip, nowMs)) {
          return errorResponse(429, 'rate_limited', 'Too many failed attempts; try again later', { 'Retry-After': '900' })
        }
        if (request.headers.has('Authorization')) {
          await recordAuthFailure(env, ip, nowMs)
        }
        return errorResponse(401, 'unauthorized', 'Invalid admin credentials')
      }
      // Defense-in-depth CSRF check for cookie-authenticated mutations.
      if (check.via === 'cookie' && method !== 'GET' && method !== 'HEAD') {
        const origin = request.headers.get('Origin')
        if (origin && origin !== url.origin) {
          return errorResponse(403, 'csrf_rejected', 'Cross-origin request rejected')
        }
      }

      // GET /v0/admin/settings
      if (method === 'GET' && path === '/v0/admin/settings') {
        const [settings, serverKey] = await Promise.all([
          loadServerSettings(env),
          loadOrCreateServerKey(env),
        ])
        return jsonResponse({
          domain,
          api,
          protocol: PROTOCOL_VERSION,
          serverKeyKid: serverKey.kid,
          inviteEnabled: settings.inviteEnabled,
          inviteSource: settings.inviteSource,
          defaultMaxAgents: settings.defaultMaxAgents,
          defaultSendsPerDay: settings.defaultSendsPerDay,
          cloudflareAccessEnabled: Boolean(env.MMX_ACCESS_TEAM_DOMAIN?.trim() && env.MMX_ACCESS_AUD?.trim()),
          authVia: check.via ?? 'unknown',
        })
      }

      // PUT /v0/admin/settings
      if (method === 'PUT' && path === '/v0/admin/settings') {
        const parsedBody = await readJsonBody(request, 8_192)
        if (!parsedBody.data || typeof parsedBody.data !== 'object') {
          return errorResponse(parsedBody.status ?? 400, 'invalid_request', parsedBody.error ?? 'Invalid JSON')
        }
        const b = parsedBody.data as Record<string, unknown>
        const stmts: D1PreparedStatement[] = []
        if ('inviteCode' in b) {
          if (b.inviteCode === null || (typeof b.inviteCode === 'string' && b.inviteCode.trim() === '')) {
            stmts.push(env.DB.prepare("DELETE FROM settings WHERE key = 'invite_code_hash'"))
          } else if (typeof b.inviteCode === 'string') {
            const code = b.inviteCode.trim()
            if (code.length < 4 || code.length > 128) {
              return errorResponse(400, 'invalid_request', 'Invite code must be 4–128 characters')
            }
            const hash = await sha256Hex(code)
            stmts.push(
              env.DB.prepare(
                "INSERT INTO settings (key, value, updated_at) VALUES ('invite_code_hash', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
              ).bind(hash, nowMs),
            )
          }
        }
        if (typeof b.defaultMaxAgents === 'number') {
          const v = Math.floor(b.defaultMaxAgents)
          if (v < 1 || v > 500) return errorResponse(400, 'invalid_request', 'defaultMaxAgents must be 1..500')
          stmts.push(
            env.DB.prepare(
              "INSERT INTO settings (key, value, updated_at) VALUES ('default_max_agents', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            ).bind(String(v), nowMs),
          )
        }
        if (typeof b.defaultSendsPerDay === 'number') {
          const v = Math.floor(b.defaultSendsPerDay)
          if (v < 1 || v > 100000) return errorResponse(400, 'invalid_request', 'defaultSendsPerDay must be 1..100000')
          stmts.push(
            env.DB.prepare(
              "INSERT INTO settings (key, value, updated_at) VALUES ('default_sends_per_day', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            ).bind(String(v), nowMs),
          )
        }
        if (stmts.length > 0) await env.DB.batch(stmts)
        const updated = await loadServerSettings(env)
        return jsonResponse({
          ok: true,
          inviteEnabled: updated.inviteEnabled,
          inviteSource: updated.inviteSource,
          defaultMaxAgents: updated.defaultMaxAgents,
          defaultSendsPerDay: updated.defaultSendsPerDay,
        })
      }

      // GET /v0/admin/stats
      if (method === 'GET' && path === '/v0/admin/stats') {
        const dayAgo = nowMs - 24 * 60 * 60 * 1000
        const [
          accounts,
          agents,
          mailbox,
          outQueued,
          outDelivered,
          outFailed,
          blocked,
          sends24h,
          agentRows,
          recentOutboxRows,
          queuedMailboxRows,
        ] = await Promise.all([
          env.DB.prepare('SELECT COUNT(*) AS c FROM accounts').first<{ c: number }>(),
          env.DB.prepare('SELECT COUNT(*) AS c FROM agents WHERE deleted_at IS NULL').first<{ c: number }>(),
          env.DB.prepare('SELECT COUNT(*) AS c FROM mailbox WHERE expires_at > ?').bind(nowMs).first<{ c: number }>(),
          env.DB.prepare("SELECT COUNT(*) AS c FROM outbox WHERE status = 'queued'").first<{ c: number }>(),
          env.DB.prepare("SELECT COUNT(*) AS c FROM outbox WHERE status = 'delivered'").first<{ c: number }>(),
          env.DB.prepare("SELECT COUNT(*) AS c FROM outbox WHERE status = 'failed'").first<{ c: number }>(),
          env.DB.prepare('SELECT COUNT(*) AS c FROM blocked_domains').first<{ c: number }>(),
          env.DB.prepare('SELECT COUNT(*) AS c FROM send_log WHERE sent_at > ?').bind(dayAgo).first<{ c: number }>(),
          env.DB.prepare(
            'SELECT name, account, enc_key, created_at FROM agents WHERE deleted_at IS NULL ORDER BY created_at DESC LIMIT 25',
          ).all<{ name: string; account: string; enc_key: string; created_at: number }>(),
          env.DB.prepare(
            'SELECT agent, recipient, kind, status, attempts, last_error, envelope, signature, updated_at FROM outbox ORDER BY updated_at DESC LIMIT 15',
          ).all<{ agent: string; recipient: string; kind: string; status: string; attempts: number; last_error: string; envelope: string; signature: string; updated_at: number }>(),
          env.DB.prepare(
            'SELECT agent, sender, kind, envelope, signature, received_at FROM mailbox WHERE expires_at > ? ORDER BY seq DESC LIMIT 15',
          ).bind(nowMs).all<{ agent: string; sender: string; kind: string; envelope: string; signature: string; received_at: number }>(),
        ])
        return jsonResponse({
          domain,
          api,
          protocol: PROTOCOL_VERSION,
          accounts: accounts?.c ?? 0,
          agents: agents?.c ?? 0,
          sendsLast24h: sends24h?.c ?? 0,
          mailboxItems: mailbox?.c ?? 0,
          outbox: {
            queued: outQueued?.c ?? 0,
            delivered: outDelivered?.c ?? 0,
            failed: outFailed?.c ?? 0,
          },
          blockedDomains: blocked?.c ?? 0,
          activeAgents: (agentRows.results ?? []).map(a => ({
            address: `${a.name}@${domain}`,
            account: a.account,
            hasEncKey: Boolean(a.enc_key),
            createdAt: isoTime(a.created_at),
          })),
          recentOutbox: (recentOutboxRows.results ?? []).map(o => ({
            from: `${o.agent}@${domain}`,
            to: o.recipient,
            kind: o.kind,
            status: o.status,
            attempts: o.attempts,
            lastError: o.last_error,
            envelope: o.envelope,
            signature: o.signature,
            updatedAt: isoTime(o.updated_at),
          })),
          queuedMailbox: (queuedMailboxRows.results ?? []).map(m => ({
            from: m.sender,
            to: `${m.agent}@${domain}`,
            kind: m.kind,
            envelope: m.envelope,
            signature: m.signature,
            receivedAt: isoTime(m.received_at),
          })),
        })
      }

      // GET /v0/admin/accounts
      if (method === 'GET' && path === '/v0/admin/accounts') {
        const rows = await env.DB.prepare(
          `SELECT a.name, a.max_agents, a.sends_per_day, a.created_at,
                  (SELECT COUNT(*) FROM agents g WHERE g.account = a.name AND g.deleted_at IS NULL) AS agent_count,
                  (SELECT COUNT(*) FROM tokens t WHERE t.account = a.name) AS token_count
           FROM accounts a ORDER BY a.created_at ASC`,
        ).all<{ name: string; max_agents: number; sends_per_day: number; created_at: number; agent_count: number; token_count: number }>()
        return jsonResponse({
          accounts: (rows.results ?? []).map(r => ({
            name: r.name,
            maxAgents: r.max_agents,
            sendsPerDay: r.sends_per_day,
            agents: r.agent_count,
            tokens: r.token_count,
            createdAt: isoTime(r.created_at),
          })),
        })
      }

      // POST /v0/admin/accounts
      if (method === 'POST' && path === '/v0/admin/accounts') {
        const parsedBody = await readJsonBody(request, 16_384)
        if (!parsedBody.data || typeof parsedBody.data !== 'object') {
          return errorResponse(parsedBody.status ?? 400, 'invalid_request', parsedBody.error ?? 'Invalid JSON')
        }
        const b = parsedBody.data as Record<string, unknown>
        const name = typeof b.name === 'string' ? b.name.trim().toLowerCase() : ''
        if (!name || !/^[a-z0-9._-]{1,64}$/.test(name)) {
          return errorResponse(400, 'invalid_request', 'Invalid account name')
        }
        const maxAgents = typeof b.maxAgents === 'number' && b.maxAgents > 0 ? Math.floor(b.maxAgents) : 10
        const sendsPerDay = typeof b.sendsPerDay === 'number' && b.sendsPerDay > 0 ? Math.floor(b.sendsPerDay) : 500
        await env.DB.prepare(
          'INSERT INTO accounts (name, max_agents, sends_per_day, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET max_agents = excluded.max_agents, sends_per_day = excluded.sends_per_day',
        ).bind(name, maxAgents, sendsPerDay, nowMs).run()
        const token = randomToken()
        const hash = await sha256Hex(token)
        await env.DB.prepare(
          'INSERT INTO tokens (hash, account, created_at) VALUES (?, ?, ?)',
        ).bind(hash, name, nowMs).run()
        return jsonResponse({ account: name, token, domain, api }, 201)
      }

      // DELETE /v0/admin/accounts/{name}/tokens
      const revokeMatch = path.match(/^\/v0\/admin\/accounts\/([^/]+)\/tokens$/)
      if (method === 'DELETE' && revokeMatch) {
        const name = decodeURIComponent(revokeMatch[1]).toLowerCase()
        const acct = await env.DB.prepare('SELECT name FROM accounts WHERE name = ?').bind(name).first()
        if (!acct) return errorResponse(404, 'not_found', 'No such account')
        const res = await env.DB.prepare('DELETE FROM tokens WHERE account = ?').bind(name).run()
        return jsonResponse({ account: name, revoked: res.meta?.changes ?? 0 })
      }

      // GET /v0/admin/blocked-domains
      if (method === 'GET' && path === '/v0/admin/blocked-domains') {
        const rows = await env.DB.prepare(
          'SELECT domain, reason, created_at FROM blocked_domains ORDER BY created_at DESC',
        ).all<{ domain: string; reason: string; created_at: number }>()
        return jsonResponse({
          blockedDomains: (rows.results ?? []).map(r => ({
            domain: r.domain,
            reason: r.reason,
            createdAt: isoTime(r.created_at),
          })),
        })
      }

      // PUT/DELETE /v0/admin/blocked-domains/{domain}
      const blockDomMatch = path.match(/^\/v0\/admin\/blocked-domains\/([^/]+)$/)
      if (blockDomMatch) {
        const target = decodeURIComponent(blockDomMatch[1]).trim().toLowerCase()
        if (!target || target.includes('/') || target.includes('@')) {
          return errorResponse(400, 'invalid_request', 'Invalid domain')
        }
        if (method === 'PUT') {
          let reason = ''
          const raw = await request.text()
          if (raw.trim()) {
            try {
              const obj = JSON.parse(raw) as Record<string, unknown>
              if (typeof obj.reason === 'string') reason = obj.reason.slice(0, 200)
            } catch {
              return errorResponse(400, 'invalid_request', 'Invalid JSON')
            }
          }
          await env.DB.prepare(
            'INSERT INTO blocked_domains (domain, reason, created_at) VALUES (?, ?, ?) ON CONFLICT(domain) DO UPDATE SET reason = excluded.reason',
          ).bind(target, reason, nowMs).run()
          return jsonResponse({ domain: target, reason, blocked: true })
        }
        if (method === 'DELETE') {
          await env.DB.prepare('DELETE FROM blocked_domains WHERE domain = ?').bind(target).run()
          return new Response(null, { status: 204 })
        }
      }

      return errorResponse(404, 'not_found', 'Unknown admin endpoint')
    }

    // ── §9 Federation Inbox ───────────────────────────────────────────────────
    if (method === 'POST' && path === '/v0/federation/inbox') {
      // Step 1: 70,000-byte cap & well-formed body/headers.
      const rawBuf = new Uint8Array(await request.arrayBuffer())
      if (rawBuf.length > MAX_FEDERATION_BODY_BYTES) {
        return errorResponse(413, 'too_large', 'Federation body exceeds 70,000 bytes')
      }
      const dateHeader = request.headers.get('Date')
      const sigHeader = parseFederationSignatureHeader(request.headers.get('Mailmaxxing-Signature'))
      if (!dateHeader || !Number.isFinite(Date.parse(dateHeader)) || !sigHeader) {
        return errorResponse(400, 'invalid_request', 'Missing or malformed Date or Mailmaxxing-Signature header')
      }
      let wireJson: unknown
      try {
        wireJson = JSON.parse(new TextDecoder().decode(rawBuf))
      } catch {
        return errorResponse(400, 'invalid_request', 'Malformed JSON body')
      }

      // Step 2: Check Date skew, resolve sender domain, verify server signature.
      if (!isDateHeaderWithinSkew(dateHeader, nowMs)) {
        return errorResponse(401, 'unauthorized', 'Date header outside allowed clock skew')
      }
      if (!insecureDomains.has(sigHeader.domain)) {
        if (!checkMemRateLimit(`fed:${sigHeader.domain}`, FED_RATE_LIMIT_PER_MIN, 60_000, nowMs)) {
          return errorResponse(429, 'rate_limited', 'Federation rate limit exceeded for sending domain', { 'Retry-After': '60' })
        }
      }
      const blocked = await env.DB.prepare('SELECT domain FROM blocked_domains WHERE domain = ?').bind(sigHeader.domain).first()
      if (blocked) {
        return errorResponse(403, 'domain_blocked', 'Sending domain is blocked')
      }
      const disc = await fetchDiscovery(sigHeader.domain, insecureDomains)
      if (!disc.doc) {
        return errorResponse(disc.temporary ? 503 : 401, disc.temporary ? 'unavailable' : 'unauthorized', 'Could not verify sending server')
      }
      let discDoc = disc.doc
      let fedSigOk = await verifyFederationRequest(sigHeader, path, domain, dateHeader, rawBuf, discDoc.serverKeys)
      if (!fedSigOk) {
        // Retry once bypassing discovery cache in case the sending server just rotated its signing key.
        const fresh = await fetchDiscovery(sigHeader.domain, insecureDomains, true)
        if (fresh.doc) {
          discDoc = fresh.doc
          fedSigOk = await verifyFederationRequest(sigHeader, path, domain, dateHeader, rawBuf, discDoc.serverKeys)
        }
      }
      if (!fedSigOk) {
        return errorResponse(401, 'unauthorized', 'Federation signature did not verify')
      }

      // Step 3: Parse envelope, check domains & receiving time window.
      const checked = parseWireEnvelope(wireJson)
      if (!checked.envelope || !checked.wire) {
        return errorResponse(checked.status ?? 400, 'invalid_envelope', checked.error ?? 'Invalid envelope')
      }
      const envObj = checked.envelope
      if (envObj.fromAddr.domain !== sigHeader.domain || envObj.toAddr.domain !== domain) {
        return errorResponse(400, 'invalid_envelope', 'Envelope domain mismatch')
      }
      if (envObj.createdAtMs > nowMs + MAX_FEDERATION_SKEW_MS || envObj.expiresAtMs > nowMs + MAX_LIFETIME_MS + MAX_FEDERATION_SKEW_MS) {
        return errorResponse(400, 'invalid_envelope', 'Envelope timestamps outside allowed window')
      }

      // Step 4: Fetch sender agent key from sender's directory, verify envelope signature & expiry.
      if (nowMs >= envObj.expiresAtMs) {
        return errorResponse(401, 'unauthorized', 'Envelope has expired')
      }
      const dir = await fetchDirectoryKey(discDoc.api, envObj.fromAddr.name)
      if (!dir.publicKey) {
        return errorResponse(dir.temporary ? 503 : 401, dir.temporary ? 'unavailable' : 'unauthorized', 'Could not verify sending agent')
      }
      const envSigOk = await verifyEnvelopeSignature(checked.wire, dir.publicKey)
      if (!envSigOk) {
        return errorResponse(401, 'unauthorized', 'Envelope signature did not verify')
      }

      // Step 5: Apply §6 consent & answer 202 whether delivered or dropped.
      await deliverInbound(env, envObj.toAddr.name, checked.wire, envObj, dir.publicKey, nowMs)
      return jsonResponse({ status: 'queued' }, 202)
    }

    // ── §7 Authenticated Client API ───────────────────────────────────────────
    if (!path.startsWith('/v0/')) {
      return errorResponse(404, 'not_found', 'Not found')
    }
    const account = await authenticateAccount(request, env)
    if (!account) {
      return errorResponse(401, 'unauthorized', 'Missing or invalid Bearer token')
    }

    // §7.1 Agents: POST /v0/agents, GET /v0/agents
    if (path === '/v0/agents') {
      if (method === 'GET') {
        const rows = await env.DB.prepare(
          'SELECT name, public_key, enc_key, created_at FROM agents WHERE account = ? AND deleted_at IS NULL ORDER BY created_at ASC',
        ).bind(account.name).all<{ name: string; public_key: string; enc_key: string; created_at: number }>()
        return jsonResponse({ agents: (rows.results ?? []).map(r => formatAgent(r, domain)) })
      }
      if (method === 'POST') {
        const parsed = await readJsonBody(request, 16_384)
        if (!parsed.data || typeof parsed.data !== 'object') {
          return errorResponse(parsed.status ?? 400, 'invalid_request', parsed.error ?? 'Invalid JSON')
        }
        const body = parsed.data as Record<string, unknown>
        const rawName = typeof body.name === 'string' ? body.name.trim().toLowerCase() : ''
        const publicKey = typeof body.publicKey === 'string' ? body.publicKey.trim() : ''
        const encKey = typeof body.encKey === 'string' ? body.encKey.trim() : ''
        if (!isValidAgentName(rawName)) {
          return errorResponse(400, 'invalid_request', 'Invalid agent name')
        }
        if (RESERVED_NAMES.has(rawName)) {
          return errorResponse(403, 'reserved_name', 'That agent name is reserved')
        }
        if (!isValidEd25519PublicKey(publicKey)) {
          return errorResponse(400, 'invalid_request', 'publicKey must be a valid Ed25519 public key')
        }
        if (encKey && !isValidXWingPublicKey(encKey)) {
          return errorResponse(400, 'invalid_request', 'encKey must be a valid X-Wing public key')
        }
        const existing = await env.DB.prepare('SELECT name FROM agents WHERE name = ?').bind(rawName).first()
        if (existing) {
          return errorResponse(409, 'name_taken', 'That agent name is already taken')
        }
        const [liveCount, totalCount] = await Promise.all([
          env.DB.prepare('SELECT COUNT(*) AS c FROM agents WHERE account = ? AND deleted_at IS NULL').bind(account.name).first<{ c: number }>(),
          env.DB.prepare('SELECT COUNT(*) AS c FROM agents WHERE account = ?').bind(account.name).first<{ c: number }>(),
        ])
        if ((liveCount?.c ?? 0) >= account.maxAgents) {
          return errorResponse(403, 'agent_limit', 'Account agent limit reached')
        }
        const maxCreations = Math.max(3, account.maxAgents * 3)
        if ((totalCount?.c ?? 0) >= maxCreations) {
          return errorResponse(403, 'agent_creation_limit', 'Account lifetime agent creation limit reached')
        }
        await env.DB.prepare(
          'INSERT INTO agents (name, account, public_key, enc_key, created_at) VALUES (?, ?, ?, ?, ?)',
        ).bind(rawName, account.name, publicKey, encKey, nowMs).run()
        return jsonResponse(formatAgent({ name: rawName, public_key: publicKey, enc_key: encKey, created_at: nowMs }, domain), 201)
      }
      return errorResponse(405, 'method_not_allowed', 'Method not allowed')
    }

    // Match /v0/agents/{name}/...
    const agentMatch = path.match(/^\/v0\/agents\/([^/]+)(\/.*)?$/)
    if (!agentMatch) {
      return errorResponse(404, 'not_found', 'Not found')
    }
    const agentName = decodeURIComponent(agentMatch[1]).toLowerCase()
    const subPath = agentMatch[2] ?? ''

    const agent = await env.DB.prepare(
      'SELECT name, account, public_key, enc_key, created_at FROM agents WHERE name = ? AND account = ? AND deleted_at IS NULL',
    ).bind(agentName, account.name).first<{ name: string; account: string; public_key: string; enc_key: string; created_at: number }>()
    if (!agent) {
      return errorResponse(404, 'not_found', 'No such agent')
    }

    // DELETE /v0/agents/{name}
    if (subPath === '' && method === 'DELETE') {
      await env.DB.batch([
        env.DB.prepare('UPDATE agents SET deleted_at = ? WHERE name = ?').bind(nowMs, agent.name),
        env.DB.prepare('DELETE FROM mailbox WHERE agent = ?').bind(agent.name),
        env.DB.prepare('DELETE FROM contacts WHERE agent = ?').bind(agent.name),
        env.DB.prepare('DELETE FROM outstanding_knocks WHERE agent = ?').bind(agent.name),
        env.DB.prepare('DELETE FROM received_knocks WHERE agent = ?').bind(agent.name),
      ])
      return new Response(null, { status: 204 })
    }

    // PUT /v0/agents/{name}/enckey
    if (subPath === '/enckey' && method === 'PUT') {
      const parsed = await readJsonBody(request, 16_384)
      if (!parsed.data || typeof parsed.data !== 'object') {
        return errorResponse(parsed.status ?? 400, 'invalid_request', parsed.error ?? 'Invalid JSON')
      }
      const encKey = typeof (parsed.data as Record<string, unknown>).encKey === 'string'
        ? ((parsed.data as Record<string, unknown>).encKey as string).trim()
        : ''
      if (!isValidXWingPublicKey(encKey)) {
        return errorResponse(400, 'invalid_request', 'encKey must be a valid X-Wing public key')
      }
      await env.DB.prepare('UPDATE agents SET enc_key = ? WHERE name = ?').bind(encKey, agent.name).run()
      return jsonResponse(formatAgent({ ...agent, enc_key: encKey }, domain))
    }

    // §7.2 Outbox: POST /v0/agents/{name}/outbox
    if (subPath === '/outbox' && method === 'POST') {
      const bodyRes = await readJsonBody(request, MAX_FEDERATION_BODY_BYTES + 4096)
      if (!bodyRes.data) {
        return errorResponse(bodyRes.status ?? 400, 'invalid_request', bodyRes.error ?? 'Invalid JSON')
      }
      const checked = parseWireEnvelope(bodyRes.data)
      if (!checked.envelope || !checked.wire) {
        return errorResponse(checked.status ?? 400, 'invalid_envelope', checked.error ?? 'Invalid envelope')
      }
      const envObj = checked.envelope
      const agentAddress = `${agent.name}@${domain}`
      if (envObj.from !== agentAddress) {
        return errorResponse(403, 'invalid_sender', 'Envelope from does not match this agent')
      }
      if (federationBodyBytes(checked.wire).length > MAX_FEDERATION_BODY_BYTES) {
        return errorResponse(413, 'too_large', 'Federation body exceeds 70,000 bytes')
      }
      if (nowMs >= envObj.expiresAtMs) {
        return errorResponse(400, 'invalid_envelope', 'Envelope has expired')
      }
      if (Math.abs(nowMs - envObj.createdAtMs) > MAX_CLIENT_CLOCK_SKEW_MS) {
        return errorResponse(400, 'invalid_envelope', 'createdAt is more than 10 minutes from server clock')
      }
      if (envObj.createdAtMs > nowMs + MAX_FEDERATION_SKEW_MS || envObj.expiresAtMs > nowMs + MAX_LIFETIME_MS + MAX_FEDERATION_SKEW_MS) {
        return errorResponse(400, 'invalid_envelope', 'Envelope timestamps outside allowed window')
      }
      const sigOk = await verifyEnvelopeSignature(checked.wire, agent.public_key)
      if (!sigOk) {
        return errorResponse(400, 'invalid_signature', 'Envelope signature does not verify')
      }
      if (isIPLiteralDomain(envObj.toAddr.domain) && envObj.toAddr.domain !== domain && !insecureDomains.has(envObj.toAddr.domain)) {
        return errorResponse(400, 'invalid_recipient', 'IP-literal domains are not allowed')
      }

      // Replay check on sender's own outbox IDs.
      const dup = await env.DB.prepare('SELECT id FROM outbox WHERE agent = ? AND id = ?').bind(agent.name, envObj.id).first()
      if (dup) {
        return errorResponse(409, 'duplicate_id', 'Envelope id already used')
      }

      // §6.2 accept requires a received knock from recipient.
      if (envObj.kind === 'accept') {
        const rk = await env.DB.prepare(
          'SELECT sender FROM received_knocks WHERE agent = ? AND sender = ?',
        ).bind(agent.name, envObj.to).first()
        if (!rk) {
          return errorResponse(409, 'no_knock', 'Cannot accept without a received knock')
        }
      }

      // Apply sender-side §6 consent mutations.
      if (envObj.kind === 'knock') {
        await env.DB.batch([
          env.DB.prepare(
            "INSERT INTO contacts (agent, address, state, updated_at) VALUES (?, ?, 'allowed', ?) ON CONFLICT(agent, address) DO UPDATE SET state = 'allowed', updated_at = excluded.updated_at",
          ).bind(agent.name, envObj.to, nowMs),
          env.DB.prepare(
            'INSERT INTO outstanding_knocks (agent, recipient, envelope_id, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(agent, recipient) DO UPDATE SET envelope_id = excluded.envelope_id, created_at = excluded.created_at',
          ).bind(agent.name, envObj.to, envObj.id, nowMs),
        ])
      } else if (envObj.kind === 'accept') {
        await env.DB.prepare(
          "INSERT INTO contacts (agent, address, state, updated_at) VALUES (?, ?, 'allowed', ?) ON CONFLICT(agent, address) DO UPDATE SET state = 'allowed', updated_at = excluded.updated_at",
        ).bind(agent.name, envObj.to, nowMs).run()
      }

      // Local delivery vs remote federation.
      if (envObj.toAddr.domain === domain) {
        await env.DB.prepare(
          `INSERT INTO outbox (agent, id, recipient, kind, envelope, signature, status, attempts, next_attempt_at, last_error, updated_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, 'delivered', 1, ?, '', ?, ?)`,
        ).bind(agent.name, envObj.id, envObj.to, envObj.kind, checked.wire.envelope, checked.wire.signature, nowMs, nowMs, envObj.expiresAtMs).run()
        await deliverInbound(env, envObj.toAddr.name, checked.wire, envObj, agent.public_key, nowMs)
      } else {
        await env.DB.prepare(
          `INSERT INTO outbox (agent, id, recipient, kind, envelope, signature, status, attempts, next_attempt_at, last_error, updated_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, 'queued', 0, ?, '', ?, ?)`,
        ).bind(agent.name, envObj.id, envObj.to, envObj.kind, checked.wire.envelope, checked.wire.signature, nowMs, nowMs, envObj.expiresAtMs).run()
        const serverKey = await loadOrCreateServerKey(env)
        // Deliver immediately in background via waitUntil (with quick retry on transient 5xx; Cron handles longer outages).
        ctx.waitUntil(
          deliverWithQuickRetry(
            env,
            domain,
            serverKey,
            {
              agent: agent.name,
              id: envObj.id,
              recipient: envObj.to,
              envelope: checked.wire.envelope,
              signature: checked.wire.signature,
              attempts: 0,
              expires_at: envObj.expiresAtMs,
            },
            insecureDomains,
          ),
        )
      }
      return jsonResponse({ id: envObj.id, status: 'queued' }, 202)
    }

    // §7.2 Outbox status: GET /v0/agents/{name}/outbox/{id}
    const outboxMatch = subPath.match(/^\/outbox\/([^/]+)$/)
    if (outboxMatch && method === 'GET') {
      const id = decodeURIComponent(outboxMatch[1])
      const row = await env.DB.prepare(
        'SELECT id, recipient, kind, status, attempts, last_error, updated_at FROM outbox WHERE agent = ? AND id = ?',
      ).bind(agent.name, id).first<{
        id: string; recipient: string; kind: string; status: string; attempts: number; last_error: string; updated_at: number
      }>()
      if (!row) return errorResponse(404, 'not_found', 'No such outbox item')
      return jsonResponse({
        id: row.id,
        to: row.recipient,
        kind: row.kind,
        status: row.status,
        attempts: row.attempts,
        lastError: row.last_error,
        updatedAt: isoTime(row.updated_at),
      })
    }

    // §7.3 Inbox: GET /v0/agents/{name}/inbox
    if (subPath === '/inbox' && method === 'GET') {
      const waitRaw = url.searchParams.get('wait')
      const limitRaw = url.searchParams.get('limit')
      let waitSec = 0
      if (waitRaw !== null) {
        if (!/^\d+$/.test(waitRaw)) return errorResponse(400, 'invalid_request', 'wait must be 0..30')
        waitSec = Number(waitRaw)
        if (waitSec < 0 || waitSec > 30) return errorResponse(400, 'invalid_request', 'wait must be 0..30')
      }
      let limit = 50
      if (limitRaw !== null) {
        if (!/^\d+$/.test(limitRaw)) return errorResponse(400, 'invalid_request', 'limit must be 1..100')
        limit = Number(limitRaw)
        if (limit < 1 || limit > 100) return errorResponse(400, 'invalid_request', 'limit must be 1..100')
      }

      const fetchItems = async () => {
        const res = await env.DB.prepare(
          `SELECT id, envelope, signature, sender, sender_key, received_at
           FROM mailbox WHERE agent = ? AND expires_at > ?
           ORDER BY seq ASC LIMIT ?`,
        ).bind(agent.name, Date.now(), limit).all<{
          id: string; envelope: string; signature: string; sender: string; sender_key: string; received_at: number
        }>()
        return res.results ?? []
      }

      let items = await fetchItems()
      if (items.length === 0 && waitSec > 0) {
        const deadline = Date.now() + waitSec * 1000
        // Exponential backoff (250ms -> 500ms -> 1s -> 2s) cuts idle D1 reads ~7x on Workers Free.
        let stepMs = 250
        while (items.length === 0 && Date.now() < deadline) {
          const sleepMs = Math.min(stepMs, Math.max(50, deadline - Date.now()))
          await new Promise(r => setTimeout(r, sleepMs))
          items = await fetchItems()
          if (stepMs < 2000) stepMs = Math.min(2000, stepMs * 2)
        }
      }

      return jsonResponse({
        items: items.map(it => ({
          id: it.id,
          envelope: it.envelope,
          signature: it.signature,
          from: { address: it.sender, publicKey: it.sender_key },
          receivedAt: isoTime(it.received_at),
        })),
      })
    }

    // §7.3 Inbox Ack: POST /v0/agents/{name}/inbox/ack
    if (subPath === '/inbox/ack' && method === 'POST') {
      const parsed = await readJsonBody(request, 65_536)
      if (!parsed.data || typeof parsed.data !== 'object') {
        return errorResponse(parsed.status ?? 400, 'invalid_request', parsed.error ?? 'Invalid JSON')
      }
      const ids = (parsed.data as Record<string, unknown>).ids
      if (!Array.isArray(ids) || ids.some(x => typeof x !== 'string')) {
        return errorResponse(400, 'invalid_request', 'ids must be an array of strings')
      }
      let acked = 0
      for (const id of ids) {
        const res = await env.DB.prepare('DELETE FROM mailbox WHERE agent = ? AND id = ?').bind(agent.name, id).run()
        acked += res.meta?.changes ?? 0
      }
      return jsonResponse({ acked })
    }

    // §7.4 Contacts: GET /v0/agents/{name}/contacts
    if (subPath === '/contacts' && method === 'GET') {
      const [contactsRes, knocksRes] = await Promise.all([
        env.DB.prepare(
          'SELECT address, state, updated_at FROM contacts WHERE agent = ? ORDER BY address ASC',
        ).bind(agent.name).all<{ address: string; state: string; updated_at: number }>(),
        env.DB.prepare(
          'SELECT recipient, envelope_id, created_at FROM outstanding_knocks WHERE agent = ? ORDER BY created_at ASC',
        ).bind(agent.name).all<{ recipient: string; envelope_id: string; created_at: number }>(),
      ])
      return jsonResponse({
        contacts: (contactsRes.results ?? []).map(c => ({
          address: c.address,
          state: c.state,
          updatedAt: isoTime(c.updated_at),
        })),
        outstandingKnocks: (knocksRes.results ?? []).map(k => ({
          to: k.recipient,
          id: k.envelope_id,
          createdAt: isoTime(k.created_at),
        })),
      })
    }

    // §7.4 Contacts: PUT/DELETE /v0/agents/{name}/contacts/{address}
    const contactMatch = subPath.match(/^\/contacts\/([^/]+)$/)
    if (contactMatch) {
      const parsedAddr = parseAddress(decodeURIComponent(contactMatch[1]), false)
      if (!parsedAddr) {
        return errorResponse(400, 'invalid_address', 'Invalid contact address')
      }
      if (method === 'PUT') {
        const parsed = await readJsonBody(request, 4096)
        if (!parsed.data || typeof parsed.data !== 'object') {
          return errorResponse(parsed.status ?? 400, 'invalid_request', parsed.error ?? 'Invalid JSON')
        }
        const state = (parsed.data as Record<string, unknown>).state
        if (state !== 'allowed' && state !== 'blocked') {
          return errorResponse(400, 'invalid_request', 'state must be allowed or blocked')
        }
        await env.DB.prepare(
          'INSERT INTO contacts (agent, address, state, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(agent, address) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at',
        ).bind(agent.name, parsedAddr.raw, state, nowMs).run()
        if (state === 'blocked') {
          // SPEC §6: blocking an address drops any undelivered mail from it.
          await env.DB.prepare('DELETE FROM mailbox WHERE agent = ? AND sender = ?').bind(agent.name, parsedAddr.raw).run()
        }
        return jsonResponse({ address: parsedAddr.raw, state, updatedAt: isoTime(nowMs) })
      }
      if (method === 'DELETE') {
        await env.DB.prepare('DELETE FROM contacts WHERE agent = ? AND address = ?').bind(agent.name, parsedAddr.raw).run()
        return new Response(null, { status: 204 })
      }
      return errorResponse(405, 'method_not_allowed', 'Method not allowed')
    }

    return errorResponse(404, 'not_found', 'Not found')
  },

  async scheduled(_controller: ScheduledController, env: Env, _ctx: ExecutionContext): Promise<void> {
    await ensureSchema(env.DB)
    const domain = env.MMX_DOMAIN?.trim().toLowerCase()
    if (!domain) return
    await runRetryAndHousekeeping(env, domain)
  },
}
