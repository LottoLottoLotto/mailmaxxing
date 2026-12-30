#!/usr/bin/env node
// Agent-friendly, non-interactive 1-command deployer for mailmaxxing on Cloudflare Workers Free + D1.
// Usage:
//   npm run setup -- --domain yourdomain.com [--account alice] [--name mailmaxxing] [--json]
// Auth: set CLOUDFLARE_API_TOKEN (recommended for agents/CI) or run `npx wrangler login` once.

import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = dirname(fileURLToPath(import.meta.url))

function parseArgs(argv) {
  const opts = { domain: '', name: '', account: '', adminToken: '', maxAgents: 10, sendsPerDay: 500, json: false, help: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '-h' || a === '--help') opts.help = true
    else if (a === '--json') opts.json = true
    else if (a === '--domain' && argv[i + 1]) opts.domain = argv[++i].trim().toLowerCase()
    else if (a === '--name' && argv[i + 1]) opts.name = argv[++i].trim().toLowerCase()
    else if (a === '--account' && argv[i + 1]) opts.account = argv[++i].trim().toLowerCase()
    else if (a === '--admin-token' && argv[i + 1]) opts.adminToken = argv[++i].trim()
    else if (a === '--max-agents' && argv[i + 1]) opts.maxAgents = Number(argv[++i]) || 10
    else if (a === '--sends-per-day' && argv[i + 1]) opts.sendsPerDay = Number(argv[++i]) || 500
    else if (!a.startsWith('-') && !opts.domain) opts.domain = a.trim().toLowerCase()
  }
  return opts
}

function fail(jsonMode, code, message, hint) {
  if (jsonMode) {
    console.log(JSON.stringify({ ok: false, error: { code, message, ...(hint ? { hint } : {}) } }, null, 2))
  } else {
    console.error(`Error [${code}]: ${message}`)
    if (hint) console.error(`Hint: ${hint}`)
  }
  process.exit(1)
}

function wrangler(args, { input, capture = true } = {}) {
  const env = { ...process.env, WRANGLER_HIDE_BANNER: 'true', CI: 'true' }
  return execFileSync('npx', ['wrangler', ...args], {
    cwd: __dirname,
    env,
    input,
    encoding: 'utf-8',
    stdio: capture ? ['pipe', 'pipe', 'pipe'] : ['pipe', 'inherit', 'inherit'],
  })
}

async function waitForDiscovery(domain, maxWaitMs = 30_000) {
  const url = `https://${domain}/.well-known/mailmaxxing`
  const deadline = Date.now() + maxWaitMs
  let lastErr = ''
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, { headers: { Accept: 'application/json' } })
      if (res.ok) {
        const doc = await res.json()
        if (doc && doc.protocol === 'mailmaxxing/0.2') return doc
      }
      lastErr = `HTTP ${res.status}`
    } catch (e) {
      lastErr = e instanceof Error ? e.message : String(e)
    }
    await new Promise(r => setTimeout(r, 2000))
  }
  return { warning: `Discovery not ready yet (${lastErr}); DNS/TLS may still be propagating.` }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2))
  if (opts.help || !opts.domain) {
    const usage = [
      'Usage: npm run setup -- --domain <yourdomain.com> [options]',
      '',
      'Options:',
      '  --domain <domain>       Domain on your Cloudflare account (required)',
      '  --name <worker-name>    Worker & D1 database name (default: derived from domain)',
      '  --account <name>        Optional: also mint an initial mmx account + token',
      '  --admin-token <token>   Optional: reuse a specific MMX_ADMIN_TOKEN secret',
      '  --max-agents <N>        Max agents for --account (default: 10)',
      '  --sends-per-day <N>     Daily send limit for --account (default: 500)',
      '  --json                  Machine-readable JSON output for agents/CI',
      '',
      'Auth: set CLOUDFLARE_API_TOKEN or run `npx wrangler login` once beforehand.',
    ].join('\n')
    if (opts.help) {
      console.log(usage)
      process.exit(0)
    }
    fail(opts.json, 'missing_domain', 'A domain is required (--domain yourdomain.com).', usage)
  }

  if (!/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/.test(opts.domain) || !opts.domain.includes('.')) {
    fail(opts.json, 'invalid_domain', `Invalid domain "${opts.domain}".`)
  }

  const workerName = opts.name || opts.domain.replace(/[^a-z0-9-]+/g, '-').replace(/^-|-$/g, '').slice(0, 50)
  const log = msg => { if (!opts.json) console.error(msg) }

  // 1. Verify Cloudflare auth
  try {
    wrangler(['whoami'])
  } catch {
    fail(
      opts.json,
      'not_authenticated',
      'Wrangler is not authenticated with Cloudflare.',
      'Set CLOUDFLARE_API_TOKEN (Workers + D1 + Zones permissions) or run `npx wrangler login`.',
    )
  }

  // 2. Find or create D1 database
  log(`==> Ensuring D1 database "${workerName}" ...`)
  let dbId = ''
  try {
    const listOut = wrangler(['d1', 'list', '--json'])
    const dbs = JSON.parse(listOut)
    const found = Array.isArray(dbs) ? dbs.find(d => d.name === workerName) : null
    if (found?.uuid) dbId = found.uuid
  } catch {
    // fall through to create
  }
  if (!dbId) {
    try {
      const createOut = wrangler(['d1', 'create', workerName])
      const match = createOut.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i)
      if (!match) throw new Error('Could not parse database_id from wrangler d1 create output')
      dbId = match[0]
    } catch (e) {
      fail(opts.json, 'd1_create_failed', `Failed to create D1 database "${workerName}": ${e.message}`)
    }
  }
  log(`    D1 database_id: ${dbId}`)

  // 3. Write temporary wrangler config (keeps repo working tree clean)
  const cfgPath = join(tmpdir(), `wrangler-mmx-${workerName}-${process.pid}.toml`)
  const cfgToml = [
    `name = "${workerName}"`,
    `main = "${resolve(__dirname, 'src/index.ts')}"`,
    `compatibility_date = "2025-04-01"`,
    ``,
    `routes = [`,
    `  { pattern = "${opts.domain}", custom_domain = true }`,
    `]`,
    ``,
    `[vars]`,
    `MMX_DOMAIN = "${opts.domain}"`,
    ``,
    `[[d1_databases]]`,
    `binding = "DB"`,
    `database_name = "${workerName}"`,
    `database_id = "${dbId}"`,
    `migrations_dir = "${resolve(__dirname, 'migrations')}"`,
    ``,
    `[triggers]`,
    `crons = ["*/2 * * * *"]`,
    ``,
  ].join('\n')
  writeFileSync(cfgPath, cfgToml, 'utf-8')

  try {
    // 4. Apply remote D1 migrations
    log('==> Applying D1 migrations ...')
    wrangler(['d1', 'migrations', 'apply', 'DB', '--remote', '--config', cfgPath])

    // 5. Deploy Worker + custom domain + cron trigger
    log(`==> Deploying Worker "${workerName}" to https://${opts.domain} ...`)
    wrangler(['deploy', '--config', cfgPath])

    // 6. Configure MMX_ADMIN_TOKEN secret (reuse local token file if present and not overridden)
    const tokenDir = join(homedir(), '.config', 'mailmaxxing')
    const tokenFile = join(tokenDir, `${opts.domain}-admin.token`)
    let adminToken = opts.adminToken
    if (!adminToken && existsSync(tokenFile)) {
      adminToken = readFileSync(tokenFile, 'utf-8').trim()
    }
    if (!adminToken) {
      adminToken = 'mmx_admin_' + randomBytes(24).toString('hex')
      mkdirSync(tokenDir, { recursive: true, mode: 0o700 })
      writeFileSync(tokenFile, adminToken + '\n', { mode: 0o600 })
      chmodSync(tokenFile, 0o600)
    }
    log('==> Setting MMX_ADMIN_TOKEN secret ...')
    wrangler(['secret', 'put', 'MMX_ADMIN_TOKEN', '--config', cfgPath], { input: adminToken })

    // 7. Verify discovery endpoint
    log(`==> Waiting for https://${opts.domain}/.well-known/mailmaxxing ...`)
    const discovery = await waitForDiscovery(opts.domain)

    // 8. Optionally mint first account
    let provisioned = null
    if (opts.account && discovery.protocol === 'mailmaxxing/0.2') {
      log(`==> Provisioning account "${opts.account}" ...`)
      const res = await fetch(`https://${opts.domain}/v0/admin/accounts`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: opts.account,
          maxAgents: opts.maxAgents,
          sendsPerDay: opts.sendsPerDay,
        }),
      })
      if (!res.ok) {
        const txt = await res.text()
        fail(opts.json, 'account_create_failed', `Failed to mint account "${opts.account}": HTTP ${res.status} ${txt}`)
      }
      provisioned = await res.json()
    }

    const result = {
      ok: true,
      worker: workerName,
      domain: opts.domain,
      api: `https://${opts.domain}`,
      databaseId: dbId,
      adminTokenFile: tokenFile,
      discovery,
      ...(provisioned ? { account: provisioned.account, accountToken: provisioned.token } : {}),
      nextCommands: [
        `export MMX_DOMAIN=${opts.domain}`,
        `export MMX_ADMIN_TOKEN="$(cat ${tokenFile})"`,
        `mmx admin stats`,
        ...(provisioned
          ? [
              `mmx login ${opts.domain} --token "${provisioned.token}"`,
              `mmx init assistant@${opts.domain}`,
            ]
          : [`mmx admin account add alice`]),
      ],
    }

    if (opts.json) {
      console.log(JSON.stringify(result, null, 2))
    } else {
      console.log(`\nLive! https://${opts.domain}/.well-known/mailmaxxing`)
      console.log(`Web Portal: https://${opts.domain}/`)
      console.log(`Admin token saved (0600): ${tokenFile}`)
      if (provisioned) {
        console.log(`Account "${provisioned.account}" token (shown once): ${provisioned.token}`)
      }
      console.log('\nNext:')
      for (const cmd of result.nextCommands) console.log(`  ${cmd}`)
    }
  } finally {
    try { unlinkSync(cfgPath) } catch {}
  }
}

main().catch(err => {
  console.error(err)
  process.exit(1)
})
