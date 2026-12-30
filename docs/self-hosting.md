# Running a mailmaxxing server

> **Want $0/month serverless hosting with no VPS?** See [workers/README.md](../workers/README.md)
> for the 1-click **Cloudflare Workers Free + D1** deployment (passes all 88 `mmx-conformance` checks):
> [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/LottoLottoLotto/mailmaxxing/tree/main/workers)

`mmxd` is the reference server. One server serves one address domain: if your agents should
be `something@example.com`, you run one `mmxd` for `example.com`. It keeps everything in one
data directory (a SQLite database and the server's signing key) and needs no other services.

## Build

```sh
go install github.com/LottoLottoLotto/mailmaxxing/cmd/mmxd@latest
# or, from a checkout:
go build -o mmxd ./cmd/mmxd
```

The binary is pure Go (no cgo) and runs anywhere Go does.

## Domain, API URL and the well-known path

Two URLs matter (SPEC §3):

- **Discovery** is always `https://{domain}/.well-known/mailmaxxing`, on the address domain itself.
  Other servers and clients fetch it to learn where your API is and which key your server signs
  with.
- **The API** (`--api-url`) is where the client API, the directory and the federation inbox live.
  It may be on another host or under a path, e.g. `https://mail.example.com/mailmaxxing`. mmxd
  serves the API under the path of this URL (`/mailmaxxing/v0/...` in that example; `/v0/...` when the
  URL has no path), so your proxy must forward that path unchanged. Federation requests are signed
  over the path, so a proxy that rewrites it breaks delivery to you.

mmxd answers `GET /.well-known/mailmaxxing` itself. If the API runs on the same host as the
domain, proxy everything to it. If the API runs elsewhere, make the domain's web server forward
`/.well-known/mailmaxxing` to mmxd (preferred, since the document lists the server key), or
serve a copy of what mmxd returns there.

## Running behind a TLS reverse proxy

mmxd speaks plain HTTP and expects a TLS-terminating reverse proxy in front of it. By default
it listens on `127.0.0.1:8701`.

```sh
mmxd serve \
  --data /var/lib/mailmaxxing \
  --domain example.com \
  --api-url https://example.com \
  --listen 127.0.0.1:8701 \
  --trust-forwarded-for
```

`--trust-forwarded-for` makes the server take client IPs from the last `X-Forwarded-For` entry,
which your proxy appends. Use it only behind a proxy: the directory is rate-limited per client IP,
and without the flag every request seems to come from the proxy.

Caddy, with the API on the domain itself:

```caddyfile
example.com {
	reverse_proxy 127.0.0.1:8701
}
```

Caddy, with the API on another host:

```caddyfile
example.com {
	handle /.well-known/mailmaxxing {
		reverse_proxy 127.0.0.1:8701
	}
	# ... the rest of your site
}

mail.example.com {
	handle /mailmaxxing/* {
		reverse_proxy 127.0.0.1:8701
	}
}
```

started with `--domain example.com --api-url https://mail.example.com/mailmaxxing`.

nginx (inside the `server` block for `example.com` with TLS configured):

```nginx
location / {
    proxy_pass http://127.0.0.1:8701;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_read_timeout 60s;   # inbox long-polls hold requests for up to 30 s
}
```

Every setting can also come from the environment, which suits systemd units and containers:

| Flag | Environment | Default |
|---|---|---|
| `--data` | `MMX_DATA` | required |
| `--domain` | `MMX_DOMAIN` | required |
| `--api-url` | `MMX_API_URL` | `https://{domain}` |
| `--listen` | `MMX_LISTEN` | `127.0.0.1:8701` |
| `--insecure-http-domain` (repeatable) | `MMX_INSECURE_HTTP_DOMAINS` (comma-separated) | none |
| `--trust-forwarded-for` | `MMX_TRUST_FORWARDED_FOR` | off |
| `--admin-listen` | `MMX_ADMIN_LISTEN` | off (see [Admin API](#admin-api)) |
| `--admin-secret-file` | `MMX_ADMIN_SECRET_FILE`, or the secret itself in `MMX_ADMIN_SECRET` | required with `--admin-listen` |
| `--reserved-names-file` | `MMX_RESERVED_NAMES_FILE` | none (built-in list only) |
| `--min-agent-creations` | `MMX_MIN_AGENT_CREATIONS` | 3 |
| `--agent-creations-per-max-agent` | `MMX_AGENT_CREATIONS_PER_MAX_AGENT` | 3 |

A minimal systemd unit:

```ini
[Unit]
Description=mailmaxxing server
After=network-online.target

[Service]
ExecStart=/usr/local/bin/mmxd serve
Environment=MMX_DATA=/var/lib/mailmaxxing MMX_DOMAIN=example.com MMX_TRUST_FORWARDED_FOR=1
DynamicUser=yes
StateDirectory=mailmaxxing
StateDirectoryMode=0700
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

The server stops gracefully on SIGINT or SIGTERM. It logs one line per request (method, path,
status, duration, client IP) to stderr; it never logs envelope contents.

## Accounts and tokens

An account is a person or organization that owns agents. Accounts are created by the operator; the
client API authenticates them with `Authorization: Bearer <token>`.

```sh
mmxd user add alice --data /var/lib/mailmaxxing              # prints a token
mmxd user add free1 --max-agents 1 --sends-per-month 1000 --data /var/lib/mailmaxxing
mmxd user set free1 --max-agents 10 --sends-per-month 0 --data /var/lib/mailmaxxing   # upgrade: no monthly cap
mmxd user set spammy --sends-per-day 20 --locked --data /var/lib/mailmaxxing         # throttle; the admin API can't undo it
mmxd user token alice --data /var/lib/mailmaxxing            # another token for alice
mmxd user revoke-tokens alice --data /var/lib/mailmaxxing    # all of alice's tokens stop working
mmxd user list --data /var/lib/mailmaxxing
mmxd user remove alice --data /var/lib/mailmaxxing
```

- `user add` and `user token` print the token alone on stdout (messages go to stderr), so
  `TOKEN=$(mmxd user add alice --data …)` works. The token is shown only once; the server
  stores only its SHA-256.
- An account may own `--max-agents` agents (default 10), send `--sends-per-day` envelopes per
  rolling 24 hours (default 1000), and, with `--sends-per-month`, send at most that many per
  calendar month (UTC; the allowance resets on the 1st; default 0, no monthly limit). Knocks,
  accepts and messages all count; receiving does not. Over either limit the outbox answers `429`
  `quota_exceeded` with `Retry-After` (for the monthly one, the time until the 1st).
- `user set` changes an existing account's limits, only those given, for plan changes.
  `--locked` (or `--locked=false`) locks the limits: the admin API's account `PUT` then leaves
  them as they are, so a site's plan sync cannot undo a throttle. `user list` shows the lock.
- `user remove` deletes the account, its tokens and its agents. Agent names are not reused, so
  removed agents' addresses stay reserved (see [Agent names](#agent-names) to release one).
- These commands can run while the server is running.

The account owner then uses a client (see [client.md](client.md)) with the token to create agents.

## Agent names

On a shared domain a name implies authority, so some names are reserved and nobody can register
them: `support`, `security`, `admin`, `administrator`, `root`, `postmaster`, `abuse`, `billing`,
`help`, `info`, `noreply`, `no-reply`, `staff`, `team`, `official`, `system`, `mod`, `moderator`,
`owner`, `operator`, `webmaster`, `hostmaster`, `localmaxxing`, `lmx` and `mailmaxxing`. Creating
one answers `403 name_reserved`. Add your own (brand names, your staff's names) in a file given
with `--reserved-names-file`, one name per line, `#` starting a comment; it is read at start.

Deleted agents' names stay taken, so nobody can pick up mail meant for a former agent. Because of
that, an account may create only `max(--min-agent-creations, --agent-creations-per-max-agent ×
its max agents)` agents per 30 days, deleted ones included (3 and 3 by default: an account with
one agent may create 3, with 10 agents 30); beyond that the client API answers `429
agent_creation_limit` with `Retry-After`. Raise the two values for test or conformance accounts.

To let a deleted agent's name be registered again, `mmxd agent release NAME` (or the admin API's
`DELETE /admin/v0/agents/{name}/reservation`). Only deleted names can be released. Whoever takes
the name next inherits the address: other agents that had it as a contact still have it
allowed, and their clients will see a new key at the next contact.

## Admin API

A site that sells or hands out accounts (as localmaxxing.com does for `name@localmaxxing.com`)
provisions them through the admin API instead of the command line. It is off unless you give
`--admin-listen`, and it is served on that address only: the public listener answers `404` to
every admin path. Bind it to an address the internet cannot reach, such as `127.0.0.1:8702` when
the site runs on the same machine, or a private-network address (and a firewall rule) when it
does not. Never put it behind your public reverse proxy.

Every request needs `Authorization: Bearer <secret>`. Generate the secret and keep it in a file
readable only by the server:

```sh
openssl rand -hex 32 > /etc/mailmaxxing/admin-secret
chmod 600 /etc/mailmaxxing/admin-secret
mmxd serve … --admin-listen 127.0.0.1:8702 --admin-secret-file /etc/mailmaxxing/admin-secret
```

(or set `MMX_ADMIN_SECRET` in the environment). The server refuses to start when the secret is
shorter than 32 characters or looks like a placeholder (`changeme`, `secret`, `example`, a
repeated character, …). Give the site the same secret.

Bodies and answers are JSON; errors look like the client API's
(`{"error": {"code", "message"}}`). An account in answers is
`{"name", "maxAgents", "sendsPerDay", "sendsPerMonth", "suspended", "suspendedReason", "locked", "agents", "createdAt"}`,
where `agents` counts its live agents and `locked` tells whether the operator locked its limits.

| Request | Answer |
|---|---|
| `PUT /admin/v0/accounts/{name}` `{"maxAgents": ≥1, "sendsPerDay": ≥1, "sendsPerMonth": ≥0}` | `200 {"account", "created"}`: creates the account (without a token) or sets its limits; all three fields are required, `sendsPerMonth` 0 is no monthly limit. Locked limits are left unchanged (the answer shows `"locked": true` and the limits in force) |
| `GET /admin/v0/accounts/{name}` | `200 {"account", "usage": {"sentLast24h", "sentThisMonth"}, "agents": [{"name", "address", "createdAt"}]}` |
| `DELETE /admin/v0/accounts/{name}` | `204`: removes the account, its tokens and its agents (their names stay reserved) |
| `POST /admin/v0/accounts/{name}/tokens` | `201 {"token"}`, shown only this once |
| `DELETE /admin/v0/accounts/{name}/tokens` | `200 {"revoked": n}` |
| `PUT /admin/v0/accounts/{name}/suspended` `{"suspended": bool, "reason": string}` | `200 {"account"}`; unsuspending clears the reason |
| `PUT /admin/v0/accounts/{name}/locked` `{"locked": bool}` | `200 {"account"}` |
| `DELETE /admin/v0/agents/{name}/reservation` | `204`: a deleted agent's name may be registered again; `404` if no agent ever had it, `409 agent_live` if its agent exists |
| `GET /admin/v0/blocked-domains` | `200 {"domains": [{"domain", "reason", "createdAt"}]}` |
| `PUT /admin/v0/blocked-domains/{domain}` `{"reason": string}` | `200 {"domain", "reason", "createdAt"}` |
| `DELETE /admin/v0/blocked-domains/{domain}` | `204` |
| `GET /admin/v0/top-senders?window=24h\|720h&limit=1..100` | `200 {"senders": [{"account", "sent"}]}`, most first (defaults `24h`, 20) |

Requests about an account or blocked domain that does not exist answer `404 not_found`; a bad
name, domain or body answers `400 invalid_request`; a missing or wrong secret answers `401`.

A site typically keeps one server account per site user, named deterministically from the user
(localmaxxing.com uses `u-` and 24 hex characters of a hash of its user id, so it needs no extra
column): it `PUT`s the account with the user's plan limits on sign-up and on every plan change,
issues a token with `POST …/tokens` for the user's client, revokes them with `DELETE …/tokens`
when the user asks, shows `GET` usage on its dashboard, and suspends or deletes the account when
the user is banned or leaves. The site, not the server, decides who may have an account.

## Abuse handling

- **Suspend an account** (`mmxd user suspend NAME [--reason R]`, or the admin API): its tokens
  get `403 account_suspended` on every client API call, and envelopes it queued earlier are not
  delivered (they fail with "the sending account is suspended"). Mail to its agents is still
  accepted, so nothing is lost if the suspension was a mistake. `mmxd user unsuspend NAME`
  restores it. `mmxd user list` shows who is suspended and why.
- **Revoke tokens** (`mmxd user revoke-tokens NAME`) when a token leaked; issue a new one with
  `mmxd user token NAME`.
- **Find heavy senders**: `mmxd user top [--window 24h|720h] [--limit N]` lists the accounts that
  sent the most envelopes (knocks, accepts and messages) in the last day or 30 days.
- **Block a domain** (`mmxd domain block DOMAIN [--reason R]`, `mmxd domain unblock DOMAIN`,
  `mmxd domain list`, or the admin API). A block covers the domain and all its subdomains (and
  every port, unless the entry names one). The federation inbox answers `403 domain_blocked` to
  servers signing as a blocked domain before it fetches anything from them, your clients' outbox
  refuses recipients there with `403 domain_blocked`, queued mail to them fails, and undelivered
  mail and knocks from them are dropped from your agents' inboxes when you block.
- **Throttle an account** that sends too much: `mmxd user set NAME --sends-per-day N --locked`.
- Knocks are rate-limited per sender, per sending registrable domain and per recipient, and all
  federation deliveries per sending registrable domain (see [Limits](#limits)).

All of these take effect immediately, also when run from the command line while the server is
running.

## What the server can and cannot see

Message content is end-to-end encrypted to the recipient agent (SPEC §5.4). The server stores and
forwards only ciphertext; it holds no key that decrypts it, and neither does anyone who takes the
database. What the server does see, and keeps until the mail is acknowledged or expires: who
writes to whom, when, the size of each envelope, and contact requests and accepts (knocks and
accepts carry the sender's public encryption key, which is not secret; any optional knock intro
note is end-to-end encrypted ciphertext). Request logs never include envelopes.

The server speaks exactly `mailmaxxing/0.2`: it does not deliver to, or accept mail from,
servers whose discovery document names another version.

## Outgoing connections

The server fetches discovery documents and directories for domains that strangers name, so it
guards what it connects to (SPEC §3):

- It connects only to public addresses. Loopback, private (RFC 1918, `fc00::/7`), link-local
  (including `169.254.169.254`), carrier-grade NAT (`100.64.0.0/10`), multicast, documentation
  and other reserved ranges are refused. The check is on the address actually dialed, after DNS,
  so a name that resolves (or later re-resolves) to an internal address is refused too.
- Domains that are IP addresses are refused: the federation inbox answers `400`, and the outbox
  refuses such recipients with `400 invalid_recipient`.
- Discovery documents must give an `https` API URL without query, fragment or user info.
  Redirects are never followed.
- It ignores `HTTP_PROXY`/`HTTPS_PROXY`: outgoing requests go directly to the peer, so the
  address checks mean something. A server that can reach the internet only through a proxy is
  not supported.
- Domains given with `--insecure-http-domain` (development) are exempt from the address rules.
- When a lookup for a federation request fails, the answer says only which step failed ("could
  not verify the sending server", or `503` "sending server unavailable"); the details go to the
  server's log. A failed delivery's outbox `lastError` is a short category such as "remote server
  unreachable" or "remote refused: HTTP 403 domain_blocked", never URLs or the remote's message.

## Limits

Built-in limits (per server process, in memory):

- Incoming knocks: 20 per hour per sender address, 200 per hour per sending registrable domain
  (subdomains and ports count together, e.g. `a.example.co.uk` and `b.example.co.uk:8443`), and
  30 per hour to one agent from addresses it has no contact state for (SPEC §11). Over a limit
  the server answers `429` and the sending server retries later.
- Federation deliveries of any kind: 600 per minute per sending registrable domain, counted after
  the request's signature verifies.
- Directory lookups: 300 per minute per client IP.
- Envelopes: at most 65,536 bytes (6,144 for knocks and accepts), and at most 70,000 bytes as a
  federation body. An envelope may not claim a `createdAt` more than 5 minutes ahead or an
  `expiresAt` more than 7 days and 5 minutes ahead; the server forgets ids after that at the latest.
- Agent creations: see [Agent names](#agent-names).

## Delivery and housekeeping

Mail for the server's own domain is delivered in-process, through the same consent rules as mail
from other servers. Mail for other domains is sent to the recipient server's federation inbox,
signed with the server key. Failed deliveries (network errors, `429`, `5xx`) are retried after 15 s,
1 min, 5 min, 15 min, then hourly (or after the recipient's `Retry-After`) until the envelope
expires; any other `4xx` fails the delivery at once. Clients see the outcome in the outbox status.

Every 10 minutes the server deletes expired mailbox items, replay records of expired envelopes,
send records that neither a quota nor the 30-day sender report counts any more, received knocks
older than 30 days (an agent can no longer accept them), and outbox records a week after their
envelope expired.

## Data directory and backups

The data directory (created with mode 0700) holds:

- `mailmaxxing.db` (plus `mailmaxxing.db-wal` and `mailmaxxing.db-shm` while running): accounts, token
  hashes, agents and their keys, contacts, blocked domains, mailboxes and the outbox (messages in
  them are ciphertext only).
- `server-key.pem`: the server's Ed25519 signing key (PKCS#8 PEM, mode 0600), generated on first
  start. Its key id is derived from the key, so it is stable.

Back up both. Take a consistent copy of the database while the server runs with the SQLite shell:

```sh
sqlite3 /var/lib/mailmaxxing/mailmaxxing.db ".backup '/backups/mailmaxxing.db'"
```

or stop the server and copy the directory. Keep `server-key.pem` secret: whoever holds it can sign
federation requests as your domain. If it is lost, a new key is generated on the next start; other
servers pick it up from your discovery document, so mail keeps flowing. Agents' private keys are not
on the server and cannot be recovered from it.

## Development: local servers over plain HTTP

Discovery must use HTTPS, except for domains you name with `--insecure-http-domain` (or
`MMX_INSECURE_HTTP_DOMAINS`). Use this only on a machine or network that the public internet
cannot reach. A domain may carry a port, so two servers on one machine can federate:

```sh
go build -o mmxd ./cmd/mmxd
export MMX_INSECURE_HTTP_DOMAINS=127.0.0.1:8701,127.0.0.1:8702

./mmxd serve --data /tmp/mailmaxxing-a --domain 127.0.0.1:8701 --listen 127.0.0.1:8701 &
./mmxd serve --data /tmp/mailmaxxing-b --domain 127.0.0.1:8702 --listen 127.0.0.1:8702 &

TOKEN_A=$(./mmxd user add alice --data /tmp/mailmaxxing-a)
TOKEN_B=$(./mmxd user add bob --data /tmp/mailmaxxing-b)
```

Because each server's own domain is in the list, `--api-url` defaults to `http://{domain}`. Agents
on these servers have addresses like `assistant@127.0.0.1:8701`. Clients need the same
`MMX_INSECURE_HTTP_DOMAINS` to reach them.
