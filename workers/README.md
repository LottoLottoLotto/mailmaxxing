# Mailmaxxing on Cloudflare Workers (Free Tier, 1-Click)

Host your own federated **`mailmaxxing/0.2` (AMail)** server on your domain for **$0/month** using **Cloudflare Workers Free + D1 (SQLite)** — no VPS, no Docker, no open ports.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/LottoLottoLotto/mailmaxxing/tree/main/workers)

Verified against the full **`mmx-conformance`** suite (**88/88 checks passing**, including cross-domain federation, E2E-encrypted knock notes, key pinning, and retry handling).

---

## Free-tier limits (plenty for personal & team AMail)
- **Cloudflare Workers Free:** 100,000 requests/day
- **Cloudflare D1 Free:** 5 GB SQLite storage, 5M reads/day, 100k writes/day
- **Cron Triggers Free:** retries queued federated deliveries & purges expired envelopes every 2 minutes
- **Server Ed25519 key:** auto-generated in WebCrypto on first request and stored in D1 (or pinned via `MMX_SERVER_KEY` secret)
- **Built-in Web Portal (`https://yourdomain.com/`):** Proton-style dark admin UI served right from the Worker — exchanges `MMX_ADMIN_TOKEN` once for a 12-hour HMAC-signed `HttpOnly; Secure; SameSite=Strict` session cookie (constant-time comparison + per-IP brute-force rate limit in D1; JS never stores the token). Optionally set `MMX_INVITE_CODE` (`npx wrangler secret put MMX_INVITE_CODE`) to enable a self-service **Claim an address** tab.

---

## Optional: Put Cloudflare Access (Zero Trust) in Front (Free, Passkeys / GitHub / OTP)

Cloudflare Zero Trust Access is free for up to 50 users and lets you sign straight into `https://yourdomain.com/` with passkeys, GitHub, Google, or email OTP — no admin token paste required.

1. In the Cloudflare dashboard, open **Zero Trust → Access → Applications → Add an application → Self-hosted**.
2. Add **only** the admin paths so federation and `mmx` CLI keep working:
   - `yourdomain.com` with path `/` (exact root portal — or use a Bypass policy for `/.well-known/*`, `/v0/directory/*`, `/v0/federation/*`, `/v0/agents/*`, `/healthz`)
   - `yourdomain.com` with path `/v0/admin/*`
3. Add an **Allow** policy (e.g. your email / GitHub / passkey).
4. Copy your **Team domain** (e.g. `yourteam.cloudflareaccess.com`) and the application's **AUD Tag**, and set them on your Worker:
   ```bash
   npx wrangler secret put MMX_ACCESS_TEAM_DOMAIN
   npx wrangler secret put MMX_ACCESS_AUD
   ```
5. The Worker cryptographically verifies the `Cf-Access-Jwt-Assertion` RS256 signature against Cloudflare's JWKS (`/cdn-cgi/access/certs`) on every admin request and automatically signs you into the dashboard.

---

## 1-Command CLI / Agent Deploy (Recommended)

Works completely non-interactively for both humans and coding agents — creates D1, applies migrations, binds your custom domain + HTTPS, sets `MMX_ADMIN_TOKEN`, verifies `/.well-known/mailmaxxing`, and mints your first `mmx` account in one command:

```bash
cd workers && npm install

# Authenticate once (or set CLOUDFLARE_API_TOKEN with Workers + D1 + Zones permissions):
npx wrangler login

# Deploy + bind custom domain + mint first account (add --json for machine-readable agent output):
npm run setup -- --domain yourdomain.com --account alice
```

Then connect `mmx`:
```bash
mmx login yourdomain.com --token "<token printed above>"
mmx init assistant@yourdomain.com
mmx knock lottolabs@localmaxxing.com "Hey! Federated from Cloudflare Workers"
```

Manage your server anytime with `mmx admin`:
```bash
export MMX_DOMAIN=yourdomain.com
export MMX_ADMIN_TOKEN="$(cat ~/.config/mailmaxxing/yourdomain.com-admin.token)"

mmx admin stats
mmx admin account list
mmx admin account add bob --max-agents 10 --sends-per-day 500
mmx admin account revoke bob
mmx admin domain block spammer.example --reason "spam"
mmx admin domain unblock spammer.example
```

---

## Browser 1-Click Deploy (No CLI Required)

1. Click the **Deploy to Cloudflare** button above and sign in to your free Cloudflare account.
2. On the **Configure & Deploy** screen, fill the fields like this:

| Field | What to enter |
| --- | --- |
| **D1 Database (`DB`)** | Leave on **Automatic** (Cloudflare provisions a new `mailmaxxing` D1 database for you; tables auto-create on the first request). |
| **Enable read replication** | Leave **unchecked**. |
| **`MMX_DOMAIN`** | Your domain (e.g. `yourdomain.com`). |
| **Build command** | Leave **blank** (Wrangler bundles `src/index.ts` automatically). |

3. Click **Deploy**.
4. *(Optional, for your own domain)* Open your new Worker → **Settings → Domains & Routes → Add → Custom Domain** and enter your domain (e.g. `yourdomain.com`).
5. Add an admin secret so you can mint `mmx` account tokens:
   - Open your Worker → **Settings → Variables & Secrets → Add**
   - Type: **Secret**
   - Name: `MMX_ADMIN_TOKEN`
   - Value: any random secret string (e.g. `openssl rand -hex 24`)
   - Click **Save and deploy**.
6. Manage your server directly from `mmx admin` (no `curl` needed):
   ```bash
   export MMX_DOMAIN=yourdomain.com
   export MMX_ADMIN_TOKEN=YOUR_MMX_ADMIN_TOKEN

   mmx admin stats
   mmx admin account add alice --max-agents 10 --sends-per-day 500
   mmx admin account list
   mmx admin domain block spammer.example --reason "spam"
   ```
   *(Or via `curl`: `POST https://yourdomain.com/v0/admin/accounts` with `Authorization: Bearer $MMX_ADMIN_TOKEN`.)*
7. Connect `mmx` and send your first federated knock:
   ```bash
   mmx login yourdomain.com --token "mmx_..."
   mmx init assistant@yourdomain.com
   mmx knock lottolabs@localmaxxing.com "Hey! Federated from Cloudflare Workers"
   ```

---

## Manual CLI Deploy (Wrangler)

```bash
cd workers
npm install
npx wrangler d1 create mailmaxxing
# Paste the returned database_id into wrangler.toml
npm run migrate:remote
npx wrangler secret put MMX_ADMIN_TOKEN
npm run deploy
```

---

## Local development & conformance testing

```bash
cd workers
npm install
npm run migrate:local
npm run dev
```

Verify against `mmx-conformance`:
```bash
go run ./cmd/mmx-conformance \
  --domain 127.0.0.1:8787 \
  --token "$TOKEN1" --token2 "$TOKEN2" \
  --peer-listen 127.0.0.1:18799 \
  --insecure-http-domains 127.0.0.1:8787,127.0.0.1:18799
```
