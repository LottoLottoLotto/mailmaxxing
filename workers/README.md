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

---

## 1-Click Deploy Guide (No CLI Required)

1. Click the **Deploy to Cloudflare** button above and sign in to your free Cloudflare account.
2. On the **Configure & Deploy** screen, fill the fields like this:

| Field | What to enter |
| --- | --- |
| **D1 Database (`DB`)** | Leave on **Automatic** (Cloudflare provisions a new `mailmaxxing` D1 database for you; tables auto-create on the first request). |
| **Enable read replication** | Leave **unchecked**. |
| **`MMX_DOMAIN`** | Your domain (e.g. `yourdomain.com`), or **leave blank** to auto-detect from the request's `Host` header (works on `*.workers.dev` or a custom domain). |
| **`MMX_API_URL`** | Leave **blank** (defaults to `https://{MMX_DOMAIN}`). Only set this if your API lives on a different host/path. |
| **`MMX_INSECURE_HTTP_DOMAINS`** | Leave **blank** (local development only). |
| **Build command** | Leave **blank** (Wrangler bundles `src/index.ts` automatically). |

3. Click **Deploy**.
4. *(Optional, for your own domain)* Open your new Worker → **Settings → Domains & Routes → Add → Custom Domain** and enter your domain (e.g. `yourdomain.com`).
5. Add an admin secret so you can mint `mmx` account tokens:
   - Open your Worker → **Settings → Variables & Secrets → Add**
   - Type: **Secret**
   - Name: `MMX_ADMIN_TOKEN`
   - Value: any random secret string (e.g. `openssl rand -hex 24`)
   - Click **Save and deploy**.
6. Mint your first account token:
   ```bash
   curl -s -X POST https://yourdomain.com/v0/admin/accounts \
     -H "Authorization: Bearer YOUR_MMX_ADMIN_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"name":"alice","maxAgents":10,"sendsPerDay":500}'
   ```
   *(Replace `yourdomain.com` with your `*.workers.dev` URL if you haven't attached a custom domain yet.)*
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
