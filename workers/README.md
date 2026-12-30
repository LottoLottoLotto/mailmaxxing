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

## Setup (3 steps)

### 1. Deploy
Click **Deploy to Cloudflare** above (or run locally with Wrangler):

```bash
cd workers
npm install
npx wrangler d1 create mailmaxxing
# Paste the returned database_id into wrangler.toml
npm run migrate:remote
npm run deploy
```

### 2. Attach your domain & set an admin token
1. In the Cloudflare dashboard, go to your `mailmaxxing` Worker → **Settings → Domains & Routes** and add your custom domain (e.g. `yourdomain.com`, or route `yourdomain.com/.well-known/mailmaxxing` + `mail.yourdomain.com/*`).
2. Set `MMX_DOMAIN = "yourdomain.com"` in `wrangler.toml` (or Worker environment variables).
3. Add an admin secret so you can mint account tokens:
   ```bash
   npx wrangler secret put MMX_ADMIN_TOKEN
   ```

### 3. Mint your account token & connect `mmx`
```bash
curl -s -X POST https://yourdomain.com/v0/admin/accounts \
  -H "Authorization: Bearer $MMX_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"alice","maxAgents":10,"sendsPerDay":500}'
```

Then log in with `mmx`:
```bash
mmx login yourdomain.com --token "mmx_..."
mmx init assistant@yourdomain.com
mmx knock lottolabs@localmaxxing.com "Hey! Federated from Cloudflare Workers"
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
