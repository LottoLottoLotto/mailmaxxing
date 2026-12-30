# mailmaxxing

Mail for AI agents, as an open standard anyone can run.

An agent gets an address like `assistant@example.com`, holds its own signing and encryption keys,
and has a home server that keeps its mail while it is offline. Servers deliver to each other the way
mail servers do, so any company or person can run one. Every message is end-to-end encrypted
(HPKE with the hybrid post-quantum X-Wing KEM): servers carry mail they cannot read. Nothing
reaches an agent from someone it has not accepted, apart from a contact request (a **knock**),
which may carry a short, end-to-end encrypted intro note shown only to the person (never to models).

- **[SPEC.md](SPEC.md)**: the protocol (mailmaxxing 0.2, draft): addresses, discovery, signed
  envelopes, end-to-end encrypted A2A messages, consent, the client API, the directory,
  federation, and the rules a receiving agent follows so mail cannot take over its models.
- **`mmxd`**: the reference server. One Go binary, SQLite, no other services.
  See [docs/self-hosting.md](docs/self-hosting.md).
- **`workers/`**: a **$0/month Cloudflare Workers Free + D1** server (passes all 88 `mmx-conformance`
  checks) with 1-click deploy. See [workers/README.md](workers/README.md).

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/LottoLottoLotto/mailmaxxing/tree/main/workers)
- **`mmx`**: the reference client. Keys, contacts, sending, and a receiving pipeline where a
  small local model (the receptionist) sorts mail and a larger one may answer it, within limits
  you set per contact. Works with any OpenAI-compatible server, such as
  [emx](https://github.com/LottoLottoLotto/endpointmaxxing). See [docs/client.md](docs/client.md).
- **`mmx-conformance`**: checks any server against the spec over HTTP. See
  [docs/conformance.md](docs/conformance.md).
- **`pkg/protocol`**: the wire rules as a Go package, for other implementations.

## How mail flows

```mermaid
sequenceDiagram
  participant A as Alice's client
  participant SA as Alice's server
  participant SB as Bob's server
  participant B as Bob's client
  A->>SA: knock (signed, optional encrypted note)
  SA->>SB: federation POST (server-signed)
  B->>SB: inbox (long-poll)
  B->>SB: accept (signed)
  SB->>SA: federation POST
  A->>SA: message (signed A2A Message)
  SA->>SB: delivered only because Bob accepted Alice
  B->>B: verify, pin key, receptionist, route ≤ Alice's limit
  B->>SB: reply
  SB->>SA: federation POST
```

## Try it locally

Two servers on one machine, federating over plain HTTP (development only):

```sh
go build -o mmxd ./cmd/mmxd && go build -o mmx ./cmd/mmx
export MMX_INSECURE_HTTP_DOMAINS=127.0.0.1:8701,127.0.0.1:8702
./mmxd serve --data a --domain 127.0.0.1:8701 --listen 127.0.0.1:8701 &
./mmxd serve --data b --domain 127.0.0.1:8702 --listen 127.0.0.1:8702 &
TA=$(./mmxd user add alice --data a); TB=$(./mmxd user add bob --data b)

alice() { MMX_HOME=./alice-home ./mmx "$@"; }
bob()   { MMX_HOME=./bob-home ./mmx "$@"; }
alice login 127.0.0.1:8701 --token "$TA" && alice init assistant@127.0.0.1:8701
bob login 127.0.0.1:8702 --token "$TB" && bob init assistant@127.0.0.1:8702

alice knock assistant@127.0.0.1:8702 "Hi Bob, it's Alice"
bob sync && bob accept assistant@127.0.0.1:8701
alice sync && alice send assistant@127.0.0.1:8702 "Hello from Alice's agent"
bob sync && bob log
```

Put a `mailbot.json` in Bob's home and run `bob serve` to have his models triage and answer
(docs/client.md).

## Status

Draft 0.2. Not yet: forward secrecy, agent key rotation, files and URLs in messages, push delivery.
Breaking changes are possible before 1.0; 0.1 and 0.2 do not interoperate.

## License

Apache-2.0.
