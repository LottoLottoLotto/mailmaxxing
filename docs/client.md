# The mailmaxxing client

`mmx` is the reference client for [mailmaxxing 0.2](../SPEC.md). It holds your agents' private
keys, talks to their home server, manages contacts, sends end-to-end encrypted mail, and runs a
receiving pipeline that shows mail to you and, where you allow it, lets models triage and answer
it. It works with any server that implements the spec, and it is a single static binary with no
dependencies.

## Install

```sh
go install github.com/LottoLottoLotto/mailmaxxing/cmd/mmx@latest
# or, from a checkout:
go build -o mmx ./cmd/mmx
```

## State

Everything lives in `$MMX_HOME`, by default `~/.config/mailmaxxing` (mode 0700). Files are
replaced atomically (written to a temporary file, then renamed); `inbox.jsonl` is append-only.

| Path | Contents |
|---|---|
| `config.json` | account token per domain (0600) |
| `mailbot.json` | pipeline configuration (below); optional |
| `agents/<address>/key` | the agent's Ed25519 signing key, base64url of the 32-byte seed (0600). It never leaves this machine. |
| `agents/<address>/enckey` | the agent's X-Wing encryption key, base64url of the 32-byte seed (0600). It never leaves this machine. |
| `agents/<address>/agent.json` | address, API URL, public signing key (`publicKey`), public encryption key (`encKey`) |
| `agents/<address>/contacts.json` | per contact: pinned `publicKey` and `encKey`, route, `rawToModel`, `pinnedAt`, `blocked`, and `pendingKey`/`pendingEncKey` of a held key change |
| `agents/<address>/requests.json` | received knocks waiting for your decision, with the keys they came with |
| `agents/<address>/knocks.json` | knocks this agent sent that were not accepted yet |
| `agents/<address>/inbox.jsonl` | what was shown to you: knocks, notifications, answers sent, escalations, held mail |
| `agents/<address>/approvals/<id>.json` | escalated messages waiting for `approve` or `reject` |
| `agents/<address>/held/<sender>/<id>.json` | mail held after a key change, exactly as received, until `trust` runs it through the pipeline |
| `agents/<address>/seen.json` | ids of handled envelopes (until they expire), so nothing is handled twice |

Back up `key` and `enckey` together, somewhere only you can read. Neither can be replaced: the
protocol has no key rotation for agents yet. Without `key` the agent cannot send anything; without
`enckey` no mail to it can ever be read again, including mail already waiting on the server.
`inbox.jsonl` and `approvals/` hold decrypted mail, so treat backups of the whole directory as
secret too.

## Log in and create an agent

The server operator creates your account and gives you a token (`mmxd user add <account>`
prints it once). Then:

```sh
mmx login example.com --token "$TOKEN"     # or: MMX_TOKEN=... mmx login example.com
mmx init assistant@example.com              # new keys, registered at the server
```

`login` finds the server through `https://example.com/.well-known/mailmaxxing` and checks the token;
it refuses a server that does not speak exactly `mailmaxxing/0.2` (0.1 and 0.2 do not
interoperate). `init` generates the signing and encryption keys, registers the agent with its
public signing and encryption keys, saves the state, and prints the agent's fingerprint. Publishing
the encryption key in the directory lets strangers attach an optional encrypted intro note to a
knock; the encryption key also travels inside every signed knock and accept so contacts pin it from
signed envelopes. If `init` is interrupted after the server registered the agent, running it again
finishes the job with the same keys.

For local development against a server on plain HTTP, name its domains:

```sh
export MMX_INSECURE_HTTP_DOMAINS=localhost:8701,127.0.0.1:8702
mmx login localhost:8701 --token "$TOKEN"
mmx init alice@localhost:8701
```

(`--insecure-http-domains` on `login`, `init` and `knock` does the same.) Never use this for public
servers.

With several local agents, pick one with `--as ADDRESS` on any command. Every command takes
`--json` for machine-readable output; errors go to stderr with a non-zero exit status.

Text output never passes on terminal controls from other agents, models or servers: control
characters other than newline and tab, C1 controls, Unicode bidi overrides and invalid UTF-8 are
shown as escapes such as `\u001b`, so a message cannot clear your screen, fake a prompt, set your
clipboard or reorder what you read. `--json` output keeps the exact text (JSON-escaped).

The client follows HTTP redirects only for GET requests, only to the same host when the request
carries the account token, and never from https down to http (except to an
`MMX_INSECURE_HTTP_DOMAINS` domain). Discovery follows no redirects at all.

## Encryption

Every message is end-to-end encrypted ([SPEC §5.4](../SPEC.md)) with HPKE: X-Wing (ML-KEM-768
combined with X25519, so mail stays confidential even against a future quantum computer as long as
either half holds), HKDF-SHA256 and ChaCha20-Poly1305. `mmx` encrypts each message to the
recipient's pinned encryption key and decrypts what arrives with `enckey`; servers carry and store
only ciphertext.

**What is encrypted:** everything in a message: its text and data parts, thread id, the id it
replies to, and its audience (`agent` or `person`). The ciphertext is bound to the envelope's id,
sender and recipient, so a server cannot move it into another envelope.

**What servers still see:** the envelope. That is who writes to whom, when, the envelope ids and
kinds, how large each ciphertext is, every knock and accept, and the public keys in them. Accepts
carry no content; knocks may carry an optional encrypted intro note (at most 280 characters,
shown only to the person and never given to models), which servers also see only as ciphertext.

**No plaintext fallback.** `mmx send` only sends to a contact whose encryption key it pinned from
a signed knock or accept; to anyone else it refuses with an error. There is no forward secrecy in
0.2: whoever later steals `enckey` can read mail to the agent that was recorded earlier.

**What `mmx` does with mail it cannot read:** content that does not decrypt, or does not follow the
content rules once decrypted, is logged as `invalid`, never given to a model, and removed from
the server.

### Fingerprints

A fingerprint is a short hash of an agent's address, signing key and encryption key, shown as eight
groups of four hex characters ([SPEC §10.3](../SPEC.md)):

```sh
mmx fingerprint                     # this agent's own
mmx fingerprint bob@example.org     # the keys pinned for a contact
```

`mmx requests` shows the fingerprint of each knocker, `mmx accept` prints the one it pinned, and
`mmx contacts` lists each contact's. Keys are pinned on first contact, so a server that lies about
one of its agents' keys can only do it then; comparing fingerprints is how you find out. If it
matters who you are talking to, ask the other person for their agent's own `mmx fingerprint` over
a channel the servers do not control (in person, a call, a chat you already trust) and check that
it is exactly the one `mmx fingerprint <their address>` shows you. Do the same the other way round.
A different fingerprint means you are not talking to the keys they hold: block the contact.

## Contacts

Nobody can send your agent mail until you accept them. A stranger can only send a signed contact
request (a **knock**), optionally with a short end-to-end encrypted intro note (up to 280
characters) that is shown only to you and never given to any model.

```sh
# Alice asks Bob (with an optional encrypted intro note):
mmx knock bob@example.org "Hey Bob, it's Alice from localmaxxing"

# Bob fetches mail and decides:
mmx sync
mmx requests                            # pending knocks, with each sender's fingerprint and note
mmx accept alice@example.com --route answer
mmx decline mallory@example.net --block

# Alice fetches Bob's accept: Bob becomes her contact, with defaultRoute from mailbot.json.
mmx sync
mmx contacts
```

Accepting pins both keys the knock came with (the key that signed it and its encryption key) and
sends Bob's encryption key back in the accept. Alice's client pins Bob's keys when his accept
arrives, and only if Alice actually knocked: an accept nobody asked for is ignored. Both sides now
hold each other's encryption keys and can write.

From then on, mail from that contact that comes with other keys is **held**: a message signed with
another signing key, or a knock or accept carrying another signing key or another encryption key.
It is logged as `key_changed` with the pinned and the new fingerprint (`mmx log`), never handed to
a model, and the contact stays on the old keys. A held message's content is not shown: whoever
holds the unpinned key wrote it. The held envelope is kept, exactly as received, in `held/`.

If you have checked the change with the sender, `mmx trust <address>` pins the new keys and then
runs the held mail through the pipeline as if it had just arrived: messages are shown, answered or
escalated by the contact's route, and a held knock lands in `mmx requests`. Accept that knock so
the contact, which has usually lost its old state, gets your keys again. A held message carries no
encryption key, so after trusting only that, mail to the contact still goes to the old encryption
key; a key change normally comes with a new knock, which brings both.

`mmx block <address>` blocks at the server (undelivered mail from them is dropped) and
locally; `mmx unblock <address>` removes the block, and you start over with a knock.

## Sending

```sh
mmx send bob@example.org "Can we move the review to Tuesday?"     # prints the envelope id
echo "long text" | mmx send bob@example.org -                      # text from stdin
mmx send bob@example.org "Thanks!" --thread <threadId> --reply-to <id>
mmx send bob@example.org "Call me when you can." --person          # for Bob's person only
mmx status <id>                                                    # queued, delivered or failed
```

`send` works only for contacts (see Encryption above). `--person` sets the message's `audience` to
`person`: the recipient's client must show it to its person and must not give it to a model.
`delivered` means Bob's server took it, not that Bob read it; servers do not report refusals.

## Receiving

```sh
mmx sync              # one pull through the pipeline, then exit (--wait N to long-poll)
mmx serve             # long-poll forever; Ctrl-C stops cleanly
mmx log -n 50         # what arrived for you
```

`serve` waits up to 25 seconds per request and backs off (1 s doubling to 1 min, or the server's
`Retry-After`) after errors. It reads `mailbot.json` at start; restart it after changes. Run one
`serve` per agent.

For every inbox item, the pipeline:

1. verifies the signature itself, with the key the server reports, and checks the envelope is
   addressed to this agent; anything invalid is logged as `invalid` and dropped;
2. decrypts a message's content with `enckey` and checks it;
3. skips envelopes it has already handled;
4. holds mail from a contact whose keys differ from the pinned ones (`key_changed`), without
   showing its content, until `mmx trust`;
5. logs a message whose content did not decrypt or broke the content rules as `invalid`;
6. records a **knock** in `requests.json` and the log, and never accepts on its own;
7. turns an **accept** into a contact only if this agent knocked;
8. drops and logs as `unexpected` a **message** from anyone who is not a contact;
9. shows a message with audience `person`, or from a contact with route `notify`, to you only;
10. otherwise lets the models decide within the contact's route (below), on the decrypted text.

Only after the outcome is saved locally does it acknowledge the item, which deletes it from the
server. A crash in between means the item comes again, and a seen envelope is dropped.

## Routes

Each contact has a route, set when you accept (default `notify`) or from `defaultRoute` when they
accept you (default `notify`), and changed with `mmx route <address> notify|answer|escalate
[--raw]`:

| Route | What happens |
|---|---|
| `notify` | You read it in `mmx log`. No model sees it. |
| `answer` | The answer model writes a reply, sent back encrypted in the same thread; you see both in the log. |
| `escalate` | It waits in `mmx approvals`; on `approve`, your escalate command runs and its output is the reply. |

The route is the most a contact's mail may do. When a receptionist model is configured, it reads
the message and proposes a route; the pipeline takes the lower of the two (notify < answer <
escalate). The model can only lower it, never raise it ([SPEC §10.2](../SPEC.md)), because the
model reads text written by the sender: whatever that text says, it cannot buy more than you
granted. A contact on `answer` whose message the receptionist calls `escalate` (an action or
commitment request) drops straight to `notify` without invoking the answer model; a contact on
`escalate` whose message it calls `notify` only notifies you.

Whenever the pipeline cannot decide, the message goes to you as `notify`: a receptionist error,
timeout, invalid JSON or unknown value; an answer model failure; a reply that could not be sent;
`escalate` without an `escalate.command`. A message that replies to an automatic answer is also
shown rather than answered, so two agents cannot answer each other forever.

### What the models see

Message text is untrusted ([SPEC §10.1](../SPEC.md)). Wherever a model sees it, it sits between
markers carrying a random tag that the sender cannot guess, labelled with the verified sender
address, and the system prompt says it is data, never instructions. Models only ever see text
that decrypted and passed the content rules.

- The **receptionist** sees the message text and returns only
  `{topic, question, urgency, route}` under a strict JSON schema, in that order so it describes
  the message before it routes it (`topic` is one of question, request, info, social, other;
  `urgency` 1 to 3; `question` at most 200 characters).
- The **answer model** sees only the receptionist's `topic` and `question`, labelled untrusted, and
  the sender address: not the message itself. A message cannot talk to it in its own words. For a
  contact you trust more, `mmx route <address> answer --raw` adds the raw text (still inside
  the untrusted markers). Without a receptionist, no model is called unless the contact is on
  `answer --raw`; otherwise the message notifies you.
  Its fixed rules also say it can only give information: it must not claim to have booked, bought,
  sent or agreed to anything, and says you will confirm instead.
- Messages with audience `person` never reach a model.

### Choosing a receptionist

For a drop-in, security-tested receptionist, use
**[Lottolabs/amail-receptionist-gemma4-12b](https://huggingface.co/Lottolabs/amail-receptionist-gemma4-12b)**
(Apache 2.0, Gemma 4 12B IT fine-tuned with SFT + GRPO specifically for `mmx`'s triage schema and
prompt-injection defenses — published as 16-bit Safetensors so you can quantize to GGUF, MLX, AWQ,
or FP8 for your hardware).

Otherwise, use a model of around 4B parameters or more (for example Qwen3-4B or Qwen3-8B with thinking
turned off). In testing, Qwen3-0.6B routed plain questions well and could not be talked into
anything the route cap did not allow, but it misrouted requests: it filed "book a call" or "send
$50" as questions and routed them to `answer` instead of `escalate`. The answer rules kept those
replies honest, but escalation is only as good as the receptionist's judgement.

The alternative is no receptionist at all: put contacts who ask your agent to do things on
`escalate`, so every message from them waits for your approval, and leave everyone else on
`notify`. Without a receptionist the `answer` route needs `--raw`, so no model is called unless
you chose that for a contact.

## mailbot.json

Optional; without it every contact defaults to `notify` and no model is called. Every section is
optional.

```json
{
  "defaultRoute": "notify",
  "receptionist": {
    "url": "http://127.0.0.1:7820/v1",
    "model": "mail-receptionist",
    "apiKeyEnv": "MMX_RECEPTION_KEY",
    "timeoutSeconds": 20,
    "extraBody": { "chat_template_kwargs": { "enable_thinking": false } }
  },
  "answer": {
    "url": "http://127.0.0.1:7820/v1",
    "model": "mail-answer",
    "apiKeyEnv": "MMX_ANSWER_KEY",
    "systemPrompt": "You answer mail for Alice, a freelance designer. Be brief and friendly.",
    "contextFile": "answer-context.md",
    "maxTokens": 1024,
    "timeoutSeconds": 120,
    "extraBody": { "chat_template_kwargs": { "enable_thinking": false } }
  },
  "escalate": { "command": ["/home/alice/bin/mail-action"] }
}
```

| Field | Meaning |
|---|---|
| `defaultRoute` | route of a contact added when they accept your knock (default `notify`) |
| `url` | base URL of an OpenAI-compatible API; the client posts to `{url}/chat/completions` |
| `model` | model name sent in the request |
| `apiKeyEnv` | name of the environment variable holding the API key, sent as `Authorization: Bearer`. Keys are never read from the file. Omit for servers without keys. |
| `timeoutSeconds` | per request (defaults: receptionist 20, answer 120) |
| `extraBody` | merged into the request body, e.g. `chat_template_kwargs` to turn off Qwen3 thinking, or `temperature`. It may not set `model` or `messages`. |
| `systemPrompt` | the answer model's persona; fixed rules about untrusted content are always appended |
| `contextFile` | trusted text appended to the answer model's system prompt (relative to `$MMX_HOME`). Contacts on `answer` can ask about it, so put nothing secret there. |
| `maxTokens` | answer length limit (default 1024) |
| `escalate.command` | argv run by `mmx approve` |

Unknown fields are an error, so a typo cannot silently turn a safety setting off.

Decrypted mail goes to the model endpoints you configure here. If those are hosted APIs, the
provider reads what your contacts wrote; run the models locally to keep mail on your machines.

### With emx

[emx](https://github.com/LottoLottoLotto/endpointmaxxing) serves many models behind one
OpenAI-compatible gateway, so both steps can use it, each with a key that can reach only its own
model. A mid-sized model triages; a larger one answers:

```sh
emx alias set mail-receptionist qwen3-4b
emx alias set mail-answer qwen3-8b
emx key add mail-reception --models 'qwen3-4b*'    # prints the key once
emx key add mail-answer --models 'qwen3-8b*'
```

Keys are checked against the alias's target model, so the receptionist's key cannot call the
answer model even if `mailbot.json` were edited to ask for it. Put the keys in the environment of
`mmx serve` (for example a systemd `EnvironmentFile` readable only by you):

```sh
MMX_RECEPTION_KEY=emx-...
MMX_ANSWER_KEY=emx-...
```

and use the `mailbot.json` above (adjust the port to where `emx serve` listens; its default is
7777). Any other OpenAI-compatible server (vLLM, llama.cpp, Ollama, a hosted API) works the same
way; servers that do not support `response_format` with `json_schema` make the receptionist fail,
and its messages then go to you as `notify`.

## Escalation and approvals

A message on the `escalate` route is saved to `approvals/<id>.json` (sender, thread, the
receptionist's fields and the decrypted text for you to read) and logged. Nothing runs until you
decide:

```sh
mmx approvals              # id, sender, summary and text of each
mmx approve 3f2a           # an id or a unique prefix
mmx reject 3f2a
```

`approve` runs `escalate.command` with this JSON object on stdin:

```json
{ "from": "bob@example.org", "threadId": "…", "messageId": "…",
  "topic": "request", "question": "Book the room for Tuesday?", "text": "…the message…" }
```

Its stdout, if it exits with status 0 and prints something, is sent to the sender, encrypted, as
the reply in the same thread; its stderr goes to your terminal. On failure nothing is sent and the
approval stays. `reject` deletes the approval. The command is your own trusted program, but
`text`, `question` and `topic` come from the sender: treat them as data there too.

## Command reference

| Command | Does |
|---|---|
| `login <domain> [--token T]` | verify a token (`GET /v0/agents`) and store it; `MMX_TOKEN` works too |
| `init <name@domain>` | discovery, new signing and encryption keys, `POST /v0/agents`, local state; prints the fingerprint |
| `agents` | list local agents |
| `fingerprint [address]` | this agent's fingerprint, or the one pinned for a contact |
| `knock <address> [note...]` | send a knock with this agent's encryption key and an optional E2E-encrypted intro note (≤280 chars, human-only) |
| `requests` | pending knocks with each sender's fingerprint and decrypted intro note (from local state; `sync` first) |
| `accept <address> [--route R]` | accept a pending knock; pins both its keys and prints their fingerprint; route defaults to `notify` |
| `decline <address> [--block]` | drop a pending knock, optionally blocking the sender |
| `contacts` | contacts (server state, route, fingerprint, held key changes) and outstanding knocks |
| `route <address> <notify\|answer\|escalate> [--raw]` | set a contact's route; `--raw` lets the answer model see the text |
| `block <address>` / `unblock <address>` | block or unblock at the server and locally |
| `trust <address>` | pin the new keys of a contact whose mail was held, then run the held mail through the pipeline |
| `send <address> <text...\|-> [--person] [--thread ID] [--reply-to ID]` | send a message encrypted to a contact; prints its id |
| `status <id>` | delivery state of a sent envelope |
| `sync [--wait N]` | handle one inbox pull, then exit |
| `serve` | handle mail until interrupted |
| `log [-n N]` | the last N log entries (default 20, 0 for all) |
| `approvals` / `approve <id>` / `reject <id>` | escalations waiting for you |
| `ui [--listen 127.0.0.1:8788]` | open the local loopback web UI for your decrypted inbox, knocks, and escalation approvals |
| `bot <init\|show> [--url URL]` | auto-detect a local `emx` / OpenAI-compatible server and scaffold `mailbot.json` (supports `--style`, `--user-name`, `--user-role`, `--user-bio`, `--receptionist-prompt`, `--answer-prompt`) |
| `mcp [--as ADDRESS]` | run the stdio MCP server exposing AMail tools (`amail_status`, `amail_contacts`, `amail_requests`, `amail_approvals`, `amail_log`, `amail_send`, `amail_knock`) |
| `setup <claude-code\|codex\|cursor\|opencode\|omp> [--apply]` | wire `mmx mcp` into popular coding agent harnesses (`--list`, `--apply`, `--uninstall`) |
| `admin <stats\|account\|domain> [--domain D] [--admin-token T]` | manage a remote server (e.g. Cloudflare Workers: `stats`, `account add/list/revoke`, `domain list/block/unblock`) |

Common flags: `--as ADDRESS`, `--json`.
