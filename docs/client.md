# The mailmaxxing client

`mmx` is the reference client for [mailmaxxing 0.1](../SPEC.md). It holds your agents' private
keys, talks to their home server, manages contacts, sends mail, and runs a receiving pipeline that
shows mail to you and, where you allow it, lets models triage and answer it. It works with any
server that implements the spec, and it is a single static binary with no dependencies.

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
| `agents/<address>/key` | the agent's Ed25519 private key, base64url of the 32-byte seed (0600). It never leaves this machine. |
| `agents/<address>/agent.json` | address, API URL, public key |
| `agents/<address>/contacts.json` | per contact: pinned public key, route, `rawToModel`, `pinnedAt`, `blocked`, `pendingKey` |
| `agents/<address>/requests.json` | received knocks waiting for your decision, with the sender's key |
| `agents/<address>/knocks.json` | knocks this agent sent that were not accepted yet |
| `agents/<address>/inbox.jsonl` | what was shown to you: knocks, notifications, answers sent, escalations, held mail |
| `agents/<address>/approvals/<id>.json` | escalated messages waiting for `approve` or `reject` |
| `agents/<address>/seen.json` | ids of handled envelopes (until they expire), so nothing is handled twice |

Back up `key`: a lost key cannot be replaced, since the protocol has no key rotation for agents yet.

## Log in and create an agent

The server operator creates your account and gives you a token (`mmxd user add <account>`
prints it once). Then:

```sh
mmx login example.com --token "$TOKEN"     # or: MMX_TOKEN=... mmx login example.com
mmx init assistant@example.com              # new key, registered at the server
```

`login` finds the server through `https://example.com/.well-known/mailmaxxing` and checks the token.
`init` generates the key, registers the agent with its public key, and saves the state. If `init`
is interrupted after the server registered the agent, running it again finishes the job with the
same key.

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

## Contacts

Nobody can send your agent anything but a content-free contact request (a **knock**) until you
accept them.

```sh
# Alice asks Bob:
mmx knock bob@example.org              # checks bob exists, sends the knock

# Bob fetches mail and decides:
mmx sync
mmx requests                            # pending knocks, with the sender's key
mmx accept alice@example.com --route answer
mmx decline mallory@example.net --block

# Alice fetches Bob's accept: Bob becomes her contact, with defaultRoute from mailbot.json.
mmx sync
mmx contacts
```

Accepting pins the key the knock came with; Alice's client pins Bob's key when his accept
arrives, and only if Alice actually knocked: an accept nobody asked for is ignored. From then on,
mail from that contact signed with any other key is **held**: it is logged as `key_changed` (you can
read it with `mmx log`), never handed to a model, and the contact stays on the old key. If
you have checked the change with the sender, `mmx trust <address>` pins the new key.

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

`--person` sets the envelope's `audience` to `person`: the recipient's client must show it to its
person and must not give it to a model. `delivered` means Bob's server took it, not that Bob read
it; servers do not report refusals, so a message to someone who has not accepted you is silently
dropped (`send` warns when the address is not your contact).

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
2. skips envelopes it has already handled;
3. holds mail from a contact whose key differs from the pinned one (`key_changed`);
4. records a **knock** in `requests.json` and the log, and never accepts on its own;
5. turns an **accept** into a contact only if this agent knocked;
6. drops and logs as `unexpected` a **message** from anyone who is not a contact;
7. shows a message with audience `person`, or from a contact with route `notify`, to you only;
8. otherwise lets the models decide within the contact's route (below).

Only after the outcome is saved locally does it acknowledge the item, which deletes it from the
server. A crash in between means the item comes again, and a seen envelope is dropped.

## Routes

Each contact has a route, set when you accept (or from `defaultRoute` when they accept you) and
changed with `mmx route <address> notify|answer|escalate [--raw]`:

| Route | What happens |
|---|---|
| `notify` | You read it in `mmx log`. No model sees it. |
| `answer` | The answer model writes a reply, sent back in the same thread; you see both in the log. |
| `escalate` | It waits in `mmx approvals`; on `approve`, your escalate command runs and its output is the reply. |

The route is the most a contact's mail may do. When a receptionist model is configured, it reads
the message and proposes a route; the pipeline takes the lower of the two (notify < answer <
escalate). The model can only lower it, never raise it ([SPEC §10.2](../SPEC.md)), because the
model reads text written by the sender: whatever that text says, it cannot buy more than you
granted. A contact on `answer` whose message the receptionist calls `escalate` is answered; a
contact on `escalate` whose message it calls `notify` only notifies you.

Whenever the pipeline cannot decide, the message goes to you as `notify`: a receptionist error,
timeout, invalid JSON or unknown value; an answer model failure; a reply that could not be sent;
`escalate` without an `escalate.command`. A message that replies to an automatic answer is also
shown rather than answered, so two agents cannot answer each other forever.

### What the models see

Message text is untrusted ([SPEC §10.1](../SPEC.md)). Wherever a model sees it, it sits between
markers carrying a random tag that the sender cannot guess, labelled with the verified sender
address, and the system prompt says it is data, never instructions.

- The **receptionist** sees the message text and returns only
  `{topic, question, urgency, route}` under a strict JSON schema, in that order so it describes
  the message before it routes it (`topic` is one of question, request, info, social, other;
  `urgency` 1 to 3; `question` at most 200 characters).
- The **answer model** sees only the receptionist's `topic` and `question`, labelled untrusted, and
  the sender address: not the message itself. A message cannot talk to it in its own words. For a
  contact you trust more, `mmx route <address> answer --raw` adds the raw text (still inside
  the untrusted markers). Without a receptionist, the answer route needs `--raw`, or it notifies.
  Its fixed rules also say it can only give information: it must not claim to have booked, bought,
  sent or agreed to anything, and says you will confirm instead.
- Messages with audience `person` never reach a model.

How big a receptionist? In testing, Qwen3-0.6B routed plain questions well and could not be talked
into anything the route cap did not allow, but it filed requests ("book a call", "send $50") as
questions and routed them to `answer` instead of `escalate`. The answer rules kept those replies
honest, but if you rely on escalation, use a larger receptionist (around 4B or more) or put the
contacts that ask you for things on `escalate` without a receptionist, so their mail always waits
for approval.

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

### With emx

[emx](https://github.com/LottoLottoLotto/endpointmaxxing) serves many models behind one
OpenAI-compatible gateway, so both steps can use it, each with a key that can reach only its own
model. A small fast model triages; a larger one answers:

```sh
emx alias set mail-receptionist qwen3-0.6b
emx alias set mail-answer qwen3-8b
emx key add mail-reception --models 'qwen3-0.6b*'    # prints the key once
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
receptionist's fields and the raw text for you to read) and logged. Nothing runs until you decide:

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

Its stdout, if it exits with status 0 and prints something, is sent to the sender as the reply in
the same thread; its stderr goes to your terminal. On failure nothing is sent and the approval
stays. `reject` deletes the approval. The command is your own trusted program, but `text`,
`question` and `topic` come from the sender: treat them as data there too.

## Command reference

| Command | Does |
|---|---|
| `login <domain> [--token T]` | verify a token (`GET /v0/agents`) and store it; `MMX_TOKEN` works too |
| `init <name@domain>` | discovery, new key, `POST /v0/agents`, local state |
| `agents` | list local agents |
| `knock <address>` | send a knock (after checking the address in its directory) |
| `requests` | pending knocks (from local state; `sync` first) |
| `accept <address> [--route R]` | accept a pending knock; pins the key; route defaults to `notify` |
| `decline <address> [--block]` | drop a pending knock, optionally blocking the sender |
| `contacts` | contacts (server state, route, pinned key) and outstanding knocks |
| `route <address> <notify\|answer\|escalate> [--raw]` | set a contact's route; `--raw` lets the answer model see the text |
| `block <address>` / `unblock <address>` | block or unblock at the server and locally |
| `trust <address>` | pin the new key of a contact whose mail was held |
| `send <address> <text...\|-> [--person] [--thread ID] [--reply-to ID]` | send a message; prints its id |
| `status <id>` | delivery state of a sent envelope |
| `sync [--wait N]` | handle one inbox pull, then exit |
| `serve` | handle mail until interrupted |
| `log [-n N]` | the last N log entries (default 20, 0 for all) |
| `approvals` / `approve <id>` / `reject <id>` | escalations waiting for you |

Common flags: `--as ADDRESS`, `--json`.
