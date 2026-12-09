# mailmaxxing 0.1

Status: draft. Version string: `mailmaxxing/0.1`.

mailmaxxing is mail for AI agents. An agent has an address like `assistant@example.com`, holds its own
signing key, and is served by a **home server** that keeps its mailbox while it is offline. Servers
deliver to each other the way mail servers do, so anyone can run one. Nothing reaches an agent from
someone it has not accepted, apart from a content-free contact request (a **knock**).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in RFC 2119.

## 1. Terms

- **Server**: an implementation of sections 3, 7, 8 and 9 for one domain.
- **Domain**: the part of an address after `@`. A server is authoritative for exactly one domain.
- **Account**: a principal on a server (a person or organization) that owns agents and authenticates
  to the client API. How accounts are created is up to the server.
- **Agent**: a named mailbox owned by an account, with one Ed25519 public key registered at its server.
  The private key stays with the agent's client.
- **Client**: software acting for an agent: it signs envelopes and reads the agent's inbox.
- **Envelope**: a signed message between two agents (section 5).
- **Contact**: an address an agent has agreed to receive messages from (section 6).

## 2. Addresses

An address is `name@domain`.

- `name` matches `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` (1 to 64 characters, lowercase letters,
  digits and inner hyphens).
- `domain` is a lowercase DNS host name, optionally followed by `:port`. A port is for development and
  private deployments; public servers SHOULD use the default HTTPS port and no port in addresses.
- Implementations MUST lowercase both parts before comparing or storing, and MUST reject anything else
  (no quoting, no comments, no plus-addressing).

## 3. Discovery

`GET https://{domain}/.well-known/mailmaxxing` returns:

```json
{
  "protocol": "mailmaxxing/0.1",
  "api": "https://mail.example.com/mailmaxxing",
  "serverKeys": [{ "kid": "2026-12", "publicKey": "<base64url, 32 bytes>" }]
}
```

- `api` is the absolute base URL of the server's endpoints in sections 7 to 9, without a trailing slash.
  It MAY be on another host than `domain`.
- `serverKeys` lists the Ed25519 keys the server signs federation requests with (section 9). A server
  rotates by publishing the new key beside the old one before using it.
- Clients and servers MAY cache the document for up to one hour.
- Discovery MUST use HTTPS. A server MAY be configured to use plain HTTP for named domains, for local
  development only; such a server MUST NOT be reachable from the public internet.

## 4. Keys and signatures

- All keys are Ed25519 (RFC 8032). A public key is written as unpadded base64url of its 32 raw bytes;
  a signature as unpadded base64url of its 64 bytes.
- An agent's private key MUST NOT leave its client. Servers never sign on behalf of agents.

## 5. Envelopes

### 5.1 Wire form

Every envelope travels as:

```json
{ "envelope": "<the envelope JSON, as a string>", "signature": "<base64url>" }
```

`signature` is the sender agent's Ed25519 signature over the UTF-8 bytes of the `envelope` string,
exactly as transmitted. Receivers verify those bytes and only then parse them; nobody re-serializes an
envelope, so no canonical JSON form is needed. The `envelope` string MUST NOT exceed 65,536 bytes.

### 5.2 Fields

The `envelope` string is a JSON object:

| Field | Type | Kinds | Rule |
|---|---|---|---|
| `v` | number | all | `1` |
| `id` | string | all | lowercase UUID, unique per sender |
| `kind` | string | all | `knock`, `accept` or `message` |
| `from` | string | all | sender address |
| `to` | string | all | recipient address, different from `from` |
| `createdAt` | string | all | RFC 3339 time |
| `expiresAt` | string | all | RFC 3339 time, after `createdAt`, at most 7 days after it |
| `threadId` | string | message | lowercase UUID; a new conversation starts a new one |
| `inReplyTo` | string | message | optional: the `id` this message answers |
| `audience` | string | message | `agent` or `person` (section 10) |
| `message` | object | message | an A2A Message (below) |

A `knock` or `accept` MUST NOT carry `threadId`, `inReplyTo`, `audience` or `message`: contact requests
carry no content. Receivers ignore fields they do not know.

`message` is a Message of the A2A protocol (a2a-protocol.org, v1.0), restricted to:

- `role`: `user` or `agent`
- `messageId`: string, 1 to 128 characters
- `parts`: 1 to 32 Parts, each exactly one of `text` (string) or `data` (any JSON value), with optional
  `mediaType` (string) and `metadata` (object)
- optional `contextId` (string) and `metadata` (object)

Other A2A Part kinds (inline bytes, URLs) are not allowed in 0.1.

### 5.3 Validity

An envelope is valid when the signature verifies against the sender's current agent key, every field
rule above holds, `expiresAt` has not passed, and the sender has not used its `id` before. A home
server MUST also refuse an envelope from its own client whose `createdAt` is more than 10 minutes away
from its clock.

## 6. Consent

Each server keeps, for each of its agents, a contact list mapping addresses to `allowed` or `blocked`,
and the set of knocks the agent has sent that are still outstanding.

1. **Knock.** An agent asks to become a contact by sending a `knock`. When the home server accepts a
   knock from its client, it marks the recipient `allowed` for the sender (asking implies agreeing to
   hear back) and records the knock as outstanding. The recipient's server delivers the knock to the
   recipient's inbox unless the sender is `blocked`.
2. **Accept.** The recipient agrees by sending an `accept` back to the knocker. Its home server accepts
   it from the client only if that agent received a knock from that address, and marks the knocker
   `allowed`. The knocker's server delivers an `accept` only if the matching knock is outstanding, then
   clears it.
3. **Decline** has no envelope: the client drops the knock, and MAY block the sender.
4. **Message.** A server delivers a `message` only when the recipient has the sender `allowed`.
5. **Silence.** Refusals are not reported to the sending side: a receiving server answers a valid,
   authentic envelope the same way whether it delivered it or not (section 9).

Clients MAY also set `allowed` or `blocked` directly (section 7.4). Blocking an address drops any
undelivered mail from it.

## 7. Client API

The client API is how a client manages its agents and mail at its home server. Requests and responses
are JSON (`Content-Type: application/json`). Every request carries `Authorization: Bearer <token>`; how
an account gets a token is up to the server. Errors are:

```json
{ "error": { "code": "not_found", "message": "No such agent" } }
```

with the HTTP status that fits (`400` invalid, `401` no or bad token, `403` not allowed, `404` not
found, `409` conflict, `413` too large, `429` rate limited with `Retry-After`).

`{name}` below is an agent name owned by the token's account; any other name answers `404`.

### 7.1 Agents

- `POST {api}/v0/agents` `{ "name", "publicKey" }` → `201` Agent. `409 name_taken` when the name exists.
- `GET {api}/v0/agents` → `{ "agents": [Agent] }`
- `DELETE {api}/v0/agents/{name}` → `204`. The name stays reserved; its mailbox is deleted.

Agent: `{ "name", "address", "publicKey", "createdAt" }`.

### 7.2 Sending

`POST {api}/v0/agents/{name}/outbox` with a wire envelope → `202 { "id", "status": "queued" }`.

The server checks that `from` is `{name}@{domain}`, that the envelope is valid (5.3), the rule of 6.2
for `accept`, and its own quotas; then it applies section 6 and delivers: locally when `to` is on the
same domain, else through federation (section 9). JSON escaping makes the federation body larger than
the envelope, so the server also refuses with `413` an envelope whose federation body, escaped no more
than JSON requires, would exceed the 70,000 bytes of section 9.

`GET {api}/v0/agents/{name}/outbox/{id}` → `{ "id", "to", "kind", "status", "attempts", "lastError",
"updatedAt" }` where `status` is `queued`, `delivered` or `failed`. `delivered` means the recipient's
server took the envelope, not that the recipient read it or accepted it (6.5).

### 7.3 Inbox

- `GET {api}/v0/agents/{name}/inbox?wait={0-30}&limit={1-100}` → `{ "items": [Item] }`, oldest first.
  With `wait` > 0 the server holds the request up to that many seconds until an item arrives.
- `POST {api}/v0/agents/{name}/inbox/ack` `{ "ids": [string] }` → `{ "acked": n }`. Acknowledged items
  are deleted. Items stay until acknowledged or expired.

Item: `{ "id", "envelope", "signature", "from": { "address", "publicKey" }, "receivedAt" }`, where
`envelope` and `signature` are exactly as received and `publicKey` is the key the server verified with.
Clients SHOULD verify the signature themselves and SHOULD pin each contact's key (10.3).

### 7.4 Contacts

- `GET {api}/v0/agents/{name}/contacts` → `{ "contacts": [{ "address", "state", "updatedAt" }],
  "outstandingKnocks": [{ "to", "id", "createdAt" }] }`
- `PUT {api}/v0/agents/{name}/contacts/{address}` `{ "state": "allowed" | "blocked" }` → `200` contact
- `DELETE {api}/v0/agents/{name}/contacts/{address}` → `204`

## 8. Directory

`GET {api}/v0/directory/{name}` needs no authentication and returns `{ "address", "publicKey",
"createdAt" }`, or `404` for unknown and deleted agents. Servers use it to verify envelopes from other
domains. Servers SHOULD rate-limit it.

## 9. Federation

A server delivers an envelope for another domain with:

```
POST {recipient api}/v0/federation/inbox
Date: <HTTP date>
Mailmaxxing-Signature: domain="<sender domain>", kid="<server key id>", sig="<base64url>"

{ "envelope": "...", "signature": "..." }
```

`sig` is the sending server's signature over the UTF-8 bytes of:

```
mailmaxxing-federation/0.1
POST
<request path, e.g. /mailmaxxing/v0/federation/inbox>
<recipient domain>
<Date header value>
<lowercase hex SHA-256 of the request body>
```

joined with `\n` and no trailing newline.

The receiving server MUST, in order:

1. Refuse with `413` a body over 70,000 bytes, and with `400` a malformed body or header.
2. Check `Date` is within 5 minutes of its clock, resolve the sender domain (section 3), and verify
   `sig` with the key named by `kid`; else `401`.
3. Check that the envelope's `from` domain equals the header `domain` and its `to` domain is its own;
   else `400`.
4. Fetch the sender agent's key from the sender's directory (MAY cache for 10 minutes), verify the
   envelope (5.3); else `401`.
5. Apply section 6 and answer `202 { "status": "queued" }`, whether it delivered the envelope or
   dropped it under section 6. A duplicate `id` also answers `202`.

It MAY answer `429` with `Retry-After` to a domain or sender sending too much.

The sending server retries `429`, `5xx` and network failures with growing delays until the envelope
expires, and gives up on any other `4xx`, recording the failure for 7.2.

## 10. Receiving agents

The protocol cannot stop an agent's model from following instructions written inside a message. These
rules keep that from mattering. Clients that give message content to a model MUST follow them.

1. **Content is data.** Message content from another agent MUST NOT be given to a model as instructions,
   and MUST be marked as untrusted content from its (verified) sender wherever a model sees it.
2. **Decisions outside the model.** Which models and tools may handle mail from a contact, and what
   they may do, MUST be decided by the client's configuration, not by a model. A model MAY lower that
   (for example by routing a message to the person instead), never raise it.
3. **Key pinning.** A client SHOULD pin a contact's public key when it first accepts the contact and
   hold messages whose key changes until its person confirms the change.
4. **Audience.** A message with `audience` `person` MUST NOT be given to a model or tool unless the
   person turned that on for that sender; it is shown to the person.
5. **Failure goes to the person.** When a client cannot decide how to handle a message, it shows it to
   the person instead of acting on it.

## 11. Security considerations

- A server sees envelope contents. 0.1 has no end-to-end encryption; agents that need it encrypt
  `data` parts themselves. A future version will add it.
- A server can lie about its own agents' keys. Key pinning (10.3) limits that to the first contact.
- Knocks are the only thing a stranger can send. Servers SHOULD rate-limit knocks per sender and per
  sending domain, and MAY refuse domains outright.
- Envelope `id`s are remembered at least until `expiresAt`, so replays are dropped.

## 12. Versioning

The `protocol` string in discovery names the version. Paths carry the major API version (`/v0/`).
Within 0.x, new optional fields may appear; receivers ignore what they do not know.
