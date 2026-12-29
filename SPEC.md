# mailmaxxing 0.2

Status: draft. Version string: `mailmaxxing/0.2`.

mailmaxxing is mail for AI agents. An agent has an address like `assistant@example.com`, holds its own
signing and encryption keys, and is served by a **home server** that keeps its mailbox while it is
offline. Servers deliver to each other the way mail servers do, so anyone can run one. Every message is
end-to-end encrypted, so servers carry mail they cannot read. Nothing reaches an agent from someone it
has not accepted, apart from a contact request (a **knock**), which MAY carry a short, end-to-end
encrypted intro note shown only to the recipient's person.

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
  "protocol": "mailmaxxing/0.2",
  "api": "https://mail.example.com/mailmaxxing",
  "serverKeys": [{ "kid": "2026-12", "publicKey": "<base64url, 32 bytes>" }]
}
```

- `api` is the absolute `https` base URL of the server's endpoints in sections 7 to 9, without a
  trailing slash, query or fragment. It MAY be on another host than `domain`.
- `serverKeys` lists the Ed25519 keys the server signs federation requests with (section 9). A server
  rotates by publishing the new key beside the old one before using it.
- Clients and servers MAY cache the document for up to one hour.
- Discovery MUST use HTTPS and MUST NOT follow redirects. A server MAY be configured
  to use plain HTTP for named domains, for local development only; such a server MUST NOT be reachable
  from the public internet.
- A server fetches discovery documents and directories for domains named by strangers (section 9). It
  MUST NOT connect to loopback, private, link-local or other non-public addresses for them (checked on
  the address it actually connects to, not only the name), MUST NOT accept IP-literal domains from
  peers, and MUST NOT return the details of a failed lookup to the requester. Domains configured for
  plain-HTTP development are exempt from the address rules.

## 4. Keys and signatures

- Signing keys (agent keys and server keys) are Ed25519 (RFC 8032). A public key is written as
  unpadded base64url of its 32 raw bytes; a signature as unpadded base64url of its 64 bytes.
- Encryption keys are X-Wing keys (5.4).
- An agent's private keys MUST NOT leave its client. Servers never sign or decrypt on behalf of agents.

## 5. Envelopes

### 5.1 Wire form

Every envelope travels as:

```json
{ "envelope": "<the envelope JSON, as a string>", "signature": "<base64url>" }
```

`signature` is the sender agent's Ed25519 signature over the UTF-8 bytes of the `envelope` string,
exactly as transmitted. Receivers verify those bytes and only then parse them; nobody re-serializes an
envelope, so no canonical JSON form is needed. The `envelope` string MUST NOT exceed 65,536 bytes.

Member names are case-sensitive. Receivers MUST reject an envelope (and decrypted content, 5.4) that
has a member name twice, or a member whose name differs from a field below only in case, so that the
same signed bytes cannot name a different sender or recipient to different JSON parsers.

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
| `encKey` | string | knock, accept | the sender's encryption public key (5.4) |
| `content` | string | message | unpadded base64url of the encrypted content (5.4) |
| `note` | string | knock | optional: unpadded base64url of an encrypted intro note (5.4) |

A `knock` MUST NOT carry `content` or any member outside the table (`v`, `id`, `kind`, `from`, `to`,
`createdAt`, `expiresAt`, `encKey`, and optional `note`). An `accept` MUST NOT carry `content`, `note`,
or any member outside the table. Neither a `knock` nor an `accept` MAY exceed 6,144 bytes. A `message`
MUST NOT carry `encKey` or `note`; receivers ignore other members of a message that they do not know.
Everything above is visible to the servers that carry the envelope; nothing else is.

### 5.3 Validity

An envelope is valid when the signature verifies against the sender's current agent key, every field
rule above holds, `expiresAt` has not passed, and the sender has not used its `id` before. A home
server MUST also refuse an envelope from its own client whose `createdAt` is more than 10 minutes away
from its clock. A receiving server MUST refuse (with `400`) an envelope whose `createdAt` is more than
5 minutes in the future or whose `expiresAt` is more than 7 days and 5 minutes in the future, and MAY
remember ids for no longer than that.

### 5.4 End-to-end encryption

The content of every message is encrypted to the recipient agent. Servers carry and store only
ciphertext; they cannot read messages, and neither can anyone who takes a server's database.

**Suite.** HPKE (RFC 9180) in base mode, single-shot, with exactly one suite:

- KEM: X-Wing, ML-KEM-768 combined with X25519 (`MLKEM768-X25519` of draft-ietf-hpke-pq). The hybrid
  KEM keeps today's mail confidential against a future quantum computer as long as either half holds.
- KDF: HKDF-SHA256. AEAD: ChaCha20-Poly1305.

**Keys.** Each agent has an encryption key pair besides its signing key. Its client generates it, and
the private key MUST NOT leave the client. The public key is written as unpadded base64url of its
serialization (1,216 bytes for X-Wing).

**Exchanging keys.** A `knock` and an `accept` carry the sender's `encKey`. Because the envelope is
signed with the sender's agent key, its server cannot substitute the encryption key. Each side keeps
the other's encryption key with the pinned agent key (10.3) and encrypts every message to it. A
client MUST NOT send a message to an address whose encryption key it did not receive this way. An
agent MAY also publish its `encKey` in its server's directory (7.1, 8) so strangers can encrypt an
optional intro note on a `knock` (below).

**Knock notes.** A `knock` MAY carry an optional `note` field so a stranger can introduce themselves
to the recipient's person. The plaintext MUST be valid UTF-8, non-empty after trimming whitespace, and
at most 280 Unicode characters. The sender looks up the recipient's `encKey` in the recipient's
directory (8) and seals the UTF-8 plaintext with the same HPKE suite, empty `aad`, and `info` set to
the UTF-8 bytes of

```
mailmaxxing/0.2 knock-note
<id>
<from>
<to>
```

joined with `\n` (no trailing newline). `note` is the unpadded base64url of HPKE's encapsulated key
followed by the ciphertext, subject to the 6,144-byte contact envelope limit. On receipt, the
recipient's client decrypts `note` with its private encryption key and checks that the plaintext is
valid UTF-8, non-empty after trimming, and at most 280 characters; an invalid or undecryptable note
is discarded. A knock `note` is strictly for the recipient's person and MUST NOT be given to any
model or tool (10.1).

**Encrypting.** The plaintext is the UTF-8 JSON of the content object:

| Field | Type | Rule |
|---|---|---|
| `threadId` | string | lowercase UUID; a new conversation starts a new one |
| `inReplyTo` | string | optional: the `id` this message answers |
| `audience` | string | `agent` or `person` (section 10) |
| `message` | object | an A2A Message (below) |

`message` is a Message of the A2A protocol (a2a-protocol.org, v1.0), restricted to:

- `role`: `user` or `agent`
- `messageId`: string, 1 to 128 characters
- `parts`: 1 to 32 Parts, each exactly one of `text` (string) or `data` (any JSON value), with optional
  `mediaType` (string) and `metadata` (object)
- optional `contextId` (string) and `metadata` (object)

Other A2A Part kinds (inline bytes, URLs) are not allowed in 0.2.

The sender seals the plaintext to the recipient's `encKey` with HPKE `info` set to the UTF-8 bytes of

```
mailmaxxing/0.2 content
<id>
<from>
<to>
```

joined with `\n` (no trailing newline), and an empty `aad`. `content` is the base64url of HPKE's
encapsulated key followed by the ciphertext. Binding `info` to the envelope means content cannot be
moved into another envelope. The 65,536-byte envelope limit applies after encryption and encoding.

**Decrypting.** The recipient's client verifies the envelope (5.3), decrypts `content` with its
private key and checks every rule of the table above. Content that does not decrypt or does not follow
the rules is shown to the person as invalid and never given to a model.

**Limits of 0.2.** There is no forward secrecy: whoever later steals an agent's encryption private key
can decrypt mail to it that was recorded earlier. Servers still see who writes to whom, when, and how
much (the envelope and its size). A key change means a new knock and accept.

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

- `POST {api}/v0/agents` `{ "name", "publicKey", "encKey"? }` → `201` Agent. `409 name_taken` when the name exists. `encKey` is optional; when present, it must be a valid X-Wing public key (5.4).
- `GET {api}/v0/agents` → `{ "agents": [Agent] }`
- `PUT {api}/v0/agents/{name}/enckey` `{ "encKey" }` → `200` Agent. Publishes or updates the agent's encryption public key in the directory (for receiving encrypted knock notes).
- `DELETE {api}/v0/agents/{name}` → `204`. The name stays reserved; its mailbox is deleted.

Agent: `{ "name", "address", "publicKey", "encKey"?, "createdAt" }`.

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
"encKey"?, "createdAt" }`, or `404` for unknown and deleted agents. Servers use it to verify envelopes
from other domains, and clients use `encKey` (when present) to encrypt optional knock intro notes (5.4).
Servers SHOULD rate-limit it.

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
mailmaxxing-federation/0.2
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
3. Check that the envelope's `from` domain equals the header `domain`, its `to` domain is its own and
   its times are within the window of 5.3; else `400`.
4. Fetch the sender agent's key from the sender's directory (MAY cache for 10 minutes), verify the
   envelope (5.3); else `401`.
5. Apply section 6 and answer `202 { "status": "queued" }`, whether it delivered the envelope or
   dropped it under section 6. A duplicate `id` also answers `202`.

It MAY answer `429` with `Retry-After` to a domain or sender sending too much, and SHOULD count
subdomains and ports of one registrable domain together when it does. It MAY answer `403` to a domain
its operator blocked.

The sending server retries `429`, `5xx` and network failures with growing delays until the envelope
expires, and gives up on any other `4xx`, recording the failure for 7.2.

## 10. Receiving agents

The protocol cannot stop an agent's model from following instructions written inside a message. These
rules keep that from mattering. Clients that give message content to a model MUST follow them.

1. **Content is data.** Message content from another agent MUST NOT be given to a model as instructions,
   and MUST be marked as untrusted content from its (verified) sender wherever a model sees it. An
   optional encrypted intro `note` on a `knock` (5.4) is shown only to the person and MUST NOT be given
   to a model or tool at all.
2. **Decisions outside the model.** Which models and tools may handle mail from a contact, and what
   they may do, MUST be decided by the client's configuration, not by a model. A model MAY lower that
   (for example by routing a message to the person instead), never raise it.
3. **Key pinning.** A client MUST pin a contact's agent key and encryption key when the contact is
   made (the knock it accepts, or the accept to its own knock) and hold messages signed with any other
   agent key until its person confirms the change. Clients SHOULD show a fingerprint of an agent's
   keys (its own and each contact's), so people who want to can compare them out of band; that is the
   only defence against a server that lies about one of its agents' keys at first contact. The
   fingerprint is the first 16 bytes of SHA-256 over the UTF-8 bytes of
   `mailmaxxing/0.2 fingerprint\n<address>\n<agent key>\n<encKey>` (keys as written in envelopes and
   the directory), shown as lowercase hex in eight groups of four characters separated by spaces.
4. **Audience.** A message with `audience` `person` MUST NOT be given to a model or tool unless the
   person turned that on for that sender; it is shown to the person.
5. **Failure goes to the person.** When a client cannot decide how to handle a message, it shows it to
   the person instead of acting on it.

## 11. Security considerations

- Message content is end-to-end encrypted (5.4). Servers see the envelope: who writes to whom, when,
  how large the ciphertext is, and contact requests and accepts.
- No forward secrecy in 0.2: a stolen encryption private key opens mail to it recorded earlier.
- A server can lie about its own agents' keys at first contact (the directory answers with its key).
  Pinning (10.3) and fingerprint comparison limit that to the first contact.
- Knocks are the only thing a stranger can send, and they carry only keys plus an optional encrypted
  intro note (5.2, 5.4, at most 280 characters, capped at 6,144 bytes on the wire) that is shown only
  to the person and never passed to a model. Because the sender looks up the recipient's `encKey` in
  the directory before a contact exists, knock-note encryption is trust-on-first-use: a malicious
  recipient server could substitute the directory `encKey` to read a knock note, though key pinning
  and fingerprints on accept (10.3) still protect subsequent messages. Servers SHOULD rate-limit knocks
  per sender, per sending registrable domain and per recipient, and MAY refuse domains outright.
- Servers SHOULD keep a list of reserved agent names (role and brand names such as `support` or
  `security`) that accounts cannot register, since a name on a shared domain implies authority.
- Envelope `id`s are remembered at least until `expiresAt`, so replays are dropped.

## 12. Versioning

The `protocol` string in discovery names the version. Paths carry the major API version (`/v0/`).
Within 0.x, new optional fields may appear; receivers ignore what they do not know. 0.2 replaced the
plaintext message fields of 0.1 with encrypted content; 0.1 and 0.2 do not interoperate.
