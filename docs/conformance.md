# Conformance suite

`mmx-conformance` tests a mailmaxxing server against [SPEC.md](../SPEC.md) (protocol
`mailmaxxing/0.2`). It talks to the server over HTTP only, the way any other server or client
would, so it works for any implementation, not just `mmxd`. Each check has a stable ID named
after the SPEC section it tests; a run prints a table (or a JSON report) and exits non-zero if
any check fails.

## Build

```sh
go install github.com/LottoLottoLotto/mailmaxxing/cmd/mmx-conformance@latest
# or, from a checkout:
go build -o mmx-conformance ./cmd/mmx-conformance
```

Release archives also contain it, next to `mmx` and `mmxd`.

## What it needs

- The server's **domain** (`--domain`). The suite fetches `https://{domain}/.well-known/mailmaxxing`
  and uses the `api` it names.
- One or two **client API tokens** (`--token`, `--token2`) of accounts on the server. With one
  token, its account must be allowed two agents at once; with two tokens, one agent per account
  is enough (one check, `7-foreign-agent-404`, needs two accounts and is skipped otherwise).
  A full run creates up to 100 agents, one or two at a time, has about 50 envelopes accepted
  (counting toward send quotas), and deletes every agent it created. Agent names are `conformance-` plus 12 random hex digits; as
  SPEC §7.1 says, deleted names stay reserved.
- **A generous agent-creation budget** for those accounts. Servers may limit how many agents an
  account creates (mmxd allows max(3, 3 × max agents) per 30 days by default, deleted agents
  included), and a full run needs up to 100 creations per account. Operators: raise the limit
  for the test accounts, or run the suite against a staging server configured for it. A check
  stopped by such a limit (`403` or `429` when creating an agent, e.g. `429 agent_creation_limit`)
  is reported as `ERROR`, a setup problem, not as a SPEC failure.
- The check `11-reserved-names` tries to register `support` and `security`. A server that does
  not reserve them (a SHOULD) gets a warning, and the names are then taken for good, since deleted
  names stay reserved.
- For the federation checks, a **fake peer domain** that the suite hosts itself
  (`--peer-listen`). It serves discovery, a directory of its agents and a federation inbox, and
  it sends federation requests to the server under test, valid and deliberately broken ones. It
  speaks plain HTTP, so the server under test must be configured to reach the peer domain over
  plain HTTP, which a server must only allow on a private network (SPEC §3). In mmxd that is
  `--insecure-http-domain`; it is also what lets the server accept an IP-literal domain such as
  `127.0.0.1:8799`, which SPEC forbids from peers otherwise. The peer domain must not be on the
  server's blocked-domain list. In practice: run the federation checks against a local or
  staging instance, never a public one. Without `--peer-listen` the federation checks are skipped
  and reported as such.

## Running it against a local mmxd

```sh
go build -o mmxd ./cmd/mmxd && go build -o mmx-conformance ./cmd/mmx-conformance

T1=$(./mmxd user add first --max-agents 1 --data ./conformance-data)
T2=$(./mmxd user add second --max-agents 1 --data ./conformance-data)

# The server is localhost:8701; the suite's peer domain will be 127.0.0.1:8799.
./mmxd serve --data ./conformance-data --domain localhost:8701 --listen 127.0.0.1:8701 \
  --insecure-http-domain localhost:8701 --insecure-http-domain 127.0.0.1:8799 \
  --min-agent-creations 1000 &

./mmx-conformance --domain localhost:8701 --token "$T1" --token2 "$T2" \
  --insecure-http-domains localhost:8701 --peer-listen 127.0.0.1:8799
```

`--insecure-http-domains` tells the suite which domains and API hosts it may reach over plain
HTTP (here the server itself, which has no TLS on your machine). The peer domain is the
`--peer-listen` address unless you give `--peer-domain`: when the server under test runs in a
container, listen on all interfaces and name the address the container sees, for example
`--peer-listen 0.0.0.0:8799 --peer-domain host.docker.internal:8799` (and allow
`host.docker.internal:8799` over plain HTTP in the server).

Against a server on the internet, leave out `--insecure-http-domains` and `--peer-listen`:

```sh
mmx-conformance --domain example.com --token "$T1" --token2 "$T2"
```

### Options

| Flag | Meaning |
|---|---|
| `--domain D` | address domain of the server under test (required) |
| `--token T`, `--token2 T` | client API tokens of one or two accounts (`--token` required) |
| `--peer-listen ADDR` | host the fake peer domain on ADDR and run the federation checks |
| `--peer-domain D` | the peer's domain as the server reaches it (default: `--peer-listen`) |
| `--insecure-http-domains D1,D2` | domains and API hosts reached over plain HTTP |
| `--only P1,P2` | run only checks whose ID starts with one of the prefixes, e.g. `--only 6,9.2` |
| `--json` | print a JSON report instead of the table |
| `--list` | list every check ID and title |
| `--delivery-timeout 20s` | how long to wait for an envelope to arrive or an outbox status to settle |
| `--retry-timeout 2m` | how long to wait for the server to retry a federation delivery |

Exit status is 0 when every check that ran passed or warned, 1 when one failed or errored, and 2
for a usage error.

### Output

The table prints one line per check as it finishes: its status, ID and what the check requires.
Every status but `PASS` is followed by the reason, including the request and the server's answer.

| Status | Meaning |
|---|---|
| `PASS` | The server does what SPEC says. |
| `FAIL` | The server breaks a MUST of SPEC. |
| `WARN` | The server does not follow a SHOULD of SPEC (the checks whose title says SHOULD). |
| `SKIP` | The check needs `--token2` or `--peer-listen`. |
| `ERROR` | The check was stopped by the test account's limits (agents, agent creations): a setup problem, not a SPEC failure. |

`--json` prints:

```json
{
  "protocol": "mailmaxxing/0.2",
  "domain": "localhost:8701",
  "api": "http://localhost:8701",
  "peerDomain": "127.0.0.1:8799",
  "startedAt": "2026-12-11T12:00:00Z",
  "results": [
    { "id": "3-protocol-version", "section": "3", "title": "Discovery names protocol mailmaxxing/0.2",
      "status": "pass", "durationMs": 2 }
  ],
  "passed": 88,
  "failed": 0,
  "warned": 0,
  "skipped": 0,
  "errored": 0
}
```

`detail` is present on every result but a pass.

## What the groups check

IDs start with the SPEC section. In §6 and §9 the number after the dot is the item of that
section's numbered list (`6.2` is the accept rule, `9.3` is step 3 of the receiving server's
checks), as SPEC itself refers to them. Run `mmx-conformance --list` for every ID.

| Prefix | Checks |
|---|---|
| `3-` | The discovery document: shape, `protocol` exactly `mailmaxxing/0.2`, server keys of 32 bytes, an absolute HTTPS `api` without trailing slash. |
| `7-` | Every client API call: 401 for a missing or unknown token, 404 for names the account does not own (including another account's agents), and the error shape `{"error": {"code", "message"}}`. |
| `7.1-` | Agents: create (201 and the Agent object), list, delete (204, gone from list and directory), `409 name_taken` for a live name and for a deleted one, 400 for invalid names and keys. |
| `11-` | SHOULDs of the security considerations, reported as warnings: role names (`support`, `security`) cannot be registered (403 or 409). |
| `8-` | The directory without authentication, and 404 for unknown agents. |
| `5.1-`, `5.2-`, `5.3-` | Envelope validity as the outbox applies it: signature over the exact bytes, the 65,536-byte limit, member names (a name twice, or a case variant of a field such as `FROM`), every field rule (a knock or accept without `encKey` or with `content`, an accept or message with `note`, a message without `content` or with `encKey`, `v`, `id`, `kind`, `to`, `createdAt`, `expiresAt`), knocks and accepts with no member outside the table and at most 6,144 bytes (one of exactly 6,144 is taken), unknown members of messages ignored, expiry, the 10-minute clock rule, the receiving window of 5.3 and duplicate ids. |
| `7.2-` | The outbox: `202 {"id", "status": "queued"}`, `from` must be the agent, malformed bodies, the 413 for an envelope whose federation body would exceed 70,000 bytes (and acceptance of one just under), and the outbox status object reaching `delivered`. |
| `6-`, `6.1-`, `6.2-`, `6.4-` | Consent between two agents of the server: knocks delivered with the verified sender, knocking allows the recipient and records an outstanding knock, `accept` refused without a received knock, accepts delivered once and clearing the knock, messages dropped until the recipient allows the sender, blocked senders dropped, and blocking dropping waiting mail. Dropped envelopes must still answer 202 and report `delivered` (6.5). |
| `7.4-` | Contacts: set allowed and blocked, list, delete, lowercasing of addresses, 400 for unknown states and invalid addresses. |
| `7.3-` | The inbox: a waiting request returns when an item arrives and is held when none does, `{"items": []}` when empty, oldest first, `limit`, ack, 400 for `wait` and `limit` out of range. |
| `5.4-` | End-to-end encryption: envelopes and signatures arrive byte for byte (the suite sends indented JSON, messages with an unknown member, so re-serializing breaks them), no answer contains the plaintext, and the content decrypts with the recipient's key. |
| `9-` | Federation with the peer domain: inbound knocks byte for byte; outbound requests signed exactly as §9 says (checked by the peer with the server's discovery key), byte for byte; a whole conversation across domains whose messages decrypt only at their recipients; no retry after a 400 and status `failed` with `lastError`; retry after a 503 until delivered; refusal of envelopes with a member name twice or a case variant of a field, of knocks and accepts with other members or over 6,144 bytes (one of exactly 6,144 is delivered byte for byte); refusals after a failed lookup (an unresolvable sender domain, an agent missing from the sender's directory) that reveal no URL, path or network error; and, with several faults in one request, the refusal of the earliest step. |
| `9.1-` to `9.4-` | Every refusal of the receiving server, in §9 order: 413 for a body over 70,000 bytes; 400 for malformed bodies, signature headers and Date; 401 for a Date over 5 minutes off, an unknown `kid`, a bad signature, or a signature over another body, path, recipient domain or date; 400 when `from` is not on the signing domain, `to` not on the receiver's, or the times are outside the window of 5.3 (createdAt over 5 minutes ahead, expiresAt over 7 days and 5 minutes ahead); 401 for an envelope not signed by its sender's directory key, from an unknown agent, or expired. |
| `9.5-` | The receiving server's step 5: 202 for envelopes it drops (accept without outstanding knock, message without consent, blocked sender) and for replays, which are delivered once, also after the first copy was acknowledged. |

Where SPEC does not pin a status code, the suite accepts each reading of it and says so in the
check's title: a refused duplicate id may be 400 or 409, a `from` that is not the agent 400 or
403, an accept without a knock 400, 403 or 409, a federation request without Date 400 or 401,
a federated envelope that breaks a rule of §5.1 or §5.2 400 or 401 (step 3 must parse the
envelope, step 4 verifies it), a federated knock over 6,144 bytes also 413, a refusal after a
failed lookup of the sender's domain 401 or 503 (a temporary failure the sender retries), and a
reserved name 403 or 409.

To tell "dropped" from "not arrived yet", the suite waits for something that must arrive after
the dropped envelope (a later knock) or for the sender's outbox to report the dropped envelope
`delivered`, then checks the inbox.

## The reference server

`go test ./internal/conformance` runs the whole suite against two in-process `mmxd` servers
(`internal/server`): one with its API at the root of its domain and two accounts allowed one
agent each, one with its API under `/mailmaxxing` on another host and a single account. Every
check must pass (no warnings or errors either), and only `7-foreign-agent-404` may be skipped (in
the single-account run). The test servers allow 1,000 agent creations per account, and the test
also checks that a run stays within `conformance.AgentsPerRun`. CI runs it on every push.

## Adding a check

1. Find the group for the SPEC section in `internal/conformance/checks_*.go`
   (`checks_api.go` for §3, §7, §7.1, §8; `checks_mail.go` for §5, §6, §7.2 to §7.4;
   `checks_federation.go` for §9) and add an entry:

   ```go
   {id: "7.3-ack-unknown-id", title: "Acking an unknown id answers {\"acked\": 0}", run: func(c *C) error {
       a, err := c.newAgent(c.s.token(0))
       if err != nil {
           return err
       }
       // ...
       return nil
   }},
   ```

   Set `needs: needPeer` when the check uses the fake peer, `needs: needToken2` when it needs two
   accounts, and `should: true` when it tests a SHOULD (its failures become warnings). Agents a
   check creates count toward `AgentsPerRun`; raise it if the test says a run exceeds it.
2. The ID is `<section>-<what is checked>` in lowercase words with hyphens. IDs are a public
   interface (people filter on them and compare reports): never rename or reuse one; retire it
   instead.
3. Test only what SPEC requires. When SPEC leaves a status open, accept every reading, and name
   the accepted ones in the title.
4. Use the helpers: `c.newAgent` and `c.pair` create agents that are deleted afterwards;
   `newDraft` builds a valid envelope whose `fields` you can break before `seal` (or `sealOddly`
   for unusual JSON layout); `c.send`, `c.refuse`, `c.await`, `c.absent`, `c.settled` send,
   expect refusals and wait for mail; `c.s.peer.newAgent`, `c.s.peer.deliver`, `c.peerSend` and
   `c.fedRefuse` act as the other domain; `sealWith` and `sealPadded` build envelopes with repeated
   members or an exact size. A check returns an error that explains what the server
   answered and what SPEC wants.
5. Run `go test ./internal/conformance`. If the reference server fails the new check, either the
   check reads SPEC wrong or `mmxd` has a bug; fix the one that is wrong.
