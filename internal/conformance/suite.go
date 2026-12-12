package conformance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// suite is what every check shares: the server under test and the fake peer.
type suite struct {
	cfg      Config
	insecure map[string]bool
	doc      protocol.Discovery // the server's discovery document
	api      string
	peer     *peer
}

func newSuite(cfg Config) *suite {
	insecure := map[string]bool{}
	for _, d := range cfg.InsecureHTTP {
		insecure[strings.ToLower(strings.TrimSpace(d))] = true
	}
	return &suite{cfg: cfg, insecure: insecure}
}

func (s *suite) discoveryURL() string {
	scheme := "https"
	if s.insecure[s.cfg.Domain] {
		scheme = "http"
	}
	return scheme + "://" + s.cfg.Domain + protocol.WellKnownPath
}

// discover fetches the server's discovery document, which every check but those of §3 needs.
func (s *suite) discover(ctx context.Context) error {
	resp, err := s.request(ctx, http.MethodGet, s.discoveryURL(), nil, nil)
	if err != nil {
		return err
	}
	if err := resp.want(http.StatusOK); err != nil {
		return err
	}
	if err := resp.decode(&s.doc); err != nil {
		return err
	}
	if err := s.checkAPI(s.doc.API); err != nil {
		return err
	}
	s.api = s.doc.API
	return nil
}

// checkAPI applies SPEC §3 to the discovery document's api.
func (s *suite) checkAPI(api string) error {
	u, err := url.Parse(api)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("api %q is not an absolute URL", api)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (s.insecure[s.cfg.Domain] || s.insecure[u.Host])) {
		return fmt.Errorf("api %q does not use https", api)
	}
	if strings.HasSuffix(api, "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("api %q must have no trailing slash, query or fragment", api)
	}
	return nil
}

func (s *suite) token(i int) string { return s.cfg.Tokens[i] }

// secondToken is the token for a second agent: the second account's, else the first again.
func (s *suite) secondToken() string { return s.cfg.Tokens[len(s.cfg.Tokens)-1] }

// HTTP

type response struct {
	status int
	header http.Header
	body   []byte
	what   string // method and URL, for messages
}

const maxResponse = 4 << 20

func (s *suite) request(ctx context.Context, method, target string, header http.Header, body []byte) (*response, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, r)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.cfg.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, target, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("%s %s: reading the answer: %w", method, target, err)
	}
	return &response{status: resp.StatusCode, header: resp.Header, body: data, what: method + " " + target}, nil
}

// call makes a client API request to {api}/v0{path}. body is sent as is when it is []byte,
// else encoded as JSON; nil sends no body.
func (c *C) call(token, method, path string, body any) (*response, error) {
	var data []byte
	switch b := body.(type) {
	case nil:
	case []byte:
		data = b
	default:
		var err error
		if data, err = json.Marshal(b); err != nil {
			return nil, err
		}
	}
	header := http.Header{}
	if token != "" {
		header.Set("Authorization", "Bearer "+token)
	}
	return c.s.request(c.ctx, method, c.s.api+"/v0"+path, header, data)
}

// want fails unless the status is one of statuses.
func (r *response) want(statuses ...int) error {
	if slices.Contains(statuses, r.status) {
		return nil
	}
	var want []string
	for _, s := range statuses {
		want = append(want, fmt.Sprint(s))
	}
	return fmt.Errorf("%s answered %d %s, want %s", r.what, r.status, snippet(r.body), strings.Join(want, " or "))
}

// wantError is want for client API refusals, which must also have the error shape of SPEC §7.
func (r *response) wantError(statuses ...int) error {
	if err := r.want(statuses...); err != nil {
		return err
	}
	var e struct {
		Error *struct {
			Code    *string `json:"code"`
			Message *string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(r.body, &e); err != nil || e.Error == nil || e.Error.Code == nil || *e.Error.Code == "" || e.Error.Message == nil {
		return fmt.Errorf(`%s answered %d %s: not the error shape {"error": {"code", "message"}}`, r.what, r.status, snippet(r.body))
	}
	return nil
}

// errorCode is the code of an error body, or "".
func (r *response) errorCode() string {
	var e protocol.ErrorBody
	json.Unmarshal(r.body, &e)
	return e.Error.Code
}

func (r *response) decode(v any) error {
	if err := json.Unmarshal(r.body, v); err != nil {
		return fmt.Errorf("%s answered %d %s: not the expected JSON: %v", r.what, r.status, snippet(r.body), err)
	}
	return nil
}

// fields decodes a JSON object answer keeping each member raw, to check shapes exactly.
func (r *response) fields() (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(r.body, &m); err != nil || m == nil {
		return nil, fmt.Errorf("%s answered %s: not a JSON object", r.what, snippet(r.body))
	}
	return m, nil
}

func snippet(b []byte) string {
	const max = 300
	s := strings.TrimSpace(string(b))
	if len(s) > max {
		s = s[:max] + "…"
	}
	if s == "" {
		return "(empty body)"
	}
	return s
}

// Identities and agents

// identity is an agent's address and keys, held by the suite as its client would hold them.
type identity struct {
	name   string
	addr   string
	sign   ed25519.PrivateKey
	pub    string // encoded signing public key
	enc    hpke.PrivateKey
	encPub string // encoded encryption public key
}

func newIdentity(domain string) *identity {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	enc, err := protocol.NewEncryptionKey()
	if err != nil {
		panic(err)
	}
	name := randomName()
	return &identity{
		name: name, addr: name + "@" + domain, sign: priv,
		pub: protocol.EncodePublicKey(priv.Public().(ed25519.PublicKey)),
		enc: enc, encPub: protocol.EncodeEncryptionPublicKey(enc.PublicKey()),
	}
}

// randomName is a fresh agent name. Deleted names stay reserved (SPEC §7.1), so every run
// uses new ones.
func randomName() string {
	var b [6]byte
	rand.Read(b[:])
	return "conformance-" + hex.EncodeToString(b[:])
}

// agent is an agent the suite created on the server under test.
type agent struct {
	*identity
	token string
}

// newAgent creates an agent on the server with token's account and deletes it when the check
// ends.
func (c *C) newAgent(token string) (*agent, error) {
	id := newIdentity(c.s.cfg.Domain)
	resp, err := c.call(token, http.MethodPost, "/agents", protocol.CreateAgentRequest{Name: id.name, PublicKey: id.pub})
	if err != nil {
		return nil, err
	}
	if err := resp.want(http.StatusCreated); err != nil {
		err = fmt.Errorf("creating an agent: %w", err)
		// SPEC leaves account limits to the server (§7: 403 not allowed, 429 rate limited); a
		// test account at its limit says nothing about conformance.
		if resp.status == http.StatusForbidden || resp.status == http.StatusTooManyRequests {
			return nil, setupError{fmt.Errorf("%w; give the test account room for two agents at once and a generous agent-creation budget (a full run creates up to %d)", err, AgentsPerRun)}
		}
		return nil, err
	}
	a := &agent{identity: id, token: token}
	c.onCleanupAgent(token, id.name)
	return a, nil
}

// pair creates two agents on the server, on different accounts when there are two tokens.
func (c *C) pair() (*agent, *agent, error) {
	a, err := c.newAgent(c.s.token(0))
	if err != nil {
		return nil, nil, err
	}
	b, err := c.newAgent(c.s.secondToken())
	if err != nil {
		return nil, nil, err
	}
	return a, b, nil
}

func (a *agent) path(rest string) string { return "/agents/" + a.name + rest }

// Envelopes

// draft is an envelope being built: its JSON members, freely changeable by a check before it
// is sealed, and the text of a message's content.
type draft struct {
	fields map[string]any
	text   string
}

func (d draft) id() string { return d.fields["id"].(string) }

// newDraft builds a valid envelope of kind from one identity to another, with a message's
// content encrypted to the recipient's encryption key.
func newDraft(kind string, from, to *identity) draft {
	now := time.Now().UTC()
	d := draft{fields: map[string]any{
		"v":         1,
		"id":        protocol.NewUUID(),
		"kind":      kind,
		"from":      from.addr,
		"to":        to.addr,
		"createdAt": now.Format(time.RFC3339Nano),
		"expiresAt": now.Add(time.Hour).Format(time.RFC3339Nano),
	}}
	switch kind {
	case protocol.KindKnock, protocol.KindAccept:
		d.fields["encKey"] = from.encPub
	case protocol.KindMessage:
		d.text = "conformance plaintext " + protocol.NewUUID()
		d.fields["content"] = encrypt(d.id(), from.addr, to.addr, d.text, to.enc.PublicKey())
	}
	return d
}

func encrypt(id, from, to, text string, recipient hpke.PublicKey) string {
	env := protocol.Envelope{ID: id, From: from, To: to}
	c := protocol.Content{
		ThreadID: protocol.NewUUID(), Audience: protocol.AudienceAgent,
		Message: &protocol.Message{Role: protocol.RoleAgent, MessageID: protocol.NewUUID(), Parts: []protocol.Part{protocol.TextPart(text)}},
	}
	if err := env.Encrypt(c, recipient); err != nil {
		panic(err)
	}
	return env.Content
}

// at sets createdAt and expiresAt relative to now.
func (d draft) at(created, expires time.Duration) draft {
	now := time.Now().UTC()
	d.fields["createdAt"] = now.Add(created).Format(time.RFC3339Nano)
	d.fields["expiresAt"] = now.Add(expires).Format(time.RFC3339Nano)
	return d
}

// seal serializes the draft compactly and signs it with key.
func (d draft) seal(key ed25519.PrivateKey) protocol.Wire { return signed(d.json(), key) }

func (d draft) json() []byte {
	data, err := json.Marshal(d.fields)
	if err != nil {
		panic(err)
	}
	return data
}

// sealOddly serializes the draft indented, so that a server that re-serializes envelopes
// changes their bytes and breaks their signatures. A message also gets an unknown member,
// which receivers must ignore; knocks and accepts may not carry one (SPEC §5.2).
func (d draft) sealOddly(key ed25519.PrivateKey) protocol.Wire {
	fields := map[string]any{}
	if d.fields["kind"] == protocol.KindMessage {
		fields["x-conformance-unknown"] = map[string]any{"ignore": []any{"me", 1, true}}
	}
	for k, v := range d.fields {
		fields[k] = v
	}
	data, err := json.MarshalIndent(fields, " ", "\t")
	if err != nil {
		panic(err)
	}
	return signed(data, key)
}

// sealWith serializes the draft compactly with extra appended verbatim to its members (e.g.
// `,"to":"x@y"`), for members a map cannot hold: repeated names and case variants.
func (d draft) sealWith(key ed25519.PrivateKey, extra string) protocol.Wire {
	data := d.json()
	return signed(append(append(data[:len(data)-1:len(data)-1], extra...), '}'), key)
}

// sealPadded serializes the draft compactly with spaces after its opening brace, so that the
// envelope is exactly size bytes with no member beyond the draft's.
func (d draft) sealPadded(key ed25519.PrivateKey, size int) protocol.Wire {
	data := d.json()
	if size < len(data) {
		panic("sealPadded: the envelope is already larger than the size asked for")
	}
	padded := append([]byte("{"), bytes.Repeat([]byte(" "), size-len(data))...)
	return signed(append(padded, data[1:]...), key)
}

func signed(envelope []byte, key ed25519.PrivateKey) protocol.Wire {
	return protocol.Wire{Envelope: string(envelope), Signature: protocol.EncodeSignature(ed25519.Sign(key, envelope))}
}

// envelopeID reads the id of an envelope string without judging the rest of it.
func envelopeID(envelope string) string {
	var e struct {
		ID string `json:"id"`
	}
	json.Unmarshal([]byte(envelope), &e)
	return e.ID
}

// Sending

// post submits a wire envelope to a's outbox.
func (c *C) post(a *agent, w protocol.Wire) (*response, error) {
	return c.call(a.token, http.MethodPost, a.path("/outbox"), w)
}

// send seals d with a's key, posts it, and requires 202 {"id", "status": "queued"}.
func (c *C) send(a *agent, d draft) (protocol.Wire, error) {
	w := d.seal(a.sign)
	return w, c.sendWire(a, w, d.id())
}

func (c *C) sendWire(a *agent, w protocol.Wire, id string) error {
	resp, err := c.post(a, w)
	if err != nil {
		return err
	}
	if err := resp.want(http.StatusAccepted); err != nil {
		return err
	}
	var q protocol.QueuedResponse
	if err := resp.decode(&q); err != nil {
		return err
	}
	if q.ID != id || q.Status != protocol.StatusQueued {
		return fmt.Errorf("%s answered %s, want {\"id\": %q, \"status\": \"queued\"}", resp.what, snippet(resp.body), id)
	}
	return nil
}

// refuse posts w from a and requires a refusal with one of statuses.
func (c *C) refuse(a *agent, w protocol.Wire, statuses ...int) error {
	resp, err := c.post(a, w)
	if err != nil {
		return err
	}
	return resp.wantError(statuses...)
}

// outboxStatus reads the status of an envelope a sent.
func (c *C) outboxStatus(a *agent, id string) (protocol.OutboxStatus, *response, error) {
	var st protocol.OutboxStatus
	resp, err := c.call(a.token, http.MethodGet, a.path("/outbox/"+id), nil)
	if err != nil {
		return st, nil, err
	}
	if err := resp.want(http.StatusOK); err != nil {
		return st, resp, err
	}
	return st, resp, resp.decode(&st)
}

// settled waits until the outbox reports id as delivered or failed and returns the status.
func (c *C) settled(a *agent, id string, timeout time.Duration) (protocol.OutboxStatus, error) {
	deadline := time.Now().Add(timeout)
	for {
		st, _, err := c.outboxStatus(a, id)
		if err != nil {
			return st, err
		}
		if st.Status == protocol.StatusDelivered || st.Status == protocol.StatusFailed {
			return st, nil
		}
		if st.Status != protocol.StatusQueued {
			return st, fmt.Errorf("outbox status of %s is %q, want queued, delivered or failed", id, st.Status)
		}
		if time.Now().After(deadline) {
			return st, fmt.Errorf("outbox status of %s still queued after %s (attempts %d, lastError %q)", id, timeout, st.Attempts, st.LastError)
		}
		if err := sleep(c.ctx, 200*time.Millisecond); err != nil {
			return st, err
		}
	}
}

// delivered waits until the outbox reports id delivered.
func (c *C) delivered(a *agent, id string) error {
	st, err := c.settled(a, id, c.s.cfg.DeliveryTimeout)
	if err != nil {
		return err
	}
	if st.Status != protocol.StatusDelivered {
		return fmt.Errorf("outbox status of %s is %s (lastError %q), want delivered", id, st.Status, st.LastError)
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Receiving

// inbox reads a's inbox once.
func (c *C) inbox(a *agent, wait, limit int) ([]protocol.InboxItem, *response, error) {
	resp, err := c.call(a.token, http.MethodGet, a.path(fmt.Sprintf("/inbox?wait=%d&limit=%d", wait, limit)), nil)
	if err != nil {
		return nil, nil, err
	}
	if err := resp.want(http.StatusOK); err != nil {
		return nil, resp, err
	}
	var in struct {
		Items *[]protocol.InboxItem `json:"items"`
	}
	if err := resp.decode(&in); err != nil {
		return nil, resp, err
	}
	if in.Items == nil {
		return nil, resp, fmt.Errorf("%s answered %s: items must be an array", resp.what, snippet(resp.body))
	}
	return *in.Items, resp, nil
}

// await waits until a's inbox holds the envelope id and returns that item.
func (c *C) await(a *agent, id string) (protocol.InboxItem, error) {
	deadline := time.Now().Add(c.s.cfg.DeliveryTimeout)
	for {
		wait := min(5, max(1, int(time.Until(deadline).Seconds())))
		items, _, err := c.inbox(a, wait, 100)
		if err != nil {
			return protocol.InboxItem{}, err
		}
		for _, it := range items {
			if envelopeID(it.Envelope) == id {
				return it, nil
			}
		}
		if time.Now().After(deadline) {
			return protocol.InboxItem{}, fmt.Errorf("envelope %s did not arrive in %s's inbox within %s", id, a.addr, c.s.cfg.DeliveryTimeout)
		}
		if len(items) > 0 {
			// The long poll returns at once while other items wait; do not spin.
			if err := sleep(c.ctx, 200*time.Millisecond); err != nil {
				return protocol.InboxItem{}, err
			}
		}
	}
}

// count is how many items of a's inbox carry envelope id.
func (c *C) count(a *agent, id string) (int, error) {
	items, _, err := c.inbox(a, 0, 100)
	n := 0
	for _, it := range items {
		if envelopeID(it.Envelope) == id {
			n++
		}
	}
	return n, err
}

// absent requires that a's inbox does not hold the envelope id. Callers first make sure the
// server is done with it, by a later envelope that did arrive or by its outbox status.
func (c *C) absent(a *agent, id, why string) error {
	n, err := c.count(a, id)
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("envelope %s reached %s's inbox, but %s", id, a.addr, why)
	}
	return nil
}

// settledAbsent waits for a's outbox to settle id (taken by the recipient's server), gives the
// server a moment more, and requires that the recipient did not get it.
func (c *C) settledAbsent(from, to *agent, id, why string) error {
	st, err := c.settled(from, id, c.s.cfg.DeliveryTimeout)
	if err != nil {
		return err
	}
	if st.Status != protocol.StatusDelivered {
		return fmt.Errorf("outbox status of %s is %s (lastError %q), want delivered: a refusal must not be reported to the sender (SPEC 6.5)", id, st.Status, st.LastError)
	}
	if err := sleep(c.ctx, time.Second); err != nil {
		return err
	}
	return c.absent(to, id, why)
}

// sameWire requires that an inbox item carries exactly the envelope and signature sent.
func sameWire(it protocol.InboxItem, w protocol.Wire) error {
	if it.Envelope != w.Envelope {
		return fmt.Errorf("the inbox item's envelope differs from the bytes sent:\nsent     %q\nreceived %q", w.Envelope, it.Envelope)
	}
	if it.Signature != w.Signature {
		return fmt.Errorf("the inbox item's signature %q differs from the one sent %q", it.Signature, w.Signature)
	}
	return nil
}

// checkItem checks an inbox item against what was sent and who sent it.
func checkItem(it protocol.InboxItem, w protocol.Wire, from *identity) error {
	if err := sameWire(it, w); err != nil {
		return err
	}
	if it.ID == "" || it.ReceivedAt.IsZero() {
		return errors.New("an inbox item needs an id and receivedAt")
	}
	if it.From.Address != from.addr || it.From.PublicKey != from.pub {
		return fmt.Errorf("item from is %+v, want address %s and the key it was signed with", it.From, from.addr)
	}
	return nil
}

// setContact sets a's state for address.
func (c *C) setContact(a *agent, address, state string) error {
	resp, err := c.call(a.token, http.MethodPut, a.path("/contacts/"+url.PathEscape(address)), protocol.SetContactRequest{State: state})
	if err != nil {
		return err
	}
	return resp.want(http.StatusOK)
}

// contacts reads a's contact list.
func (c *C) contacts(a *agent) (protocol.ContactList, error) {
	var list protocol.ContactList
	resp, err := c.call(a.token, http.MethodGet, a.path("/contacts"), nil)
	if err != nil {
		return list, err
	}
	if err := resp.want(http.StatusOK); err != nil {
		return list, err
	}
	m, err := resp.fields()
	if err != nil {
		return list, err
	}
	for _, f := range []string{"contacts", "outstandingKnocks"} {
		if !isArray(m[f]) {
			return list, fmt.Errorf("%s answered %s: %s must be an array", resp.what, snippet(resp.body), f)
		}
	}
	return list, resp.decode(&list)
}

func isArray(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && raw[0] == '['
}

// introduce makes a and b contacts the way clients do: a knocks, b accepts. Both arrive.
func (c *C) introduce(a, b *agent) error {
	knock := newDraft(protocol.KindKnock, a.identity, b.identity)
	if _, err := c.send(a, knock); err != nil {
		return err
	}
	if _, err := c.await(b, knock.id()); err != nil {
		return err
	}
	accept := newDraft(protocol.KindAccept, b.identity, a.identity)
	if _, err := c.send(b, accept); err != nil {
		return err
	}
	_, err := c.await(a, accept.id())
	return err
}
