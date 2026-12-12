package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/server"
	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// testServer is a real server on a loopback listener; its domain is its host:port.
type testServer struct {
	t      *testing.T
	domain string
	api    string
	dir    string // holds the database
	store  *store.Store
	key    server.SigningKey
	srv    *server.Server
}

// startServers starts one server per API path ("" serves the API at the root), each treating
// all the others as plain-HTTP domains.
func startServers(t *testing.T, limits server.Limits, apiPaths ...string) []*testServer {
	t.Helper()
	return startServersWith(t, options{limits: limits}, apiPaths...)
}

// options are the less common settings of test servers.
type options struct {
	limits        server.Limits
	extraInsecure []string // more plain-HTTP domains, for fake servers
	reserved      []string
}

// startServersWith is startServers with more settings.
func startServersWith(t *testing.T, opts options, apiPaths ...string) []*testServer {
	t.Helper()
	listeners := make([]net.Listener, len(apiPaths))
	domains := append([]string{}, opts.extraInsecure...)
	for i := range apiPaths {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = ln
	}
	var servers []*testServer
	for _, ln := range listeners {
		domains = append(domains, ln.Addr().String())
	}
	for i, ln := range listeners {
		domain := ln.Addr().String()
		dir := t.TempDir()
		st, err := store.Open(context.Background(), filepath.Join(dir, "mailmaxxing.db"))
		if err != nil {
			t.Fatal(err)
		}
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		ts := &testServer{t: t, domain: domain, api: "http://" + domain + apiPaths[i], dir: dir, store: st, key: server.NewSigningKey(priv)}
		srv, err := server.New(server.Config{
			Domain:              ts.domain,
			APIURL:              ts.api,
			Store:               st,
			Key:                 ts.key,
			InsecureHTTPDomains: domains,
			Logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
			Limits:              opts.limits,
			ReservedNames:       opts.reserved,
		})
		if err != nil {
			t.Fatal(err)
		}
		ts.srv = srv
		hs := httptest.NewUnstartedServer(srv)
		hs.Listener.Close()
		hs.Listener = ln
		hs.Start()
		ctx, cancel := context.WithCancel(context.Background())
		ran := make(chan struct{})
		go func() {
			srv.Run(ctx)
			close(ran)
		}()
		t.Cleanup(func() {
			cancel()
			hs.Close()
			<-ran
			st.Close()
		})
		servers = append(servers, ts)
	}
	return servers
}

// account creates an account the way `mmxd user add` does and returns its token.
func (ts *testServer) account(name string, sendsPerDay int) string {
	ts.t.Helper()
	ctx := context.Background()
	if err := ts.store.AddAccount(ctx, store.Account{Name: name, MaxAgents: 5, SendsPerDay: sendsPerDay, CreatedAt: time.Now()}); err != nil {
		ts.t.Fatal(err)
	}
	token, err := ts.store.NewToken(ctx, name, time.Now())
	if err != nil {
		ts.t.Fatal(err)
	}
	return token
}

// encKeys holds the encryption public key of every test agent by address, as clients learn
// them from knocks and accepts.
var encKeys sync.Map

// encKeyFor returns the encryption key registered for address, or a fresh one for addresses
// no test agent holds.
func encKeyFor(t *testing.T, address string) hpke.PublicKey {
	t.Helper()
	if pub, ok := encKeys.Load(address); ok {
		return pub.(hpke.PublicKey)
	}
	k, err := protocol.NewEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

// agent is a test client for one agent.
type agent struct {
	t     *testing.T
	ts    *testServer
	token string
	name  string
	addr  string
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	enc   hpke.PrivateKey // nil for agents that never receive messages
}

func (ts *testServer) agent(token, name string) *agent {
	ts.t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		ts.t.Fatal(err)
	}
	enc, err := protocol.NewEncryptionKey()
	if err != nil {
		ts.t.Fatal(err)
	}
	a := &agent{t: ts.t, ts: ts, token: token, name: name, addr: name + "@" + ts.domain, pub: pub, priv: priv, enc: enc}
	var created protocol.Agent
	if status := a.call("POST", "/agents", protocol.CreateAgentRequest{Name: name, PublicKey: protocol.EncodePublicKey(pub)}, &created); status != http.StatusCreated {
		ts.t.Fatalf("create agent %s: HTTP %d", name, status)
	}
	if created.Address != a.addr {
		ts.t.Fatalf("created address %q, want %q", created.Address, a.addr)
	}
	encKeys.Store(a.addr, enc.PublicKey())
	return a
}

// call makes a client API request under {api}/v0 and decodes the answer into out.
func (a *agent) call(method, path string, body, out any) int {
	a.t.Helper()
	status, _ := a.callHeader(method, path, body, out)
	return status
}

func (a *agent) callHeader(method, path string, body, out any) (int, http.Header) {
	a.t.Helper()
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			a.t.Fatal(err)
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, a.ts.api+"/v0"+path, r)
	if err != nil {
		a.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		a.t.Fatal(err)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			a.t.Fatalf("%s %s: decode %q: %v", method, path, data, err)
		}
	}
	return resp.StatusCode, resp.Header
}

// seal signs an envelope from the agent. Knocks and accepts carry its encryption key; a
// message carries text encrypted to the recipient's key.
func (a *agent) seal(kind, to, text, inReplyTo string) protocol.Wire {
	a.t.Helper()
	now := time.Now()
	env := protocol.Envelope{ID: protocol.NewUUID(), Kind: kind, From: a.addr, To: to, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if kind == protocol.KindMessage {
		content := protocol.Content{
			ThreadID: protocol.NewUUID(), InReplyTo: inReplyTo, Audience: protocol.AudienceAgent,
			Message: &protocol.Message{Role: protocol.RoleAgent, MessageID: protocol.NewUUID(), Parts: []protocol.Part{protocol.TextPart(text)}},
		}
		if err := env.Encrypt(content, encKeyFor(a.t, to)); err != nil {
			a.t.Fatal(err)
		}
	} else {
		env.EncKey = protocol.EncodeEncryptionPublicKey(encKeyFor(a.t, a.addr))
	}
	w, err := protocol.Seal(env, a.priv)
	if err != nil {
		a.t.Fatal(err)
	}
	return w
}

// post submits a wire envelope to the agent's outbox and returns the status and error code.
func (a *agent) post(w protocol.Wire) (int, string) {
	a.t.Helper()
	var resp struct {
		protocol.QueuedResponse
		protocol.ErrorBody
	}
	status := a.call("POST", "/agents/"+a.name+"/outbox", w, &resp)
	return status, resp.Error.Code
}

// send seals and submits an envelope, requiring 202, and returns its id.
func (a *agent) send(kind, to, text string) string {
	a.t.Helper()
	w := a.seal(kind, to, text, "")
	if status, code := a.post(w); status != http.StatusAccepted {
		a.t.Fatalf("%s sending %s to %s: HTTP %d %s", a.addr, kind, to, status, code)
	}
	return envelopeID(a.t, w)
}

func envelopeID(t *testing.T, w protocol.Wire) string {
	t.Helper()
	env, err := w.Parse()
	if err != nil {
		t.Fatal(err)
	}
	return env.ID
}

// delivered waits until the outbox reports id delivered.
func (a *agent) delivered(id string) {
	a.t.Helper()
	a.outboxStatus(id, protocol.StatusDelivered)
}

func (a *agent) outboxStatus(id, want string) protocol.OutboxStatus {
	a.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var st protocol.OutboxStatus
		if status := a.call("GET", "/agents/"+a.name+"/outbox/"+id, nil, &st); status != http.StatusOK {
			a.t.Fatalf("outbox status: HTTP %d", status)
		}
		if st.Status == want {
			return st
		}
		if time.Now().After(deadline) {
			a.t.Fatalf("outbox %s stayed %+v, want %s", id, st, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (a *agent) inbox(wait int) []protocol.InboxItem {
	a.t.Helper()
	var inbox protocol.Inbox
	if status := a.call("GET", "/agents/"+a.name+"/inbox?wait="+strconv.Itoa(wait), nil, &inbox); status != http.StatusOK {
		a.t.Fatalf("inbox: HTTP %d", status)
	}
	return inbox.Items
}

func (a *agent) ack(items ...protocol.InboxItem) {
	a.t.Helper()
	var ids []string
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	var resp protocol.AckResponse
	if status := a.call("POST", "/agents/"+a.name+"/inbox/ack", protocol.AckRequest{IDs: ids}, &resp); status != http.StatusOK || resp.Acked != len(ids) {
		a.t.Fatalf("ack: HTTP %d, acked %d of %d", status, resp.Acked, len(ids))
	}
}

func (a *agent) contacts() protocol.ContactList {
	a.t.Helper()
	var list protocol.ContactList
	if status := a.call("GET", "/agents/"+a.name+"/contacts", nil, &list); status != http.StatusOK {
		a.t.Fatalf("contacts: HTTP %d", status)
	}
	return list
}

func (a *agent) setContact(address, state string) {
	a.t.Helper()
	var c protocol.Contact
	if status := a.call("PUT", "/agents/"+a.name+"/contacts/"+url.PathEscape(address), protocol.SetContactRequest{State: state}, &c); status != http.StatusOK || c.State != state {
		a.t.Fatalf("set contact: HTTP %d %+v", status, c)
	}
}

// expectOne checks the inbox holds exactly one item, of kind from sender, verifiable with its
// key, and returns it with its decrypted content (for a message).
func (a *agent) expectOne(kind string, from *agent) (protocol.InboxItem, protocol.Content) {
	a.t.Helper()
	items := a.inbox(5)
	if len(items) != 1 {
		a.t.Fatalf("%s inbox has %d items, want one %s", a.addr, len(items), kind)
	}
	it := items[0]
	if it.From.Address != from.addr || it.From.PublicKey != protocol.EncodePublicKey(from.pub) {
		a.t.Fatalf("item from %+v, want %s with its key", it.From, from.addr)
	}
	env, err := it.Wire().Open(from.pub, time.Now())
	if err != nil {
		a.t.Fatalf("item does not verify: %v", err)
	}
	if env.Kind != kind {
		a.t.Fatalf("item is a %s, want %s", env.Kind, kind)
	}
	if kind != protocol.KindMessage {
		if env.EncKey != protocol.EncodeEncryptionPublicKey(from.enc.PublicKey()) {
			a.t.Fatalf("%s carries encKey %.16s…, not the sender's", kind, env.EncKey)
		}
		return it, protocol.Content{}
	}
	content, err := env.Decrypt(a.enc)
	if err != nil {
		a.t.Fatalf("message does not decrypt: %v", err)
	}
	return it, content
}

func (a *agent) expectEmpty() {
	a.t.Helper()
	if items := a.inbox(0); len(items) != 0 {
		a.t.Fatalf("%s inbox has %d items, want none", a.addr, len(items))
	}
}

// federate posts a wire envelope to ts's federation inbox as if sent by the server of
// fromDomain holding key, and returns the HTTP status.
func federate(t *testing.T, to *testServer, w protocol.Wire, fromDomain string, key server.SigningKey) int {
	t.Helper()
	body, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", to.api+"/v0/federation/inbox", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	protocol.SignFederationRequest(req, body, to.domain, fromDomain, key.KID, key.Private, time.Now())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestFederation(t *testing.T) {
	servers := startServers(t, server.Limits{}, "", "/mailmaxxing")
	a, b := servers[0], servers[1]
	alice := a.agent(a.account("alice-co", 100), "alice")
	bob := b.agent(b.account("bob-co", 100), "bob")

	// Knock: delivered to bob; alice now has bob allowed and an outstanding knock.
	knockID := alice.send(protocol.KindKnock, bob.addr, "")
	alice.delivered(knockID)
	knock, _ := bob.expectOne(protocol.KindKnock, alice)
	list := alice.contacts()
	if len(list.Contacts) != 1 || list.Contacts[0].Address != bob.addr || list.Contacts[0].State != protocol.ContactAllowed {
		t.Fatalf("alice contacts after knock: %+v", list.Contacts)
	}
	if len(list.OutstandingKnocks) != 1 || list.OutstandingKnocks[0].ID != knockID || list.OutstandingKnocks[0].To != bob.addr {
		t.Fatalf("alice outstanding knocks: %+v", list.OutstandingKnocks)
	}

	// A message before bob accepts: B answers 202 (delivered), but it never reaches bob.
	early := alice.send(protocol.KindMessage, bob.addr, "too early")
	alice.delivered(early)
	if status := federate(t, b, alice.seal(protocol.KindMessage, bob.addr, "also too early", ""), a.domain, a.key); status != http.StatusAccepted {
		t.Fatalf("federated early message: HTTP %d", status)
	}
	if items := bob.inbox(0); len(items) != 1 || items[0].ID != knock.ID {
		t.Fatalf("bob inbox after early messages: %+v", items)
	}

	// alice received no knock from bob, so she cannot accept him.
	if status, code := alice.post(alice.seal(protocol.KindAccept, bob.addr, "", "")); status != http.StatusConflict || code != "no_knock" {
		t.Fatalf("accept without knock: HTTP %d %s", status, code)
	}

	// bob accepts: alice gets the accept and her outstanding knock clears.
	bob.ack(knock)
	bob.delivered(bob.send(protocol.KindAccept, alice.addr, ""))
	accept, _ := alice.expectOne(protocol.KindAccept, bob)
	alice.ack(accept)
	if list := alice.contacts(); len(list.OutstandingKnocks) != 0 {
		t.Fatalf("outstanding knocks after accept: %+v", list.OutstandingKnocks)
	}
	if list := bob.contacts(); len(list.Contacts) != 1 || list.Contacts[0].State != protocol.ContactAllowed {
		t.Fatalf("bob contacts after accept: %+v", list.Contacts)
	}

	// Messages both ways.
	hello := alice.seal(protocol.KindMessage, bob.addr, "hello bob", "")
	if status, code := alice.post(hello); status != http.StatusAccepted {
		t.Fatalf("message: HTTP %d %s", status, code)
	}
	helloID := envelopeID(t, hello)
	if st := alice.outboxStatus(helloID, protocol.StatusDelivered); st.To != bob.addr || st.Kind != protocol.KindMessage || st.Attempts != 1 {
		t.Fatalf("outbox status: %+v", st)
	}
	item, content := bob.expectOne(protocol.KindMessage, alice)
	if content.Text() != "hello bob" || item.Envelope != hello.Envelope || item.Signature != hello.Signature {
		t.Fatalf("bob got %q", content.Text())
	}
	bob.ack(item)
	reply := bob.seal(protocol.KindMessage, alice.addr, "hi alice", helloID)
	if status, code := bob.post(reply); status != http.StatusAccepted {
		t.Fatalf("reply: HTTP %d %s", status, code)
	}
	bob.delivered(envelopeID(t, reply))
	item, content = alice.expectOne(protocol.KindMessage, bob)
	if content.Text() != "hi alice" || content.InReplyTo != helloID {
		t.Fatalf("alice got %+v", content)
	}
	alice.ack(item)

	// Replays: the same id again is accepted by B's federation inbox but not delivered twice,
	// and alice's own server refuses to send it again.
	if status := federate(t, b, hello, a.domain, a.key); status != http.StatusAccepted {
		t.Fatalf("replay: HTTP %d", status)
	}
	bob.expectEmpty()
	if status, code := alice.post(hello); status != http.StatusConflict || code != "duplicate_id" {
		t.Fatalf("resend: HTTP %d %s", status, code)
	}

	// Federation authentication.
	_, wrongPriv, _ := ed25519.GenerateKey(nil)
	forged := server.SigningKey{KID: a.key.KID, Private: wrongPriv}
	if status := federate(t, b, alice.seal(protocol.KindMessage, bob.addr, "forged", ""), a.domain, forged); status != http.StatusUnauthorized {
		t.Fatalf("bad server signature: HTTP %d", status)
	}
	if status := federate(t, b, alice.seal(protocol.KindMessage, bob.addr, "unknown kid", ""), a.domain, server.SigningKey{KID: "nope", Private: a.key.Private}); status != http.StatusUnauthorized {
		t.Fatalf("unknown kid: HTTP %d", status)
	}
	_, malloryPriv, _ := ed25519.GenerateKey(nil)
	mallory := &agent{t: t, addr: "mallory@elsewhere.test", priv: malloryPriv}
	if status := federate(t, b, mallory.seal(protocol.KindKnock, bob.addr, "", ""), a.domain, a.key); status != http.StatusBadRequest {
		t.Fatalf("from-domain mismatch: HTTP %d", status)
	}
	impostor := &agent{t: t, addr: alice.addr, priv: malloryPriv}
	if status := federate(t, b, impostor.seal(protocol.KindMessage, bob.addr, "not alice", ""), a.domain, a.key); status != http.StatusUnauthorized {
		t.Fatalf("envelope not signed by its sender: HTTP %d", status)
	}
	if status := federate(t, b, alice.seal(protocol.KindMessage, "carol@"+a.domain, "wrong server", ""), a.domain, a.key); status != http.StatusBadRequest {
		t.Fatalf("to-domain mismatch: HTTP %d", status)
	}
	bob.expectEmpty()

	// Blocking drops pending mail from alice, and everything she sends afterwards.
	pending := alice.send(protocol.KindMessage, bob.addr, "pending")
	alice.delivered(pending)
	bob.expectOne(protocol.KindMessage, alice)
	bob.setContact(alice.addr, protocol.ContactBlocked)
	bob.expectEmpty()
	alice.delivered(alice.send(protocol.KindMessage, bob.addr, "after block"))
	alice.delivered(alice.send(protocol.KindKnock, bob.addr, ""))
	bob.expectEmpty()
}

func TestLocalDelivery(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	carol := a.agent(a.account("carol-co", 100), "carol")
	dave := a.agent(a.account("dave-co", 100), "dave")

	carol.delivered(carol.send(protocol.KindKnock, dave.addr, ""))
	knock, _ := dave.expectOne(protocol.KindKnock, carol)
	dave.ack(knock)

	early := carol.send(protocol.KindMessage, dave.addr, "early")
	carol.delivered(early)
	dave.expectEmpty()

	dave.delivered(dave.send(protocol.KindAccept, carol.addr, ""))
	accept, _ := carol.expectOne(protocol.KindAccept, dave)
	carol.ack(accept)
	if list := carol.contacts(); len(list.OutstandingKnocks) != 0 {
		t.Fatalf("outstanding knocks after accept: %+v", list.OutstandingKnocks)
	}

	carol.delivered(carol.send(protocol.KindMessage, dave.addr, "hello dave"))
	if _, content := dave.expectOne(protocol.KindMessage, carol); content.Text() != "hello dave" {
		t.Fatalf("dave got %q", content.Text())
	}
}

func TestLongPoll(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	token := a.account("team", 100)
	carol, dave := a.agent(token, "carol"), a.agent(token, "dave")
	dave.setContact(carol.addr, protocol.ContactAllowed)

	type result struct {
		items   []protocol.InboxItem
		err     error
		elapsed time.Duration
	}
	got := make(chan result, 1)
	start := time.Now()
	go func() {
		req, _ := http.NewRequest("GET", a.api+"/v0/agents/dave/inbox?wait=20", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			got <- result{err: err}
			return
		}
		defer resp.Body.Close()
		var inbox protocol.Inbox
		err = json.NewDecoder(resp.Body).Decode(&inbox)
		got <- result{inbox.Items, err, time.Since(start)}
	}()
	time.Sleep(300 * time.Millisecond)
	carol.send(protocol.KindMessage, dave.addr, "wake up")
	select {
	case r := <-got:
		if r.err != nil || len(r.items) != 1 || r.elapsed > 5*time.Second {
			t.Fatalf("long poll returned %d items after %s (%v)", len(r.items), r.elapsed, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("long poll did not return after an item arrived")
	}

	// With nothing to deliver, wait holds the request for about that long.
	dave.ack(dave.inbox(0)...)
	start = time.Now()
	if items := dave.inbox(1); len(items) != 0 || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("empty long poll: %d items after %s", len(items), time.Since(start))
	}
}

func TestQuota(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	token := a.account("small", 2)
	carol, dave := a.agent(token, "carol"), a.agent(token, "dave")
	carol.send(protocol.KindKnock, dave.addr, "")
	carol.send(protocol.KindMessage, dave.addr, "two")
	var e protocol.ErrorBody
	status, header := carol.callHeader("POST", "/agents/carol/outbox", carol.seal(protocol.KindMessage, dave.addr, "three", ""), &e)
	if status != http.StatusTooManyRequests || e.Error.Code != "quota_exceeded" {
		t.Fatalf("over quota: HTTP %d %+v", status, e)
	}
	if secs, err := strconv.Atoi(header.Get("Retry-After")); err != nil || secs < 1 || secs > 86400 {
		t.Fatalf("Retry-After %q", header.Get("Retry-After"))
	}
}

func TestMonthlyQuota(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	ctx := context.Background()
	if err := a.store.AddAccount(ctx, store.Account{Name: "starter", MaxAgents: 5, SendsPerDay: 100, SendsPerMonth: 2, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	token, err := a.store.NewToken(ctx, "starter", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	carol, dave := a.agent(token, "carol"), a.agent(token, "dave")
	carol.send(protocol.KindKnock, dave.addr, "")
	carol.send(protocol.KindMessage, dave.addr, "two")
	var e protocol.ErrorBody
	status, header := carol.callHeader("POST", "/agents/carol/outbox", carol.seal(protocol.KindMessage, dave.addr, "three", ""), &e)
	if status != http.StatusTooManyRequests || e.Error.Code != "quota_exceeded" || !strings.Contains(e.Error.Message, "month") {
		t.Fatalf("over monthly allowance: HTTP %d %+v", status, e)
	}
	// The allowance resets on the 1st (UTC), so Retry-After points there, not 24 hours ahead.
	wantSecs := store.MonthStart(time.Now()).AddDate(0, 1, 0).Sub(time.Now()).Seconds()
	secs, err := strconv.Atoi(header.Get("Retry-After"))
	if err != nil || float64(secs) < wantSecs-60 || float64(secs) > wantSecs+60 {
		t.Fatalf("Retry-After %q, want about %.0f", header.Get("Retry-After"), wantSecs)
	}
}

func TestEnvelopeTooLargeToFederate(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	carol := a.agent(a.account("team", 100), "carol")
	// Receivers ignore unknown fields, so a client may pad its envelope. Every escaped quote
	// is two bytes in the envelope but four once the envelope is a JSON string.
	sealed := carol.seal(protocol.KindMessage, "dave@example.test", "hi", "")
	padded := strings.TrimSuffix(sealed.Envelope, "}") + `,"padding":"` + strings.Repeat(`\"`, 30000) + `"}`
	if len(padded) > protocol.MaxEnvelopeBytes {
		t.Fatalf("test envelope is %d bytes", len(padded))
	}
	w := protocol.Wire{Envelope: padded, Signature: protocol.EncodeSignature(ed25519.Sign(carol.priv, []byte(padded)))}
	if status, code := carol.post(w); status != http.StatusRequestEntityTooLarge || code != "too_large" {
		t.Fatalf("oversized federation body: HTTP %d %s", status, code)
	}
}

func TestKnockRateLimit(t *testing.T) {
	servers := startServers(t, server.Limits{KnocksPerSenderPerHour: 1}, "", "")
	a, b := servers[0], servers[1]
	alice := a.agent(a.account("alice-co", 100), "alice")
	bob := b.agent(b.account("bob-co", 100), "bob")
	alice.delivered(alice.send(protocol.KindKnock, bob.addr, ""))
	second := alice.send(protocol.KindKnock, bob.addr, "")
	deadline := time.Now().Add(5 * time.Second)
	for {
		var st protocol.OutboxStatus
		alice.call("GET", "/agents/alice/outbox/"+second, nil, &st)
		if st.Attempts >= 1 && st.LastError != "" {
			// B answered 429; A retries after Retry-After, or gives up if that is past expiry.
			if st.Status == protocol.StatusDelivered || !strings.Contains(st.LastError, "429") {
				t.Fatalf("rate-limited knock: %+v", st)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("second knock never attempted: %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if items := bob.inbox(0); len(items) != 1 {
		t.Fatalf("bob has %d knocks, want 1", len(items))
	}
}

func TestAgentsAndDirectory(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	token := a.account("team", 100)
	carol := a.agent(token, "carol")

	var e protocol.ErrorBody
	if status := carol.call("POST", "/agents", protocol.CreateAgentRequest{Name: "carol", PublicKey: protocol.EncodePublicKey(carol.pub)}, &e); status != http.StatusConflict || e.Error.Code != "name_taken" {
		t.Fatalf("duplicate name: HTTP %d %+v", status, e)
	}
	var list protocol.AgentList
	if status := carol.call("GET", "/agents", nil, &list); status != http.StatusOK || len(list.Agents) != 1 || list.Agents[0].Address != carol.addr {
		t.Fatalf("agents: HTTP %d %+v", status, list)
	}

	resp, err := http.Get(a.api + "/v0/directory/carol")
	if err != nil {
		t.Fatal(err)
	}
	var entry protocol.DirectoryEntry
	json.NewDecoder(resp.Body).Decode(&entry)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || entry.Address != carol.addr || entry.PublicKey != protocol.EncodePublicKey(carol.pub) {
		t.Fatalf("directory: HTTP %d %+v", resp.StatusCode, entry)
	}

	// Other accounts' agents and bad tokens.
	other := &agent{t: t, ts: a, token: a.account("other", 100), name: "carol"}
	if status := other.call("GET", "/agents/carol/inbox", nil, nil); status != http.StatusNotFound {
		t.Fatalf("other account's agent: HTTP %d", status)
	}
	other.token = "wrong"
	if status := other.call("GET", "/agents", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("bad token: HTTP %d", status)
	}

	// Deleted agents leave the directory, and their names stay taken.
	if status := carol.call("DELETE", "/agents/carol", nil, nil); status != http.StatusNoContent {
		t.Fatalf("delete: HTTP %d", status)
	}
	resp, err = http.Get(a.api + "/v0/directory/carol")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("directory after delete: HTTP %d", resp.StatusCode)
	}
	if status := carol.call("POST", "/agents", protocol.CreateAgentRequest{Name: "carol", PublicKey: protocol.EncodePublicKey(carol.pub)}, nil); status != http.StatusConflict {
		t.Fatalf("reuse of deleted name: HTTP %d", status)
	}

	// Discovery.
	resp, err = http.Get("http://" + a.domain + protocol.WellKnownPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc protocol.Discovery
	json.NewDecoder(resp.Body).Decode(&doc)
	resp.Body.Close()
	if doc.Protocol != protocol.Version || doc.API != a.api || len(doc.ServerKeys) != 1 || doc.ServerKeys[0].KID != a.key.KID {
		t.Fatalf("discovery: %+v", doc)
	}
}

// The server carries and keeps message content only as ciphertext (SPEC §5.4).
func TestServerStoresOnlyCiphertext(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	token := a.account("team", 100)
	carol, dave := a.agent(token, "carol"), a.agent(token, "dave")
	dave.setContact(carol.addr, protocol.ContactAllowed)
	const secret = "the launch code is tangerine-0042"
	carol.delivered(carol.send(protocol.KindMessage, dave.addr, secret))

	items := dave.inbox(5)
	if len(items) != 1 {
		t.Fatalf("dave has %d items", len(items))
	}
	if strings.Contains(items[0].Envelope, "tangerine") {
		t.Fatalf("inbox item envelope contains the plaintext: %s", items[0].Envelope)
	}
	env, err := items[0].Wire().Parse()
	if err != nil || env.Content == "" {
		t.Fatalf("item envelope: %+v %v", env, err)
	}
	if content, err := env.Decrypt(dave.enc); err != nil || content.Text() != secret {
		t.Fatalf("recipient decrypts %q, %v", content.Text(), err)
	}
	if _, err := env.Decrypt(carol.enc); err == nil {
		t.Fatal("content decrypts with a key other than the recipient's")
	}

	// Nothing in the data directory (database, WAL) holds the plaintext either.
	files, err := os.ReadDir(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(a.dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("tangerine")) {
			t.Fatalf("%s contains the plaintext", f.Name())
		}
	}
}

// fakeRemote stands in for another domain's server: it publishes a discovery document with
// the given protocol string and answers federation deliveries with inbox. It returns its
// domain, which the test servers must treat as a plain-HTTP domain.
func fakeRemote(t *testing.T, version string, inbox http.HandlerFunc) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key := server.NewSigningKey(priv)
	var hs *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.WellKnownPath, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(protocol.Discovery{Protocol: version, API: hs.URL,
			ServerKeys: []protocol.ServerKey{{KID: key.KID, PublicKey: protocol.EncodePublicKey(key.Public())}}})
	})
	mux.HandleFunc("POST /v0/federation/inbox", inbox)
	hs = httptest.NewServer(mux)
	t.Cleanup(hs.Close)
	return strings.TrimPrefix(hs.URL, "http://")
}

// A short Retry-After is honored promptly, not after the delivery loop's idle recheck.
func TestShortRetryAfterHonored(t *testing.T) {
	var calls atomic.Int32
	remote := fakeRemote(t, protocol.Version, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	a := startServersWith(t, options{extraInsecure: []string{remote}}, "")[0]
	carol := a.agent(a.account("team", 100), "carol")
	start := time.Now()
	id := carol.send(protocol.KindKnock, "x@"+remote, "")
	st := carol.outboxStatus(id, protocol.StatusDelivered) // fails after 5 s
	if st.Attempts != 2 || calls.Load() != 2 || time.Since(start) < time.Second {
		t.Fatalf("delivered after %s: %+v, %d calls", time.Since(start), st, calls.Load())
	}
}

// Discovery accepts exactly this protocol version: 0.1 and 0.2 do not interoperate.
func TestOtherProtocolVersionRefused(t *testing.T) {
	var calls atomic.Int32
	remote := fakeRemote(t, "mailmaxxing/0.1", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusAccepted)
	})
	a := startServersWith(t, options{extraInsecure: []string{remote}}, "")[0]
	carol := a.agent(a.account("team", 100), "carol")
	st := carol.outboxStatus(carol.send(protocol.KindKnock, "x@"+remote, ""), protocol.StatusFailed)
	if !strings.Contains(st.LastError, "does not speak "+protocol.Version) || calls.Load() != 0 {
		t.Fatalf("delivery to a 0.1 server: %+v, %d calls", st, calls.Load())
	}
}
