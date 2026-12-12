package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/server"
	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// fedPost is federate returning the whole answer.
func fedPost(t *testing.T, to *testServer, w protocol.Wire, fromDomain string, key server.SigningKey) (int, http.Header, string) {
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
	defer resp.Body.Close()
	answer, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(answer)
}

// sealAt seals a knock from a with the given times.
func (a *agent) sealAt(to string, created, expires time.Time) protocol.Wire {
	a.t.Helper()
	env := protocol.Envelope{ID: protocol.NewUUID(), Kind: protocol.KindKnock, From: a.addr, To: to, CreatedAt: created, ExpiresAt: expires,
		EncKey: protocol.EncodeEncryptionPublicKey(encKeyFor(a.t, a.addr))}
	w, err := protocol.Seal(env, a.priv)
	if err != nil {
		a.t.Fatal(err)
	}
	return w
}

// countingListener is a loopback listener that counts the connections made to it.
func countingListener(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), &n
}

// Hosts named by peers that resolve to non-public addresses are never connected to, and the
// failure is not described to the peer (SPEC §3).
func TestSSRFGuards(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	carol := a.agent(a.account("acme", 100), "carol")
	addr, conns := countingListener(t)
	_, port, _ := net.SplitHostPort(addr)
	rebound := "localhost:" + port // a name, not in the plain-HTTP list, resolving to loopback

	_, priv, _ := ed25519.GenerateKey(nil)
	peerKey := server.NewSigningKey(priv)
	stranger := &agent{t: t, addr: "x@" + rebound, priv: priv}
	status, _, body := fedPost(t, a, stranger.seal(protocol.KindKnock, carol.addr, "", ""), rebound, peerKey)
	if status != http.StatusUnauthorized || strings.Contains(body, "://") || strings.Contains(body, "127.0.0.1") ||
		strings.Contains(body, "dial") || strings.Contains(body, "non-public") {
		t.Fatalf("federation from a domain on loopback: HTTP %d %s", status, body)
	}

	st := carol.outboxStatus(carol.send(protocol.KindKnock, "x@"+rebound, ""), protocol.StatusFailed)
	if st.LastError != "remote server is on a non-public address" {
		t.Fatalf("delivery to a domain on loopback: %+v", st)
	}
	if conns.Load() != 0 {
		t.Fatalf("%d connections reached the loopback listener", conns.Load())
	}

	// IP-literal domains are refused outright.
	stranger.addr = "x@10.1.2.3"
	if status, _, body := fedPost(t, a, stranger.seal(protocol.KindKnock, carol.addr, "", ""), "10.1.2.3", peerKey); status != http.StatusBadRequest {
		t.Fatalf("federation from an IP literal: HTTP %d %s", status, body)
	}
	if status, code := carol.post(carol.seal(protocol.KindKnock, "x@10.1.2.3", "", "")); status != http.StatusBadRequest || code != "invalid_recipient" {
		t.Fatalf("outbox to an IP literal: HTTP %d %s", status, code)
	}
}

// Discovery documents with a query, user info or a redirect are refused, and the outbox
// status names only a category, never URLs or the remote server's message.
func TestDiscoveryAndLastErrorHardening(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { targetHits.Add(1) }))
	t.Cleanup(target.Close)
	targetHost := strings.TrimPrefix(target.URL, "http://")

	_, priv, _ := ed25519.GenerateKey(nil)
	key := server.NewSigningKey(priv)
	remote := func(api func(self string) string, redirect bool) string {
		var hs *httptest.Server
		mux := http.NewServeMux()
		mux.HandleFunc("GET "+protocol.WellKnownPath, func(w http.ResponseWriter, r *http.Request) {
			if redirect {
				http.Redirect(w, r, target.URL+protocol.WellKnownPath, http.StatusFound)
				return
			}
			json.NewEncoder(w).Encode(protocol.Discovery{Protocol: protocol.Version, API: api(hs.URL),
				ServerKeys: []protocol.ServerKey{{KID: key.KID, PublicKey: protocol.EncodePublicKey(key.Public())}}})
		})
		mux.HandleFunc("POST /v0/federation/inbox", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":{"code":"invalid_envelope","message":"secret-detail at http://10.0.0.1/internal"}}`))
		})
		hs = httptest.NewServer(mux)
		t.Cleanup(hs.Close)
		return strings.TrimPrefix(hs.URL, "http://")
	}
	withQuery := remote(func(self string) string { return self + "/?x" }, false)
	withUser := remote(func(self string) string { return strings.Replace(self, "http://", "http://user:pw@", 1) }, false)
	redirecting := remote(nil, true)
	refusing := remote(func(self string) string { return self }, false)

	a := startServersWith(t, options{extraInsecure: []string{withQuery, withUser, redirecting, refusing, targetHost}}, "")[0]
	carol := a.agent(a.account("acme", 100), "carol")
	for domain, want := range map[string]string{
		withQuery:   "remote server has no usable discovery document",
		withUser:    "remote server has no usable discovery document",
		redirecting: "remote server has no usable discovery document",
		refusing:    "remote refused: HTTP 400 invalid_envelope",
	} {
		st := carol.outboxStatus(carol.send(protocol.KindKnock, "x@"+domain, ""), protocol.StatusFailed)
		if st.LastError != want {
			t.Errorf("delivery to %s: lastError %q, want %q", domain, st.LastError, want)
		}
	}
	if targetHits.Load() != 0 {
		t.Fatalf("the redirect was followed")
	}
}

// Federation lookups that fail say which step failed, not why.
func TestFederationLookupFailureIsGeneric(t *testing.T) {
	servers := startServers(t, server.Limits{}, "", "")
	a, b := servers[0], servers[1]
	bob := b.agent(b.account("bob-co", 100), "bob")
	_, priv, _ := ed25519.GenerateKey(nil)
	ghost := &agent{t: t, addr: "ghost@" + a.domain, priv: priv} // not in a's directory
	status, _, body := fedPost(t, b, ghost.seal(protocol.KindKnock, bob.addr, "", ""), a.domain, a.key)
	if status != http.StatusUnauthorized || !strings.Contains(body, "could not verify the envelope's sender") ||
		strings.Contains(body, "://") || strings.Contains(body, a.domain) {
		t.Fatalf("unknown sender agent: HTTP %d %s", status, body)
	}
}

func TestFederationWindowAndRateLimit(t *testing.T) {
	servers := startServers(t, server.Limits{FederationPerDomainPerMinute: 4}, "", "")
	a, b := servers[0], servers[1]
	alice := a.agent(a.account("alice-co", 100), "alice")
	bob := b.agent(b.account("bob-co", 100), "bob")
	now := time.Now()

	// §5.3 window: createdAt too far ahead is refused (counts against the rate limit: 1).
	if status, _, body := fedPost(t, b, alice.sealAt(bob.addr, now.Add(10*time.Minute), now.Add(time.Hour)), a.domain, a.key); status != http.StatusBadRequest {
		t.Fatalf("createdAt in the future: HTTP %d %s", status, body)
	}

	// Mail for an agent that does not exist is answered alike but its id is not remembered (2).
	ghostKnock := alice.seal(protocol.KindKnock, "nobody@"+b.domain, "", "")
	if status := federate(t, b, ghostKnock, a.domain, a.key); status != http.StatusAccepted {
		t.Fatalf("knock to nobody: HTTP %d", status)
	}
	if seen, err := b.store.Seen(context.Background(), alice.addr, envelopeID(t, ghostKnock)); err != nil || seen {
		t.Fatalf("id of mail to nobody remembered: %v %v", seen, err)
	}
	knock := alice.seal(protocol.KindKnock, bob.addr, "", "")
	if status := federate(t, b, knock, a.domain, a.key); status != http.StatusAccepted { // 3
		t.Fatalf("knock: HTTP %d", status)
	}
	if seen, err := b.store.Seen(context.Background(), alice.addr, envelopeID(t, knock)); err != nil || !seen {
		t.Fatalf("id of delivered knock not remembered: %v %v", seen, err)
	}

	// The fifth delivery from the domain within a minute is refused with Retry-After.
	if status := federate(t, b, alice.seal(protocol.KindMessage, bob.addr, "4", ""), a.domain, a.key); status != http.StatusAccepted {
		t.Fatalf("fourth delivery: HTTP %d", status)
	}
	status, header, _ := fedPost(t, b, alice.seal(protocol.KindMessage, bob.addr, "5", ""), a.domain, a.key)
	if secs, err := strconv.Atoi(header.Get("Retry-After")); status != http.StatusTooManyRequests || err != nil || secs < 1 || secs > 60 {
		t.Fatalf("fifth delivery: HTTP %d Retry-After %q", status, header.Get("Retry-After"))
	}
}

func TestOutboxWindow(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	carol, dave := a.agent(a.account("acme", 100), "carol"), a.agent(a.account("dave-co", 100), "dave")
	now := time.Now()
	// Within the 10-minute client skew, but beyond the 5-minute receiving window.
	if status, code := carol.post(carol.sealAt(dave.addr, now.Add(7*time.Minute), now.Add(7*time.Minute+protocol.MaxLifetime))); status != http.StatusBadRequest || code != "invalid_envelope" {
		t.Fatalf("createdAt 7 minutes ahead: HTTP %d %s", status, code)
	}
}

func TestKnocksPerRecipientLimit(t *testing.T) {
	a := startServers(t, server.Limits{KnocksPerRecipientPerHour: 2}, "")[0]
	token := a.account("acme", 100)
	dave := a.agent(token, "dave")
	carol, erin, frank, gina := a.agent(token, "carol"), a.agent(token, "erin"), a.agent(token, "frank"), a.agent(token, "gina")
	carol.delivered(carol.send(protocol.KindKnock, dave.addr, ""))
	erin.delivered(erin.send(protocol.KindKnock, dave.addr, ""))
	third := frank.send(protocol.KindKnock, dave.addr, "")
	deadline := time.Now().Add(5 * time.Second)
	for {
		var st protocol.OutboxStatus
		frank.call("GET", "/agents/frank/outbox/"+third, nil, &st)
		if st.LastError != "" {
			if st.Status != protocol.StatusQueued || !strings.Contains(st.LastError, "Too many knocks to dave") {
				t.Fatalf("third knock: %+v", st)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("third knock never attempted: %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Knocks from addresses the recipient has a contact state for do not count.
	dave.setContact(gina.addr, protocol.ContactAllowed)
	gina.delivered(gina.send(protocol.KindKnock, dave.addr, ""))
	if items := dave.inbox(0); len(items) != 3 {
		t.Fatalf("dave has %d knocks, want 3", len(items))
	}
}

func TestReservedNames(t *testing.T) {
	a := startServersWith(t, options{reserved: []string{"ceo"}}, "")[0]
	carol := a.agent(a.account("acme", 100), "carol")
	for _, name := range []string{"support", "Security", "postmaster", "ceo"} {
		var e protocol.ErrorBody
		status := carol.call("POST", "/agents", protocol.CreateAgentRequest{Name: name, PublicKey: protocol.EncodePublicKey(carol.pub)}, &e)
		if status != http.StatusForbidden || e.Error.Code != "name_reserved" {
			t.Fatalf("reserved name %s: HTTP %d %+v", name, status, e)
		}
	}

	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, priv, _ := ed25519.GenerateKey(nil)
	_, err = server.New(server.Config{Domain: "example.test", APIURL: "https://example.test", Store: st, Key: server.NewSigningKey(priv),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), ReservedNames: []string{"not_a_name"}})
	if err == nil {
		t.Fatal("invalid reserved name accepted")
	}
}

func TestAgentCreationBudgetAndRelease(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	ctx := context.Background()
	if err := a.store.AddAccount(ctx, store.Account{Name: "small", MaxAgents: 1, SendsPerDay: 10, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	token, err := a.store.NewToken(ctx, "small", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Budget max(3, 3×1) = 3 creations per 30 days, deleted agents included.
	for _, name := range []string{"one", "two", "three"} {
		ag := a.agent(token, name)
		if status := ag.call("DELETE", "/agents/"+name, nil, nil); status != http.StatusNoContent {
			t.Fatalf("delete %s: HTTP %d", name, status)
		}
	}
	probe := &agent{t: t, ts: a, token: token}
	var e protocol.ErrorBody
	pub, _, _ := ed25519.GenerateKey(nil)
	status, header := probe.callHeader("POST", "/agents", protocol.CreateAgentRequest{Name: "four", PublicKey: protocol.EncodePublicKey(pub)}, &e)
	secs, _ := strconv.Atoi(header.Get("Retry-After"))
	if status != http.StatusTooManyRequests || e.Error.Code != "agent_creation_limit" || secs < 29*86400 || secs > 30*86400 {
		t.Fatalf("fourth creation: HTTP %d %+v Retry-After %q", status, e, header.Get("Retry-After"))
	}

	// The operator releases a deleted name; another account can then take it.
	ad := a.admin()
	if status := ad.call("DELETE", "/agents/one/reservation", nil, nil); status != http.StatusNoContent {
		t.Fatalf("release: HTTP %d", status)
	}
	if status := ad.call("DELETE", "/agents/one/reservation", nil, &e); status != http.StatusNotFound {
		t.Fatalf("release twice: HTTP %d", status)
	}
	other := a.agent(a.account("other", 100), "one")
	if status := ad.call("DELETE", "/agents/one/reservation", nil, &e); status != http.StatusConflict || e.Error.Code != "agent_live" {
		t.Fatalf("release of a live agent: HTTP %d %+v", status, e)
	}
	if other.addr != "one@"+a.domain {
		t.Fatalf("released name: %s", other.addr)
	}
}

func TestLockedLimits(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	ad := a.admin()
	var put server.AdminAccountPut
	if status := ad.call("PUT", "/accounts/u-abc", limits(1, 1000, 1000), &put); status != http.StatusOK || !put.Created || put.Account.Locked {
		t.Fatalf("create: HTTP %d %+v", status, put)
	}
	// The operator throttles and locks; the site's next sync leaves the limits alone.
	if err := a.store.SetLimits(context.Background(), store.Account{Name: "u-abc", MaxAgents: 1, SendsPerDay: 5, SendsPerMonth: 5, LimitsLocked: true}); err != nil {
		t.Fatal(err)
	}
	if status := ad.call("PUT", "/accounts/u-abc", limits(10, 1000, 0), &put); status != http.StatusOK || put.Created ||
		!put.Account.Locked || put.Account.MaxAgents != 1 || put.Account.SendsPerDay != 5 || put.Account.SendsPerMonth != 5 {
		t.Fatalf("PUT on locked limits: HTTP %d %+v", status, put)
	}
	var acct server.AdminAccountResponse
	if status := ad.call("PUT", "/accounts/u-abc/locked", server.AdminLock{Locked: new(false)}, &acct); status != http.StatusOK || acct.Account.Locked {
		t.Fatalf("unlock: HTTP %d %+v", status, acct)
	}
	if status := ad.call("PUT", "/accounts/u-abc", limits(10, 1000, 0), &put); status != http.StatusOK || put.Account.MaxAgents != 10 {
		t.Fatalf("PUT after unlock: HTTP %d %+v", status, put)
	}
	if status := ad.call("PUT", "/accounts/u-abc/locked", server.AdminLock{Locked: new(true)}, &acct); status != http.StatusOK || !acct.Account.Locked {
		t.Fatalf("lock: HTTP %d %+v", status, acct)
	}
	var e protocol.ErrorBody
	if status := ad.call("PUT", "/accounts/u-abc/locked", map[string]string{}, &e); status != http.StatusBadRequest {
		t.Fatalf("lock without the flag: HTTP %d", status)
	}
	if status := ad.call("PUT", "/accounts/nobody/locked", server.AdminLock{Locked: new(true)}, &e); status != http.StatusNotFound {
		t.Fatalf("lock missing account: HTTP %d", status)
	}
}
