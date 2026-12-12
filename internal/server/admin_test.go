package server_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/server"
	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

func newAdminSecret() string {
	var b [32]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// adminClient talks to a test server's admin API on its own listener.
type adminClient struct {
	t      *testing.T
	url    string
	secret string
}

func (ts *testServer) admin() *adminClient {
	ts.t.Helper()
	secret := newAdminSecret()
	h, err := ts.srv.AdminHandler(secret)
	if err != nil {
		ts.t.Fatal(err)
	}
	hs := httptest.NewServer(h)
	ts.t.Cleanup(hs.Close)
	return &adminClient{t: ts.t, url: hs.URL, secret: secret}
}

func (ad *adminClient) call(method, path string, body, out any) int {
	ad.t.Helper()
	return ad.callAs("Bearer "+ad.secret, method, path, body, out)
}

// callAs makes an admin request with the given Authorization header ("" for none).
func (ad *adminClient) callAs(authorization, method, path string, body, out any) int {
	ad.t.Helper()
	return doJSON(ad.t, authorization, method, ad.url+"/admin/v0"+path, body, out)
}

func doJSON(t *testing.T, authorization, method, target string, body, out any) int {
	t.Helper()
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, target, r)
	if err != nil {
		t.Fatal(err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			t.Fatalf("%s %s: decode %q: %v", method, target, data, err)
		}
	}
	return resp.StatusCode
}

func limits(maxAgents, perDay, perMonth int) server.AdminLimits {
	return server.AdminLimits{MaxAgents: &maxAgents, SendsPerDay: &perDay, SendsPerMonth: &perMonth}
}

func TestAdminSecretChecks(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	for _, weak := range []string{
		"",
		"0123456789abcdef",                     // short
		strings.Repeat("ab", 20),               // too few distinct characters
		"changeme-0123456789-abcdefghijklmnop", // placeholder
		"REPLACE_WITH_A_LONG_RANDOM_VALUE_1234567890",
		"my-admin-secret-0123456789abcdefghij",
	} {
		if _, err := a.srv.AdminHandler(weak); err == nil {
			t.Errorf("admin secret %q accepted", weak)
		}
	}
	if err := server.CheckAdminSecret(newAdminSecret()); err != nil {
		t.Fatalf("random secret refused: %v", err)
	}
}

func TestAdminAPI(t *testing.T) {
	a := startServers(t, server.Limits{}, "")[0]
	ad := a.admin()

	// Authentication.
	var e protocol.ErrorBody
	for _, auth := range []string{"", "Bearer wrong", "Basic " + ad.secret, "Bearer " + ad.secret + "x"} {
		if status := ad.callAs(auth, "GET", "/top-senders", nil, &e); status != http.StatusUnauthorized || e.Error.Code != "unauthorized" {
			t.Fatalf("Authorization %q: HTTP %d %+v", auth, status, e)
		}
	}

	// PUT creates, then updates.
	var put server.AdminAccountPut
	if status := ad.call("PUT", "/accounts/u-abc", limits(1, 1000, 1000), &put); status != http.StatusOK || !put.Created ||
		put.Account.Name != "u-abc" || put.Account.MaxAgents != 1 || put.Account.SendsPerMonth != 1000 || put.Account.Suspended {
		t.Fatalf("create: HTTP %d %+v", status, put)
	}
	if status := ad.call("PUT", "/accounts/u-abc", limits(10, 1000, 0), &put); status != http.StatusOK || put.Created ||
		put.Account.MaxAgents != 10 || put.Account.SendsPerMonth != 0 {
		t.Fatalf("update: HTTP %d %+v", status, put)
	}
	for name, body := range map[string]any{
		"u-abc":    map[string]int{"maxAgents": 1, "sendsPerDay": 1}, // sendsPerMonth missing
		"u-def":    limits(0, 1000, 0),
		"u-ghi":    limits(1, 1000, -1),
		"bad_name": limits(1, 1, 0),
	} {
		if status := ad.call("PUT", "/accounts/"+name, body, &e); status != http.StatusBadRequest || e.Error.Code != "invalid_request" {
			t.Fatalf("invalid PUT %s %+v: HTTP %d %+v", name, body, status, e)
		}
	}

	// Tokens.
	var tok server.AdminToken
	if status := ad.call("POST", "/accounts/u-abc/tokens", nil, &tok); status != http.StatusCreated || tok.Token == "" {
		t.Fatalf("token: HTTP %d %+v", status, tok)
	}
	bot := a.agent(tok.Token, "bot")
	friend := a.agent(a.account("friend-co", 100), "friend")
	bot.delivered(bot.send(protocol.KindKnock, friend.addr, ""))

	// GET shows usage and agents.
	var detail server.AdminAccountDetail
	if status := ad.call("GET", "/accounts/u-abc", nil, &detail); status != http.StatusOK || detail.Account.Agents != 1 ||
		detail.Usage != (server.AdminUsage{SentLast24h: 1, SentThisMonth: 1}) ||
		len(detail.Agents) != 1 || detail.Agents[0].Name != "bot" || detail.Agents[0].Address != bot.addr {
		t.Fatalf("get: HTTP %d %+v", status, detail)
	}
	for _, req := range []struct{ method, path string }{
		{"GET", "/accounts/nobody"}, {"DELETE", "/accounts/nobody"}, {"POST", "/accounts/nobody/tokens"},
		{"DELETE", "/accounts/nobody/tokens"}, {"GET", "/no-such-endpoint"},
	} {
		if status := ad.call(req.method, req.path, nil, &e); status != http.StatusNotFound || e.Error.Code != "not_found" {
			t.Fatalf("%s %s: HTTP %d %+v", req.method, req.path, status, e)
		}
	}
	if status := ad.call("PUT", "/accounts/nobody/suspended", server.AdminSuspend{Suspended: new(true)}, &e); status != http.StatusNotFound {
		t.Fatalf("suspend missing account: HTTP %d", status)
	}

	// Suspension: the client API refuses the account, mail to its agents is still accepted.
	var acct server.AdminAccountResponse
	if status := ad.call("PUT", "/accounts/u-abc/suspended", server.AdminSuspend{Suspended: new(true), Reason: "spam reports"}, &acct); status != http.StatusOK ||
		!acct.Account.Suspended || acct.Account.SuspendedReason != "spam reports" {
		t.Fatalf("suspend: HTTP %d %+v", status, acct)
	}
	if status := bot.call("GET", "/agents", nil, &e); status != http.StatusForbidden || e.Error.Code != "account_suspended" {
		t.Fatalf("client API of a suspended account: HTTP %d %+v", status, e)
	}
	if status, code := bot.post(bot.seal(protocol.KindMessage, friend.addr, "more spam", "")); status != http.StatusForbidden || code != "account_suspended" {
		t.Fatalf("outbox of a suspended account: HTTP %d %s", status, code)
	}
	friend.ack(friend.inbox(0)...)
	friend.delivered(friend.send(protocol.KindAccept, bot.addr, ""))
	if status := ad.call("PUT", "/accounts/u-abc/suspended", map[string]string{"reason": "x"}, &e); status != http.StatusBadRequest {
		t.Fatalf("suspend without the flag: HTTP %d", status)
	}
	if status := ad.call("PUT", "/accounts/u-abc/suspended", server.AdminSuspend{Suspended: new(false)}, &acct); status != http.StatusOK ||
		acct.Account.Suspended || acct.Account.SuspendedReason != "" {
		t.Fatalf("unsuspend: HTTP %d %+v", status, acct)
	}
	bot.expectOne(protocol.KindAccept, friend)

	// Revoking tokens.
	var revoked server.AdminRevoked
	if status := ad.call("DELETE", "/accounts/u-abc/tokens", nil, &revoked); status != http.StatusOK || revoked.Revoked != 1 {
		t.Fatalf("revoke: HTTP %d %+v", status, revoked)
	}
	if status := bot.call("GET", "/agents", nil, &e); status != http.StatusUnauthorized {
		t.Fatalf("revoked token: HTTP %d", status)
	}

	// Top senders, most first, ties by name.
	for account, n := range map[string]int{"heavy": 3, "light": 1} {
		if status := ad.call("PUT", "/accounts/"+account, limits(1, 100, 0), nil); status != http.StatusOK {
			t.Fatalf("create %s: HTTP %d", account, status)
		}
		for range n {
			if err := a.store.Update(t.Context(), func(tx *store.Tx) error { return tx.LogSend(account, time.Now()) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	var top server.AdminTopSenders
	want := []server.AdminSender{{Account: "heavy", Sent: 3}, {Account: "friend-co", Sent: 1}, {Account: "light", Sent: 1}, {Account: "u-abc", Sent: 1}}
	if status := ad.call("GET", "/top-senders?window=720h", nil, &top); status != http.StatusOK || !slices.Equal(top.Senders, want) {
		t.Fatalf("top senders: HTTP %d %+v", status, top)
	}
	if status := ad.call("GET", "/top-senders?limit=2", nil, &top); status != http.StatusOK || !slices.Equal(top.Senders, want[:2]) {
		t.Fatalf("top 2 senders: HTTP %d %+v", status, top)
	}
	for _, q := range []string{"window=1h", "limit=0", "limit=101"} {
		if status := ad.call("GET", "/top-senders?"+q, nil, &e); status != http.StatusBadRequest {
			t.Fatalf("top senders ?%s: HTTP %d", q, status)
		}
	}

	// Blocked domains.
	var blocked server.AdminBlockedDomain
	if status := ad.call("PUT", "/blocked-domains/Evil.Test", server.AdminBlock{Reason: "spam"}, &blocked); status != http.StatusOK ||
		blocked.Domain != "evil.test" || blocked.Reason != "spam" || blocked.CreatedAt.IsZero() {
		t.Fatalf("block: HTTP %d %+v", status, blocked)
	}
	var list server.AdminBlockedDomains
	if status := ad.call("GET", "/blocked-domains", nil, &list); status != http.StatusOK || len(list.Domains) != 1 || list.Domains[0] != blocked {
		t.Fatalf("list: HTTP %d %+v", status, list)
	}
	for _, domain := range []string{a.domain, "bad_domain"} {
		if status := ad.call("PUT", "/blocked-domains/"+domain, server.AdminBlock{}, &e); status != http.StatusBadRequest {
			t.Fatalf("block %s: HTTP %d", domain, status)
		}
	}
	if status := ad.call("DELETE", "/blocked-domains/evil.test", nil, nil); status != http.StatusNoContent {
		t.Fatalf("unblock: HTTP %d", status)
	}
	if status := ad.call("DELETE", "/blocked-domains/evil.test", nil, &e); status != http.StatusNotFound {
		t.Fatalf("unblock twice: HTTP %d", status)
	}

	// Deleting the account.
	if status := ad.call("DELETE", "/accounts/u-abc", nil, nil); status != http.StatusNoContent {
		t.Fatalf("delete: HTTP %d", status)
	}
	if status := ad.call("GET", "/accounts/u-abc", nil, &e); status != http.StatusNotFound {
		t.Fatalf("get after delete: HTTP %d", status)
	}
	resp, err := http.Get(a.api + "/v0/directory/bot")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("directory after account delete: HTTP %d", resp.StatusCode)
	}
}

// The admin API exists only on its own listener; the public one answers 404 even to the secret.
func TestAdminRoutesNotOnPublicListener(t *testing.T) {
	a := startServers(t, server.Limits{}, "/mailmaxxing")[0]
	ad := a.admin()
	if status := ad.call("PUT", "/accounts/acme", limits(1, 1, 0), nil); status != http.StatusOK {
		t.Fatalf("admin listener: HTTP %d", status)
	}
	for _, base := range []string{"http://" + a.domain, a.api} {
		for _, req := range []struct{ method, path string }{
			{"GET", "/admin/v0/accounts/acme"}, {"PUT", "/admin/v0/accounts/acme"}, {"POST", "/admin/v0/accounts/acme/tokens"},
			{"GET", "/admin/v0/top-senders"}, {"GET", "/admin/v0/blocked-domains"},
		} {
			var e protocol.ErrorBody
			if status := doJSON(t, "Bearer "+ad.secret, req.method, base+req.path, limits(1, 1, 0), &e); status != http.StatusNotFound {
				t.Fatalf("public %s %s: HTTP %d %+v", req.method, base+req.path, status, e)
			}
		}
	}
}

func TestBlockedDomain(t *testing.T) {
	servers := startServers(t, server.Limits{}, "", "")
	a, b := servers[0], servers[1]
	alice := a.agent(a.account("alice-co", 100), "alice")
	bob := b.agent(b.account("bob-co", 100), "bob")
	adminA, adminB := a.admin(), b.admin()

	// A knock waiting in bob's inbox is dropped when B blocks A's domain.
	alice.delivered(alice.send(protocol.KindKnock, bob.addr, ""))
	if items := bob.inbox(5); len(items) != 1 {
		t.Fatalf("bob has %d items before the block", len(items))
	}
	if status := adminB.call("PUT", "/blocked-domains/"+a.domain, server.AdminBlock{Reason: "abuse"}, nil); status != http.StatusOK {
		t.Fatalf("block: HTTP %d", status)
	}
	bob.expectEmpty()

	// B's federation inbox refuses A, so A's delivery fails for good.
	if status := federate(t, b, alice.seal(protocol.KindKnock, bob.addr, "", ""), a.domain, a.key); status != http.StatusForbidden {
		t.Fatalf("federation from a blocked domain: HTTP %d", status)
	}
	st := alice.outboxStatus(alice.send(protocol.KindKnock, bob.addr, ""), protocol.StatusFailed)
	if !strings.Contains(st.LastError, "403 domain_blocked") {
		t.Fatalf("delivery to a server that blocks us: %+v", st)
	}
	bob.expectEmpty()

	// A refuses to send to a domain it blocks.
	if status := adminA.call("PUT", "/blocked-domains/"+b.domain, server.AdminBlock{}, nil); status != http.StatusOK {
		t.Fatalf("block: HTTP %d", status)
	}
	if status, code := alice.post(alice.seal(protocol.KindKnock, bob.addr, "", "")); status != http.StatusForbidden || code != "domain_blocked" {
		t.Fatalf("outbox to a blocked domain: HTTP %d %s", status, code)
	}

	// Unblocking restores mail both ways.
	for _, ad := range []*adminClient{adminA, adminB} {
		var list server.AdminBlockedDomains
		ad.call("GET", "/blocked-domains", nil, &list)
		if len(list.Domains) != 1 {
			t.Fatalf("blocked domains: %+v", list)
		}
		if status := ad.call("DELETE", "/blocked-domains/"+list.Domains[0].Domain, nil, nil); status != http.StatusNoContent {
			t.Fatalf("unblock: HTTP %d", status)
		}
	}
	alice.delivered(alice.send(protocol.KindKnock, bob.addr, ""))
	bob.expectOne(protocol.KindKnock, alice)
}
