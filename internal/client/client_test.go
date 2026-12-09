package client_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/internal/client/clienttest"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

func TestDiscoveryURL(t *testing.T) {
	in := client.ParseInsecure(" Localhost:8701 ,, 127.0.0.1:8702")
	if got := in.DiscoveryURL("localhost:8701"); got != "http://localhost:8701/.well-known/mailmaxxing" {
		t.Errorf("insecure domain: %s", got)
	}
	if got := in.DiscoveryURL("example.com"); got != "https://example.com/.well-known/mailmaxxing" {
		t.Errorf("default: %s", got)
	}
}

func TestDiscoverChecksDocument(t *testing.T) {
	doc := `{"protocol":"mailmaxxing/0.1","api":"http://elsewhere.test/mailmaxxing/","serverKeys":[]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != protocol.WellKnownPath {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(doc))
	}))
	defer srv.Close()
	domain := strings.TrimPrefix(srv.URL, "http://")
	ctx := context.Background()

	d, err := client.Discover(ctx, srv.Client(), domain, client.ParseInsecure(domain))
	if err != nil || d.API != "http://elsewhere.test/mailmaxxing" {
		t.Fatalf("Discover = %+v, %v", d, err)
	}
	for name, bad := range map[string]string{
		"other protocol": `{"protocol":"mailmaxxing/1.0","api":"http://x.test","serverKeys":[]}`,
		"relative api":   `{"protocol":"mailmaxxing/0.1","api":"/mailmaxxing","serverKeys":[]}`,
	} {
		doc = bad
		if _, err := client.Discover(ctx, srv.Client(), domain, client.ParseInsecure(domain)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := client.Discover(ctx, srv.Client(), "Bad_Domain", nil); err == nil {
		t.Error("invalid domain accepted")
	}
}

func TestDiscoverRefusesPlainHTTPAPIForSecureDomain(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"protocol":"mailmaxxing/0.1","api":"http://mail.test","serverKeys":[]}`))
	}))
	defer srv.Close()
	domain := strings.TrimPrefix(srv.URL, "https://")
	if _, err := client.Discover(context.Background(), srv.Client(), domain, nil); err == nil {
		t.Fatal("https domain with an http api accepted")
	}
}

func TestErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0/agents":
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"error":{"code":"rate_limited","message":"slow down"}}`))
		default:
			http.Error(w, "gateway trouble", http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	c := client.New(srv.URL+"/", "t", srv.Client())
	_, err := c.Agents(context.Background())
	var e *client.Error
	if !client.IsStatus(err, http.StatusTooManyRequests) || !errors.As(err, &e) || e.Code != "rate_limited" || e.RetryAfter != 7*time.Second {
		t.Fatalf("429: %#v", err)
	}
	_, err = c.Contacts(context.Background(), "a")
	if !errors.As(err, &e) || e.Status != http.StatusBadGateway || e.Message != "gateway trouble" {
		t.Fatalf("502: %#v", err)
	}
}

func TestClientAPI(t *testing.T) {
	srv := clienttest.New("tok")
	defer srv.Close()
	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(nil)

	if _, err := client.New(srv.URL, "wrong", srv.Client()).Agents(ctx); !client.IsStatus(err, http.StatusUnauthorized) {
		t.Fatalf("bad token: %v", err)
	}
	c := client.New(srv.URL, "tok", srv.Client())
	agent, err := c.CreateAgent(ctx, "alice", protocol.EncodePublicKey(pub))
	if err != nil || agent.Address != srv.Address("alice") {
		t.Fatalf("CreateAgent = %+v, %v", agent, err)
	}
	if _, err := c.CreateAgent(ctx, "alice", protocol.EncodePublicKey(pub)); !client.IsStatus(err, http.StatusConflict) {
		t.Fatalf("duplicate name: %v", err)
	}
	bobPub, _, _ := ed25519.GenerateKey(nil)
	srv.AddAgent("bob", protocol.EncodePublicKey(bobPub))
	bob, _ := protocol.ParseAddress(srv.Address("bob"))
	entry, err := client.Lookup(ctx, srv.Client(), bob, client.ParseInsecure(srv.Domain))
	if err != nil || entry.PublicKey != protocol.EncodePublicKey(bobPub) {
		t.Fatalf("Lookup = %+v, %v", entry, err)
	}
	nobody, _ := protocol.ParseAddress(srv.Address("nobody"))
	if _, err := client.Lookup(ctx, srv.Client(), nobody, client.ParseInsecure(srv.Domain)); !client.IsStatus(err, http.StatusNotFound) {
		t.Fatalf("Lookup of unknown agent: %v", err)
	}

	now := time.Now().UTC()
	w, _ := protocol.Seal(protocol.Envelope{
		ID: protocol.NewUUID(), Kind: protocol.KindKnock, From: agent.Address, To: bob.String(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, priv)
	q, err := c.Send(ctx, "alice", w)
	if err != nil || q.Status != protocol.StatusQueued {
		t.Fatalf("Send = %+v, %v", q, err)
	}
	st, err := c.OutboxStatus(ctx, "alice", q.ID)
	if err != nil || st.Kind != protocol.KindKnock || st.To != bob.String() {
		t.Fatalf("OutboxStatus = %+v, %v", st, err)
	}

	items, err := c.Inbox(ctx, "bob", 0, 10)
	if err != nil || len(items) != 1 || items[0].From.Address != agent.Address {
		t.Fatalf("Inbox = %+v, %v", items, err)
	}
	if n, err := c.Ack(ctx, "bob", []string{items[0].ID}); err != nil || n != 1 {
		t.Fatalf("Ack = %d, %v", n, err)
	}

	// Addresses with a port go into the path as they are.
	if _, err := c.SetContact(ctx, "alice", "carol@localhost:8701", protocol.ContactBlocked); err != nil {
		t.Fatal(err)
	}
	if srv.ContactState("alice", "carol@localhost:8701") != protocol.ContactBlocked {
		t.Fatal("contact address mangled in the path")
	}
	list, err := c.Contacts(ctx, "alice")
	if err != nil || len(list.Contacts) != 2 {
		t.Fatalf("Contacts = %+v, %v", list, err)
	}
	if err := c.DeleteContact(ctx, "alice", "carol@localhost:8701"); err != nil {
		t.Fatal(err)
	}
	if srv.ContactState("alice", "carol@localhost:8701") != "" {
		t.Fatal("contact not deleted")
	}
}
