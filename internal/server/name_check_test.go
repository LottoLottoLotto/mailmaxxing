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
	"testing"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/server"
	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

func TestExternalNameCheck(t *testing.T) {
	const secret = "test-secret-0123456789abcdef0123456789abcdef"

	var upstreamStatus = http.StatusOK
	policySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if upstreamStatus != http.StatusOK {
			w.WriteHeader(upstreamStatus)
			return
		}
		name := r.URL.Query().Get("name")
		account := r.URL.Query().Get("account")
		w.Header().Set("Content-Type", "application/json")
		// Username "alice" belongs to account "u-alice".
		if name == "alice" && account != "u-alice" {
			json.NewEncoder(w).Encode(map[string]any{
				"allowed": false,
				"message": "The name alice is reserved for another LocalMaxxing user.",
			})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"allowed": true})
	}))
	defer policySrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	domain := ln.Addr().String()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "mailmaxxing.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Config{
		Domain:              domain,
		APIURL:              "http://" + domain,
		Store:               st,
		Key:                 server.NewSigningKey(priv),
		InsecureHTTPDomains: []string{domain},
		Logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		NameCheckURL:        policySrv.URL + "/api/internal/mail/name-check",
		NameCheckSecret:     secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewUnstartedServer(srv)
	hs.Listener.Close()
	hs.Listener = ln
	hs.Start()
	defer hs.Close()

	createAccount := func(name string) string {
		ctx := context.Background()
		if err := st.AddAccount(ctx, store.Account{Name: name, MaxAgents: 5, SendsPerDay: 100, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		tok, err := st.NewToken(ctx, name, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	aliceTok := createAccount("u-alice")
	bobTok := createAccount("u-bob")

	tryCreate := func(tok, name string) (int, protocol.ErrorBody) {
		pub, _, _ := ed25519.GenerateKey(nil)
		body, _ := json.Marshal(protocol.CreateAgentRequest{
			Name:      name,
			PublicKey: protocol.EncodePublicKey(pub),
		})
		req, _ := http.NewRequest(http.MethodPost, "http://"+domain+"/v0/agents", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var eb protocol.ErrorBody
		json.NewDecoder(resp.Body).Decode(&eb)
		return resp.StatusCode, eb
	}

	// Bob cannot claim Alice's reserved username.
	status, eb := tryCreate(bobTok, "alice")
	if status != http.StatusForbidden || eb.Error.Code != "name_reserved" {
		t.Fatalf("bob claiming alice: got %d (%+v), want 403 name_reserved", status, eb)
	}

	// Alice CAN claim her own username.
	status, eb = tryCreate(aliceTok, "alice")
	if status != http.StatusCreated {
		t.Fatalf("alice claiming alice: got %d (%+v), want 201", status, eb)
	}

	// Bob CAN claim an unreserved name.
	status, eb = tryCreate(bobTok, "bob-bot")
	if status != http.StatusCreated {
		t.Fatalf("bob claiming bob-bot: got %d (%+v), want 201", status, eb)
	}

	// If the policy server fails (500), mmxd fails closed with 503.
	upstreamStatus = http.StatusInternalServerError
	status, eb = tryCreate(bobTok, "anything-else")
	if status != http.StatusServiceUnavailable || eb.Error.Code != "name_check_unavailable" {
		t.Fatalf("upstream 500: got %d (%+v), want 503 name_check_unavailable", status, eb)
	}
}
