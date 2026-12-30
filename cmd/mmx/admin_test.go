package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

func TestAdminCommands(t *testing.T) {
	const adminTok = "adm_secret_123"
	var srvURL string
	blocked := map[string]string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/mailmaxxing" {
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"protocol":   protocol.Version,
				"api":        srvURL,
				"serverKeys": []map[string]string{{"kid": "k1", "publicKey": protocol.EncodePublicKey(pub)}},
			})
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+adminTok {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "unauthorized", "message": "bad token"}})
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v0/admin/stats":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"domain": "127.0.0.1", "api": srvURL, "protocol": protocol.Version,
				"accounts": 2, "agents": 3, "mailboxItems": 1, "blockedDomains": len(blocked),
				"outbox": map[string]int{"queued": 0, "delivered": 5, "failed": 0},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v0/admin/accounts":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"account": "alice", "token": "mmx_tok_123", "domain": "127.0.0.1", "api": srvURL})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v0/admin/blocked-domains/"):
			dom := strings.TrimPrefix(r.URL.Path, "/v0/admin/blocked-domains/")
			blocked[dom] = "spam"
			_ = json.NewEncoder(w).Encode(map[string]any{"domain": dom, "reason": "spam", "blocked": true})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v0/admin/blocked-domains/"):
			dom := strings.TrimPrefix(r.URL.Path, "/v0/admin/blocked-domains/")
			delete(blocked, dom)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL
	host := strings.TrimPrefix(srv.URL, "http://")

	t.Setenv("MMX_HOME", t.TempDir())
	t.Setenv("MMX_INSECURE_HTTP_DOMAINS", host)
	t.Setenv(AdminTokenEnv, adminTok)

	runCmd := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := run(context.Background(), args, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	if code, out, errOut := runCmd("admin", "--domain", host, "stats"); code != 0 || !strings.Contains(out, "agents:          3") {
		t.Fatalf("admin stats: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := runCmd("admin", "--domain", host, "account", "add", "alice"); code != 0 || !strings.Contains(out, "mmx_tok_123") {
		t.Fatalf("admin account add: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := runCmd("admin", "--domain", host, "domain", "block", "spam.example", "--reason", "spam"); code != 0 || !strings.Contains(out, "blocked domain spam.example") {
		t.Fatalf("admin domain block: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := runCmd("admin", "--domain", host, "domain", "unblock", "spam.example"); code != 0 || !strings.Contains(out, "unblocked domain spam.example") {
		t.Fatalf("admin domain unblock: code=%d out=%q err=%q", code, out, errOut)
	}
}
