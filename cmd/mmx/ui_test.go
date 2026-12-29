package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

func TestIsLoopbackHost(t *testing.T) {
	for _, ok := range []string{"127.0.0.1", "localhost", "::1"} {
		if !isLoopbackHost(ok) {
			t.Errorf("isLoopbackHost(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"0.0.0.0", "192.168.1.5", "example.com", ""} {
		if isLoopbackHost(bad) {
			t.Errorf("isLoopbackHost(%q) = true, want false", bad)
		}
	}
}

func TestUIHandlerStateAndCSRF(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encKey, err := protocol.NewEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := protocol.ParseAddress("tester@example.com")
	st := mailbot.Store{Dir: t.TempDir()}
	agent := &mailbot.Agent{
		Address: addr,
		Key:     priv,
		EncKey:  encKey,
		Store:   st,
		Now:     time.Now,
	}
	bot := &mailbot.Bot{Agent: agent}
	h, err := newUIHandler(bot, false)
	if err != nil {
		t.Fatal(err)
	}

	// GET / returns HTML with CSRF meta tag and CSP header.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: status %d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing CSP header")
	}
	m := regexp.MustCompile(`name="mmx-csrf" content="([0-9a-f]{64})"`).FindStringSubmatch(rec.Body.String())
	if len(m) != 2 {
		t.Fatalf("missing injected CSRF token in index.html")
	}
	csrf := m[1]

	// GET /api/state returns agent address & fingerprint.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state: status %d", rec.Code)
	}
	var state struct {
		Address     string `json:"address"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if state.Address != "tester@example.com" || state.Fingerprint == "" {
		t.Fatalf("unexpected state: %+v", state)
	}

	// POST /api/reject without CSRF token must return 403.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/reject", strings.NewReader(`{"id":"missing"}`)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF: status %d, want 403", rec.Code)
	}

	// POST /api/reject WITH CSRF token passes CSRF check (returns 400 for missing approval id).
	req := httptest.NewRequest(http.MethodPost, "/api/reject", strings.NewReader(`{"id":"missing"}`))
	req.Header.Set("X-MMX-CSRF", csrf)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST with CSRF: status %d, want 400 (passed CSRF)", rec.Code)
	}
}
