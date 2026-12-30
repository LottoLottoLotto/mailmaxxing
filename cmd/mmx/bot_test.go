package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
)

func TestBotInitAndShow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{
				{"id": "qwen3-32b"},
				{"id": "amail-receptionist-gemma4-12b"},
			},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	t.Setenv(mailbot.HomeEnv, dir)

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"bot", "init", "--url", srv.URL + "/v1", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("bot init failed (code=%d): %s", code, errBuf.String())
	}
	var res map[string]any
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("parse json: %v (%s)", err, out.String())
	}
	if res["receptionist"] != "amail-receptionist-gemma4-12b" {
		t.Fatalf("expected receptionist auto-pick, got %v", res["receptionist"])
	}
	if res["answer"] != "qwen3-32b" {
		t.Fatalf("expected answer auto-pick qwen3-32b, got %v", res["answer"])
	}

	// Refuses to overwrite without --force
	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"bot", "init", "--url", srv.URL + "/v1"}, strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected error without --force when mailbot.json exists")
	}

	// Show reads the generated config
	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"bot", "show"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("bot show failed: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), "amail-receptionist-gemma4-12b") {
		t.Fatalf("bot show output missing receptionist: %s", out.String())
	}

	// Verify file permissions are 0600
	fi, err := os.Stat(filepath.Join(dir, "mailbot.json"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600, got %o", fi.Mode().Perm())
	}
}
