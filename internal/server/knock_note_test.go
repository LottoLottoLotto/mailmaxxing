package server_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
	"github.com/LottoLottoLotto/mailmaxxing/internal/server"
	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

func TestFederatedEncryptedKnockNoteE2E(t *testing.T) {
	ctx := context.Background()
	servers := startServers(t, server.Limits{}, "", "")
	sa, sb := servers[0], servers[1]

	ta := sa.account("alice-acct", 100)
	tb := sb.account("bob-acct", 100)

	insecure := client.Insecure{sa.domain: true, sb.domain: true}
	hc := client.DefaultHTTPClient(insecure)

	homeA := mailbot.Home{Dir: t.TempDir()}
	homeB := mailbot.Home{Dir: t.TempDir()}
	if err := homeA.SetToken(sa.domain, ta); err != nil {
		t.Fatal(err)
	}
	if err := homeB.SetToken(sb.domain, tb); err != nil {
		t.Fatal(err)
	}

	aliceAddr := "alice@" + sa.domain
	bobAddr := "bob@" + sb.domain
	if _, err := homeA.Init(ctx, hc, aliceAddr, insecure); err != nil {
		t.Fatal(err)
	}
	if _, err := homeB.Init(ctx, hc, bobAddr, insecure); err != nil {
		t.Fatal(err)
	}

	alice, err := homeA.OpenAgent(aliceAddr, hc)
	if err != nil {
		t.Fatal(err)
	}
	alice.Insecure = insecure
	bob, err := homeB.OpenAgent(bobAddr, hc)
	if err != nil {
		t.Fatal(err)
	}
	bob.Insecure = insecure

	// Verify Bob's directory entry carries his public encKey.
	bobParsed, _ := protocol.ParseAddress(bobAddr)
	entry, err := client.Lookup(ctx, hc, bobParsed, insecure)
	if err != nil {
		t.Fatalf("lookup bob: %v", err)
	}
	if entry.EncKey != bob.EncPublicKey() {
		t.Fatalf("directory encKey = %q, want %q", entry.EncKey, bob.EncPublicKey())
	}

	// Over-length knock note must be rejected client-side.
	if _, err := alice.KnockWithNote(ctx, bobAddr, strings.Repeat("x", protocol.MaxKnockNoteRunes+1)); err == nil {
		t.Fatalf("expected error for >280-char knock note")
	}

	// Alice sends a federated knock with an E2E-encrypted intro note.
	const introNote = "Hey Bob, saw your P150 benchmark on LocalMaxxing — want to compare notes?"
	if _, err := alice.KnockWithNote(ctx, bobAddr, introNote); err != nil {
		t.Fatalf("KnockWithNote: %v", err)
	}

	// Configure a fake LLM server on Bob's bot to assert NO LLM ever sees a knock note.
	var llmCalls atomic.Int32
	fakeLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer fakeLLM.Close()

	botB := &mailbot.Bot{
		Agent: bob,
		Config: mailbot.Config{
			DefaultRoute: mailbot.RouteAnswer,
			Receptionist: &mailbot.ModelConfig{URL: fakeLLM.URL, Model: "test-recep"},
			Answer:       &mailbot.AnswerConfig{ModelConfig: mailbot.ModelConfig{URL: fakeLLM.URL, Model: "test-answer"}},
		},
	}

	// Wait for federation delivery to Bob's server and inspect Bob's DB BEFORE acking.
	var results []mailbot.Result
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		items, err := bob.API.Inbox(ctx, "bob", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) > 0 {
			// Verify the plaintext intro note does NOT appear on the wire or in either server's DB.
			if strings.Contains(items[0].Envelope, introNote) {
				t.Fatalf("plaintext intro note leaked into wire envelope")
			}
			for _, dir := range []string{sa.dir, sb.dir} {
				dbBytes, err := os.ReadFile(filepath.Join(dir, "mailmaxxing.db"))
				if err == nil && bytes.Contains(dbBytes, []byte(introNote)) {
					t.Fatalf("plaintext intro note leaked into server DB %s", dir)
				}
			}
			results, err = botB.Sync(ctx, 0)
			if err != nil {
				t.Fatalf("bob sync: %v", err)
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(results) != 1 || results[0].Action != mailbot.LogKnock {
		t.Fatalf("bob sync results = %+v, want 1 knock", results)
	}
	if llmCalls.Load() != 0 {
		t.Fatalf("LLM was called %d times on a knock; must be 0 (human-only)", llmCalls.Load())
	}

	// Bob's requests.json and inbox.jsonl must both hold the decrypted intro note.
	st, err := bob.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	req, ok := st.Requests[aliceAddr]
	if !ok {
		t.Fatalf("missing request from %s", aliceAddr)
	}
	if req.Intro != introNote {
		t.Fatalf("request.Intro = %q, want %q", req.Intro, introNote)
	}
	logEntries, err := bob.Store.ReadLog(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(logEntries) == 0 || logEntries[len(logEntries)-1].Text != introNote {
		t.Fatalf("log entry text = %+v, want %q", logEntries, introNote)
	}

	// Legacy agent without directory encKey: knocking WITH a note must fail (no plaintext fallback),
	// then after PublishEncKey it must succeed.
	legacyAddr := "legacy@" + sb.domain
	legacyHome := mailbot.Home{Dir: t.TempDir()}
	if err := legacyHome.SetToken(sb.domain, tb); err != nil {
		t.Fatal(err)
	}
	if _, err := legacyHome.Init(ctx, hc, legacyAddr, insecure); err != nil {
		t.Fatal(err)
	}
	// Clear legacy's enc_key in server DB to simulate a pre-0.2.1 agent.
	if err := sb.store.Update(ctx, func(tx *store.Tx) error {
		return tx.SetAgentEncKey("legacy", "")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.KnockWithNote(ctx, legacyAddr, "Secret intro"); err == nil {
		t.Fatalf("expected error knocking legacy agent without encKey with a note")
	}
	legacyAgent, err := legacyHome.OpenAgent(legacyAddr, hc)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacyAgent.PublishEncKey(ctx); err != nil {
		t.Fatalf("PublishEncKey: %v", err)
	}
	if _, err := alice.KnockWithNote(ctx, legacyAddr, "Now encrypted!"); err != nil {
		t.Fatalf("KnockWithNote after PublishEncKey: %v", err)
	}
}
