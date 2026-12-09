package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openTest(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mailmaxxing.db")
	st, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, path
}

func TestReopenKeepsData(t *testing.T) {
	st, path := openTest(t)
	ctx := context.Background()
	if err := st.AddAccount(ctx, Account{Name: "acme", MaxAgents: 1, SendsPerDay: 1, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	again, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen (migrations must be idempotent): %v", err)
	}
	defer again.Close()
	accounts, err := again.Accounts(ctx)
	if err != nil || len(accounts) != 1 || accounts[0].Name != "acme" {
		t.Fatalf("accounts after reopen: %+v %v", accounts, err)
	}
}

func TestTokens(t *testing.T) {
	st, _ := openTest(t)
	ctx := context.Background()
	now := time.Now()
	if err := st.AddAccount(ctx, Account{Name: "acme", MaxAgents: 1, SendsPerDay: 1, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddAccount(ctx, Account{Name: "acme", MaxAgents: 1, SendsPerDay: 1, CreatedAt: now}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate account: %v", err)
	}
	token, err := st.NewToken(ctx, "acme", now)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := st.Authenticate(ctx, token, now); err != nil || a.Name != "acme" {
		t.Fatalf("authenticate: %+v %v", a, err)
	}
	if _, err := st.Authenticate(ctx, token+"x", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong token: %v", err)
	}
	if _, err := st.NewToken(ctx, "nobody", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token for missing account: %v", err)
	}
	if err := st.RemoveAccount(ctx, "acme", now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Authenticate(ctx, token, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token of removed account: %v", err)
	}
}

func TestAgentNamesStayReserved(t *testing.T) {
	st, _ := openTest(t)
	ctx := context.Background()
	now := time.Now()
	if err := st.AddAccount(ctx, Account{Name: "acme", MaxAgents: 5, SendsPerDay: 1, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	create := func() error {
		return st.Update(ctx, func(tx *Tx) error {
			return tx.CreateAgent(Agent{Name: "bot", Account: "acme", PublicKey: "k", CreatedAt: now})
		})
	}
	if err := create(); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveAccount(ctx, "acme", now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Agent(ctx, "bot"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("agent of removed account: %v", err)
	}
	if err := st.AddAccount(ctx, Account{Name: "acme", MaxAgents: 5, SendsPerDay: 1, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := create(); !errors.Is(err, ErrExists) {
		t.Fatalf("reused agent name: %v", err)
	}
}

func TestSeenAndPurge(t *testing.T) {
	st, _ := openTest(t)
	ctx := context.Background()
	now := time.Now()
	mark := func() bool {
		var fresh bool
		err := st.Update(ctx, func(tx *Tx) error {
			var err error
			fresh, err = tx.MarkSeen("a@x.test", "id-1", now.Add(time.Hour))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return fresh
	}
	if !mark() || mark() {
		t.Fatal("MarkSeen must report the first sighting only")
	}
	if err := st.Purge(ctx, now.Add(2*time.Hour), time.Hour); err != nil {
		t.Fatal(err)
	}
	if seen, err := st.Seen(ctx, "a@x.test", "id-1"); err != nil || seen {
		t.Fatalf("expired id still seen: %v %v", seen, err)
	}
}

// The send log must keep what the monthly allowance still counts, even past 24 hours.
func TestPurgeKeepsSendsTheQuotasCount(t *testing.T) {
	st, _ := openTest(t)
	ctx := context.Background()
	if err := st.AddAccount(ctx, Account{Name: "acme", MaxAgents: 1, SendsPerDay: 10, SendsPerMonth: 100, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, s := range []string{"2026-11-30T23:00:00Z", "2026-12-01T00:00:00Z", "2026-12-05T10:00:00Z"} {
		if err := st.Update(ctx, func(tx *Tx) error { return tx.LogSend("acme", at(s)) }); err != nil {
			t.Fatal(err)
		}
	}
	count := func(since time.Time) int {
		var n int
		if err := st.Update(ctx, func(tx *Tx) error {
			var err error
			n, _, err = tx.SendsSince("acme", since)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Early on Dec 1 the November send is still inside the last 24 hours.
	if err := st.Purge(ctx, at("2026-12-01T05:00:00Z"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := count(at("2026-11-01T00:00:00Z")); n != 3 {
		t.Fatalf("after purge on Dec 1: %d sends kept, want 3", n)
	}
	// On Dec 20 only December's sends still count; the one at midnight on the 1st is in the month.
	if err := st.Purge(ctx, at("2026-12-20T12:00:00Z"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := count(at("2026-11-01T00:00:00Z")); n != 2 {
		t.Fatalf("after purge on Dec 20: %d sends kept, want 2", n)
	}
	if got := MonthStart(at("2026-12-20T12:00:00Z")); !got.Equal(at("2026-12-01T00:00:00Z")) {
		t.Fatalf("MonthStart = %s", got)
	}
}
