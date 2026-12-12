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

// The send log must keep what the monthly allowance and the 30-day report still count.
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
	// On Dec 31 the November send is older than 30 days and outside the month; the one at
	// midnight on the 1st is in the month.
	if err := st.Purge(ctx, at("2026-12-31T12:00:00Z"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := count(at("2026-11-01T00:00:00Z")); n != 2 {
		t.Fatalf("after purge on Dec 31: %d sends kept, want 2", n)
	}
	// On Jan 2 the 30-day window reaches back to Dec 3, past the start of the month.
	if err := st.Purge(ctx, at("2027-01-02T12:00:00Z"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := count(at("2026-11-01T00:00:00Z")); n != 1 {
		t.Fatalf("after purge on Jan 2: %d sends kept, want 1", n)
	}
	if got := MonthStart(at("2026-12-20T12:00:00Z")); !got.Equal(at("2026-12-01T00:00:00Z")) {
		t.Fatalf("MonthStart = %s", got)
	}
}

func TestAccountAdministration(t *testing.T) {
	st, _ := openTest(t)
	ctx := context.Background()
	now := time.Now()
	created, err := st.PutAccount(ctx, Account{Name: "acme", MaxAgents: 1, SendsPerDay: 10, CreatedAt: now})
	if err != nil || !created {
		t.Fatalf("first put: %v %v", created, err)
	}
	created, err = st.PutAccount(ctx, Account{Name: "acme", MaxAgents: 3, SendsPerDay: 20, SendsPerMonth: 5, CreatedAt: now})
	if err != nil || created {
		t.Fatalf("second put: %v %v", created, err)
	}
	a, err := st.AccountSummary(ctx, "acme")
	if err != nil || a.MaxAgents != 3 || a.SendsPerDay != 20 || a.SendsPerMonth != 5 || a.Tokens != 0 {
		t.Fatalf("after update: %+v %v", a, err)
	}

	if err := st.SetSuspended(ctx, "acme", true, "spam"); err != nil {
		t.Fatal(err)
	}
	if a, err := st.Account(ctx, "acme"); err != nil || !a.Suspended || a.SuspendedReason != "spam" {
		t.Fatalf("suspended: %+v %v", a, err)
	}
	if err := st.SetSuspended(ctx, "acme", false, "ignored"); err != nil {
		t.Fatal(err)
	}
	if a, err := st.Account(ctx, "acme"); err != nil || a.Suspended || a.SuspendedReason != "" {
		t.Fatalf("unsuspended: %+v %v", a, err)
	}
	if err := st.SetSuspended(ctx, "nobody", true, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("suspend missing account: %v", err)
	}

	token, err := st.NewToken(ctx, "acme", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.NewToken(ctx, "acme", now); err != nil {
		t.Fatal(err)
	}
	if n, err := st.RevokeTokens(ctx, "acme"); err != nil || n != 2 {
		t.Fatalf("revoke: %d %v", n, err)
	}
	if _, err := st.Authenticate(ctx, token, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked token: %v", err)
	}
	if _, err := st.RevokeTokens(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke for missing account: %v", err)
	}
}

func TestUsageAndTopSenders(t *testing.T) {
	st, _ := openTest(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	sends := map[string][]time.Time{
		"a": {now.Add(-time.Hour), now.Add(-2 * time.Hour)},
		"b": {now.Add(-time.Hour), now.Add(-48 * time.Hour), now.Add(-72 * time.Hour)},
		"c": {now.Add(-time.Hour), now.Add(-20 * 24 * time.Hour)},
	}
	for account, times := range sends {
		for _, at := range times {
			if err := st.Update(ctx, func(tx *Tx) error { return tx.LogSend(account, at) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	if u, err := st.Usage(ctx, "c", now); err != nil || u.SentLast24h != 1 || u.SentThisMonth != 1 {
		t.Fatalf("usage of c: %+v %v", u, err)
	}
	if u, err := st.Usage(ctx, "nobody", now); err != nil || u != (Usage{}) {
		t.Fatalf("usage of nobody: %+v %v", u, err)
	}
	top, err := st.TopSenders(ctx, now.Add(-24*time.Hour), 10)
	if err != nil || len(top) != 3 || top[0] != (SenderCount{"a", 2}) || top[1] != (SenderCount{"b", 1}) || top[2] != (SenderCount{"c", 1}) {
		t.Fatalf("top senders over 24h: %+v %v", top, err)
	}
	top, err = st.TopSenders(ctx, now.Add(-720*time.Hour), 2)
	if err != nil || len(top) != 2 || top[0] != (SenderCount{"b", 3}) || top[1] != (SenderCount{"a", 2}) {
		t.Fatalf("top senders over 30 days: %+v %v", top, err)
	}
}

func TestBlockedDomains(t *testing.T) {
	st, _ := openTest(t)
	ctx := context.Background()
	now := time.Now()
	err := st.Update(ctx, func(tx *Tx) error {
		for i, sender := range []string{"x@evil.test", "y@mx.evil.test:8443", "z@good.test", "w@notevil.test"} {
			if err := tx.InsertItem("bob", Item{ID: string(rune('a' + i)), EnvelopeID: "e", Kind: "knock", Sender: sender,
				SenderKey: "k", ReceivedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
				return err
			}
			if err := tx.AddReceivedKnock("bob", sender, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.BlockDomain(ctx, "evil.test", "spam", now)
	if err != nil || b.Domain != "evil.test" || b.Reason != "spam" {
		t.Fatalf("block: %+v %v", b, err)
	}
	if b, err = st.BlockDomain(ctx, "evil.test", "more spam", now.Add(time.Hour)); err != nil || b.Reason != "more spam" || b.CreatedAt.Unix() != now.Unix() {
		t.Fatalf("re-block: %+v %v", b, err)
	}
	items, err := st.Inbox(ctx, "bob", 10, now)
	if err != nil || len(items) != 2 || items[0].From.Address != "z@good.test" || items[1].From.Address != "w@notevil.test" {
		t.Fatalf("inbox after block: %+v %v", items, err)
	}
	err = st.Update(ctx, func(tx *Tx) error {
		for sender, want := range map[string]bool{"x@evil.test": false, "z@good.test": true} {
			if got, err := tx.HasReceivedKnock("bob", sender); err != nil || got != want {
				t.Errorf("received knock from %s: %v %v", sender, got, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := st.BlockDomain(ctx, "spam.test:9000", "", now); err != nil {
		t.Fatal(err)
	}
	for domain, want := range map[string]bool{
		"evil.test": true, "mx.evil.test": true, "evil.test:8443": true, "a.b.evil.test:1": true,
		"notevil.test": false, "test": false, "spam.test:9000": true, "spam.test": false, "spam.test:9001": false,
	} {
		if got, err := st.DomainBlocked(ctx, domain); err != nil || got != want {
			t.Errorf("DomainBlocked(%s) = %v %v, want %v", domain, got, err, want)
		}
	}
	list, err := st.BlockedDomains(ctx)
	if err != nil || len(list) != 2 || list[0].Domain != "evil.test" || list[1].Domain != "spam.test:9000" {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := st.UnblockDomain(ctx, "evil.test"); err != nil {
		t.Fatal(err)
	}
	if err := st.UnblockDomain(ctx, "evil.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unblock twice: %v", err)
	}
	if got, err := st.DomainBlocked(ctx, "mx.evil.test"); err != nil || got {
		t.Fatalf("after unblock: %v %v", got, err)
	}
}

func TestLockedLimits(t *testing.T) {
	st, _ := openTest(t)
	ctx := context.Background()
	if _, err := st.PutAccount(ctx, Account{Name: "acme", MaxAgents: 1, SendsPerDay: 10, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetLimitsLocked(ctx, "acme", true); err != nil {
		t.Fatal(err)
	}
	if created, err := st.PutAccount(ctx, Account{Name: "acme", MaxAgents: 9, SendsPerDay: 99, SendsPerMonth: 9}); err != nil || created {
		t.Fatalf("put on locked: %v %v", created, err)
	}
	if a, err := st.Account(ctx, "acme"); err != nil || !a.LimitsLocked || a.MaxAgents != 1 || a.SendsPerDay != 10 {
		t.Fatalf("locked account changed: %+v %v", a, err)
	}
	if err := st.SetLimitsLocked(ctx, "nobody", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("lock missing account: %v", err)
	}
	if err := st.SetLimits(ctx, Account{Name: "acme", MaxAgents: 2, SendsPerDay: 20}); err != nil {
		t.Fatal(err)
	}
	if a, err := st.Account(ctx, "acme"); err != nil || a.LimitsLocked || a.MaxAgents != 2 {
		t.Fatalf("SetLimits sets the lock too: %+v %v", a, err)
	}
}

func TestAgentCreationsAndRelease(t *testing.T) {
	st, _ := openTest(t)
	ctx := context.Background()
	now := time.Now()
	err := st.Update(ctx, func(tx *Tx) error {
		for i, name := range []string{"old", "a", "b"} {
			at := now.Add(-time.Duration(2-i) * time.Hour)
			if name == "old" {
				at = now.Add(-40 * 24 * time.Hour)
			}
			if err := tx.CreateAgent(Agent{Name: name, Account: "acme", PublicKey: "k", CreatedAt: at}); err != nil {
				return err
			}
		}
		return tx.DeleteAgent("a", now)
	})
	if err != nil {
		t.Fatal(err)
	}
	err = st.Update(ctx, func(tx *Tx) error {
		n, oldest, err := tx.AgentCreationsSince("acme", now.Add(-30*24*time.Hour))
		if err != nil || n != 2 || ms(oldest) != ms(now.Add(-time.Hour)) {
			t.Errorf("creations: %d %s %v", n, oldest, err)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ReleaseAgentName(ctx, "b"); !errors.Is(err, ErrExists) {
		t.Fatalf("release live: %v", err)
	}
	if err := st.ReleaseAgentName(ctx, "zzz"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("release unknown: %v", err)
	}
	if err := st.ReleaseAgentName(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if err := st.Update(ctx, func(tx *Tx) error {
		return tx.CreateAgent(Agent{Name: "a", Account: "other", PublicKey: "k", CreatedAt: now})
	}); err != nil {
		t.Fatalf("recreate released name: %v", err)
	}
}

func TestPurgeOldReceivedKnocks(t *testing.T) {
	st, _ := openTest(t)
	ctx := context.Background()
	now := time.Now()
	if err := st.Update(ctx, func(tx *Tx) error {
		if err := tx.AddReceivedKnock("bob", "old@x.test", now.Add(-31*24*time.Hour)); err != nil {
			return err
		}
		return tx.AddReceivedKnock("bob", "new@x.test", now.Add(-time.Hour))
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Purge(ctx, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := st.Update(ctx, func(tx *Tx) error {
		for sender, want := range map[string]bool{"old@x.test": false, "new@x.test": true} {
			if got, err := tx.HasReceivedKnock("bob", sender); err != nil || got != want {
				t.Errorf("knock from %s kept: %v %v", sender, got, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
