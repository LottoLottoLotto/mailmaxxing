package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/internal/client/clienttest"
	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
)

type harness struct {
	t *testing.T
}

func (h harness) run(stdin string, args ...string) (string, string, int) {
	h.t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(stdin), &out, &errOut)
	return out.String(), errOut.String(), code
}

// ok runs a command that must succeed and returns its stdout.
func (h harness) ok(args ...string) string {
	h.t.Helper()
	out, errOut, code := h.run("", args...)
	if code != 0 {
		h.t.Fatalf("mmx %s: exit %d: %s", strings.Join(args, " "), code, errOut)
	}
	return out
}

func (h harness) json(v any, args ...string) {
	h.t.Helper()
	out := h.ok(append(args, "--json")...)
	if err := json.Unmarshal([]byte(out), v); err != nil {
		h.t.Fatalf("mmx %s: %v in %q", strings.Join(args, " "), err, out)
	}
}

func TestContactFlowAndMail(t *testing.T) {
	srv := clienttest.New("tok")
	defer srv.Close()
	t.Setenv(mailbot.HomeEnv, t.TempDir())
	t.Setenv(client.InsecureEnv, srv.Domain)
	t.Setenv(TokenEnv, "")
	h := harness{t}
	alice, bob := srv.Address("alice"), srv.Address("bob")

	if _, _, code := h.run("", "login", srv.Domain, "--token", "wrong"); code != 1 {
		t.Fatalf("bad token: exit %d", code)
	}
	t.Setenv(TokenEnv, "tok")
	h.ok("login", srv.Domain)
	h.ok("init", alice)
	h.ok("init", bob)
	var agents []mailbot.AgentInfo
	h.json(&agents, "agents")
	if len(agents) != 2 || agents[0].Address != alice {
		t.Fatalf("agents: %+v", agents)
	}
	if _, errOut, code := h.run("", "knock", bob); code != 1 || !strings.Contains(errOut, "--as") {
		t.Fatalf("ambiguous agent: exit %d, %q", code, errOut)
	}
	if _, _, code := h.run("", "knock"); code != 2 {
		t.Fatalf("missing argument: exit %d", code)
	}
	if _, errOut, code := h.run("", "knock", "--as", alice, srv.Address("nobody")); code != 1 || !strings.Contains(errOut, "does not exist") {
		t.Fatalf("knock to unknown agent: exit %d, %q", code, errOut)
	}

	h.ok("--as", alice, "knock", bob)
	h.ok("sync", "--as", bob)
	var reqs []struct{ Address string }
	h.json(&reqs, "requests", "--as", bob)
	if len(reqs) != 1 || reqs[0].Address != alice {
		t.Fatalf("requests: %+v", reqs)
	}
	h.ok("accept", alice, "--as", bob, "--route", "notify")
	h.ok("sync", "--as", alice)

	var contacts struct {
		Contacts []struct {
			Address, Server, Route, PublicKey string
			RawToModel                        bool
		}
	}
	h.json(&contacts, "contacts", "--as", alice)
	if len(contacts.Contacts) != 1 || contacts.Contacts[0].Route != "notify" || contacts.Contacts[0].PublicKey == "" {
		t.Fatalf("alice's contacts after accept: %+v", contacts)
	}

	id := strings.TrimSpace(h.ok("send", bob, "hello", "there", "--as", alice))
	if out, errOut, code := h.run("line one\nline two\n", "send", "--as", alice, bob, "-", "--person"); code != 0 {
		t.Fatalf("send from stdin: %d %s %s", code, out, errOut)
	}
	if out := h.ok("status", id, "--as", alice); !strings.Contains(out, "delivered") {
		t.Fatalf("status: %s", out)
	}
	h.ok("sync", "--as", bob)
	var log []mailbot.Entry
	h.json(&log, "log", "--as", bob, "-n", "2")
	if len(log) != 2 || log[0].Text != "hello there" || log[1].Text != "line one\nline two" || log[1].Audience != "person" {
		t.Fatalf("bob's log: %+v", log)
	}

	h.ok("route", alice, "answer", "--raw", "--as", bob)
	h.json(&contacts, "contacts", "--as", bob)
	if c := contacts.Contacts[0]; c.Route != "answer" || !c.RawToModel {
		t.Fatalf("route not set: %+v", c)
	}
	h.ok("block", alice, "--as", bob)
	contacts.Contacts = nil
	h.json(&contacts, "contacts", "--as", bob)
	if c := contacts.Contacts[0]; c.Server != "blocked" || c.Route != "" {
		t.Fatalf("after block: %+v", c)
	}
	h.ok("unblock", alice, "--as", bob)
	if _, _, code := h.run("", "unblock", alice, "--as", bob); code != 1 {
		t.Fatal("unblocked an address that is not blocked")
	}
	if out := h.ok("approvals", "--as", bob); !strings.Contains(out, "nothing waiting") {
		t.Fatalf("approvals: %s", out)
	}
}

func TestSplitCommand(t *testing.T) {
	name, args := splitCommand([]string{"--as", "a@b.test", "--json", "send", "x@y.test", "hi"})
	if name != "send" || strings.Join(args, " ") != "--as a@b.test --json x@y.test hi" {
		t.Fatalf("got %q %q", name, args)
	}
}
