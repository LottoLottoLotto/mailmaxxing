package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/internal/client/clienttest"
	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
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

func newTestHarness(t *testing.T) harness {
	t.Helper()
	for _, k := range codingAgentEnvVars {
		t.Setenv(k, "")
	}
	return harness{t}
}

func TestContactFlowAndMail(t *testing.T) {
	srv := clienttest.New("tok")
	defer srv.Close()
	t.Setenv(mailbot.HomeEnv, t.TempDir())
	t.Setenv(client.InsecureEnv, srv.Domain)
	t.Setenv(TokenEnv, "")
	h := newTestHarness(t)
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
	if len(agents) != 2 || agents[0].Address != alice || agents[0].EncKey == "" {
		t.Fatalf("agents: %+v", agents)
	}
	aliceFP := protocol.Fingerprint(alice, agents[0].PublicKey, agents[0].EncKey)
	bobFP := protocol.Fingerprint(bob, agents[1].PublicKey, agents[1].EncKey)
	var fp struct{ Address, Fingerprint string }
	h.json(&fp, "fingerprint", "--as", alice)
	if fp.Address != alice || fp.Fingerprint != aliceFP {
		t.Fatalf("own fingerprint %+v, want %s", fp, aliceFP)
	}
	if out := h.ok("fingerprint", "--as", bob); out != bob+"\t"+bobFP+"\n" {
		t.Fatalf("own fingerprint text: %q", out)
	}
	if _, errOut, code := h.run("", "fingerprint", bob, "--as", alice); code != 1 || !strings.Contains(errOut, "no keys are pinned") {
		t.Fatalf("fingerprint of a stranger: exit %d, %q", code, errOut)
	}
	if _, errOut, code := h.run("", "send", bob, "hi", "--as", alice); code != 1 || !strings.Contains(errOut, "not a contact") {
		t.Fatalf("send to a stranger: exit %d, %q", code, errOut)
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
	var reqs []struct{ Address, Fingerprint string }
	h.json(&reqs, "requests", "--as", bob)
	if len(reqs) != 1 || reqs[0].Address != alice || reqs[0].Fingerprint != aliceFP {
		t.Fatalf("requests: %+v, want fingerprint %s", reqs, aliceFP)
	}
	if out := h.ok("requests", "--as", bob); !strings.Contains(out, "fingerprint "+aliceFP) {
		t.Fatalf("requests text: %q", out)
	}
	if _, errOut, code := h.run("", "send", alice, "hi", "--as", bob); code != 1 || !strings.Contains(errOut, "not a contact") {
		t.Fatalf("send before accepting: exit %d, %q", code, errOut)
	}
	if out := h.ok("accept", alice, "--as", bob, "--route", "notify"); !strings.Contains(out, "fingerprint "+aliceFP) {
		t.Fatalf("accept output: %q", out)
	}
	h.ok("sync", "--as", alice)

	var contacts struct {
		Contacts []struct {
			Address, Server, Route, PublicKey, Fingerprint string
			RawToModel                                     bool
		}
	}
	h.json(&contacts, "contacts", "--as", alice)
	if len(contacts.Contacts) != 1 || contacts.Contacts[0].Route != "notify" || contacts.Contacts[0].Fingerprint != bobFP {
		t.Fatalf("alice's contacts after accept: %+v, want fingerprint %s", contacts, bobFP)
	}
	if out := h.ok("contacts", "--as", alice); !strings.Contains(out, "fingerprint "+bobFP) {
		t.Fatalf("contacts text: %q", out)
	}
	h.json(&fp, "fingerprint", bob, "--as", alice)
	if fp.Address != bob || fp.Fingerprint != bobFP {
		t.Fatalf("pinned fingerprint of bob %+v, want %s", fp, bobFP)
	}
	if _, errOut, code := h.run("", "trust", bob, "--as", alice); code != 1 || !strings.Contains(errOut, "no held key change") {
		t.Fatalf("trust without a key change: exit %d, %q", code, errOut)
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
	for _, body := range srv.Bodies() {
		if strings.Contains(body, "hello there") || strings.Contains(body, "line one") {
			t.Fatalf("the server saw message text: %s", body)
		}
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

func TestHelpNamesProtocolVersion(t *testing.T) {
	out := harness{t}.ok("help")
	if !strings.Contains(out, protocol.Version) || !strings.Contains(out, "fingerprint [address]") {
		t.Fatalf("help: %s", out)
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain\ttext\nnext line":        "plain\ttext\nnext line",
		"\x1b[2J\x1b]52;c;ZXZpbA==\x07": `\u001b[2J\u001b]52;c;ZXZpbA==\u0007`,
		"over\rwrite":                   `over\u000dwrite`,
		"del\x7f c1\u0085\u009b":        `del\u007f c1\u0085\u009b`,
		"bidi \u202eevil\u2066x\u2069":  `bidi \u202eevil\u2066x\u2069`,
		"bad \xff\x9b utf8 ünïcode":     `bad \xff\x9b utf8 ünïcode`,
	} {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRemoteTextCannotDriveTheTerminal sends a message full of terminal escapes and checks
// every text view shows them escaped, while JSON keeps the exact text.
func TestRemoteTextCannotDriveTheTerminal(t *testing.T) {
	srv := clienttest.New("tok")
	defer srv.Close()
	home := t.TempDir()
	t.Setenv(mailbot.HomeEnv, home)
	t.Setenv(client.InsecureEnv, srv.Domain)
	t.Setenv(TokenEnv, "tok")
	if err := os.WriteFile(filepath.Join(home, "mailbot.json"), []byte(`{"escalate": {"command": ["true"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newTestHarness(t)
	alice, bob := srv.Address("alice"), srv.Address("bob")
	h.ok("login", srv.Domain)
	h.ok("init", alice)
	h.ok("init", bob)
	h.ok("knock", bob, "--as", alice)
	h.ok("sync", "--as", bob)
	h.ok("accept", alice, "--route", "escalate", "--as", bob)
	h.ok("sync", "--as", alice)

	payload := "hi\x1b[2J\x1b[H\x1b]52;c;ZXZpbA==\x07\rfake prompt$ \u202eevil\u0085\x7f"
	h.ok("send", bob, payload, "--as", alice)
	outputs := map[string]string{
		"sync":      h.ok("sync", "--as", bob),
		"log":       h.ok("log", "--as", bob),
		"approvals": h.ok("approvals", "--as", bob),
	}
	for name, out := range outputs {
		for _, raw := range []string{"\x1b", "\x07", "\r", "\u202e", "\u0085", "\x7f"} {
			if strings.Contains(out, raw) {
				t.Errorf("%s printed a raw %q: %q", name, raw, out)
			}
		}
	}
	for _, name := range []string{"log", "approvals"} {
		if want := `| hi\u001b[2J\u001b[H\u001b]52;c;ZXZpbA==\u0007\u000dfake prompt$ \u202eevil\u0085\u007f`; !strings.Contains(outputs[name], want) {
			t.Errorf("%s does not show the escaped text: %q", name, outputs[name])
		}
	}
	var log []mailbot.Entry
	h.json(&log, "log", "--as", bob)
	if len(log) == 0 || log[len(log)-1].Text != payload {
		t.Fatalf("JSON log changed the text: %+v", log)
	}
}
