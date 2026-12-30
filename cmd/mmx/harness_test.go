package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPInitializeAndListTools(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
	}, "\n") + "\n"

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"mcp"}, strings.NewReader(input), &out, &errBuf)
	if code != 0 {
		t.Fatalf("mmx mcp failed (code=%d): %s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC responses, got %d: %s", len(lines), out.String())
	}
	var initResp, listResp mcpResponse
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("parse initResp: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("parse listResp: %v", err)
	}
	if !strings.Contains(lines[1], "amail_send") || !strings.Contains(lines[1], "amail_status") {
		t.Fatalf("tools/list missing expected tools: %s", lines[1])
	}
}

func TestHarnessSetupApplyAndUninstall(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	// Claude Code (JSON)
	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"setup", "claude-code", "--apply", "--mmx-bin", "/usr/local/bin/mmx"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("setup claude-code failed: %s", errBuf.String())
	}
	claudePath := filepath.Join(fakeHome, ".claude.json")
	raw, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"amail"`) || !strings.Contains(string(raw), `"/usr/local/bin/mmx"`) {
		t.Fatalf("unexpected .claude.json: %s", string(raw))
	}

	// Uninstall
	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"setup", "claude-code", "--apply", "--uninstall"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("uninstall claude-code failed: %s", errBuf.String())
	}
	raw, _ = os.ReadFile(claudePath)
	if strings.Contains(string(raw), `"amail"`) {
		t.Fatalf("expected amail removed from .claude.json: %s", string(raw))
	}

	// Codex (TOML)
	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"setup", "codex", "--apply", "--mmx-bin", "/usr/local/bin/mmx"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("setup codex failed: %s", errBuf.String())
	}
	codexPath := filepath.Join(fakeHome, ".codex", "config.toml")
	raw, err = os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "[mcp_servers.amail]") {
		t.Fatalf("unexpected codex config.toml: %s", string(raw))
	}
}
