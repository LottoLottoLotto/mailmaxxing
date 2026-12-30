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

func TestHarnessSetupSkillMCPAndBoth(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	// Default mode installs lightweight CLI SKILL.md (without touching MCP config)
	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"setup", "claude-code", "--apply"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("setup claude-code (skill) failed: %s", errBuf.String())
	}
	skillPath := filepath.Join(fakeHome, ".claude", "skills", "amail", "SKILL.md")
	raw, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "mmx sync") {
		t.Fatalf("unexpected SKILL.md: %s", string(raw))
	}
	if _, err := os.Stat(filepath.Join(fakeHome, ".claude.json")); err == nil {
		t.Fatalf("default skill mode should not create .claude.json")
	}

	// --mcp wires Claude Code JSON MCP config
	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"setup", "claude-code", "--mcp", "--apply", "--mmx-bin", "/usr/local/bin/mmx"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("setup claude-code --mcp failed: %s", errBuf.String())
	}
	claudePath := filepath.Join(fakeHome, ".claude.json")
	raw, err = os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"amail"`) || !strings.Contains(string(raw), `"/usr/local/bin/mmx"`) {
		t.Fatalf("unexpected .claude.json: %s", string(raw))
	}

	// --both --uninstall removes both skill and MCP entry
	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"setup", "claude-code", "--both", "--apply", "--uninstall"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("uninstall claude-code --both failed: %s", errBuf.String())
	}
	if _, err := os.Stat(skillPath); err == nil {
		t.Fatalf("expected SKILL.md removed on uninstall")
	}
	raw, _ = os.ReadFile(claudePath)
	if strings.Contains(string(raw), `"amail"`) {
		t.Fatalf("expected amail removed from .claude.json: %s", string(raw))
	}

	// Codex --both installs both SKILL.md and TOML MCP config
	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"setup", "codex", "--both", "--apply", "--mmx-bin", "/usr/local/bin/mmx"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("setup codex --both failed: %s", errBuf.String())
	}
	codexPath := filepath.Join(fakeHome, ".codex", "config.toml")
	raw, err = os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "[mcp_servers.amail]") {
		t.Fatalf("unexpected codex config.toml: %s", string(raw))
	}
	if _, err := os.Stat(filepath.Join(fakeHome, ".codex", "skills", "amail", "SKILL.md")); err != nil {
		t.Fatalf("expected codex SKILL.md to exist: %v", err)
	}
}
