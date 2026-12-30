package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type harnessTarget struct {
	ID          string
	Name        string
	Format      string // "json-mcpServers", "json-opencode", "toml-codex"
	RelPath     string // relative to $HOME
	Description string
}

var supportedHarnesses = []harnessTarget{
	{
		ID:          "claude-code",
		Name:        "Claude Code",
		Format:      "json-mcpServers",
		RelPath:     ".claude.json",
		Description: "Anthropic Claude Code CLI (~/.claude.json)",
	},
	{
		ID:          "codex",
		Name:        "OpenAI Codex CLI",
		Format:      "toml-codex",
		RelPath:     filepath.Join(".codex", "config.toml"),
		Description: "OpenAI Codex CLI (~/.codex/config.toml)",
	},
	{
		ID:          "cursor",
		Name:        "Cursor",
		Format:      "json-mcpServers",
		RelPath:     filepath.Join(".cursor", "mcp.json"),
		Description: "Cursor IDE (~/.cursor/mcp.json)",
	},
	{
		ID:          "opencode",
		Name:        "OpenCode",
		Format:      "json-opencode",
		RelPath:     filepath.Join(".config", "opencode", "opencode.json"),
		Description: "OpenCode CLI (~/.config/opencode/opencode.json)",
	},
	{
		ID:          "omp",
		Name:        "OMP",
		Format:      "json-mcpServers",
		RelPath:     filepath.Join(".omp", "agent", "mcp.json"),
		Description: "OMP coding harness (~/.omp/agent/mcp.json)",
	},
}

func findHarness(id string) (harnessTarget, bool) {
	lower := strings.ToLower(strings.TrimSpace(id))
	for _, h := range supportedHarnesses {
		if h.ID == lower {
			return h, true
		}
	}
	return harnessTarget{}, false
}

func (c *cli) setupCmd(_ context.Context, args []string) error {
	f := c.flags()
	list := f.Bool("list", false, "list all supported coding agent harnesses")
	apply := f.Bool("apply", false, "write the harness configuration file (default is preview / dry-run)")
	uninstall := f.Bool("uninstall", false, "remove the amail MCP entry from the harness config")
	mmxBinFlag := f.String("mmx-bin", "", "path to mmx binary (defaults to resolved mmx executable)")
	if err := c.parse(f, args, 0, 1); err != nil {
		return err
	}

	if *list || len(f.args) == 0 {
		if f.json {
			return c.printJSON(map[string]any{"harnesses": supportedHarnesses})
		}
		fmt.Fprintln(c.stdout, "Supported agent harnesses (wires `mmx mcp` as the `amail` MCP server):")
		for _, h := range supportedHarnesses {
			fmt.Fprintf(c.stdout, "  %-13s  %s\n", h.ID, h.Description)
		}
		fmt.Fprintln(c.stdout, "\nExample: mmx setup claude-code --apply")
		return nil
	}

	h, ok := findHarness(f.args[0])
	if !ok {
		return fmt.Errorf("unknown harness %q (run `mmx setup --list`)", f.args[0])
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(homeDir, h.RelPath)

	mmxBin := strings.TrimSpace(*mmxBinFlag)
	if mmxBin == "" {
		if p, err := exec.LookPath("mmx"); err == nil {
			mmxBin = p
		} else if exe, err := os.Executable(); err == nil {
			mmxBin = exe
		} else {
			mmxBin = "mmx"
		}
	}
	mcpArgs := []string{"mcp"}
	if f.as != "" {
		mcpArgs = append(mcpArgs, "--as", f.as)
	}

	var updated []byte
	switch h.Format {
	case "json-mcpServers":
		updated, err = patchJSONHarness(cfgPath, "mcpServers", map[string]any{
			"command": mmxBin,
			"args":    mcpArgs,
		}, *uninstall)
	case "json-opencode":
		updated, err = patchJSONHarness(cfgPath, "mcp", map[string]any{
			"type":    "local",
			"command": append([]string{mmxBin}, mcpArgs...),
			"enabled": true,
		}, *uninstall)
	case "toml-codex":
		updated, err = patchCodexTOML(cfgPath, mmxBin, mcpArgs, *uninstall)
	default:
		return fmt.Errorf("unsupported harness format %q", h.Format)
	}
	if err != nil {
		return err
	}

	if *apply {
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			return err
		}
		tmp := cfgPath + ".tmp"
		if err := os.WriteFile(tmp, updated, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, cfgPath); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}

	if f.json {
		return c.printJSON(map[string]any{
			"harness":   h.ID,
			"path":      cfgPath,
			"applied":   *apply,
			"uninstall": *uninstall,
			"command":   append([]string{mmxBin}, mcpArgs...),
		})
	}
	action := "Preview (pass --apply to write)"
	if *apply {
		if *uninstall {
			action = "Removed amail MCP from"
		} else {
			action = "Wired amail MCP into"
		}
	}
	fmt.Fprintf(c.stdout, "%s %s (%s)\n", action, h.Name, cfgPath)
	if !*apply {
		fmt.Fprintf(c.stdout, "\n%s\n", strings.TrimSpace(string(updated)))
	}
	return nil
}

func patchJSONHarness(path, rootKey string, entry map[string]any, uninstall bool) ([]byte, error) {
	doc := map[string]any{}
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("%s: invalid JSON: %w", path, err)
		}
	}
	section, _ := doc[rootKey].(map[string]any)
	if section == nil {
		section = map[string]any{}
	}
	if uninstall {
		delete(section, "amail")
	} else {
		section["amail"] = entry
	}
	doc[rootKey] = section
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

const (
	codexBlockStart = "# BEGIN mailmaxxing amail MCP"
	codexBlockEnd   = "# END mailmaxxing amail MCP"
)

func patchCodexTOML(path, bin string, mcpArgs []string, uninstall bool) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	text := string(raw)
	if start := strings.Index(text, codexBlockStart); start >= 0 {
		if end := strings.Index(text[start:], codexBlockEnd); end >= 0 {
			after := start + end + len(codexBlockEnd)
			if after < len(text) && text[after] == '\n' {
				after++
			}
			text = text[:start] + text[after:]
		}
	}
	text = strings.TrimRight(text, "\n")
	if !uninstall {
		quotedArgs := make([]string, len(mcpArgs))
		for i, a := range mcpArgs {
			b, _ := json.Marshal(a)
			quotedArgs[i] = string(b)
		}
		quotedBin, _ := json.Marshal(bin)
		block := fmt.Sprintf("%s\n[mcp_servers.amail]\ncommand = %s\nargs = [%s]\n%s\n",
			codexBlockStart, string(quotedBin), strings.Join(quotedArgs, ", "), codexBlockEnd)
		if text != "" {
			text += "\n\n" + block
		} else {
			text = block
		}
	} else if text != "" {
		text += "\n"
	}
	return []byte(text), nil
}
