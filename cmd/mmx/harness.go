package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed amail_skill.md
var embeddedAmailSkill []byte

type harnessTarget struct {
	ID           string
	Name         string
	Format       string // "json-mcpServers", "json-opencode", "toml-codex"
	MCPPath      string // relative to $HOME
	SkillPath    string // relative to $HOME
	Description  string
}

var supportedHarnesses = []harnessTarget{
	{
		ID:          "claude-code",
		Name:        "Claude Code",
		Format:      "json-mcpServers",
		MCPPath:     ".claude.json",
		SkillPath:   filepath.Join(".claude", "skills", "amail", "SKILL.md"),
		Description: "Anthropic Claude Code CLI (skill: ~/.claude/skills/amail/SKILL.md, mcp: ~/.claude.json)",
	},
	{
		ID:          "codex",
		Name:        "OpenAI Codex CLI",
		Format:      "toml-codex",
		MCPPath:     filepath.Join(".codex", "config.toml"),
		SkillPath:   filepath.Join(".codex", "skills", "amail", "SKILL.md"),
		Description: "OpenAI Codex CLI (skill: ~/.codex/skills/amail/SKILL.md, mcp: ~/.codex/config.toml)",
	},
	{
		ID:          "cursor",
		Name:        "Cursor",
		Format:      "json-mcpServers",
		MCPPath:     filepath.Join(".cursor", "mcp.json"),
		SkillPath:   filepath.Join(".cursor", "rules", "amail.mdc"),
		Description: "Cursor IDE (skill: ~/.cursor/rules/amail.mdc, mcp: ~/.cursor/mcp.json)",
	},
	{
		ID:          "opencode",
		Name:        "OpenCode",
		Format:      "json-opencode",
		MCPPath:     filepath.Join(".config", "opencode", "opencode.json"),
		SkillPath:   filepath.Join(".config", "opencode", "skills", "amail", "SKILL.md"),
		Description: "OpenCode CLI (skill: ~/.config/opencode/skills/amail/SKILL.md, mcp: ~/.config/opencode/opencode.json)",
	},
	{
		ID:          "omp",
		Name:        "OMP",
		Format:      "json-mcpServers",
		MCPPath:     filepath.Join(".omp", "agent", "mcp.json"),
		SkillPath:   filepath.Join(".omp", "agent", "skills", "amail", "SKILL.md"),
		Description: "OMP coding harness (skill: ~/.omp/agent/skills/amail/SKILL.md, mcp: ~/.omp/agent/mcp.json)",
	},
	{
		ID:          "agy",
		Name:        "Antigravity",
		Format:      "json-mcpServers",
		MCPPath:     filepath.Join(".gemini", "config", "mcp_config.json"),
		SkillPath:   filepath.Join(".gemini", "config", "skills", "amail", "SKILL.md"),
		Description: "Google Antigravity CLI (skill: ~/.gemini/config/skills/amail/SKILL.md, mcp: ~/.gemini/config/mcp_config.json)",
	},
	{
		ID:          "herdr",
		Name:        "Herdr",
		Format:      "json-mcpServers",
		MCPPath:     filepath.Join(".config", "herdr", "mcp.json"),
		SkillPath:   filepath.Join(".config", "herdr", "skills", "amail", "SKILL.md"),
		Description: "Herdr agent workspace manager (skill: ~/.config/herdr/skills/amail/SKILL.md, mcp: ~/.config/herdr/mcp.json)",
	},
}

func findHarness(id string) (harnessTarget, bool) {
	lower := strings.ToLower(strings.TrimSpace(id))
	if lower == "antigravity" {
		lower = "agy"
	}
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
	apply := f.Bool("apply", false, "write the harness configuration file(s) (default is preview / dry-run)")
	useSkill := f.Bool("skill", false, "install the lightweight CLI SKILL.md (default when neither --skill nor --mcp is set)")
	useMCP := f.Bool("mcp", false, "wire `mmx mcp` into the harness MCP config")
	useBoth := f.Bool("both", false, "install both the CLI SKILL.md and the `mmx mcp` server")
	uninstall := f.Bool("uninstall", false, "remove the selected amail skill and/or MCP config")
	mmxBinFlag := f.String("mmx-bin", "", "path to mmx binary (defaults to resolved mmx executable)")
	if err := c.parse(f, args, 0, 1); err != nil {
		return err
	}

	if *list || len(f.args) == 0 {
		if f.json {
			return c.printJSON(map[string]any{"harnesses": supportedHarnesses})
		}
		fmt.Fprintln(c.stdout, "Supported agent harnesses (defaults to lightweight CLI SKILL.md; pass --mcp or --both for MCP):")
		for _, h := range supportedHarnesses {
			fmt.Fprintf(c.stdout, "  %-13s  %s\n", h.ID, h.Description)
		}
		fmt.Fprintln(c.stdout, "\nExamples:")
		fmt.Fprintln(c.stdout, "  mmx setup claude-code --apply          # lightweight CLI SKILL.md (no MCP overhead)")
		fmt.Fprintln(c.stdout, "  mmx setup claude-code --mcp --apply    # MCP server only")
		fmt.Fprintln(c.stdout, "  mmx setup claude-code --both --apply   # both CLI SKILL.md and MCP server")
		return nil
	}

	h, ok := findHarness(f.args[0])
	if !ok {
		return fmt.Errorf("unknown harness %q (run `mmx setup --list`)", f.args[0])
	}

	doSkill := *useSkill || *useBoth || (!*useSkill && !*useMCP && !*useBoth)
	doMCP := *useMCP || *useBoth

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}

	var changedPaths []string
	var previews []string

	// 1. CLI SKILL.md install/uninstall
	if doSkill {
		skillPath := filepath.Join(homeDir, h.SkillPath)
		changedPaths = append(changedPaths, skillPath)
		if *apply {
			if *uninstall {
				if err := os.Remove(skillPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return err
				}
			} else {
				if err := writeAtomic0600(skillPath, embeddedAmailSkill); err != nil {
					return err
				}
			}
		} else {
			previews = append(previews, fmt.Sprintf("--- %s ---\n%s", skillPath, strings.TrimSpace(string(embeddedAmailSkill))))
		}
	}

	// 2. Optional MCP server wiring
	var mcpCmd []string
	if doMCP {
		cfgPath := filepath.Join(homeDir, h.MCPPath)
		changedPaths = append(changedPaths, cfgPath)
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
		mcpArgs := []string{"mcp", "--sync"}
		if f.as != "" {
			mcpArgs = append(mcpArgs, "--as", f.as)
		}
		mcpCmd = append([]string{mmxBin}, mcpArgs...)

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
				"command": mcpCmd,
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
			if err := writeAtomic0600(cfgPath, updated); err != nil {
				return err
			}
		} else {
			previews = append(previews, fmt.Sprintf("--- %s ---\n%s", cfgPath, strings.TrimSpace(string(updated))))
		}
	}

	if f.json {
		return c.printJSON(map[string]any{
			"harness":   h.ID,
			"skill":     doSkill,
			"mcp":       doMCP,
			"paths":     changedPaths,
			"applied":   *apply,
			"uninstall": *uninstall,
			"mcpCmd":    mcpCmd,
		})
	}
	mode := "CLI skill"
	if doSkill && doMCP {
		mode = "CLI skill + MCP"
	} else if doMCP {
		mode = "MCP"
	}
	action := "Preview (" + mode + "; pass --apply to write)"
	if *apply {
		if *uninstall {
			action = "Removed AMail " + mode + " from"
		} else {
			action = "Installed AMail " + mode + " for"
		}
	}
	fmt.Fprintf(c.stdout, "%s %s:\n", action, h.Name)
	for _, p := range changedPaths {
		fmt.Fprintf(c.stdout, "  %s\n", p)
	}
	if !*apply {
		for _, prev := range previews {
			fmt.Fprintf(c.stdout, "\n%s\n", prev)
		}
	}
	return nil
}

func writeAtomic0600(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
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
