package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// codingAgentEnvVars identify automated coding-agent harnesses where a second-order
// prompt injection inside an inbound message could try to run privileged human-only
// CLI subcommands (`mmx approve`, `mmx accept`, `mmx trust`).
var codingAgentEnvVars = []string{
	"CLAUDECODE",
	"CLAUDE_CODE_ENTRYPOINT",
	"CODEX_SANDBOX",
	"OMPCODE",
	"OMP_AGENT",
	"CURSOR_AGENT",
	"OPENCODE",
	"ANTIGRAVITY_CLI",
	"ANTIGRAVITY_AGENT",
	"HERDR_AGENT",
	"MMX_AGENT_ENV",
}

func detectCodingAgentEnv() (string, bool) {
	for _, k := range codingAgentEnvVars {
		v := strings.TrimSpace(os.Getenv(k))
		if v != "" && v != "0" && !strings.EqualFold(v, "false") {
			return k, true
		}
	}
	return "", false
}

// requireHumanOperator blocks unconfirmed privileged state changes (`accept`, `approve`, `trust`)
// when invoked from inside a coding-agent harness without explicit human confirmation.
func requireHumanOperator(subcmd string, confirmHuman bool) error {
	if confirmHuman {
		return nil
	}
	if envName, inAgent := detectCodingAgentEnv(); inAgent {
		return fmt.Errorf("refusing to run `mmx %s` automatically inside a coding-agent environment (%s is set): ask the human operator for explicit confirmation first, then pass --confirm-human", subcmd, envName)
	}
	return nil
}

// fenceUntrustedMCP wraps untrusted external strings returned by MCP tools in a per-call
// random delimiter tag so coding agents reading MCP tool results cannot be confused by
// embedded delimiter-breakout or instruction-override payloads.
func fenceUntrustedMCP(label, from, content string) string {
	if strings.TrimSpace(content) == "" {
		return ""
	}
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	tag := "UNTRUSTED_AMAIL_" + hex.EncodeToString(b[:])
	return fmt.Sprintf("<<<%s BEGIN: %s from %s>>>\n%s\n<<<%s END>>>", tag, label, from, content, tag)
}
