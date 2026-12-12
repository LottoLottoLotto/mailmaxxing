package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUsage(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{args: []string{"--help"}, code: 0, stdout: "Usage:"},
		{args: nil, code: 2, stderr: "--domain and --token are required"},
		{args: []string{"--domain", "example.com", "--token", "t", "extra"}, code: 2, stderr: `unexpected argument "extra"`},
		{args: []string{"--domain", "example.com", "--token", "t", "--peer-listen", ":8799"}, code: 2, stderr: "--peer-domain is required"},
		{args: []string{"--domain", "example.com", "--token", "t", "--only", "nope"}, code: 2, stderr: "no check ID starts with nope"},
		{args: []string{"--list"}, code: 0, stdout: "9-refusal-order"},
	} {
		var stdout, stderr bytes.Buffer
		code := run(tc.args, &stdout, &stderr)
		if code != tc.code || !strings.Contains(stdout.String(), tc.stdout) || !strings.Contains(stderr.String(), tc.stderr) {
			t.Errorf("run(%q) = %d\nstdout: %s\nstderr: %s\nwant %d, stdout with %q, stderr with %q",
				tc.args, code, stdout.String(), stderr.String(), tc.code, tc.stdout, tc.stderr)
		}
	}
}
