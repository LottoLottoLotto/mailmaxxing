package mailbot

import (
	"regexp"
	"sort"
)

type secretDetector struct {
	name string
	re   *regexp.Regexp
}

var secretDetectors = []secretDetector{
	{
		name: "private_key",
		re:   regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`),
	},
	{
		name: "api_key",
		re: regexp.MustCompile(`\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|` +
			`xox[abposr]-[A-Za-z0-9-]{10,}|hf_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,}|` +
			`sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|bhk_[0-9a-f]{40}|lmx_[A-Za-z0-9_-]{20,}|emx_[A-Za-z0-9_-]{20,}|mmx_[A-Za-z0-9_-]{20,})`),
	},
	{
		name: "aws_access_key",
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`),
	},
	{
		name: "jwt",
		re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
	},
	{
		name: "password_assignment",
		re:   regexp.MustCompile(`(?i)(?:\b|_)(?:password|passwd|pwd|secret[_-]?key|api[_-]?key|access[_-]?token|admin[_-]?secret)\s*[:=]\s*["']?[^\s"']{8,}`),
	},
}

var crashMarkers = []*regexp.Regexp{
	regexp.MustCompile(`(?m)^Traceback \(most recent call last\):`),
	regexp.MustCompile(`(?m)^goroutine \d+ \[running\]:`),
	regexp.MustCompile(`(?m)^panic:\s+`),
}

// ScanSensitiveText returns sorted detector names matched in text (empty when clean).
// Used to guard publicFaqFile / answer.contextFile / userProfile against accidental
// credential disclosure to contacts on the answer route, and to block leaked secrets on
// fallback escalate.command stdout.
func ScanSensitiveText(text string) []string {
	if text == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, d := range secretDetectors {
		if d.re.MatchString(text) {
			seen[d.name] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// HasCrashTrace reports whether text looks like an unhandled runtime traceback or panic
// that must never be auto-emailed to an external contact.
func HasCrashTrace(text string) bool {
	for _, re := range crashMarkers {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}
