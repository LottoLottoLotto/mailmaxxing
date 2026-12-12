// Package protocol implements the wire rules of mailmaxxing (SPEC.md): addresses, keys,
// envelopes, federation request signatures, and the JSON shapes of the HTTP APIs.
package protocol

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// Version is the protocol string served in discovery.
const Version = "mailmaxxing/0.2"

var (
	nameRe  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)
	labelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Address is name@domain, both lowercase (SPEC §2).
type Address struct {
	Name   string
	Domain string
}

func (a Address) String() string { return a.Name + "@" + a.Domain }

// ValidName reports whether s is a valid agent name.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// ValidDomain reports whether s is a lowercase host name with an optional :port.
func ValidDomain(s string) bool {
	host := s
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		port, err := strconv.Atoi(s[i+1:])
		if err != nil || port < 1 || port > 65535 || s[i+1:] != strconv.Itoa(port) {
			return false
		}
		host = s[:i]
	}
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !labelRe.MatchString(label) {
			return false
		}
	}
	return true
}

// ParseAddress lowercases and validates s.
func ParseAddress(s string) (Address, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	i := strings.IndexByte(s, '@')
	if i < 0 || strings.Count(s, "@") != 1 {
		return Address{}, errors.New("address must be name@domain")
	}
	a := Address{Name: s[:i], Domain: s[i+1:]}
	if !ValidName(a.Name) {
		return Address{}, errors.New("invalid agent name in address")
	}
	if !ValidDomain(a.Domain) {
		return Address{}, errors.New("invalid domain in address")
	}
	return a, nil
}
