package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
)

const (
	// WellKnownPath is the discovery document's path on a domain (SPEC §3).
	WellKnownPath = "/.well-known/mailmaxxing"
	// SignatureHeader carries the sending server's signature (SPEC §9).
	SignatureHeader = "Mailmaxxing-Signature"
	federationLabel = "mailmaxxing-federation/0.2"
)

// Discovery is the document served at WellKnownPath.
type Discovery struct {
	Protocol   string      `json:"protocol"`
	API        string      `json:"api"`
	ServerKeys []ServerKey `json:"serverKeys"`
}

// ServerKey is one key a server signs federation requests with.
type ServerKey struct {
	KID       string `json:"kid"`
	PublicKey string `json:"publicKey"`
}

// Key returns the decoded key named kid.
func (d Discovery) Key(kid string) (ed25519.PublicKey, error) {
	for _, k := range d.ServerKeys {
		if k.KID == kid {
			return DecodePublicKey(k.PublicKey)
		}
	}
	return nil, errors.New("unknown server key id")
}

// FederationSigningBytes is the string a sending server signs (SPEC §9).
func FederationSigningBytes(path, recipientDomain, date string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(strings.Join([]string{federationLabel, http.MethodPost, path, recipientDomain, date, hex.EncodeToString(sum[:])}, "\n"))
}

// SignFederationRequest sets Date and the signature header on a delivery request.
func SignFederationRequest(req *http.Request, body []byte, recipientDomain, senderDomain, kid string, key ed25519.PrivateKey, now time.Time) {
	date := now.UTC().Format(http.TimeFormat)
	req.Header.Set("Date", date)
	sig := ed25519.Sign(key, FederationSigningBytes(req.URL.EscapedPath(), recipientDomain, date, body))
	req.Header.Set(SignatureHeader, `domain="`+senderDomain+`", kid="`+kid+`", sig="`+EncodeSignature(sig)+`"`)
}

// FederationSignature is a parsed signature header.
type FederationSignature struct {
	Domain string
	KID    string
	Sig    []byte
}

// ParseSignatureHeader reads `domain="…", kid="…", sig="…"`.
func ParseSignatureHeader(h string) (FederationSignature, error) {
	values := map[string]string{}
	for _, item := range strings.Split(h, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(item), "=")
		if !ok || len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
			return FederationSignature{}, errors.New("malformed " + SignatureHeader + " header")
		}
		if _, dup := values[k]; dup {
			return FederationSignature{}, errors.New("repeated parameter in " + SignatureHeader)
		}
		values[k] = v[1 : len(v)-1]
	}
	if !ValidDomain(values["domain"]) || values["kid"] == "" {
		return FederationSignature{}, errors.New(SignatureHeader + " needs a valid domain and kid")
	}
	sig, err := DecodeSignature(values["sig"])
	if err != nil {
		return FederationSignature{}, err
	}
	return FederationSignature{Domain: values["domain"], KID: values["kid"], Sig: sig}, nil
}

// CheckFederationDate checks the Date header is within MaxFederationSkew of now.
func CheckFederationDate(date string, now time.Time) error {
	t, err := http.ParseTime(date)
	if err != nil {
		return errors.New("missing or malformed Date header")
	}
	if d := now.Sub(t); d > MaxFederationSkew || d < -MaxFederationSkew {
		return errors.New("Date header is too far from the server's clock")
	}
	return nil
}

// VerifyFederation checks a parsed signature against the request it came with.
func VerifyFederation(sig FederationSignature, key ed25519.PublicKey, path, recipientDomain, date string, body []byte) error {
	if !ed25519.Verify(key, FederationSigningBytes(path, recipientDomain, date, body), sig.Sig) {
		return errors.New("federation signature does not verify")
	}
	return nil
}
