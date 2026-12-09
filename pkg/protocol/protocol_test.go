package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParseAddress(t *testing.T) {
	for in, want := range map[string]string{
		"Assistant@Example.COM":   "assistant@example.com",
		"a@localhost:8701":        "a@localhost:8701",
		" bob-2@mail.example.io ": "bob-2@mail.example.io",
	} {
		got, err := ParseAddress(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseAddress(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "a", "@x.com", "a@", "-a@x.com", "a-@x.com", "a+b@x.com", "a@b@x.com",
		"a@x..com", "a@x.com:0", "a@x.com:070", "a@x.com:99999", "a.b@x.com", strings.Repeat("a", 65) + "@x.com"} {
		if _, err := ParseAddress(in); err == nil {
			t.Errorf("ParseAddress(%q) accepted", in)
		}
	}
}

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func testMessage(now time.Time) Envelope {
	return Envelope{
		ID: NewUUID(), Kind: KindMessage, From: "alice@a.test", To: "bob@b.test",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), ThreadID: NewUUID(), Audience: AudienceAgent,
		Message: &Message{Role: RoleUser, MessageID: "m1", Parts: []Part{TextPart("hello")}},
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	pub, priv := testKey(t)
	now := time.Now()
	wire, err := Seal(testMessage(now), priv)
	if err != nil {
		t.Fatal(err)
	}
	env, err := wire.Open(pub, now)
	if err != nil {
		t.Fatal(err)
	}
	if env.Text() != "hello" || env.From != "alice@a.test" || env.V != 1 {
		t.Fatalf("round trip lost data: %+v", env)
	}
	if err := env.CheckFresh(now.Add(11 * time.Minute)); err == nil {
		t.Fatal("stale createdAt accepted")
	}
}

func TestOpenRejects(t *testing.T) {
	pub, priv := testKey(t)
	otherPub, _ := testKey(t)
	now := time.Now()
	wire, err := Seal(testMessage(now), priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.Open(otherPub, now); err == nil {
		t.Error("wrong key accepted")
	}
	tampered := wire
	tampered.Envelope = strings.Replace(wire.Envelope, "hello", "hellO", 1)
	if _, err := tampered.Open(pub, now); err == nil {
		t.Error("tampered envelope accepted")
	}
	if _, err := wire.Open(pub, now.Add(2*time.Hour)); err == nil {
		t.Error("expired envelope accepted")
	}
}

// signRaw signs arbitrary envelope JSON, to test what a hostile sender could send.
func signRaw(priv ed25519.PrivateKey, raw string) Wire {
	return Wire{Envelope: raw, Signature: EncodeSignature(ed25519.Sign(priv, []byte(raw)))}
}

func TestStructureRules(t *testing.T) {
	pub, priv := testKey(t)
	now := time.Now().UTC()
	created, expires := now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339)
	base := `"v":1,"id":"` + NewUUID() + `","from":"alice@a.test","to":"bob@b.test","createdAt":"` + created + `","expiresAt":"` + expires + `"`
	msg := `"threadId":"` + NewUUID() + `","audience":"agent","message":{"role":"user","messageId":"m","parts":[{"text":"x"}]}`
	ok := map[string]string{
		"knock":         `{` + base + `,"kind":"knock"}`,
		"message":       `{` + base + `,"kind":"message",` + msg + `}`,
		"data part":     `{` + base + `,"kind":"message","threadId":"` + NewUUID() + `","audience":"person","message":{"role":"agent","messageId":"m","parts":[{"data":null}]}}`,
		"unknown field": `{` + base + `,"kind":"knock","future":1}`,
	}
	for name, raw := range ok {
		if _, err := signRaw(priv, raw).Open(pub, now); err != nil {
			t.Errorf("%s rejected: %v", name, err)
		}
	}
	bad := map[string]string{
		"knock with null message": `{` + base + `,"kind":"knock","message":null}`,
		"knock with empty thread": `{` + base + `,"kind":"knock","threadId":""}`,
		"accept with content":     `{` + base + `,"kind":"accept",` + msg + `}`,
		"unknown kind":            `{` + base + `,"kind":"spam"}`,
		"text and data":           `{` + base + `,"kind":"message","threadId":"` + NewUUID() + `","audience":"agent","message":{"role":"user","messageId":"m","parts":[{"text":"x","data":1}]}}`,
		"no parts":                `{` + base + `,"kind":"message","threadId":"` + NewUUID() + `","audience":"agent","message":{"role":"user","messageId":"m","parts":[]}}`,
		"bad audience":            `{` + base + `,"kind":"message","threadId":"` + NewUUID() + `","audience":"model","message":{"role":"user","messageId":"m","parts":[{"text":"x"}]}}`,
		"uppercase from":          strings.Replace(`{`+base+`,"kind":"knock"}`, "alice@a.test", "Alice@a.test", 1),
		"too long":                `{"v":1,"id":"` + NewUUID() + `","kind":"knock","from":"alice@a.test","to":"bob@b.test","createdAt":"` + created + `","expiresAt":"` + now.Add(8*24*time.Hour).Format(time.RFC3339) + `"}`,
		"trailing data":           `{` + base + `,"kind":"knock"} {}`,
	}
	for name, raw := range bad {
		if _, err := signRaw(priv, raw).Open(pub, now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEnvelopeSizeLimit(t *testing.T) {
	_, priv := testKey(t)
	env := testMessage(time.Now())
	env.Message.Parts = []Part{TextPart(strings.Repeat("x", MaxEnvelopeBytes))}
	if _, err := Seal(env, priv); err == nil {
		t.Fatal("oversized envelope sealed")
	}
}

func TestFederationSignature(t *testing.T) {
	pub, priv := testKey(t)
	body, _ := json.Marshal(Wire{Envelope: "{}", Signature: "x"})
	now := time.Now()
	req, _ := http.NewRequest(http.MethodPost, "https://mail.b.test/mailmaxxing/v0/federation/inbox", nil)
	SignFederationRequest(req, body, "b.test", "a.test", "k1", priv, now)
	sig, err := ParseSignatureHeader(req.Header.Get(SignatureHeader))
	if err != nil || sig.Domain != "a.test" || sig.KID != "k1" {
		t.Fatalf("parse: %+v %v", sig, err)
	}
	date := req.Header.Get("Date")
	if err := CheckFederationDate(date, now); err != nil {
		t.Fatal(err)
	}
	if err := VerifyFederation(sig, pub, "/mailmaxxing/v0/federation/inbox", "b.test", date, body); err != nil {
		t.Fatal(err)
	}
	// Any change to path, recipient, date or body breaks it.
	for name, check := range map[string]func() error{
		"path": func() error { return VerifyFederation(sig, pub, "/other", "b.test", date, body) },
		"recipient": func() error {
			return VerifyFederation(sig, pub, "/mailmaxxing/v0/federation/inbox", "c.test", date, body)
		},
		"body": func() error {
			return VerifyFederation(sig, pub, "/mailmaxxing/v0/federation/inbox", "b.test", date, append(body, ' '))
		},
	} {
		if check() == nil {
			t.Errorf("signature survived a changed %s", name)
		}
	}
	if CheckFederationDate(date, now.Add(6*time.Minute)) == nil {
		t.Error("stale Date accepted")
	}
	for _, h := range []string{"", `domain="a.test"`, `domain=a.test, kid="k", sig="x"`, `domain="a.test", domain="b.test", kid="k", sig="x"`} {
		if _, err := ParseSignatureHeader(h); err == nil {
			t.Errorf("header %q accepted", h)
		}
	}
}
