package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"
)

func TestMLDSA65HybridSealAndVerify(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pqPub, pqPriv, err := NewPQSigningKey()
	if err != nil {
		t.Fatal(err)
	}

	// Round-trip key serialization
	pub2, err := DecodePQPublicKey(EncodePQPublicKey(pqPub))
	if err != nil {
		t.Fatalf("decode pq pub: %v", err)
	}
	priv2, err := DecodePQPrivateKey(EncodePQPrivateKey(pqPriv))
	if err != nil {
		t.Fatalf("decode pq priv: %v", err)
	}

	encPriv, err := NewEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	env := Envelope{
		ID:        NewUUID(),
		Kind:      KindAccept,
		From:      "alice@example.com",
		To:        "bob@example.org",
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
		EncKey:    EncodeEncryptionPublicKey(encPriv.PublicKey()),
	}

	wire, err := SealHybrid(env, edPriv, priv2)
	if err != nil {
		t.Fatalf("SealHybrid: %v", err)
	}
	if wire.PQSignature == "" {
		t.Fatal("expected non-empty pqSignature")
	}

	// Wire JSON round-trip preserves pqSignature
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	var wire2 Wire
	if err := json.Unmarshal(raw, &wire2); err != nil {
		t.Fatal(err)
	}

	// Hybrid open succeeds
	got, err := wire2.OpenHybrid(edPub, pub2, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("OpenHybrid: %v", err)
	}
	if got.ID != env.ID {
		t.Fatalf("got id %q want %q", got.ID, env.ID)
	}

	// Backwards-compatible v0.2 Open (Ed25519-only verifier) also succeeds
	if _, err := wire2.Open(edPub, now.Add(time.Minute)); err != nil {
		t.Fatalf("v0.2 Open compat failed: %v", err)
	}

	// Missing PQ signature is rejected when sender has a PQ key
	stripped := wire2
	stripped.PQSignature = ""
	if err := stripped.VerifyHybrid(edPub, pub2); err == nil {
		t.Fatal("expected error when pqSignature is missing for PQ-enabled sender")
	}

	// Tampered PQ signature is rejected
	tampered := wire2
	tampered.PQSignature = "A" + wire2.PQSignature[1:]
	if err := tampered.VerifyHybrid(edPub, pub2); err == nil {
		t.Fatal("expected error on tampered pqSignature")
	}
}
