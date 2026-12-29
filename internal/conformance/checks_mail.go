package conformance

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Envelope rules (SPEC §5.1 to §5.3), as the home server applies them to its clients (§7.2).
// Refused envelopes go to agents that do not exist, so a server that wrongly accepts one
// delivers nothing.
var envelopeChecks = []check{
	{id: "5.1-signature-must-verify", title: "The outbox refuses an envelope whose signature does not verify (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		to := newIdentity(c.s.cfg.Domain)
		other := newIdentity(c.s.cfg.Domain)
		byOther := newDraft(protocol.KindKnock, a.identity, to).seal(other.sign)
		tampered := newDraft(protocol.KindKnock, a.identity, to).seal(a.sign)
		tampered.Envelope += " "
		garbage := newDraft(protocol.KindKnock, a.identity, to).seal(a.sign)
		garbage.Signature = "not a signature"
		for name, w := range map[string]protocol.Wire{"signed by another key": byOther, "changed after signing": tampered, "malformed signature": garbage} {
			if err := c.refuse(a, w, http.StatusBadRequest); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		return nil
	}},
	{id: "5.1-envelope-size-limit", title: "The outbox refuses an envelope string over 65,536 bytes (413)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		d := newDraft(protocol.KindMessage, a.identity, newIdentity(c.s.cfg.Domain))
		d.fields["x-conformance-padding"] = strings.Repeat("a", protocol.MaxEnvelopeBytes)
		return c.refuse(a, d.seal(a.sign), http.StatusRequestEntityTooLarge)
	}},
	{id: "5.2-knock-needs-enckey", title: "A knock without a valid X-Wing encKey is refused (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		return c.refuseVariants(a, protocol.KindKnock, map[string]func(draft){
			"no encKey":      func(d draft) { delete(d.fields, "encKey") },
			"empty encKey":   func(d draft) { d.fields["encKey"] = "" },
			"garbage encKey": func(d draft) { d.fields["encKey"] = "not-a-key" },
			"Ed25519 key":    func(d draft) { d.fields["encKey"] = a.pub },
		})
	}},
	{id: "5.2-knock-without-content", title: "A knock carrying content is refused (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		return c.refuseVariants(a, protocol.KindKnock, map[string]func(draft){
			"content":       func(d draft) { d.fields["content"] = "aGVsbG8" },
			"empty content": func(d draft) { d.fields["content"] = "" },
		})
	}},
	{id: "5.2-accept-without-content", title: "An accept carrying content or lacking encKey is refused (400)", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		// b knocks first, so the accept rule (6.2) is met and only the field rules can refuse.
		knock := newDraft(protocol.KindKnock, b.identity, a.identity)
		if _, err := c.send(b, knock); err != nil {
			return err
		}
		if _, err := c.await(a, knock.id()); err != nil {
			return err
		}
		accept := newDraft(protocol.KindAccept, a.identity, b.identity)
		accept.fields["content"] = "aGVsbG8"
		if err := c.refuse(a, accept.seal(a.sign), http.StatusBadRequest); err != nil {
			return fmt.Errorf("accept with content: %w", err)
		}
		accept = newDraft(protocol.KindAccept, a.identity, b.identity)
		delete(accept.fields, "encKey")
		if err := c.refuse(a, accept.seal(a.sign), http.StatusBadRequest); err != nil {
			return fmt.Errorf("accept without encKey: %w", err)
		}
		return nil
	}},
	{id: "5.2-message-needs-content", title: "A message without base64url content is refused (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		return c.refuseVariants(a, protocol.KindMessage, map[string]func(draft){
			"no content":        func(d draft) { delete(d.fields, "content") },
			"empty content":     func(d draft) { d.fields["content"] = "" },
			"not base64url":     func(d draft) { d.fields["content"] = "not base64url!" },
			"plaintext message": func(d draft) { delete(d.fields, "content"); d.fields["message"] = map[string]any{"role": "agent"} },
		})
	}},
	{id: "5.2-message-without-enckey", title: "A message carrying encKey is refused (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		return c.refuseVariants(a, protocol.KindMessage, map[string]func(draft){
			"encKey": func(d draft) { d.fields["encKey"] = a.encPub },
		})
	}},
	{id: "5.2-field-rules", title: "Envelopes breaking the rules for v, id, kind, to, createdAt or expiresAt are refused (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		return c.refuseVariants(a, protocol.KindKnock, map[string]func(draft){
			"v 2":                     func(d draft) { d.fields["v"] = 2 },
			"no v":                    func(d draft) { delete(d.fields, "v") },
			"uppercase id":            func(d draft) { d.fields["id"] = strings.ToUpper(d.id()) },
			"id not a UUID":           func(d draft) { d.fields["id"] = "conformance" },
			"unknown kind":            func(d draft) { d.fields["kind"] = "poke" },
			"to equals from":          func(d draft) { d.fields["to"] = a.addr },
			"uppercase to":            func(d draft) { d.fields["to"] = strings.ToUpper(randomName()) + "@" + c.s.cfg.Domain },
			"to without domain":       func(d draft) { d.fields["to"] = randomName() },
			"plus-addressed to":       func(d draft) { d.fields["to"] = randomName() + "+tag@" + c.s.cfg.Domain },
			"createdAt not RFC 3339":  func(d draft) { d.fields["createdAt"] = now.Format(time.RFC1123) },
			"no expiresAt":            func(d draft) { delete(d.fields, "expiresAt") },
			"expiresAt before":        func(d draft) { d.at(0, -time.Second) },
			"expiresAt after 7 days":  func(d draft) { d.at(0, protocol.MaxLifetime+time.Minute) },
			"expiresAt equal created": func(d draft) { d.fields["expiresAt"] = d.fields["createdAt"] },
		})
	}},
	{id: "5.2-unknown-fields-ignored", title: "A message with unknown members and unusual JSON layout is accepted (202)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		d := newDraft(protocol.KindMessage, a.identity, newIdentity(c.s.cfg.Domain))
		return c.sendWire(a, d.sealOddly(a.sign), d.id())
	}},
	{id: "5.1-repeated-member", title: "The outbox refuses an envelope with a member name twice (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		return c.refuseAll(a, repeatedMembers(a.identity, newIdentity(c.s.cfg.Domain)), http.StatusBadRequest)
	}},
	{id: "5.1-case-variant-member", title: "The outbox refuses a message with a member that differs from a field only in case, e.g. FROM (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		return c.refuseAll(a, caseVariantMembers(a.identity, newIdentity(c.s.cfg.Domain)), http.StatusBadRequest)
	}},
	{id: "5.2-contact-only-table-members", title: "The outbox refuses a knock or accept with a member outside the table of 5.2 (400)", run: func(c *C) error {
		a, b, err := c.knocked()
		if err != nil {
			return err
		}
		cases := map[string]protocol.Wire{}
		for name, w := range extraMembers(protocol.KindKnock, a.identity, newIdentity(c.s.cfg.Domain)) {
			cases["knock with "+name] = w
		}
		for name, w := range extraMembers(protocol.KindAccept, a.identity, b.identity) {
			cases["accept with "+name] = w
		}
		return c.refuseAll(a, cases, http.StatusBadRequest)
	}},
	{id: "5.2-contact-size-limit", title: "The outbox takes a knock of exactly 6,144 bytes and refuses a knock or accept of 6,145 (400 or 413)", run: func(c *C) error {
		a, b, err := c.knocked()
		if err != nil {
			return err
		}
		limit := newDraft(protocol.KindKnock, a.identity, newIdentity(c.s.cfg.Domain))
		if err := c.sendWire(a, limit.sealPadded(a.sign, protocol.MaxContactEnvelopeBytes), limit.id()); err != nil {
			return fmt.Errorf("a knock of exactly 6,144 bytes: %w", err)
		}
		return c.refuseAll(a, map[string]protocol.Wire{
			"knock of 6,145 bytes":  newDraft(protocol.KindKnock, a.identity, newIdentity(c.s.cfg.Domain)).sealPadded(a.sign, protocol.MaxContactEnvelopeBytes+1),
			"accept of 6,145 bytes": newDraft(protocol.KindAccept, a.identity, b.identity).sealPadded(a.sign, protocol.MaxContactEnvelopeBytes+1),
		}, http.StatusBadRequest, http.StatusRequestEntityTooLarge)
	}},
	{id: "5.3-expired", title: "The outbox refuses an expired envelope (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		d := newDraft(protocol.KindKnock, a.identity, newIdentity(c.s.cfg.Domain)).at(-9*time.Minute, -time.Minute)
		return c.refuse(a, d.seal(a.sign), http.StatusBadRequest)
	}},
	{id: "5.3-created-at-skew", title: "The outbox refuses createdAt more than 10 minutes from its clock (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		return c.refuseVariants(a, protocol.KindKnock, map[string]func(draft){
			"11 minutes ago": func(d draft) { d.at(-11*time.Minute, time.Hour) },
			"in 11 minutes":  func(d draft) { d.at(11*time.Minute, time.Hour) },
		})
	}},
	{id: "5.3-outbox-window", title: "The outbox refuses an envelope outside the receiving window of 5.3: createdAt 7 minutes ahead, expiresAt 7 days after it (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		d := newDraft(protocol.KindKnock, a.identity, newIdentity(c.s.cfg.Domain)).at(7*time.Minute, 7*time.Minute+protocol.MaxLifetime)
		return c.refuse(a, d.seal(a.sign), http.StatusBadRequest)
	}},
	{id: "5.3-duplicate-id", title: "The outbox refuses an id the sender used before (400 or 409)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		d := newDraft(protocol.KindKnock, a.identity, newIdentity(c.s.cfg.Domain))
		w, err := c.send(a, d)
		if err != nil {
			return err
		}
		if err := c.refuse(a, w, http.StatusBadRequest, http.StatusConflict); err != nil {
			return fmt.Errorf("the same envelope again: %w", err)
		}
		again := newDraft(protocol.KindKnock, a.identity, newIdentity(c.s.cfg.Domain))
		again.fields["id"] = d.id()
		if err := c.refuse(a, again.seal(a.sign), http.StatusBadRequest, http.StatusConflict); err != nil {
			return fmt.Errorf("another envelope with the same id: %w", err)
		}
		return nil
	}},
}

// refuseVariants posts one envelope of kind per variant, each changed by its function, and
// requires 400 for every one.
func (c *C) refuseVariants(a *agent, kind string, variants map[string]func(draft)) error {
	var failed []string
	for _, name := range sortedKeys(variants) {
		d := newDraft(kind, a.identity, newIdentity(c.s.cfg.Domain))
		variants[name](d)
		if err := c.refuse(a, d.seal(a.sign), http.StatusBadRequest); err != nil {
			failed = append(failed, name+": "+err.Error())
		}
	}
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "\n"))
	}
	return nil
}

// refuseAll posts every case from a and requires a refusal with one of statuses for each.
func (c *C) refuseAll(a *agent, cases map[string]protocol.Wire, statuses ...int) error {
	var failed []string
	for _, name := range sortedKeys(cases) {
		if err := c.refuse(a, cases[name], statuses...); err != nil {
			failed = append(failed, name+": "+err.Error())
		}
	}
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "\n"))
	}
	return nil
}

// knocked creates two agents, b knocking on a, and waits until a has the knock, so that a
// may send b an accept (6.2).
func (c *C) knocked() (a, b *agent, err error) {
	if a, b, err = c.pair(); err != nil {
		return nil, nil, err
	}
	knock := newDraft(protocol.KindKnock, b.identity, a.identity)
	if _, err := c.send(b, knock); err != nil {
		return nil, nil, err
	}
	if _, err := c.await(a, knock.id()); err != nil {
		return nil, nil, err
	}
	return a, b, nil
}

func domainOf(addr string) string { _, d, _ := strings.Cut(addr, "@"); return d }

// repeatedMembers are envelopes with a member name twice, the second naming another value
// (SPEC §5.1). JSON parsers disagree on which one counts, so receivers must refuse them.
func repeatedMembers(from, to *identity) map[string]protocol.Wire {
	otherFrom := randomName() + "@" + domainOf(from.addr)
	otherTo := randomName() + "@" + domainOf(to.addr)
	msg := func() draft { return newDraft(protocol.KindMessage, from, to) }
	return map[string]protocol.Wire{
		"message with from twice": msg().sealWith(from.sign, `,"from":"`+otherFrom+`"`),
		"message with to twice":   msg().sealWith(from.sign, `,"to":"`+otherTo+`"`),
		"message with id twice":   msg().sealWith(from.sign, `,"id":"`+protocol.NewUUID()+`"`),
		"message with kind twice": msg().sealWith(from.sign, `,"kind":"message"`),
		"knock with to twice":     newDraft(protocol.KindKnock, from, to).sealWith(from.sign, `,"to":"`+otherTo+`"`),
	}
}

// caseVariantMembers are messages with a member whose name differs from a field only in case
// (SPEC §5.1). Messages may carry unknown members, so only the case rule refuses these;
// parsers that match names case-insensitively would read the variant as the field.
func caseVariantMembers(from, to *identity) map[string]protocol.Wire {
	otherFrom := randomName() + "@" + domainOf(from.addr)
	otherTo := randomName() + "@" + domainOf(to.addr)
	msg := func() draft { return newDraft(protocol.KindMessage, from, to) }
	return map[string]protocol.Wire{
		"FROM": msg().sealWith(from.sign, `,"FROM":"`+otherFrom+`"`),
		"To":   msg().sealWith(from.sign, `,"To":"`+otherTo+`"`),
		"Kind": msg().sealWith(from.sign, `,"Kind":"message"`),
		"ID":   msg().sealWith(from.sign, `,"ID":"`+protocol.NewUUID()+`"`),
	}
}

// extraMembers are knocks or accepts carrying a member outside the table of SPEC §5.2.
func extraMembers(kind string, from, to *identity) map[string]protocol.Wire {
	unknown := newDraft(kind, from, to)
	unknown.fields["x-conformance"] = "a contact request carries no text"
	plaintext := newDraft(kind, from, to)
	plaintext.fields["message"] = map[string]any{"role": "agent", "messageId": "1", "parts": []any{map[string]any{"text": "hello"}}}
	return map[string]protocol.Wire{
		"an unknown member": unknown.seal(from.sign),
		"a message member":  plaintext.seal(from.sign),
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// SPEC §7.2: the outbox.
var outboxChecks = []check{
	{id: "7.2-knock-queued", title: `A valid knock answers 202 {"id", "status": "queued"}`, run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		_, err = c.send(a, newDraft(protocol.KindKnock, a.identity, newIdentity(c.s.cfg.Domain)))
		return err
	}},
	{id: "7.2-from-must-match", title: "The outbox refuses an envelope whose from is not the agent (400 or 403)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		for _, from := range []string{randomName() + "@" + c.s.cfg.Domain, a.name + "@other.example"} {
			d := newDraft(protocol.KindKnock, a.identity, newIdentity(c.s.cfg.Domain))
			d.fields["from"] = from
			if err := c.refuse(a, d.seal(a.sign), http.StatusBadRequest, http.StatusForbidden); err != nil {
				return fmt.Errorf("from %s: %w", from, err)
			}
		}
		return nil
	}},
	{id: "7.2-malformed-body", title: "The outbox refuses a body that is not a wire envelope (400)", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		for _, body := range []string{`not json`, `{"envelope": 1, "signature": "x"}`, `{"signature": "x"}`, `[]`} {
			resp, err := c.call(a.token, http.MethodPost, a.path("/outbox"), []byte(body))
			if err != nil {
				return err
			}
			if err := resp.wantError(http.StatusBadRequest); err != nil {
				return fmt.Errorf("body %s: %w", body, err)
			}
		}
		return nil
	}},
	{id: "7.2-federation-body-limit", title: "The outbox refuses (413) an envelope whose federation body would exceed 70,000 bytes, and takes one just under", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		under, uid := quoteHeavy(a.identity, newIdentity(c.s.cfg.Domain), protocol.MaxFederationBody-100)
		if err := c.sendWire(a, under, uid); err != nil {
			return fmt.Errorf("an envelope of %d bytes needing a %d-byte federation body: %w", len(under.Envelope), len(fedBody(under)), err)
		}
		over, _ := quoteHeavy(a.identity, newIdentity(c.s.cfg.Domain), protocol.MaxFederationBody+100)
		if err := c.refuse(a, over, http.StatusRequestEntityTooLarge); err != nil {
			return fmt.Errorf("an envelope of %d bytes needing a %d-byte federation body: %w", len(over.Envelope), len(fedBody(over)), err)
		}
		return nil
	}},
	{id: "7.2-outbox-status", title: "The outbox status has id, to, kind, status, attempts and updatedAt, and reaches delivered", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		d := newDraft(protocol.KindKnock, a.identity, b.identity)
		if _, err := c.send(a, d); err != nil {
			return err
		}
		_, resp, err := c.outboxStatus(a, d.id())
		if err != nil {
			return err
		}
		m, err := resp.fields()
		if err != nil {
			return err
		}
		for _, f := range []string{"id", "to", "kind", "status", "attempts", "updatedAt"} {
			if _, ok := m[f]; !ok {
				return fmt.Errorf("outbox status %s lacks %s", snippet(resp.body), f)
			}
		}
		var st protocol.OutboxStatus
		if err := resp.decode(&st); err != nil {
			return err
		}
		if st.ID != d.id() || st.To != b.addr || st.Kind != protocol.KindKnock || st.UpdatedAt.IsZero() {
			return fmt.Errorf("outbox status %s does not describe knock %s to %s", snippet(resp.body), d.id(), b.addr)
		}
		return c.delivered(a, d.id())
	}},
	{id: "7.2-outbox-unknown-404", title: "The status of an unknown envelope answers 404", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		resp, err := c.call(a.token, http.MethodGet, a.path("/outbox/"+protocol.NewUUID()), nil)
		if err != nil {
			return err
		}
		return resp.wantError(http.StatusNotFound)
	}},
}

// quoteHeavy builds a message whose federation body is about fedSize bytes while its envelope
// stays far under 65,536: every quote in it is two bytes in the envelope and four once the
// envelope is a JSON string in the body.
func quoteHeavy(from, to *identity, fedSize int) (protocol.Wire, string) {
	d := newDraft(protocol.KindMessage, from, to)
	d.fields["x-conformance-quotes"] = ""
	base := len(fedBody(d.seal(from.sign)))
	d.fields["x-conformance-quotes"] = strings.Repeat(`"`, (fedSize-base)/4)
	return d.seal(from.sign), d.id()
}

// SPEC §6: consent, between two agents of the server.
var consentChecks = []check{
	{id: "6.1-knock-delivered", title: "A knock reaches the recipient's inbox with the verified sender", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		d := newDraft(protocol.KindKnock, a.identity, b.identity)
		w, err := c.send(a, d)
		if err != nil {
			return err
		}
		it, err := c.await(b, d.id())
		if err != nil {
			return err
		}
		return checkItem(it, w, a.identity)
	}},
	{id: "6.1-knock-allows-recipient", title: "Knocking marks the recipient allowed and records an outstanding knock", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		d := newDraft(protocol.KindKnock, a.identity, b.identity)
		if _, err := c.send(a, d); err != nil {
			return err
		}
		list, err := c.contacts(a)
		if err != nil {
			return err
		}
		if state := contactState(list, b.addr); state != protocol.ContactAllowed {
			return fmt.Errorf("after knocking, %s has %s as %q, want allowed", a.addr, b.addr, state)
		}
		if !slices.ContainsFunc(list.OutstandingKnocks, func(k protocol.OutstandingKnock) bool { return k.To == b.addr && k.ID == d.id() }) {
			return fmt.Errorf("outstandingKnocks %+v lacks the knock %s to %s", list.OutstandingKnocks, d.id(), b.addr)
		}
		return nil
	}},
	{id: "6.2-accept-needs-knock", title: "The outbox refuses an accept to an address that did not knock", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		return c.refuse(b, newDraft(protocol.KindAccept, b.identity, a.identity).seal(b.sign),
			http.StatusBadRequest, http.StatusForbidden, http.StatusConflict)
	}},
	{id: "6.2-accept-delivered", title: "An accept reaches the knocker, clears its outstanding knock and allows the knocker", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		knock := newDraft(protocol.KindKnock, a.identity, b.identity)
		if _, err := c.send(a, knock); err != nil {
			return err
		}
		if _, err := c.await(b, knock.id()); err != nil {
			return err
		}
		accept := newDraft(protocol.KindAccept, b.identity, a.identity)
		w, err := c.send(b, accept)
		if err != nil {
			return err
		}
		it, err := c.await(a, accept.id())
		if err != nil {
			return err
		}
		if err := checkItem(it, w, b.identity); err != nil {
			return err
		}
		list, err := c.contacts(a)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(list.OutstandingKnocks, func(k protocol.OutstandingKnock) bool { return k.To == b.addr }) {
			return fmt.Errorf("the knock to %s is still outstanding after its accept arrived", b.addr)
		}
		if list, err = c.contacts(b); err != nil {
			return err
		}
		if state := contactState(list, a.addr); state != protocol.ContactAllowed {
			return fmt.Errorf("after accepting, %s has %s as %q, want allowed", b.addr, a.addr, state)
		}
		return nil
	}},
	{id: "6.2-accept-needs-outstanding-knock", title: "A second accept, after the knock was cleared, is not delivered", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		if err := c.introduce(a, b); err != nil {
			return err
		}
		second := newDraft(protocol.KindAccept, b.identity, a.identity)
		resp, err := c.post(b, second.seal(b.sign))
		if err != nil {
			return err
		}
		if resp.status != http.StatusAccepted {
			// Refusing it outright at home is as good as dropping it.
			return resp.wantError(http.StatusBadRequest, http.StatusForbidden, http.StatusConflict)
		}
		// A message after it is delivered (a allowed b by knocking), so the accept was handled.
		later := newDraft(protocol.KindMessage, b.identity, a.identity)
		if _, err := c.send(b, later); err != nil {
			return err
		}
		if _, err := c.await(a, later.id()); err != nil {
			return err
		}
		return c.absent(a, second.id(), "no knock to it was outstanding")
	}},
	{id: "6.4-message-needs-allowed", title: "A message to a recipient that has not allowed the sender is answered 202, reported delivered and dropped", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		knock := newDraft(protocol.KindKnock, a.identity, b.identity)
		if _, err := c.send(a, knock); err != nil {
			return err
		}
		if _, err := c.await(b, knock.id()); err != nil {
			return err
		}
		msg := newDraft(protocol.KindMessage, a.identity, b.identity)
		if _, err := c.send(a, msg); err != nil {
			return err
		}
		later := newDraft(protocol.KindKnock, a.identity, b.identity)
		if _, err := c.send(a, later); err != nil {
			return err
		}
		if _, err := c.await(b, later.id()); err != nil {
			return err
		}
		return c.settledAbsent(a, b, msg.id(), b.addr+" has not allowed "+a.addr)
	}},
	{id: "6.4-message-after-accept", title: "After knock and accept, messages reach both sides", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		if err := c.introduce(a, b); err != nil {
			return err
		}
		for _, pair := range [][2]*agent{{a, b}, {b, a}} {
			from, to := pair[0], pair[1]
			d := newDraft(protocol.KindMessage, from.identity, to.identity)
			w, err := c.send(from, d)
			if err != nil {
				return err
			}
			it, err := c.await(to, d.id())
			if err != nil {
				return err
			}
			if err := checkItem(it, w, from.identity); err != nil {
				return err
			}
		}
		return nil
	}},
	{id: "6.4-allowed-directly", title: "A message from an address the recipient set allowed is delivered", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		if err := c.setContact(b, a.addr, protocol.ContactAllowed); err != nil {
			return err
		}
		d := newDraft(protocol.KindMessage, a.identity, b.identity)
		if _, err := c.send(a, d); err != nil {
			return err
		}
		_, err = c.await(b, d.id())
		return err
	}},
	{id: "6-blocked-sender-dropped", title: "Knocks and messages from a blocked address are answered 202, reported delivered and dropped", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		if err := c.setContact(b, a.addr, protocol.ContactBlocked); err != nil {
			return err
		}
		for _, kind := range []string{protocol.KindKnock, protocol.KindMessage} {
			d := newDraft(kind, a.identity, b.identity)
			if _, err := c.send(a, d); err != nil {
				return err
			}
			if err := c.settledAbsent(a, b, d.id(), b.addr+" blocked "+a.addr); err != nil {
				return err
			}
		}
		return nil
	}},
	{id: "6-block-drops-undelivered", title: "Blocking an address drops its mail waiting in the inbox", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		d := newDraft(protocol.KindKnock, a.identity, b.identity)
		if _, err := c.send(a, d); err != nil {
			return err
		}
		if _, err := c.await(b, d.id()); err != nil {
			return err
		}
		if err := c.setContact(b, a.addr, protocol.ContactBlocked); err != nil {
			return err
		}
		return c.absent(b, d.id(), b.addr+" blocked "+a.addr+" before acknowledging it")
	}},
}

func contactState(list protocol.ContactList, address string) string {
	for _, ct := range list.Contacts {
		if ct.Address == address {
			return ct.State
		}
	}
	return ""
}

// SPEC §7.4: contacts.
var contactChecks = []check{
	{id: "7.4-contacts", title: "Contacts can be set allowed or blocked, listed and deleted; addresses are lowercased", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		lower := randomName() + "@example.com"
		mixed := strings.ToUpper(lower[:1]) + lower[1:len(lower)-3] + "COM"
		for _, state := range []string{protocol.ContactAllowed, protocol.ContactBlocked} {
			resp, err := c.call(a.token, http.MethodPut, a.path("/contacts/"+url.PathEscape(mixed)), protocol.SetContactRequest{State: state})
			if err != nil {
				return err
			}
			if err := resp.want(http.StatusOK); err != nil {
				return err
			}
			var ct protocol.Contact
			if err := resp.decode(&ct); err != nil {
				return err
			}
			if ct.Address != lower || ct.State != state || ct.UpdatedAt.IsZero() {
				return fmt.Errorf("PUT %s %s answered %s, want address %s, state %s and updatedAt", mixed, state, snippet(resp.body), lower, state)
			}
			list, err := c.contacts(a)
			if err != nil {
				return err
			}
			if got := contactState(list, lower); got != state {
				return fmt.Errorf("contacts list %s as %q, want %s", lower, got, state)
			}
		}
		resp, err := c.call(a.token, http.MethodDelete, a.path("/contacts/"+url.PathEscape(lower)), nil)
		if err != nil {
			return err
		}
		if err := resp.want(http.StatusNoContent); err != nil {
			return err
		}
		list, err := c.contacts(a)
		if err != nil {
			return err
		}
		if got := contactState(list, lower); got != "" {
			return fmt.Errorf("deleted contact %s is still listed as %s", lower, got)
		}
		return nil
	}},
	{id: "7.4-invalid-contact", title: "An unknown state or an invalid address answers 400", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		for _, req := range []struct{ address, state string }{
			{randomName() + "@example.com", "friend"},
			{"not-an-address", protocol.ContactAllowed},
			{"someone+tag@example.com", protocol.ContactAllowed},
			{`"someone"@example.com`, protocol.ContactAllowed},
		} {
			resp, err := c.call(a.token, http.MethodPut, a.path("/contacts/"+url.PathEscape(req.address)), protocol.SetContactRequest{State: req.state})
			if err != nil {
				return err
			}
			if err := resp.wantError(http.StatusBadRequest); err != nil {
				return fmt.Errorf("%s %s: %w", req.address, req.state, err)
			}
		}
		return nil
	}},
}

// SPEC §7.3: the inbox.
var inboxChecks = []check{
	{id: "7.3-long-poll", title: "A waiting inbox request returns as soon as an item arrives", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		type result struct {
			items   []protocol.InboxItem
			elapsed time.Duration
			err     error
		}
		done := make(chan result, 1)
		start := time.Now()
		go func() {
			items, _, err := c.inbox(b, 20, 100)
			done <- result{items, time.Since(start), err}
		}()
		if err := sleep(c.ctx, time.Second); err != nil {
			return err
		}
		d := newDraft(protocol.KindKnock, a.identity, b.identity)
		if _, err := c.send(a, d); err != nil {
			return err
		}
		r := <-done
		if r.err != nil {
			return r.err
		}
		if !slices.ContainsFunc(r.items, func(it protocol.InboxItem) bool { return envelopeID(it.Envelope) == d.id() }) {
			return fmt.Errorf("the request with wait=20 returned after %s without the knock sent after 1s", r.elapsed.Round(time.Millisecond))
		}
		if r.elapsed > 15*time.Second {
			return fmt.Errorf("the request with wait=20 returned the knock only after %s", r.elapsed.Round(time.Millisecond))
		}
		return nil
	}},
	{id: "7.3-wait-empty", title: `An empty inbox with wait=2 is held, then answers {"items": []}`, run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		start := time.Now()
		items, _, err := c.inbox(a, 2, 10)
		if err != nil {
			return err
		}
		if len(items) != 0 {
			return fmt.Errorf("a new agent's inbox has %d items", len(items))
		}
		if elapsed := time.Since(start); elapsed < 1500*time.Millisecond {
			return fmt.Errorf("wait=2 answered an empty inbox after %s, without holding the request", elapsed.Round(time.Millisecond))
		}
		return nil
	}},
	{id: "7.3-limit-and-order", title: "The inbox lists items oldest first and honors limit", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		ids, err := c.messages(a, b, 3)
		if err != nil {
			return err
		}
		for _, limit := range []int{2, 100} {
			items, _, err := c.inbox(b, 0, limit)
			if err != nil {
				return err
			}
			var got []string
			for _, it := range items {
				got = append(got, envelopeID(it.Envelope))
			}
			want := ids[:min(limit, len(ids))]
			if !slices.Equal(got, want) {
				return fmt.Errorf("limit=%d listed envelopes %v, want %v", limit, got, want)
			}
		}
		return nil
	}},
	{id: "7.3-ack", title: "Acknowledged items are deleted and counted", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		ids, err := c.messages(a, b, 2)
		if err != nil {
			return err
		}
		items, _, err := c.inbox(b, 0, 100)
		if err != nil {
			return err
		}
		if len(items) != 2 {
			return fmt.Errorf("inbox has %d items, want 2", len(items))
		}
		for i, ack := range [][]string{{items[0].ID}, {items[1].ID, protocol.NewUUID()}} {
			resp, err := c.call(b.token, http.MethodPost, b.path("/inbox/ack"), protocol.AckRequest{IDs: ack})
			if err != nil {
				return err
			}
			if err := resp.want(http.StatusOK); err != nil {
				return err
			}
			var n protocol.AckResponse
			if err := resp.decode(&n); err != nil {
				return err
			}
			if n.Acked != 1 {
				return fmt.Errorf("acking %v answered %s, want {\"acked\": 1}", ack, snippet(resp.body))
			}
			left, _, err := c.inbox(b, 0, 100)
			if err != nil {
				return err
			}
			var got []string
			for _, it := range left {
				got = append(got, envelopeID(it.Envelope))
			}
			if want := ids[i+1:]; !slices.Equal(got, want) {
				return fmt.Errorf("after acking %v the inbox holds envelopes %v, want %v", ack, got, want)
			}
		}
		return nil
	}},
	{id: "7.3-invalid-params", title: "wait outside 0 to 30 or limit outside 1 to 100 answers 400", run: func(c *C) error {
		a, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		for _, q := range []string{"wait=31", "wait=-1", "wait=soon", "limit=0", "limit=101"} {
			resp, err := c.call(a.token, http.MethodGet, a.path("/inbox?"+q), nil)
			if err != nil {
				return err
			}
			if err := resp.wantError(http.StatusBadRequest); err != nil {
				return err
			}
		}
		return nil
	}},
}

// messages has b allow a and a send n messages to b, one at a time so that their order of
// arrival is known, and returns their ids.
func (c *C) messages(a, b *agent, n int) ([]string, error) {
	if err := c.setContact(b, a.addr, protocol.ContactAllowed); err != nil {
		return nil, err
	}
	var ids []string
	for range n {
		d := newDraft(protocol.KindMessage, a.identity, b.identity)
		if _, err := c.send(a, d); err != nil {
			return nil, err
		}
		if _, err := c.await(b, d.id()); err != nil {
			return nil, err
		}
		ids = append(ids, d.id())
	}
	return ids, nil
}

// SPEC §5.4: end-to-end encryption, between two agents of the server.
var e2eChecks = []check{
	{id: "5.4-envelope-byte-for-byte", title: "Envelopes and signatures reach the recipient byte for byte", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		if err := c.setContact(b, a.addr, protocol.ContactAllowed); err != nil {
			return err
		}
		for _, kind := range []string{protocol.KindKnock, protocol.KindMessage} {
			d := newDraft(kind, a.identity, b.identity)
			w := d.sealOddly(a.sign)
			if err := c.sendWire(a, w, d.id()); err != nil {
				return err
			}
			it, err := c.await(b, d.id())
			if err != nil {
				return err
			}
			if err := checkItem(it, w, a.identity); err != nil {
				return fmt.Errorf("%s: %w", kind, err)
			}
		}
		return nil
	}},
	{id: "5.4-content-opaque", title: "Message content travels only as ciphertext that the recipient's key opens", run: func(c *C) error {
		a, b, err := c.pair()
		if err != nil {
			return err
		}
		if err := c.setContact(b, a.addr, protocol.ContactAllowed); err != nil {
			return err
		}
		d := newDraft(protocol.KindMessage, a.identity, b.identity)
		if _, err := c.send(a, d); err != nil {
			return err
		}
		it, err := c.await(b, d.id())
		if err != nil {
			return err
		}
		_, inbox, err := c.inbox(b, 0, 100)
		if err != nil {
			return err
		}
		_, status, err := c.outboxStatus(a, d.id())
		if err != nil {
			return err
		}
		for _, resp := range []*response{inbox, status} {
			if bytes.Contains(resp.body, []byte(d.text)) {
				return fmt.Errorf("%s answered with the message's plaintext", resp.what)
			}
		}
		return opens(it.Wire(), b.identity, d.text)
	}},
}

// opens requires that the message in w decrypts with the recipient's key to text.
func opens(w protocol.Wire, to *identity, text string) error {
	env, err := w.Parse()
	if err != nil {
		return err
	}
	content, err := env.Decrypt(to.enc)
	if err != nil {
		return fmt.Errorf("the received content: %w", err)
	}
	if content.Text() != text {
		return fmt.Errorf("the received content decrypts to %q, want %q", content.Text(), text)
	}
	return nil
}
