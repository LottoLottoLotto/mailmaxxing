package conformance

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// SPEC §9: federation, between the server under test and the suite's fake peer domain. IDs
// 9.N-… are about step N of the receiving server's checks.
var federationChecks = []check{
	{id: "9-inbound-knock", needs: needPeer, title: `A knock from another domain is answered 202 {"status": "queued"} and reaches the inbox byte for byte`, run: func(c *C) error {
		r, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		pa := c.s.peer.newAgent(answerAccept)
		d := newDraft(protocol.KindKnock, pa.identity, r.identity)
		w := d.sealOddly(pa.sign)
		if err := c.s.peer.deliver(c.ctx, w); err != nil {
			return err
		}
		it, err := c.await(r, d.id())
		if err != nil {
			return err
		}
		return checkItem(it, w, pa.identity)
	}},
	{id: "9-outbound-signed", needs: needPeer, title: "A knock to another domain arrives signed as §9 says, byte for byte, and its status becomes delivered", run: func(c *C) error {
		r, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		pa := c.s.peer.newAgent(answerAccept)
		d := newDraft(protocol.KindKnock, r.identity, pa.identity)
		w := d.sealOddly(r.sign)
		if err := c.sendWire(r, w, d.id()); err != nil {
			return err
		}
		got, err := c.s.peer.awaitDelivery(c.ctx, d.id(), http.StatusAccepted, c.s.cfg.DeliveryTimeout)
		if err != nil {
			return err
		}
		if got.wire != w {
			return fmt.Errorf("the peer received %+v, want the wire envelope sent, byte for byte: %+v", got.wire, w)
		}
		return c.delivered(r, d.id())
	}},
	{id: "9-federated-conversation", needs: needPeer, title: "Knock out, accept in, then messages both ways arrive and decrypt only with their recipient's key", run: func(c *C) error {
		r, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		p := c.s.peer
		pa := p.newAgent(answerAccept)
		knock := newDraft(protocol.KindKnock, r.identity, pa.identity)
		if _, err := c.send(r, knock); err != nil {
			return err
		}
		if _, err := p.awaitDelivery(c.ctx, knock.id(), http.StatusAccepted, c.s.cfg.DeliveryTimeout); err != nil {
			return err
		}
		accept := newDraft(protocol.KindAccept, pa.identity, r.identity)
		if _, err := c.peerSend(pa, accept, r); err != nil {
			return fmt.Errorf("accept: %w", err)
		}
		in := newDraft(protocol.KindMessage, pa.identity, r.identity)
		if _, err := c.peerSend(pa, in, r); err != nil {
			return fmt.Errorf("message in: %w", err)
		}
		_, inbox, err := c.inbox(r, 0, 100)
		if err != nil {
			return err
		}
		if bytes.Contains(inbox.body, []byte(in.text)) {
			return errors.New("the inbox answered with the message's plaintext")
		}
		it, err := c.await(r, in.id())
		if err != nil {
			return err
		}
		if err := opens(it.Wire(), r.identity, in.text); err != nil {
			return err
		}
		out := newDraft(protocol.KindMessage, r.identity, pa.identity)
		w, err := c.send(r, out)
		if err != nil {
			return err
		}
		got, err := p.awaitDelivery(c.ctx, out.id(), http.StatusAccepted, c.s.cfg.DeliveryTimeout)
		if err != nil {
			return fmt.Errorf("message out: %w", err)
		}
		if got.wire != w {
			return fmt.Errorf("the peer received %+v, want the wire envelope sent, byte for byte: %+v", got.wire, w)
		}
		if bytes.Contains(got.body, []byte(out.text)) {
			return errors.New("the federation request carried the message's plaintext")
		}
		if err := opens(got.wire, pa.identity, out.text); err != nil {
			return err
		}
		return c.delivered(r, out.id())
	}},
	{id: "9-outbound-permanent-failure", needs: needPeer, title: "A 400 from the receiving server is not retried and the status becomes failed with lastError", run: func(c *C) error {
		r, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		pa := c.s.peer.newAgent(answerReject)
		d := newDraft(protocol.KindKnock, r.identity, pa.identity)
		if _, err := c.send(r, d); err != nil {
			return err
		}
		st, err := c.settled(r, d.id(), c.s.cfg.DeliveryTimeout)
		if err != nil {
			return err
		}
		if st.Status != protocol.StatusFailed || st.LastError == "" {
			return fmt.Errorf("outbox status %+v, want failed with a lastError", st)
		}
		if n := len(c.s.peer.deliveries(d.id())); n != 1 {
			return fmt.Errorf("the peer received %d attempts, want exactly 1", n)
		}
		return nil
	}},
	{id: "9-outbound-retry", needs: needPeer, title: "A 503 from the receiving server is retried until delivered", run: func(c *C) error {
		r, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		pa := c.s.peer.newAgent(answerUnavail)
		d := newDraft(protocol.KindKnock, r.identity, pa.identity)
		if _, err := c.send(r, d); err != nil {
			return err
		}
		if _, err := c.s.peer.awaitDelivery(c.ctx, d.id(), http.StatusAccepted, c.s.cfg.RetryTimeout); err != nil {
			return err
		}
		st, err := c.settled(r, d.id(), c.s.cfg.DeliveryTimeout)
		if err != nil {
			return err
		}
		if st.Status != protocol.StatusDelivered || st.Attempts < 2 {
			return fmt.Errorf("outbox status %+v, want delivered after at least 2 attempts", st)
		}
		return nil
	}},
	{id: "9.5-accept-needs-outstanding-knock", needs: needPeer, title: "An accept from another domain without an outstanding knock is answered 202 and dropped", run: func(c *C) error {
		r, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		pa := c.s.peer.newAgent(answerAccept)
		accept := newDraft(protocol.KindAccept, pa.identity, r.identity)
		if err := c.s.peer.deliver(c.ctx, accept.seal(pa.sign)); err != nil {
			return err
		}
		if _, err := c.peerSend(pa, newDraft(protocol.KindKnock, pa.identity, r.identity), r); err != nil {
			return err
		}
		return c.absent(r, accept.id(), r.addr+" never knocked on "+pa.addr)
	}},
	{id: "9.5-message-needs-allowed", needs: needPeer, title: "A message from another domain the recipient has not allowed is answered 202 and dropped", run: func(c *C) error {
		r, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		pa := c.s.peer.newAgent(answerAccept)
		msg := newDraft(protocol.KindMessage, pa.identity, r.identity)
		if err := c.s.peer.deliver(c.ctx, msg.seal(pa.sign)); err != nil {
			return err
		}
		if _, err := c.peerSend(pa, newDraft(protocol.KindKnock, pa.identity, r.identity), r); err != nil {
			return err
		}
		return c.absent(r, msg.id(), r.addr+" has not allowed "+pa.addr)
	}},
	{id: "9.5-blocked-sender", needs: needPeer, title: "A knock from a blocked address on another domain is answered 202 and dropped", run: func(c *C) error {
		r, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		p := c.s.peer
		blocked := p.newAgent(answerAccept)
		if err := c.setContact(r, blocked.addr, protocol.ContactBlocked); err != nil {
			return err
		}
		knock := newDraft(protocol.KindKnock, blocked.identity, r.identity)
		if err := p.deliver(c.ctx, knock.seal(blocked.sign)); err != nil {
			return err
		}
		other := p.newAgent(answerAccept)
		if _, err := c.peerSend(other, newDraft(protocol.KindKnock, other.identity, r.identity), r); err != nil {
			return err
		}
		return c.absent(r, knock.id(), r.addr+" blocked "+blocked.addr)
	}},
	{id: "9.5-duplicate-id", needs: needPeer, title: "A replayed envelope is answered 202 and delivered once, also after it was acknowledged", run: func(c *C) error {
		r, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		p := c.s.peer
		pa := p.newAgent(answerAccept)
		first := newDraft(protocol.KindKnock, pa.identity, r.identity)
		w, err := c.peerSend(pa, first, r)
		if err != nil {
			return err
		}
		if err := p.deliver(c.ctx, w); err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		if _, err := c.peerSend(pa, newDraft(protocol.KindKnock, pa.identity, r.identity), r); err != nil {
			return err
		}
		if n, err := c.count(r, first.id()); err != nil || n != 1 {
			return fmt.Errorf("the inbox holds envelope %s %d times after a replay, want once (%v)", first.id(), n, err)
		}
		items, _, err := c.inbox(r, 0, 100)
		if err != nil {
			return err
		}
		var ids []string
		for _, it := range items {
			ids = append(ids, it.ID)
		}
		if resp, err := c.call(r.token, http.MethodPost, r.path("/inbox/ack"), protocol.AckRequest{IDs: ids}); err != nil {
			return err
		} else if err := resp.want(http.StatusOK); err != nil {
			return err
		}
		if err := p.deliver(c.ctx, w); err != nil {
			return fmt.Errorf("replay after ack: %w", err)
		}
		if _, err := c.peerSend(pa, newDraft(protocol.KindKnock, pa.identity, r.identity), r); err != nil {
			return err
		}
		return c.absent(r, first.id(), "it was replayed after being acknowledged")
	}},

	{id: "9.1-body-too-large", needs: needPeer, title: "A body over 70,000 bytes is refused with 413", run: func(c *C) error {
		pa := c.s.peer.newAgent(answerAccept)
		w, _ := quoteHeavy(pa.identity, newIdentity(c.s.cfg.Domain), protocol.MaxFederationBody+100)
		return c.fedRefuse("a signed body of 70,100 bytes", fedRequest{body: fedBody(w)}, http.StatusRequestEntityTooLarge)
	}},
	{id: "9.1-malformed-body", needs: needPeer, title: "A body that is not a wire envelope is refused with 400", run: func(c *C) error {
		for _, body := range []string{`not json`, `{"envelope": 1, "signature": "x"}`, `{}`, `[]`} {
			if err := c.fedRefuse("body "+body, fedRequest{body: []byte(body)}, http.StatusBadRequest); err != nil {
				return err
			}
		}
		return nil
	}},
	{id: "9.1-malformed-signature-header", needs: needPeer, title: "A missing or malformed Mailmaxxing-Signature header is refused with 400", run: func(c *C) error {
		body := c.peerKnockBody()
		for _, h := range []string{"", "garbage", `domain="` + c.s.peer.domain + `", kid="conformance-1"`, `domain="` + c.s.peer.domain + `", kid="conformance-1", sig="not base64!"`, `domain="Not A Domain", kid="k", sig="` + protocol.EncodeSignature(make([]byte, 64)) + `"`} {
			if err := c.fedRefuse(fmt.Sprintf("header %q", h), fedRequest{body: body, header: new(h)}, http.StatusBadRequest); err != nil {
				return err
			}
		}
		return nil
	}},
	{id: "9.1-malformed-date", needs: needPeer, title: "A Date header that is not an HTTP date is refused with 400", run: func(c *C) error {
		return c.fedRefuse(`Date "yesterday"`, fedRequest{body: c.peerKnockBody(), dateHeader: new("yesterday")}, http.StatusBadRequest)
	}},
	{id: "9.1-missing-date", needs: needPeer, title: "A request without Date is refused (400, or 401 as a Date not within 5 minutes)", run: func(c *C) error {
		return c.fedRefuse("no Date", fedRequest{body: c.peerKnockBody(), dateHeader: new("")}, http.StatusBadRequest, http.StatusUnauthorized)
	}},
	{id: "9.2-date-skew", needs: needPeer, title: "A Date more than 5 minutes from the receiver's clock is refused with 401", run: func(c *C) error {
		for _, skew := range []time.Duration{-6 * time.Minute, 6 * time.Minute} {
			if err := c.fedRefuse(fmt.Sprintf("Date %s away", skew), fedRequest{body: c.peerKnockBody(), date: time.Now().Add(skew)}, http.StatusUnauthorized); err != nil {
				return err
			}
		}
		return nil
	}},
	{id: "9.2-unknown-kid", needs: needPeer, title: "A kid the sender's discovery does not list is refused with 401", run: func(c *C) error {
		return c.fedRefuse("kid unknown", fedRequest{body: c.peerKnockBody(), kid: "conformance-unknown"}, http.StatusUnauthorized)
	}},
	{id: "9.2-bad-signature", needs: needPeer, title: "A request signed with a key the sender does not publish is refused with 401", run: func(c *C) error {
		return c.fedRefuse("signed by an unpublished key", fedRequest{body: c.peerKnockBody(), key: otherKey()}, http.StatusUnauthorized)
	}},
	{id: "9.2-signature-covers-request", needs: needPeer, title: "A signature over another body, path, recipient domain or date is refused with 401", run: func(c *C) error {
		body := c.peerKnockBody()
		for name, f := range map[string]fedRequest{
			"another body":             {body: body, signBody: c.peerKnockBody()},
			"another path":             {body: body, signPath: "/conformance/v0/federation/inbox"},
			"another recipient domain": {body: body, signTo: "other.example"},
			"another date":             {body: body, signDate: new(time.Now().Add(-time.Second).UTC().Format(http.TimeFormat))},
		} {
			if err := c.fedRefuse("signed over "+name, f, http.StatusUnauthorized); err != nil {
				return err
			}
		}
		return nil
	}},
	{id: "9.3-from-domain-mismatch", needs: needPeer, title: "An envelope whose from is not on the signing domain is refused with 400", run: func(c *C) error {
		stranger := newIdentity("other.example")
		w := newDraft(protocol.KindKnock, stranger, newIdentity(c.s.cfg.Domain)).seal(stranger.sign)
		return c.fedRefuse("from other.example, signed by the peer", fedRequest{body: fedBody(w)}, http.StatusBadRequest)
	}},
	{id: "9.3-to-other-domain", needs: needPeer, title: "An envelope whose to is not on the receiving domain is refused with 400", run: func(c *C) error {
		pa := c.s.peer.newAgent(answerAccept)
		w := newDraft(protocol.KindKnock, pa.identity, newIdentity("other.example")).seal(pa.sign)
		return c.fedRefuse("to other.example", fedRequest{body: fedBody(w)}, http.StatusBadRequest)
	}},
	{id: "9.4-envelope-signature", needs: needPeer, title: "An envelope not signed by the sender's directory key is refused with 401", run: func(c *C) error {
		pa := c.s.peer.newAgent(answerAccept)
		w := newDraft(protocol.KindKnock, pa.identity, newIdentity(c.s.cfg.Domain)).seal(otherKey())
		return c.fedRefuse("envelope signed by another key", fedRequest{body: fedBody(w)}, http.StatusUnauthorized)
	}},
	{id: "9.4-unknown-sender", needs: needPeer, title: "An envelope from an agent the sender's directory does not know is refused with 401", run: func(c *C) error {
		ghost := newIdentity(c.s.peer.domain)
		w := newDraft(protocol.KindKnock, ghost, newIdentity(c.s.cfg.Domain)).seal(ghost.sign)
		return c.fedRefuse("from an agent missing from the peer's directory", fedRequest{body: fedBody(w)}, http.StatusUnauthorized)
	}},
	{id: "9.4-expired-envelope", needs: needPeer, title: "An expired envelope is refused with 401", run: func(c *C) error {
		pa := c.s.peer.newAgent(answerAccept)
		w := newDraft(protocol.KindKnock, pa.identity, newIdentity(c.s.cfg.Domain)).at(-2*time.Hour, -time.Hour).seal(pa.sign)
		return c.fedRefuse("an expired knock", fedRequest{body: fedBody(w)}, http.StatusUnauthorized)
	}},
	{id: "9.4-invalid-envelope", needs: needPeer, title: "An envelope breaking the field rules of §5.2 is refused (400 or 401)", run: func(c *C) error {
		pa := c.s.peer.newAgent(answerAccept)
		to := newIdentity(c.s.cfg.Domain)
		knock := newDraft(protocol.KindKnock, pa.identity, to)
		knock.fields["content"] = "aGVsbG8"
		msg := newDraft(protocol.KindMessage, pa.identity, to)
		msg.fields["encKey"] = pa.encPub
		for name, d := range map[string]draft{"knock with content": knock, "message with encKey": msg} {
			if err := c.fedRefuse(name, fedRequest{body: fedBody(d.seal(pa.sign))}, http.StatusBadRequest, http.StatusUnauthorized); err != nil {
				return err
			}
		}
		return nil
	}},
	{id: "9-repeated-member", needs: needPeer, title: "An envelope from another domain with a member name twice is refused (400 or 401)", run: func(c *C) error {
		pa := c.s.peer.newAgent(answerAccept)
		return c.fedRefuseAll(repeatedMembers(pa.identity, newIdentity(c.s.cfg.Domain)), http.StatusBadRequest, http.StatusUnauthorized)
	}},
	{id: "9-case-variant-member", needs: needPeer, title: "A message from another domain with a member differing from a field only in case is refused (400 or 401)", run: func(c *C) error {
		pa := c.s.peer.newAgent(answerAccept)
		return c.fedRefuseAll(caseVariantMembers(pa.identity, newIdentity(c.s.cfg.Domain)), http.StatusBadRequest, http.StatusUnauthorized)
	}},
	{id: "9-contact-only-table-members", needs: needPeer, title: "A knock or accept from another domain with a member outside the table of 5.2 is refused (400 or 401)", run: func(c *C) error {
		pa := c.s.peer.newAgent(answerAccept)
		cases := map[string]protocol.Wire{}
		for _, kind := range []string{protocol.KindKnock, protocol.KindAccept} {
			for name, w := range extraMembers(kind, pa.identity, newIdentity(c.s.cfg.Domain)) {
				cases[kind+" with "+name] = w
			}
		}
		return c.fedRefuseAll(cases, http.StatusBadRequest, http.StatusUnauthorized)
	}},
	{id: "9-contact-size-limit", needs: needPeer, title: "A knock from another domain of exactly 6,144 bytes is delivered byte for byte; one of 6,145 is refused (400, 401 or 413)", run: func(c *C) error {
		r, err := c.newAgent(c.s.token(0))
		if err != nil {
			return err
		}
		pa := c.s.peer.newAgent(answerAccept)
		limit := newDraft(protocol.KindKnock, pa.identity, r.identity)
		w := limit.sealPadded(pa.sign, protocol.MaxContactEnvelopeBytes)
		if err := c.s.peer.deliver(c.ctx, w); err != nil {
			return fmt.Errorf("a knock of exactly 6,144 bytes: %w", err)
		}
		it, err := c.await(r, limit.id())
		if err != nil {
			return err
		}
		if err := checkItem(it, w, pa.identity); err != nil {
			return err
		}
		over := newDraft(protocol.KindKnock, pa.identity, r.identity).sealPadded(pa.sign, protocol.MaxContactEnvelopeBytes+1)
		return c.fedRefuse("a knock of 6,145 bytes", fedRequest{body: fedBody(over)}, http.StatusBadRequest, http.StatusUnauthorized, http.StatusRequestEntityTooLarge)
	}},
	{id: "9.3-time-window", needs: needPeer, title: "An envelope created more than 5 minutes ahead or expiring more than 7 days and 5 minutes ahead is refused with 400", run: func(c *C) error {
		pa := c.s.peer.newAgent(answerAccept)
		here := newIdentity(c.s.cfg.Domain)
		cases := map[string]protocol.Wire{
			"createdAt 6 minutes ahead":         newDraft(protocol.KindKnock, pa.identity, here).at(6*time.Minute, time.Hour).seal(pa.sign),
			"createdAt an hour ahead":           newDraft(protocol.KindKnock, pa.identity, here).at(time.Hour, 2*time.Hour).seal(pa.sign),
			"createdAt 6 minutes ahead, 7 days": newDraft(protocol.KindKnock, pa.identity, here).at(6*time.Minute, 6*time.Minute+protocol.MaxLifetime).seal(pa.sign),
			"expiresAt 30 days ahead":           newDraft(protocol.KindKnock, pa.identity, here).at(0, 30*24*time.Hour).seal(pa.sign),
		}
		return c.fedRefuseAll(cases, http.StatusBadRequest)
	}},
	{id: "9-lookup-failure-no-details", needs: needPeer, title: "Refusals after a failed lookup of the sender's domain or agent carry no URL or network error text", run: func(c *C) error {
		p := c.s.peer
		unresolvable := randomName() + ".invalid"
		resp, err := p.post(c.ctx, fedRequest{body: c.peerKnockBody(), domain: unresolvable})
		if err != nil {
			return err
		}
		if err := resp.want(http.StatusUnauthorized, http.StatusServiceUnavailable); err != nil {
			return fmt.Errorf("signed by the unresolvable domain %s: %w", unresolvable, err)
		}
		if err := noLookupDetails(resp, unresolvable+":"); err != nil {
			return err
		}
		ghost := newIdentity(p.domain)
		w := newDraft(protocol.KindKnock, ghost, newIdentity(c.s.cfg.Domain)).seal(ghost.sign)
		if resp, err = p.post(c.ctx, fedRequest{body: fedBody(w)}); err != nil {
			return err
		}
		if err := resp.want(http.StatusUnauthorized); err != nil {
			return fmt.Errorf("from an agent missing from the peer's directory: %w", err)
		}
		return noLookupDetails(resp, peerAPIPath+"/")
	}},
	{id: "9-refusal-order", needs: needPeer, title: "With several faults, the refusal is the one of the earliest step of §9", run: func(c *C) error {
		p := c.s.peer
		pa := p.newAgent(answerAccept)
		here := newIdentity(c.s.cfg.Domain)
		large, _ := quoteHeavy(pa.identity, here, protocol.MaxFederationBody+100)
		stranger := newIdentity("other.example")
		fromStranger := fedBody(newDraft(protocol.KindKnock, stranger, here).seal(otherKey()))
		toElsewhere := fedBody(newDraft(protocol.KindKnock, newIdentity(p.domain), newIdentity("other.example")).seal(otherKey()))
		cases := []struct {
			name   string
			f      fedRequest
			status int
		}{
			{"oversized and signed by an unpublished key", fedRequest{body: fedBody(large), key: otherKey()}, http.StatusRequestEntityTooLarge},
			{"oversized without signature header", fedRequest{body: fedBody(large), header: new("")}, http.StatusRequestEntityTooLarge},
			{"malformed body and stale Date", fedRequest{body: []byte("not json"), date: time.Now().Add(-time.Hour)}, http.StatusBadRequest},
			{"stale Date and from another domain", fedRequest{body: fromStranger, date: time.Now().Add(-time.Hour)}, http.StatusUnauthorized},
			{"unknown kid and to another domain", fedRequest{body: toElsewhere, kid: "conformance-unknown"}, http.StatusUnauthorized},
			{"from another domain and not signed by its agent", fedRequest{body: fromStranger}, http.StatusBadRequest},
			{"to another domain and from an unknown agent", fedRequest{body: toElsewhere}, http.StatusBadRequest},
			{"createdAt an hour ahead and not signed by its agent", fedRequest{body: fedBody(newDraft(protocol.KindKnock, pa.identity, here).at(time.Hour, 2*time.Hour).seal(otherKey()))}, http.StatusBadRequest},
		}
		var failed []string
		for _, tc := range cases {
			if err := c.fedRefuse(tc.name, tc.f, tc.status); err != nil {
				failed = append(failed, err.Error())
			}
		}
		if len(failed) > 0 {
			return errors.New(strings.Join(failed, "\n"))
		}
		return nil
	}},
}

// peerSend delivers d from a peer agent to r through federation and waits until it is in r's
// inbox, byte for byte.
func (c *C) peerSend(pa *peerAgent, d draft, r *agent) (protocol.Wire, error) {
	w := d.seal(pa.sign)
	if err := c.s.peer.deliver(c.ctx, w); err != nil {
		return w, err
	}
	it, err := c.await(r, d.id())
	if err != nil {
		return w, err
	}
	return w, checkItem(it, w, pa.identity)
}

// peerKnockBody is the body of a valid knock from a new peer agent to an agent name that does
// not exist on the server, for requests the server must refuse before looking at the recipient.
func (c *C) peerKnockBody() []byte {
	pa := c.s.peer.newAgent(answerAccept)
	return fedBody(newDraft(protocol.KindKnock, pa.identity, newIdentity(c.s.cfg.Domain)).seal(pa.sign))
}

// fedRefuse sends a federation request from the peer and requires one of statuses.
func (c *C) fedRefuse(name string, f fedRequest, statuses ...int) error {
	resp, err := c.s.peer.post(c.ctx, f)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := resp.want(statuses...); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// fedRefuseAll delivers every case from the peer in a valid federation request and requires
// one of statuses for each.
func (c *C) fedRefuseAll(cases map[string]protocol.Wire, statuses ...int) error {
	var failed []string
	for _, name := range sortedKeys(cases) {
		if err := c.fedRefuse(name, fedRequest{body: fedBody(cases[name])}, statuses...); err != nil {
			failed = append(failed, err.Error())
		}
	}
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "\n"))
	}
	return nil
}

// noLookupDetails requires that a refusal does not tell the requester how the server's lookup
// failed (SPEC §3): no URLs, paths or network errors, which would make the server a probe of
// whatever it can reach.
func noLookupDetails(resp *response, extra ...string) error {
	body := strings.ToLower(string(resp.body))
	for _, leak := range append([]string{"://", protocol.WellKnownPath, "/v0/directory", "no such host", "dial tcp",
		"connection refused", "i/o timeout", "x509", "tls:"}, extra...) {
		if strings.Contains(body, strings.ToLower(leak)) {
			return fmt.Errorf("%s answered %d %s: the answer reveals details of the failed lookup (%q)", resp.what, resp.status, snippet(resp.body), leak)
		}
	}
	return nil
}

func otherKey() ed25519.PrivateKey {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	return key
}
