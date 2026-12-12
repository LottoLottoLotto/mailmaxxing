package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// federationInbox receives an envelope from another server, checking in the order of SPEC §9.
func (s *Server) federationInbox(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := currentTime()

	// 1. Size and form of body and headers.
	body, err := readBody(w, r, protocol.MaxFederationBody)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var wire protocol.Wire
	if err := json.Unmarshal(body, &wire); err != nil || wire.Envelope == "" || wire.Signature == "" {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", `Body must be {"envelope": string, "signature": string}`))
		return
	}
	if len(wire.Envelope) > protocol.MaxEnvelopeBytes {
		writeError(w, errorf(http.StatusRequestEntityTooLarge, "too_large", "The envelope exceeds %d bytes", protocol.MaxEnvelopeBytes))
		return
	}
	sig, err := protocol.ParseSignatureHeader(r.Header.Get(protocol.SignatureHeader))
	if err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", "%v", err))
		return
	}
	date := r.Header.Get("Date")
	if _, err := http.ParseTime(date); err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", "Missing or malformed Date header"))
		return
	}
	if err := s.resolver.checkPeerDomain(sig.Domain); err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", "%v", err))
		return
	}
	// A blocked domain is refused before anything is fetched from it.
	if blocked, err := s.store.DomainBlocked(ctx, sig.Domain); err != nil {
		s.fail(w, r, err)
		return
	} else if blocked {
		writeError(w, errorf(http.StatusForbidden, "domain_blocked", "This server does not accept mail from %s", sig.Domain))
		return
	}

	// 2. Date, sending server and its signature.
	if err := protocol.CheckFederationDate(date, now); err != nil {
		writeError(w, errorf(http.StatusUnauthorized, "unauthorized", "%v", err))
		return
	}
	serverKey, err := s.serverKey(ctx, sig.Domain, sig.KID, now)
	if err != nil {
		s.failLookup(w, r, "could not verify the sending server", err)
		return
	}
	if err := protocol.VerifyFederation(sig, serverKey, s.fedPath, s.domain, date, body); err != nil {
		writeError(w, errorf(http.StatusUnauthorized, "unauthorized", "%v", err))
		return
	}
	// Counted only once the request is authentic, so nobody can spend another domain's budget.
	if ok, wait := s.federationByDomain.allow(registrableDomain(sig.Domain), time.Now()); !ok {
		writeError(w, rateLimited(wait, "rate_limited", "Too many deliveries from %s", sig.Domain))
		return
	}

	// 3. The envelope is from the signing domain and for this one.
	env, err := wire.Parse()
	if err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_envelope", "%v", err))
		return
	}
	if env.FromAddress().Domain != sig.Domain {
		writeError(w, errorf(http.StatusBadRequest, "wrong_domain", "from %s is not on the signing domain %s", env.From, sig.Domain))
		return
	}
	if env.ToAddress().Domain != s.domain {
		writeError(w, errorf(http.StatusBadRequest, "wrong_domain", "to %s is not on %s", env.To, s.domain))
		return
	}
	if err := env.CheckWindow(now); err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_envelope", "%v", err))
		return
	}

	// 4. The sender agent signed it, and it is valid.
	senderKey, err := s.openEnvelope(ctx, wire, env.FromAddress(), now)
	if err != nil {
		s.failLookup(w, r, "could not verify the envelope's sender", err)
		return
	}

	// 5. Consent. Duplicates and refusals answer like deliveries.
	seen, err := s.store.Seen(ctx, env.From, env.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !seen {
		if err := s.receive(ctx, wire, env, protocol.EncodePublicKey(senderKey), true, now); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	writeJSON(w, http.StatusAccepted, protocol.QueuedResponse{Status: protocol.StatusQueued})
}

// serverKey returns the sending server's key kid, refetching its discovery document once if
// the cached one does not list kid (it may have rotated since).
func (s *Server) serverKey(ctx context.Context, domain, kid string, now time.Time) (ed25519.PublicKey, error) {
	doc, err := s.resolver.discovery(ctx, domain, discoveryTTL, now)
	if err != nil {
		return nil, err
	}
	if key, err := doc.Key(kid); err == nil {
		return key, nil
	}
	if doc, err = s.resolver.discovery(ctx, domain, recheckAfter, now); err != nil {
		return nil, err
	}
	return doc.Key(kid)
}

// openEnvelope verifies the envelope with its sender's directory key, refetching the key once
// if the cached one does not verify.
func (s *Server) openEnvelope(ctx context.Context, wire protocol.Wire, from protocol.Address, now time.Time) (ed25519.PublicKey, error) {
	key, err := s.resolver.agentKey(ctx, from, agentKeyTTL, now)
	if err != nil {
		return nil, err
	}
	if _, err := wire.Open(key, now); err == nil {
		return key, nil
	}
	if key, err = s.resolver.agentKey(ctx, from, recheckAfter, now); err != nil {
		return nil, err
	}
	if _, err := wire.Open(key, now); err != nil {
		return nil, err
	}
	return key, nil
}

// failLookup answers a failed authentication step: 401, or 503 when the other server could not
// be reached, so that the sender retries rather than gives up. The answer says only which step
// failed; the details (URLs, resolver and network errors) go to the log, not to the requester.
func (s *Server) failLookup(w http.ResponseWriter, r *http.Request, what string, err error) {
	s.log.Info("federation lookup failed", "step", what, "err", err)
	if isUnavailable(err) {
		w.Header().Set("Retry-After", "60")
		writeError(w, errorf(http.StatusServiceUnavailable, "unavailable", "sending server unavailable"))
		return
	}
	writeError(w, errorf(http.StatusUnauthorized, "unauthorized", "%s", what))
}
