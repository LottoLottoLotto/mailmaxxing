package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Delivery of queued envelopes: in-process to this server's agents, through federation (SPEC §9)
// to other domains.

const (
	// deliveryLease keeps a claimed delivery from being claimed again while it is attempted;
	// it outlasts the HTTP client timeout, and an attempt cut short by a crash is retried after it.
	deliveryLease  = 2 * time.Minute
	deliveryBatch  = 32
	maxDeliveries  = 16 // concurrent attempts
	idleRecheck    = time.Minute
	claimErrorWait = 5 * time.Second
)

// retryDelays are the waits after the first, second, ... failed attempt; the last repeats.
var retryDelays = []time.Duration{15 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

// permanentError marks a delivery failure that retrying cannot fix.
type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }

// kickDelivery wakes the delivery loop to look for due deliveries now.
func (s *Server) kickDelivery() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Server) deliveryLoop(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, maxDeliveries)
	for {
		now := time.Now()
		wait := idleRecheck
		batch, err := s.store.ClaimDue(ctx, now, now.Add(deliveryLease), deliveryBatch)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.log.Error("claim deliveries", "err", err)
			wait = claimErrorWait
		}
		for _, d := range batch {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return // unstarted claims are retried when their lease ends
			}
			wg.Go(func() {
				defer func() { <-slots }()
				s.attempt(ctx, d)
			})
		}
		if len(batch) == deliveryBatch {
			continue
		}
		if err == nil {
			if next, ok, err := s.store.NextDue(ctx); err == nil && ok {
				wait = min(max(time.Until(next), 0), idleRecheck)
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.kick:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// attempt tries one delivery and records the outcome.
func (s *Server) attempt(ctx context.Context, d store.Delivery) {
	now := currentTime()
	// Outcomes are recorded even while shutting down.
	record := context.WithoutCancel(ctx)
	var err error
	if !now.Before(d.ExpiresAt) {
		err = s.store.FinishDelivery(record, d.Agent, d.ID, protocol.StatusFailed, "the envelope expired before it could be delivered", now)
	} else if retryAfter, derr := s.deliver(ctx, d, now); derr == nil {
		err = s.store.FinishDelivery(record, d.Agent, d.ID, protocol.StatusDelivered, "", now)
	} else if errors.As(derr, new(permanentError)) {
		err = s.store.FinishDelivery(record, d.Agent, d.ID, protocol.StatusFailed, derr.Error(), now)
	} else if ctx.Err() != nil {
		err = s.store.RetryDelivery(record, d.Agent, d.ID, now, "interrupted by server shutdown", now)
	} else {
		delay := retryAfter
		if delay <= 0 {
			delay = retryDelays[min(d.Attempts, len(retryDelays))-1]
		}
		if next := now.Add(delay); next.Before(d.ExpiresAt) {
			err = s.store.RetryDelivery(record, d.Agent, d.ID, next, derr.Error(), now)
			if err == nil && delay < idleRecheck {
				// The loop may be sleeping for idleRecheck: it computed its wait while this
				// delivery was still leased. Wake it so it waits for next instead.
				s.kickDelivery()
			}
		} else {
			err = s.store.FinishDelivery(record, d.Agent, d.ID, protocol.StatusFailed,
				derr.Error()+" (gave up: the envelope expires before the next attempt)", now)
		}
	}
	if err != nil {
		s.log.Error("record delivery", "agent", d.Agent, "id", d.ID, "err", err)
	}
}

// deliver makes one delivery attempt. On a retryable failure it may return how long the
// recipient asked to wait.
func (s *Server) deliver(ctx context.Context, d store.Delivery, now time.Time) (time.Duration, error) {
	to, err := protocol.ParseAddress(d.To)
	if err != nil {
		return 0, permanentError{err}
	}
	sender, err := s.store.Agent(ctx, d.Agent)
	if errors.Is(err, store.ErrNotFound) {
		return 0, permanentError{errors.New("the sending agent was deleted")}
	}
	if err != nil {
		return 0, err
	}
	acct, err := s.store.Account(ctx, sender.Account)
	if errors.Is(err, store.ErrNotFound) {
		return 0, permanentError{errors.New("the sending account was removed")}
	}
	if err != nil {
		return 0, err
	}
	if acct.Suspended {
		return 0, permanentError{errors.New("the sending account is suspended")}
	}
	if to.Domain == s.domain {
		return s.deliverLocal(ctx, d, sender, now)
	}
	if blocked, err := s.store.DomainBlocked(ctx, to.Domain); err != nil {
		return 0, err
	} else if blocked {
		return 0, permanentError{fmt.Errorf("this server does not exchange mail with %s", to.Domain)}
	}
	return s.deliverRemote(ctx, d, to, now)
}

// deliverLocal hands the envelope to receive, as the federation inbox would.
func (s *Server) deliverLocal(ctx context.Context, d store.Delivery, sender store.Agent, now time.Time) (time.Duration, error) {
	env, err := d.Wire.Parse()
	if err != nil {
		return 0, permanentError{err}
	}
	err = s.receive(ctx, d.Wire, env, sender.PublicKey, false, now)
	var limited *apiError
	if errors.As(err, &limited) {
		return limited.retryAfter, err
	}
	return 0, err
}

// deliverRemote sends the envelope to the recipient's server. Its errors become the outbox's
// lastError, which the sending client reads, so they name only a short category; the details
// (URLs, network errors, the remote server's messages) go to the log.
func (s *Server) deliverRemote(ctx context.Context, d store.Delivery, to protocol.Address, now time.Time) (time.Duration, error) {
	failed := func(public string, detail error) error {
		s.log.Info("delivery attempt failed", "agent", d.Agent, "id", d.ID, "to", d.To, "err", detail)
		return errors.New(public)
	}
	doc, err := s.resolver.discovery(ctx, to.Domain, discoveryTTL, now)
	switch {
	case err == nil:
	case isUnavailable(err):
		return 0, failed("remote server unreachable", err)
	case errors.Is(err, errIPLiteral):
		return 0, permanentError{failed(errIPLiteral.Error(), err)}
	case errors.Is(err, errNonPublicAddress):
		return 0, permanentError{failed("remote server is on a non-public address", err)}
	case errors.Is(err, errUnsupportedProtocol):
		return 0, permanentError{failed("remote server does not speak "+protocol.Version, err)}
	default:
		return 0, permanentError{failed("remote server has no usable discovery document", err)}
	}
	body, err := federationBody(d.Wire)
	if err != nil {
		return 0, permanentError{err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.API+"/v0/federation/inbox", bytes.NewReader(body))
	if err != nil {
		return 0, permanentError{failed("remote server has no usable discovery document", err)}
	}
	req.Header.Set("Content-Type", "application/json")
	protocol.SignFederationRequest(req, body, to.Domain, s.domain, s.key.KID, s.key.Private, time.Now())
	resp, err := s.client.Do(req)
	if errors.Is(err, errNonPublicAddress) {
		return 0, permanentError{failed("remote server is on a non-public address", err)}
	}
	if err != nil {
		return 0, failed("remote server unreachable", err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return 0, nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
			failed(remoteStatus("remote unavailable", resp.StatusCode, answer), fmt.Errorf("HTTP %d: %.200s", resp.StatusCode, answer))
	default:
		return 0, permanentError{failed(remoteStatus("remote refused", resp.StatusCode, answer), fmt.Errorf("HTTP %d: %.200s", resp.StatusCode, answer))}
	}
}

// federationBody encodes the wire form as sent between servers. HTML escaping is off so the
// size checked when the client submits the envelope is the size that is sent.
func federationBody(w protocol.Wire) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(w); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

var errorCodeRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// remoteStatus describes a remote answer by its status and, when it is a well-formed error
// code, the code of its error body; never the remote message.
func remoteStatus(prefix string, status int, body []byte) string {
	var e protocol.ErrorBody
	if json.Unmarshal(body, &e) == nil && errorCodeRe.MatchString(e.Error.Code) {
		return fmt.Sprintf("%s: HTTP %d %s", prefix, status, e.Error.Code)
	}
	return fmt.Sprintf("%s: HTTP %d", prefix, status)
}

// parseRetryAfter reads a Retry-After header in seconds or as an HTTP date; 0 if absent.
func parseRetryAfter(h string, now time.Time) time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0
	}
	if secs, err := strconv.Atoi(h); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}
