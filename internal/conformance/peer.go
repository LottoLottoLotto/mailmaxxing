package conformance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// peer is a minimal fake mailmaxxing domain run by the suite: discovery, a directory of its
// agents, a federation inbox that checks what the server under test sends it, and a sender of
// federation requests, well-formed or not, to the server under test.
type peer struct {
	s      *suite
	domain string
	api    string
	kid    string
	key    ed25519.PrivateKey
	srv    *http.Server
	done   chan struct{}

	mu       sync.Mutex
	agents   map[string]*peerAgent
	received []delivery
}

const peerAPIPath = "/peer"

// answer is how the peer's federation inbox answers deliveries to one of its agents.
type answer int

const (
	answerAccept  answer = iota // 202
	answerReject                // 400: the sender must give up
	answerUnavail               // 503 with Retry-After: 1 to the first attempt, then 202
)

type peerAgent struct {
	*identity
	answer   answer
	attempts int
}

// delivery is one request the server under test made to the peer's federation inbox.
type delivery struct {
	at     time.Time
	to     string // recipient name, "" if the envelope did not parse
	id     string // envelope id
	body   []byte
	wire   protocol.Wire
	status int   // what the peer answered
	err    error // why the request failed the peer's checks of SPEC §9, if it did
}

func startPeer(s *suite, ln net.Listener, domain string) (*peer, error) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	p := &peer{
		s: s, domain: domain, api: "http://" + domain + peerAPIPath, kid: "conformance-1", key: key,
		agents: map[string]*peerAgent{}, done: make(chan struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.WellKnownPath, p.discovery)
	mux.HandleFunc("GET "+peerAPIPath+"/v0/directory/{name}", p.directory)
	mux.HandleFunc("POST "+peerAPIPath+"/v0/federation/inbox", p.inbox)
	p.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		defer close(p.done)
		p.srv.Serve(ln)
	}()
	return p, nil
}

func (p *peer) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p.srv.Shutdown(ctx)
	<-p.done
}

// newAgent adds an agent to the peer's directory.
func (p *peer) newAgent(a answer) *peerAgent {
	pa := &peerAgent{identity: newIdentity(p.domain), answer: a}
	p.mu.Lock()
	p.agents[pa.name] = pa
	p.mu.Unlock()
	return pa
}

func (p *peer) discovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, protocol.Discovery{
		Protocol:   protocol.Version,
		API:        p.api,
		ServerKeys: []protocol.ServerKey{{KID: p.kid, PublicKey: protocol.EncodePublicKey(p.key.Public().(ed25519.PublicKey))}},
	})
}

func (p *peer) directory(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	a := p.agents[r.PathValue("name")]
	p.mu.Unlock()
	if a == nil {
		writeJSON(w, http.StatusNotFound, protocol.ErrorBody{Error: protocol.ErrorDetail{Code: "not_found", Message: "No such agent"}})
		return
	}
	writeJSON(w, http.StatusOK, protocol.DirectoryEntry{Address: a.addr, PublicKey: a.pub, CreatedAt: time.Now().UTC()})
}

// inbox checks a delivery from the server under test the way SPEC §9 tells a receiving
// server to, records it, and answers as the recipient's answer says.
func (p *peer) inbox(w http.ResponseWriter, r *http.Request) {
	d := delivery{at: time.Now()}
	body, err := io.ReadAll(io.LimitReader(r.Body, protocol.MaxFederationBody+1))
	d.body = body
	switch {
	case err != nil:
		d.status, d.err = http.StatusBadRequest, err
	default:
		d.status, d.err = p.verify(r, body, &d)
	}
	if d.err == nil && d.to != "" {
		p.mu.Lock()
		if a := p.agents[d.to]; a != nil {
			a.attempts++
			switch {
			case a.answer == answerReject:
				d.status = http.StatusBadRequest
			case a.answer == answerUnavail && a.attempts == 1:
				d.status = http.StatusServiceUnavailable
			}
		}
		p.mu.Unlock()
	}
	p.mu.Lock()
	p.received = append(p.received, d)
	p.mu.Unlock()

	switch d.status {
	case http.StatusAccepted:
		writeJSON(w, d.status, protocol.QueuedResponse{Status: protocol.StatusQueued})
	case http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", "1")
		writeJSON(w, d.status, protocol.ErrorBody{Error: protocol.ErrorDetail{Code: "unavailable", Message: "Try again in a second"}})
	default:
		msg := "refused by the conformance peer"
		if d.err != nil {
			msg = d.err.Error()
		}
		writeJSON(w, d.status, protocol.ErrorBody{Error: protocol.ErrorDetail{Code: "conformance_refusal", Message: msg}})
	}
}

// verify applies the receiving server's steps 1 to 4 of SPEC §9 to a request from the server
// under test.
func (p *peer) verify(r *http.Request, body []byte, d *delivery) (int, error) {
	if len(body) > protocol.MaxFederationBody {
		return http.StatusRequestEntityTooLarge, fmt.Errorf("body exceeds %d bytes", protocol.MaxFederationBody)
	}
	if err := json.Unmarshal(body, &d.wire); err != nil || d.wire.Envelope == "" || d.wire.Signature == "" {
		return http.StatusBadRequest, errors.New(`body is not {"envelope": string, "signature": string}`)
	}
	d.id = envelopeID(d.wire.Envelope)
	sig, err := protocol.ParseSignatureHeader(r.Header.Get(protocol.SignatureHeader))
	if err != nil {
		return http.StatusBadRequest, err
	}
	date := r.Header.Get("Date")
	if err := protocol.CheckFederationDate(date, time.Now()); err != nil {
		return http.StatusUnauthorized, err
	}
	if sig.Domain != p.s.cfg.Domain {
		return http.StatusUnauthorized, fmt.Errorf("signature header names domain %q, want %q", sig.Domain, p.s.cfg.Domain)
	}
	key, err := p.s.doc.Key(sig.KID)
	if err != nil {
		return http.StatusUnauthorized, fmt.Errorf("kid %q is not in the server's discovery document", sig.KID)
	}
	if err := protocol.VerifyFederation(sig, key, r.URL.EscapedPath(), p.domain, date, body); err != nil {
		return http.StatusUnauthorized, fmt.Errorf("%v (signed over path %s, recipient domain %s)", err, r.URL.EscapedPath(), p.domain)
	}
	env, err := d.wire.Parse()
	if err != nil {
		return http.StatusBadRequest, err
	}
	from, to := env.FromAddress(), env.ToAddress()
	if from.Domain != sig.Domain || to.Domain != p.domain {
		return http.StatusBadRequest, fmt.Errorf("envelope from %s to %s does not match the request", env.From, env.To)
	}
	d.to = to.Name
	agentKey, err := p.directoryKey(r.Context(), from.Name)
	if err != nil {
		return http.StatusUnauthorized, err
	}
	if _, err := d.wire.Open(agentKey, time.Now()); err != nil {
		return http.StatusUnauthorized, err
	}
	return http.StatusAccepted, nil
}

// directoryKey fetches an agent's key from the directory of the server under test.
func (p *peer) directoryKey(ctx context.Context, name string) (ed25519.PublicKey, error) {
	resp, err := p.s.request(ctx, http.MethodGet, p.s.api+"/v0/directory/"+name, nil, nil)
	if err != nil {
		return nil, err
	}
	if err := resp.want(http.StatusOK); err != nil {
		return nil, err
	}
	var e protocol.DirectoryEntry
	if err := resp.decode(&e); err != nil {
		return nil, err
	}
	return protocol.DecodePublicKey(e.PublicKey)
}

// deliveries returns what the peer received for envelope id so far.
func (p *peer) deliveries(id string) []delivery {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []delivery
	for _, d := range p.received {
		if d.id == id {
			out = append(out, d)
		}
	}
	return out
}

// awaitDelivery waits until the peer has received envelope id with an answer of status.
func (p *peer) awaitDelivery(ctx context.Context, id string, status int, timeout time.Duration) (delivery, error) {
	deadline := time.Now().Add(timeout)
	for {
		ds := p.deliveries(id)
		for _, d := range ds {
			if d.status == status {
				return d, nil
			}
		}
		if time.Now().After(deadline) {
			if len(ds) > 0 {
				last := ds[len(ds)-1]
				return delivery{}, fmt.Errorf("the peer received envelope %s %d time(s), last answered %d: %v", id, len(ds), last.status, last.err)
			}
			return delivery{}, fmt.Errorf("the server did not deliver envelope %s to the peer within %s", id, timeout)
		}
		if err := sleep(ctx, 100*time.Millisecond); err != nil {
			return delivery{}, err
		}
	}
}

// Federation requests to the server under test

// fedRequest is a federation request from the peer, valid unless a field says otherwise.
type fedRequest struct {
	body       []byte
	date       time.Time
	dateHeader *string            // exact Date header; nil derives it from date
	kid        string             // "" is the peer's kid
	key        ed25519.PrivateKey // nil is the peer's key
	domain     string             // header domain; "" is the peer's domain
	signPath   string             // "" is the request's path
	signTo     string             // "" is the server's domain
	signBody   []byte             // nil is body
	signDate   *string            // nil is the Date header
	header     *string            // exact signature header; nil builds it
}

// fedBody encodes a wire envelope as a federation body, escaped no more than JSON requires.
func fedBody(w protocol.Wire) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(w); err != nil {
		panic(err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func (p *peer) inboxURL() string { return p.s.api + "/v0/federation/inbox" }

// post sends a federation request to the server under test.
func (p *peer) post(ctx context.Context, f fedRequest) (*response, error) {
	req, err := http.NewRequest(http.MethodPost, p.inboxURL(), nil)
	if err != nil {
		return nil, err
	}
	if f.date.IsZero() {
		f.date = time.Now()
	}
	date := f.date.UTC().Format(http.TimeFormat)
	if f.dateHeader != nil {
		date = *f.dateHeader
	}
	signDate := date
	if f.signDate != nil {
		signDate = *f.signDate
	}
	path, to, signBody := cmpOr(f.signPath, req.URL.EscapedPath()), cmpOr(f.signTo, p.s.cfg.Domain), f.signBody
	if signBody == nil {
		signBody = f.body
	}
	key := f.key
	if key == nil {
		key = p.key
	}
	sig := ed25519.Sign(key, protocol.FederationSigningBytes(path, to, signDate, signBody))
	header := fmt.Sprintf(`domain="%s", kid="%s", sig="%s"`, cmpOr(f.domain, p.domain), cmpOr(f.kid, p.kid), protocol.EncodeSignature(sig))
	if f.header != nil {
		header = *f.header
	}
	h := http.Header{}
	if date != "" {
		h.Set("Date", date)
	}
	if header != "" {
		h.Set(protocol.SignatureHeader, header)
	}
	return p.s.request(ctx, http.MethodPost, p.inboxURL(), h, f.body)
}

func cmpOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// deliver sends a wire envelope in a valid federation request and requires the answer of
// SPEC §9 step 5: 202 {"status": "queued"}.
func (p *peer) deliver(ctx context.Context, w protocol.Wire) error {
	resp, err := p.post(ctx, fedRequest{body: fedBody(w)})
	if err != nil {
		return err
	}
	if err := resp.want(http.StatusAccepted); err != nil {
		return err
	}
	var q protocol.QueuedResponse
	if err := resp.decode(&q); err != nil {
		return err
	}
	if q.Status != protocol.StatusQueued {
		return fmt.Errorf("%s answered %s, want {\"status\": \"queued\"}", resp.what, snippet(resp.body))
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
