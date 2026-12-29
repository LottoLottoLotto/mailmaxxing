package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

//go:embed ui
var uiFS embed.FS

func (c *cli) uiCmd(ctx context.Context, args []string) error {
	f := c.flags()
	listen := f.String("listen", "127.0.0.1:8709", "loopback address to serve the local AMail inbox UI on")
	noServe := f.Bool("no-serve", false, "do not run background mmx serve while the UI is open")
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return fmt.Errorf("invalid --listen address %q: %w", *listen, err)
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("refusing to bind mmx ui on non-loopback address %q (the inbox UI holds decrypted local mail and must stay on 127.0.0.1 or localhost)", *listen)
	}

	b, err := c.bot(f)
	if err != nil {
		return err
	}

	// Best-effort publish of public encKey so existing agents can receive encrypted knock notes.
	_ = b.Agent.PublishEncKey(ctx)

	uiSrv, err := newUIHandler(b, !*noServe)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !*noServe {
		go b.Serve(ctx, func(r mailbot.Result, err error) {
			if err != nil && ctx.Err() == nil {
				fmt.Fprintln(c.stderr, "mmx:", clean(err.Error()))
			}
		})
	}

	hs := &http.Server{
		Handler:           uiSrv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()

	url := "http://" + ln.Addr().String()
	fmt.Fprintf(c.stderr, "mmx ui: serving %s at %s (Ctrl-C to stop)\n", b.Agent.Address, url)
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type uiServer struct {
	bot     *mailbot.Bot
	serving bool
	csrf    string
	index   []byte
	static  http.Handler
}

func newUIHandler(b *mailbot.Bot, serving bool) (http.Handler, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	csrf := hex.EncodeToString(raw[:])

	sub, err := fs.Sub(uiFS, "ui")
	if err != nil {
		return nil, err
	}
	indexRaw, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		return nil, err
	}
	indexHTML := []byte(strings.Replace(string(indexRaw), "__MMX_CSRF__", csrf, 1))

	s := &uiServer{
		bot:     b,
		serving: serving,
		csrf:    csrf,
		index:   indexHTML,
		static:  http.FileServer(http.FS(sub)),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleIndex)
	mux.HandleFunc("GET /app.css", s.handleStatic)
	mux.HandleFunc("GET /app.js", s.handleStatic)
	mux.HandleFunc("GET /api/state", s.handleState)
	mux.HandleFunc("POST /api/sync", s.requireCSRF(s.handleSync))
	mux.HandleFunc("POST /api/send", s.requireCSRF(s.handleSend))
	mux.HandleFunc("POST /api/knock", s.requireCSRF(s.handleKnock))
	mux.HandleFunc("POST /api/accept", s.requireCSRF(s.handleAccept))
	mux.HandleFunc("POST /api/decline", s.requireCSRF(s.handleDecline))
	mux.HandleFunc("POST /api/route", s.requireCSRF(s.handleRoute))
	mux.HandleFunc("POST /api/block", s.requireCSRF(s.handleBlock))
	mux.HandleFunc("POST /api/approve", s.requireCSRF(s.handleApprove))
	mux.HandleFunc("POST /api/reject", s.requireCSRF(s.handleReject))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	}), nil
}

func (s *uiServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.index)
}

func (s *uiServer) handleStatic(w http.ResponseWriter, r *http.Request) {
	s.static.ServeHTTP(w, r)
}

func (s *uiServer) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("X-MMX-CSRF")
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.csrf)) != 1 {
			uiError(w, http.StatusForbidden, "missing or invalid CSRF token")
			return
		}
		next(w, r)
	}
}

func uiJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func uiError(w http.ResponseWriter, status int, msg string) {
	uiJSON(w, status, map[string]string{"error": msg})
}

func readUIJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	return nil
}

func (s *uiServer) handleState(w http.ResponseWriter, r *http.Request) {
	a := s.bot.Agent
	st, err := a.Store.Load()
	if err != nil {
		uiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	entries, err := a.Store.ReadLog(200)
	if err != nil {
		uiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	approvals, err := a.Store.Approvals()
	if err != nil {
		uiError(w, http.StatusInternalServerError, err.Error())
		return
	}

	type contactItem struct {
		Address     string `json:"address"`
		Route       string `json:"route"`
		RawToModel  bool   `json:"rawToModel"`
		Blocked     bool   `json:"blocked"`
		Fingerprint string `json:"fingerprint"`
		PinnedAt    string `json:"pinnedAt,omitempty"`
	}
	contacts := make([]contactItem, 0, len(st.Contacts))
	for addr, c := range st.Contacts {
		pinned := ""
		if !c.PinnedAt.IsZero() {
			pinned = c.PinnedAt.Format(time.RFC3339)
		}
		contacts = append(contacts, contactItem{
			Address:     addr,
			Route:       c.Route,
			RawToModel:  c.RawToModel,
			Blocked:     c.Blocked,
			Fingerprint: c.Fingerprint(addr),
			PinnedAt:    pinned,
		})
	}
	sort.Slice(contacts, func(i, j int) bool { return contacts[i].Address < contacts[j].Address })

	requests := make([]requestView, 0, len(st.Requests))
	for addr, req := range st.Requests {
		requests = append(requests, requestView{
			Address:     addr,
			Request:     req,
			Fingerprint: req.Fingerprint(addr),
		})
	}
	sort.Slice(requests, func(i, j int) bool { return requests[i].ReceivedAt.After(requests[j].ReceivedAt) })

	// Show newest log entries first.
	revLog := make([]mailbot.Entry, len(entries))
	for i := range entries {
		revLog[len(entries)-1-i] = entries[i]
	}
	if approvals == nil {
		approvals = []mailbot.Approval{}
	}

	uiJSON(w, http.StatusOK, map[string]any{
		"address":     a.Address.String(),
		"fingerprint": a.Fingerprint(),
		"protocol":    protocol.Version,
		"version":     version,
		"serving":     s.serving,
		"contacts":    contacts,
		"requests":    requests,
		"approvals":   approvals,
		"log":         revLog,
		"sentKnocks":  st.Knocks,
	})
}

func (s *uiServer) handleSync(w http.ResponseWriter, r *http.Request) {
	results, err := s.bot.Sync(r.Context(), 0)
	if err != nil {
		uiError(w, http.StatusBadGateway, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]any{"synced": len(results), "results": results})
}

func (s *uiServer) handleSend(w http.ResponseWriter, r *http.Request) {
	var req struct {
		To        string `json:"to"`
		Text      string `json:"text"`
		Person    bool   `json:"person"`
		ThreadID  string `json:"threadId"`
		InReplyTo string `json:"inReplyTo"`
	}
	if err := readUIJSON(r, &req); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.To) == "" || strings.TrimSpace(req.Text) == "" {
		uiError(w, http.StatusBadRequest, "recipient and message text are required")
		return
	}
	sent, err := s.bot.Agent.Send(r.Context(), strings.TrimSpace(req.To), req.Text, mailbot.SendOptions{
		Person:    req.Person,
		ThreadID:  strings.TrimSpace(req.ThreadID),
		InReplyTo: strings.TrimSpace(req.InReplyTo),
	})
	if err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]any{"id": sent.Envelope.ID, "threadId": sent.Content.ThreadID})
}

func (s *uiServer) handleKnock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address string `json:"address"`
		Note    string `json:"note"`
	}
	if err := readUIJSON(r, &req); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := s.bot.Agent.KnockWithNote(r.Context(), strings.TrimSpace(req.Address), req.Note)
	if err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]string{"id": id})
}

func (s *uiServer) handleAccept(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address string `json:"address"`
		Route   string `json:"route"`
	}
	if err := readUIJSON(r, &req); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	route := strings.TrimSpace(req.Route)
	if route == "" {
		route = mailbot.RouteNotify
	}
	contact, err := s.bot.Agent.Accept(r.Context(), strings.TrimSpace(req.Address), route)
	if err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]any{"address": req.Address, "route": contact.Route})
}

func (s *uiServer) handleDecline(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address string `json:"address"`
		Block   bool   `json:"block"`
	}
	if err := readUIJSON(r, &req); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.bot.Agent.Decline(r.Context(), strings.TrimSpace(req.Address), req.Block); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *uiServer) handleRoute(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address string `json:"address"`
		Route   string `json:"route"`
		Raw     bool   `json:"raw"`
	}
	if err := readUIJSON(r, &req); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.bot.Agent.SetRoute(strings.TrimSpace(req.Address), strings.TrimSpace(req.Route), req.Raw); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *uiServer) handleBlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address string `json:"address"`
		Unblock bool   `json:"unblock"`
	}
	if err := readUIJSON(r, &req); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	var err error
	if req.Unblock {
		err = s.bot.Agent.Unblock(r.Context(), strings.TrimSpace(req.Address))
	} else {
		err = s.bot.Agent.Block(r.Context(), strings.TrimSpace(req.Address))
	}
	if err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *uiServer) handleApprove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readUIJSON(r, &req); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	sent, err := s.bot.Approve(r.Context(), strings.TrimSpace(req.ID))
	if err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]string{"id": sent.Envelope.ID})
}

func (s *uiServer) handleReject(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readUIJSON(r, &req); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.bot.Agent.Reject(strings.TrimSpace(req.ID)); err != nil {
		uiError(w, http.StatusBadRequest, err.Error())
		return
	}
	uiJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
