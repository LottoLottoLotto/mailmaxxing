package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/store"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// Admin API: account provisioning and abuse controls, for the operator or a site that sells
// accounts. It is not part of the protocol and is served only by AdminHandler, on a listener
// of its own; the public handler never routes it.

// MinAdminSecretLength is the shortest admin secret AdminHandler accepts.
const MinAdminSecretLength = 32

// Words that mark a secret copied from an example rather than generated.
var placeholderWords = []string{"changeme", "change-me", "change_me", "placeholder", "example", "secret",
	"password", "replace", "your-", "your_", "xxxx", "todo"}

// CheckAdminSecret refuses admin secrets that are short or obviously not random.
func CheckAdminSecret(secret string) error {
	const advice = "generate one with e.g. `openssl rand -hex 32`"
	if len(secret) < MinAdminSecretLength {
		return fmt.Errorf("the admin secret must be at least %d characters; %s", MinAdminSecretLength, advice)
	}
	lower := strings.ToLower(secret)
	for _, word := range placeholderWords {
		if strings.Contains(lower, word) {
			return fmt.Errorf("the admin secret looks like a placeholder (it contains %q); %s", word, advice)
		}
	}
	distinct := map[rune]bool{}
	for _, r := range secret {
		distinct[r] = true
	}
	if len(distinct) < 10 {
		return fmt.Errorf("the admin secret uses too few distinct characters to be random; %s", advice)
	}
	return nil
}

// TopSendersWindow parses the window of a top-senders report, 24h or 720h; "" means 24h.
func TopSendersWindow(s string) (time.Duration, error) {
	switch s {
	case "", "24h":
		return 24 * time.Hour, nil
	case "720h":
		return 720 * time.Hour, nil
	}
	return 0, errors.New("window must be 24h or 720h")
}

// JSON shapes of the admin API.

// AdminAccount is an account as the admin API returns it.
type AdminAccount struct {
	Name            string `json:"name"`
	MaxAgents       int    `json:"maxAgents"`
	SendsPerDay     int    `json:"sendsPerDay"`
	SendsPerMonth   int    `json:"sendsPerMonth"`
	Suspended       bool   `json:"suspended"`
	SuspendedReason string `json:"suspendedReason"`
	// Locked limits are the operator's: PUT …/accounts/{name} does not change them.
	Locked    bool      `json:"locked"`
	Agents    int       `json:"agents"`
	CreatedAt time.Time `json:"createdAt"`
}

// AdminLimits is the body of PUT /admin/v0/accounts/{name}; every field is required.
type AdminLimits struct {
	MaxAgents     *int `json:"maxAgents"`
	SendsPerDay   *int `json:"sendsPerDay"`
	SendsPerMonth *int `json:"sendsPerMonth"`
}

// AdminAccountPut answers PUT /admin/v0/accounts/{name}.
type AdminAccountPut struct {
	Account AdminAccount `json:"account"`
	Created bool         `json:"created"`
}

// AdminAccountResponse answers PUT /admin/v0/accounts/{name}/suspended.
type AdminAccountResponse struct {
	Account AdminAccount `json:"account"`
}

// AdminAccountDetail answers GET /admin/v0/accounts/{name}.
type AdminAccountDetail struct {
	Account AdminAccount `json:"account"`
	Usage   AdminUsage   `json:"usage"`
	Agents  []AdminAgent `json:"agents"`
}

// AdminUsage is how much an account sent: in the last 24 hours and this calendar month (UTC).
type AdminUsage struct {
	SentLast24h   int `json:"sentLast24h"`
	SentThisMonth int `json:"sentThisMonth"`
}

// AdminAgent is one live agent of an account.
type AdminAgent struct {
	Name      string    `json:"name"`
	Address   string    `json:"address"`
	CreatedAt time.Time `json:"createdAt"`
}

// AdminToken answers POST /admin/v0/accounts/{name}/tokens.
type AdminToken struct {
	Token string `json:"token"`
}

// AdminRevoked answers DELETE /admin/v0/accounts/{name}/tokens.
type AdminRevoked struct {
	Revoked int `json:"revoked"`
}

// AdminSuspend is the body of PUT /admin/v0/accounts/{name}/suspended.
type AdminSuspend struct {
	Suspended *bool  `json:"suspended"`
	Reason    string `json:"reason"`
}

// AdminLock is the body of PUT /admin/v0/accounts/{name}/locked.
type AdminLock struct {
	Locked *bool `json:"locked"`
}

// AdminBlockedDomain is one blocked domain.
type AdminBlockedDomain struct {
	Domain    string    `json:"domain"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"createdAt"`
}

// AdminBlockedDomains answers GET /admin/v0/blocked-domains.
type AdminBlockedDomains struct {
	Domains []AdminBlockedDomain `json:"domains"`
}

// AdminBlock is the body of PUT /admin/v0/blocked-domains/{domain}.
type AdminBlock struct {
	Reason string `json:"reason"`
}

// AdminTopSenders answers GET /admin/v0/top-senders.
type AdminTopSenders struct {
	Senders []AdminSender `json:"senders"`
}

// AdminSender is one account's send count in a top-senders report.
type AdminSender struct {
	Account string `json:"account"`
	Sent    int    `json:"sent"`
}

const (
	defaultTopSenders = 20
	maxTopSenders     = 100
)

// AdminHandler returns the admin API, authenticated by `Authorization: Bearer <secret>`. It
// refuses a weak secret (CheckAdminSecret). Serve it on an internal address only.
func (s *Server) AdminHandler(secret string) (http.Handler, error) {
	if err := CheckAdminSecret(secret); err != nil {
		return nil, err
	}
	want := sha256.Sum256([]byte(secret))
	mux := http.NewServeMux()
	const v0 = "/admin/v0"
	mux.HandleFunc("PUT "+v0+"/accounts/{name}", s.withAdminAccount(s.adminPutAccount))
	mux.HandleFunc("GET "+v0+"/accounts/{name}", s.withAdminAccount(s.adminGetAccount))
	mux.HandleFunc("DELETE "+v0+"/accounts/{name}", s.withAdminAccount(s.adminDeleteAccount))
	mux.HandleFunc("POST "+v0+"/accounts/{name}/tokens", s.withAdminAccount(s.adminNewToken))
	mux.HandleFunc("DELETE "+v0+"/accounts/{name}/tokens", s.withAdminAccount(s.adminRevokeTokens))
	mux.HandleFunc("PUT "+v0+"/accounts/{name}/suspended", s.withAdminAccount(s.adminSuspend))
	mux.HandleFunc("PUT "+v0+"/accounts/{name}/locked", s.withAdminAccount(s.adminLock))
	mux.HandleFunc("DELETE "+v0+"/agents/{name}/reservation", s.withAdminAccount(s.adminReleaseName))
	mux.HandleFunc("GET "+v0+"/blocked-domains", s.adminBlockedDomains)
	mux.HandleFunc("PUT "+v0+"/blocked-domains/{domain}", s.adminBlockDomain)
	mux.HandleFunc("DELETE "+v0+"/blocked-domains/{domain}", s.adminUnblockDomain)
	mux.HandleFunc("GET "+v0+"/top-senders", s.adminTopSenders)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, errorf(http.StatusNotFound, "not_found", "No such endpoint"))
	})
	return s.logRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hashing first makes the comparison independent of the presented secret's length.
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		got := sha256.Sum256([]byte(strings.TrimSpace(token)))
		if !ok || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			writeError(w, errorf(http.StatusUnauthorized, "unauthorized", "Missing or wrong admin secret"))
			return
		}
		mux.ServeHTTP(w, r)
	})), nil
}

type adminAccountHandler func(w http.ResponseWriter, r *http.Request, name string)

// withAdminAccount checks the {name} of an account route.
func (s *Server) withAdminAccount(h adminAccountHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := strings.ToLower(r.PathValue("name"))
		if !protocol.ValidName(name) {
			writeError(w, errorf(http.StatusBadRequest, "invalid_request",
				"Account names are 1 to 64 lowercase letters, digits and inner hyphens"))
			return
		}
		h(w, r, name)
	}
}

var errNoAccount = errorf(http.StatusNotFound, "not_found", "No such account")

func adminAccountJSON(a store.AccountSummary) AdminAccount {
	return AdminAccount{
		Name: a.Name, MaxAgents: a.MaxAgents, SendsPerDay: a.SendsPerDay, SendsPerMonth: a.SendsPerMonth,
		Suspended: a.Suspended, SuspendedReason: a.SuspendedReason, Locked: a.LimitsLocked, Agents: a.Agents, CreatedAt: a.CreatedAt,
	}
}

// accountSummary loads an account for an answer, as 404 when it is missing.
func (s *Server) accountSummary(r *http.Request, name string) (store.AccountSummary, error) {
	a, err := s.store.AccountSummary(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		return a, errNoAccount
	}
	return a, err
}

func (s *Server) adminPutAccount(w http.ResponseWriter, r *http.Request, name string) {
	var req AdminLimits
	if err := readJSON(w, r, maxSmallBody, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.MaxAgents == nil || req.SendsPerDay == nil || req.SendsPerMonth == nil ||
		*req.MaxAgents < 1 || *req.SendsPerDay < 1 || *req.SendsPerMonth < 0 {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request",
			"maxAgents and sendsPerDay must be at least 1, sendsPerMonth at least 0 (0: no monthly limit)"))
		return
	}
	created, err := s.store.PutAccount(r.Context(), store.Account{
		Name: name, MaxAgents: *req.MaxAgents, SendsPerDay: *req.SendsPerDay, SendsPerMonth: *req.SendsPerMonth, CreatedAt: currentTime(),
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	a, err := s.accountSummary(r, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, AdminAccountPut{Account: adminAccountJSON(a), Created: created})
}

func (s *Server) adminGetAccount(w http.ResponseWriter, r *http.Request, name string) {
	a, err := s.accountSummary(r, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	usage, err := s.store.Usage(r.Context(), name, currentTime())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	agents, err := s.store.Agents(r.Context(), name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := AdminAccountDetail{
		Account: adminAccountJSON(a),
		Usage:   AdminUsage{SentLast24h: usage.SentLast24h, SentThisMonth: usage.SentThisMonth},
		Agents:  []AdminAgent{},
	}
	for _, g := range agents {
		detail.Agents = append(detail.Agents, AdminAgent{Name: g.Name, Address: s.address(g.Name), CreatedAt: g.CreatedAt})
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) adminDeleteAccount(w http.ResponseWriter, r *http.Request, name string) {
	agents, err := s.store.Agents(r.Context(), name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.store.RemoveAccount(r.Context(), name, currentTime()); errors.Is(err, store.ErrNotFound) {
		writeError(w, errNoAccount)
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, g := range agents {
		s.inbox.notify(g.Name)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminNewToken(w http.ResponseWriter, r *http.Request, name string) {
	token, err := s.store.NewToken(r.Context(), name, currentTime())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, errNoAccount)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, AdminToken{Token: token})
}

func (s *Server) adminRevokeTokens(w http.ResponseWriter, r *http.Request, name string) {
	n, err := s.store.RevokeTokens(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, errNoAccount)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, AdminRevoked{Revoked: n})
}

func (s *Server) adminSuspend(w http.ResponseWriter, r *http.Request, name string) {
	var req AdminSuspend
	if err := readJSON(w, r, maxSmallBody, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Suspended == nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", "suspended (true or false) is required"))
		return
	}
	if err := s.store.SetSuspended(r.Context(), name, *req.Suspended, req.Reason); errors.Is(err, store.ErrNotFound) {
		writeError(w, errNoAccount)
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	a, err := s.accountSummary(r, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, AdminAccountResponse{Account: adminAccountJSON(a)})
}

func (s *Server) adminLock(w http.ResponseWriter, r *http.Request, name string) {
	var req AdminLock
	if err := readJSON(w, r, maxSmallBody, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Locked == nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", "locked (true or false) is required"))
		return
	}
	if err := s.store.SetLimitsLocked(r.Context(), name, *req.Locked); errors.Is(err, store.ErrNotFound) {
		writeError(w, errNoAccount)
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	a, err := s.accountSummary(r, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, AdminAccountResponse{Account: adminAccountJSON(a)})
}

// adminReleaseName lets a deleted agent's name be registered again. The {name} is an agent
// name, checked like account names.
func (s *Server) adminReleaseName(w http.ResponseWriter, r *http.Request, name string) {
	switch err := s.store.ReleaseAgentName(r.Context(), name); {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, errorf(http.StatusNotFound, "not_found", "No agent was ever named %s", name))
	case errors.Is(err, store.ErrExists):
		writeError(w, errorf(http.StatusConflict, "agent_live", "The agent %s exists; only a deleted agent's name can be released", name))
	case err != nil:
		s.fail(w, r, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func adminBlockedDomainJSON(b store.BlockedDomain) AdminBlockedDomain {
	return AdminBlockedDomain{Domain: b.Domain, Reason: b.Reason, CreatedAt: b.CreatedAt}
}

func (s *Server) adminBlockedDomains(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.BlockedDomains(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := AdminBlockedDomains{Domains: []AdminBlockedDomain{}}
	for _, b := range list {
		out.Domains = append(out.Domains, adminBlockedDomainJSON(b))
	}
	writeJSON(w, http.StatusOK, out)
}

// blockableDomain checks the {domain} of a blocked-domain route.
func (s *Server) blockableDomain(r *http.Request) (string, error) {
	domain := strings.ToLower(r.PathValue("domain"))
	if !protocol.ValidDomain(domain) {
		return "", errorf(http.StatusBadRequest, "invalid_request", "Not a domain: want a lowercase host name with an optional :port")
	}
	if domain == s.domain {
		return "", errorf(http.StatusBadRequest, "invalid_request", "A server cannot block its own domain")
	}
	return domain, nil
}

func (s *Server) adminBlockDomain(w http.ResponseWriter, r *http.Request) {
	domain, err := s.blockableDomain(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req AdminBlock
	if err := readJSON(w, r, maxSmallBody, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	b, err := s.store.BlockDomain(r.Context(), domain, req.Reason, currentTime())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, adminBlockedDomainJSON(b))
}

func (s *Server) adminUnblockDomain(w http.ResponseWriter, r *http.Request) {
	domain, err := s.blockableDomain(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.store.UnblockDomain(r.Context(), domain); errors.Is(err, store.ErrNotFound) {
		writeError(w, errorf(http.StatusNotFound, "not_found", "%s is not blocked", domain))
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminTopSenders(w http.ResponseWriter, r *http.Request) {
	window, err := TopSendersWindow(r.URL.Query().Get("window"))
	if err != nil {
		writeError(w, errorf(http.StatusBadRequest, "invalid_request", "%v", err))
		return
	}
	limit, err := queryInt(r, "limit", defaultTopSenders, 1, maxTopSenders)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	top, err := s.store.TopSenders(r.Context(), currentTime().Add(-window), limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := AdminTopSenders{Senders: []AdminSender{}}
	for _, c := range top {
		out.Senders = append(out.Senders, AdminSender{Account: c.Account, Sent: c.Sent})
	}
	writeJSON(w, http.StatusOK, out)
}
