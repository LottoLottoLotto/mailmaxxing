package mailbot

import (
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/client"
	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// HomeEnv overrides the state directory.
const HomeEnv = "MMX_HOME"

// Home is the client's state directory: config.json (tokens), mailbot.json (pipeline
// configuration) and one directory per local agent under agents/.
type Home struct {
	Dir string
}

// DefaultHome is $MMX_HOME, else ~/.config/mailmaxxing.
func DefaultHome() (Home, error) {
	if dir := os.Getenv(HomeEnv); dir != "" {
		return Home{Dir: dir}, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return Home{}, fmt.Errorf("cannot find the home directory; set %s: %w", HomeEnv, err)
	}
	return Home{Dir: filepath.Join(home, ".config", "mailmaxxing")}, nil
}

// AgentInfo is agent.json.
type AgentInfo struct {
	Address   string    `json:"address"`
	API       string    `json:"api"`
	PublicKey string    `json:"publicKey"`
	EncKey    string    `json:"encKey"` // the encryption public key (SPEC §5.4)
	CreatedAt time.Time `json:"createdAt"`
}

// Fingerprint is the agent's fingerprint (SPEC §10.3).
func (i AgentInfo) Fingerprint() string {
	return protocol.Fingerprint(i.Address, i.PublicKey, i.EncKey)
}

type clientConfig struct {
	Tokens map[string]string `json:"tokens"`
}

// Token returns the account token stored for domain.
func (h Home) Token(domain string) (string, error) {
	var cfg clientConfig
	if _, err := readJSON(filepath.Join(h.Dir, "config.json"), &cfg); err != nil {
		return "", err
	}
	token := cfg.Tokens[domain]
	if token == "" {
		return "", fmt.Errorf("not logged in to %s; run: mmx login %s --token TOKEN", domain, domain)
	}
	return token, nil
}

// SetToken stores the account token for domain.
func (h Home) SetToken(domain, token string) error {
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(h.Dir, "config.json")
	var cfg clientConfig
	if _, err := readJSON(path, &cfg); err != nil {
		return err
	}
	if cfg.Tokens == nil {
		cfg.Tokens = map[string]string{}
	}
	cfg.Tokens[domain] = token
	return writeJSON(path, cfg, 0o600)
}

// Agents lists the local agents, sorted by address.
func (h Home) Agents() ([]AgentInfo, error) {
	dirs, err := os.ReadDir(filepath.Join(h.Dir, "agents"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []AgentInfo
	for _, d := range dirs {
		var info AgentInfo
		ok, err := readJSON(filepath.Join(h.Dir, "agents", d.Name(), "agent.json"), &info)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out, nil
}

func (h Home) agentDir(address string) string { return filepath.Join(h.Dir, "agents", address) }

// Init registers a new agent: discovery of its domain, fresh keys, POST /v0/agents, and
// the local state. The keys are written before registering, and reused by a retry, so a
// key the server accepted is never lost to a failed response. The encryption key is not
// registered: it travels in the agent's knocks and accepts (SPEC §5.4).
func (h Home) Init(ctx context.Context, hc *http.Client, address string, insecure client.Insecure) (AgentInfo, error) {
	addr, err := protocol.ParseAddress(address)
	if err != nil {
		return AgentInfo{}, err
	}
	token, err := h.Token(addr.Domain)
	if err != nil {
		return AgentInfo{}, err
	}
	dir := h.agentDir(addr.String())
	if _, err := os.Stat(filepath.Join(dir, "agent.json")); err == nil {
		return AgentInfo{}, fmt.Errorf("%s is already set up in %s", addr, dir)
	}
	disc, err := client.Discover(ctx, hc, addr.Domain, insecure)
	if err != nil {
		return AgentInfo{}, err
	}
	key, err := loadOrCreateKey(dir)
	if err != nil {
		return AgentInfo{}, err
	}
	encKey, err := loadOrCreateEncKey(dir)
	if err != nil {
		return AgentInfo{}, err
	}
	pub := protocol.EncodePublicKey(key.Public().(ed25519.PublicKey))
	encPub := protocol.EncodeEncryptionPublicKey(encKey.PublicKey())
	api := client.New(disc.API, token, hc)
	agent, err := api.CreateAgent(ctx, addr.Name, pub, encPub)
	if client.IsStatus(err, http.StatusConflict) {
		agent, err = existingAgent(ctx, api, addr, pub, err)
	}
	if err != nil {
		return AgentInfo{}, err
	}
	if agent.Address != addr.String() || agent.PublicKey != pub {
		return AgentInfo{}, fmt.Errorf("server registered %s with key %s; expected %s with key %s", agent.Address, agent.PublicKey, addr, pub)
	}
	info := AgentInfo{
		Address: agent.Address, API: disc.API, PublicKey: pub,
		EncKey: protocol.EncodeEncryptionPublicKey(encKey.PublicKey()), CreatedAt: agent.CreatedAt,
	}
	return info, writeJSON(filepath.Join(dir, "agent.json"), info, 0o600)
}

// existingAgent finds an agent an earlier, interrupted init registered with this key.
func existingAgent(ctx context.Context, api *client.Client, addr protocol.Address, pub string, conflict error) (protocol.Agent, error) {
	agents, err := api.Agents(ctx)
	if err != nil {
		return protocol.Agent{}, conflict
	}
	for _, a := range agents {
		if a.Address == addr.String() && a.PublicKey == pub {
			return a, nil
		}
	}
	return protocol.Agent{}, conflict
}

func loadOrCreateKey(dir string) (ed25519.PrivateKey, error) {
	key, err := loadKey(dir)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_, key, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	seed := base64.RawURLEncoding.EncodeToString(key.Seed()) + "\n"
	return key, writeFile(filepath.Join(dir, "key"), []byte(seed), 0o600)
}

func loadKey(dir string) (ed25519.PrivateKey, error) {
	path := filepath.Join(dir, "key")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(trimNewline(data)))
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: must hold the base64url of a 32-byte Ed25519 seed", path)
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

func loadOrCreateEncKey(dir string) (hpke.PrivateKey, error) {
	key, err := loadEncKey(dir)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	key, err = protocol.NewEncryptionKey()
	if err != nil {
		return nil, err
	}
	seed, err := protocol.EncodeEncryptionPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, writeFile(filepath.Join(dir, "enckey"), []byte(seed+"\n"), 0o600)
}

func loadEncKey(dir string) (hpke.PrivateKey, error) {
	path := filepath.Join(dir, "enckey")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := protocol.DecodeEncryptionPrivateKey(string(trimNewline(data)))
	if err != nil {
		return nil, fmt.Errorf("%s: must hold the base64url of a 32-byte X-Wing seed", path)
	}
	return key, nil
}

// OpenAgent loads a local agent and the token of its domain. hc may be nil.
func (h Home) OpenAgent(address string, hc *http.Client) (*Agent, error) {
	addr, err := protocol.ParseAddress(address)
	if err != nil {
		return nil, err
	}
	dir := h.agentDir(addr.String())
	var info AgentInfo
	ok, err := readJSON(filepath.Join(dir, "agent.json"), &info)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("no local agent %s; run: mmx init %s", addr, addr)
	}
	key, err := loadKey(dir)
	if err != nil {
		return nil, err
	}
	if protocol.EncodePublicKey(key.Public().(ed25519.PublicKey)) != info.PublicKey {
		return nil, fmt.Errorf("%s: key does not match the public key in agent.json", dir)
	}
	if info.EncKey == "" {
		return nil, fmt.Errorf("%s: agent.json records no encryption key, so this agent cannot use %s; set up a new agent with mmx init", dir, protocol.Version)
	}
	encKey, err := loadEncKey(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s: the encryption key file enckey is missing; mail to %s cannot be read without it (restore it from your backup)", dir, addr)
	}
	if err != nil {
		return nil, err
	}
	if protocol.EncodeEncryptionPublicKey(encKey.PublicKey()) != info.EncKey {
		return nil, fmt.Errorf("%s: enckey does not match the encryption key in agent.json", dir)
	}
	token, err := h.Token(addr.Domain)
	if err != nil {
		return nil, err
	}
	if hc == nil {
		hc = client.DefaultHTTPClient(nil)
	}
	return &Agent{
		Address: addr,
		Key:     key,
		EncKey:  encKey,
		API:     client.New(info.API, token, hc),
		Store:   Store{Dir: dir},
		HTTP:    hc,
		Now:     time.Now,
	}, nil
}

func trimNewline(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

// readJSON decodes path into v; a missing file leaves v untouched and reports false.
func readJSON(path string, v any) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}

func writeJSON(path string, v any, perm fs.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(data, '\n'), perm)
}

// writeFile replaces path atomically: readers see the old or the new content, never a mix.
func writeFile(path string, data []byte, perm fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
