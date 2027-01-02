package mailbot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ResponseStyle presets control how the answer model formats replies.
const (
	StyleConcise      = "concise"
	StyleProfessional = "professional"
	StyleFriendly     = "friendly"
	StyleBulleted     = "bulleted"
	StyleTechnical    = "technical"
)

// ValidResponseStyle reports whether s is empty or a supported response style preset.
func ValidResponseStyle(s string) bool {
	switch s {
	case "", StyleConcise, StyleProfessional, StyleFriendly, StyleBulleted, StyleTechnical:
		return true
	default:
		return false
	}
}

// UserProfile gives the receptionist and answer models shared, trusted knowledge about the user.
// Never put secrets here: contacts on the `answer` route can ask about it.
type UserProfile struct {
	Name             string   `json:"name,omitempty"`
	Role             string   `json:"role,omitempty"`
	Timezone         string   `json:"timezone,omitempty"`
	Bio              string   `json:"bio,omitempty"`
	ContextFile      string   `json:"contextFile,omitempty"`      // trusted markdown/text file relative to $MMX_HOME
	AlwaysEscalate   []string `json:"alwaysEscalate,omitempty"`   // topics/actions the receptionist should always escalate
	AutoAnswerTopics []string `json:"autoAnswerTopics,omitempty"` // topics the receptionist may route to answer
}

// ModelConfig names an OpenAI-compatible chat completions endpoint.
type ModelConfig struct {
	URL            string         `json:"url"` // base URL; the client posts to {url}/chat/completions
	Model          string         `json:"model"`
	APIKeyEnv      string         `json:"apiKeyEnv,omitempty"` // environment variable holding the API key
	TimeoutSeconds int            `json:"timeoutSeconds,omitempty"`
	MaxTokens      int            `json:"maxTokens,omitempty"` // optional token limit override (default 1024 for receptionist)
	ExtraBody      map[string]any `json:"extraBody,omitempty"` // merged into each request
	// Optional operator guidance appended after the fixed anti-injection triage rules (used by receptionist).
	SystemPrompt string `json:"systemPrompt,omitempty"`
	ContextFile  string `json:"contextFile,omitempty"`
}

// AnswerConfig is the model that answers contacts with route answer.
type AnswerConfig struct {
	ModelConfig
	// PublicFAQFile is a self-documenting alias for ContextFile: everything in it can be
	// queried by accepted contacts on the `answer` route.
	PublicFAQFile string `json:"publicFaqFile,omitempty"`
	// AllowSensitiveContext permits loading an answer context file or profile even when
	// built-in secret detectors find API keys or private keys in it (not recommended).
	AllowSensitiveContext bool `json:"allowSensitiveContext,omitempty"`
	// ResponseStyle picks a built-in reply style preset: concise, professional, friendly, bulleted, or technical.
	ResponseStyle string `json:"responseStyle,omitempty"`
	MaxTokens     int    `json:"maxTokens,omitempty"`
}

// Escalate reply modes control how `mmx approve` reads the outgoing reply from escalate.command.
const (
	ReplyModeAuto = "auto" // prefer $MMX_REPLY_FILE, then {"reply":...} JSON, then secret-scanned stdout
	ReplyModeFile = "file" // require $MMX_REPLY_FILE; stdout stays in local operator logs
	ReplyModeJSON = "json" // require {"reply":"..."} or {"noReply":true} JSON on stdout
	ReplyModeNone = "none" // run command for local side effects only; never email a reply
)

// ValidReplyMode reports whether m is empty or a supported escalate replyMode.
func ValidReplyMode(m string) bool {
	switch m {
	case "", ReplyModeAuto, ReplyModeFile, ReplyModeJSON, ReplyModeNone:
		return true
	default:
		return false
	}
}

// EscalateConfig is the command `mmx approve` runs.
type EscalateConfig struct {
	Command   []string `json:"command,omitempty"`
	ReplyMode string   `json:"replyMode,omitempty"`
}

// Config is mailbot.json. Every model section is optional.
type Config struct {
	DefaultRoute string          `json:"defaultRoute,omitempty"`
	UserProfile  *UserProfile    `json:"userProfile,omitempty"`
	Receptionist *ModelConfig    `json:"receptionist,omitempty"`
	Answer       *AnswerConfig   `json:"answer,omitempty"`
	Escalate     *EscalateConfig `json:"escalate,omitempty"`
	Notify       *NotifyConfig   `json:"notify,omitempty"`

	dir string // the home directory, for relative paths
}

// HomeDir returns the MMX_HOME directory this config was loaded from, if known.
func (c Config) HomeDir() string { return c.dir }

const (
	defaultReceptionistTimeout   = 20
	defaultReceptionistMaxTokens = 1024
	defaultAnswerTimeout         = 120
	defaultAnswerMaxTokens       = 1024
)

// LoadConfig reads mailbot.json from the home directory; a missing file is the default
// configuration (route new contacts to notify, no models).
func (h Home) LoadConfig() (Config, error) {
	path := filepath.Join(h.Dir, "mailbot.json")
	cfg := Config{dir: h.Dir}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return cfg, err
	}
	if len(data) > 0 {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("%s: %w", path, err)
		}
	}
	if err := cfg.check(); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func checkContextSecrets(label, text string) error {
	if hits := ScanSensitiveText(text); len(hits) > 0 {
		return fmt.Errorf("%s contains sensitive material (%v) that contacts on the answer route could extract; remove secrets or set answer.allowSensitiveContext=true", label, hits)
	}
	return nil
}

func (c *Config) check() error {
	if c.DefaultRoute == "" {
		c.DefaultRoute = RouteNotify
	}
	if !ValidRoute(c.DefaultRoute) {
		return fmt.Errorf("defaultRoute must be notify, answer or escalate, not %q", c.DefaultRoute)
	}
	allowSecrets := c.Answer != nil && c.Answer.AllowSensitiveContext
	if u := c.UserProfile; u != nil {
		if u.ContextFile != "" && !filepath.IsAbs(u.ContextFile) {
			u.ContextFile = filepath.Join(c.dir, u.ContextFile)
		}
		if !allowSecrets {
			if err := checkContextSecrets("userProfile.bio", u.Bio); err != nil {
				return err
			}
			if u.ContextFile != "" {
				if raw, err := os.ReadFile(u.ContextFile); err == nil {
					if err := checkContextSecrets("userProfile.contextFile", string(raw)); err != nil {
						return err
					}
				}
			}
		}
	}
	if r := c.Receptionist; r != nil {
		if err := r.check("receptionist", defaultReceptionistTimeout); err != nil {
			return err
		}
		if r.MaxTokens <= 0 {
			r.MaxTokens = defaultReceptionistMaxTokens
		}
		if r.ContextFile != "" && !filepath.IsAbs(r.ContextFile) {
			r.ContextFile = filepath.Join(c.dir, r.ContextFile)
		}
	}
	if a := c.Answer; a != nil {
		if a.PublicFAQFile != "" && a.ContextFile != "" && a.PublicFAQFile != a.ContextFile {
			return errors.New("answer must not set both publicFaqFile and contextFile to different paths")
		}
		if a.ContextFile == "" && a.PublicFAQFile != "" {
			a.ContextFile = a.PublicFAQFile
		}
		if err := a.check("answer", defaultAnswerTimeout); err != nil {
			return err
		}
		if !ValidResponseStyle(a.ResponseStyle) {
			return fmt.Errorf("answer.responseStyle must be concise, professional, friendly, bulleted or technical, not %q", a.ResponseStyle)
		}
		if a.MaxTokens <= 0 {
			a.MaxTokens = defaultAnswerMaxTokens
		}
		if a.ContextFile != "" && !filepath.IsAbs(a.ContextFile) {
			a.ContextFile = filepath.Join(c.dir, a.ContextFile)
		}
		if !a.AllowSensitiveContext {
			if err := checkContextSecrets("answer.systemPrompt", a.SystemPrompt); err != nil {
				return err
			}
			if a.ContextFile != "" {
				if raw, err := os.ReadFile(a.ContextFile); err == nil {
					if err := checkContextSecrets("answer.publicFaqFile", string(raw)); err != nil {
						return err
					}
				}
			}
		}
	}
	if e := c.Escalate; e != nil {
		if !ValidReplyMode(e.ReplyMode) {
			return fmt.Errorf("escalate.replyMode must be auto, file, json or none, not %q", e.ReplyMode)
		}
		if len(e.Command) == 0 {
			c.Escalate = nil
		}
	}
	if n := c.Notify; n != nil {
		if n.MinUrgency < 0 || n.MinUrgency > 3 {
			return fmt.Errorf("notify.minUrgency must be 0..3, not %d", n.MinUrgency)
		}
		if len(n.Command) == 0 && !n.HerdrToast && n.HerdrAgent == "" {
			c.Notify = nil
		}
	}
	return nil
}

func (m *ModelConfig) check(section string, timeout int) error {
	if m.URL == "" || m.Model == "" {
		return fmt.Errorf("%s needs url and model", section)
	}
	if m.TimeoutSeconds <= 0 {
		m.TimeoutSeconds = timeout
	}
	for _, k := range []string{"model", "messages"} {
		if _, ok := m.ExtraBody[k]; ok {
			return fmt.Errorf("%s.extraBody must not set %q", section, k)
		}
	}
	return nil
}
