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

// ModelConfig names an OpenAI-compatible chat completions endpoint.
type ModelConfig struct {
	URL            string         `json:"url"` // base URL; the client posts to {url}/chat/completions
	Model          string         `json:"model"`
	APIKeyEnv      string         `json:"apiKeyEnv,omitempty"` // environment variable holding the API key
	TimeoutSeconds int            `json:"timeoutSeconds,omitempty"`
	ExtraBody      map[string]any `json:"extraBody,omitempty"` // merged into each request
}

// AnswerConfig is the model that answers contacts with route answer.
type AnswerConfig struct {
	ModelConfig
	SystemPrompt string `json:"systemPrompt,omitempty"`
	ContextFile  string `json:"contextFile,omitempty"` // trusted context; relative to the home directory
	MaxTokens    int    `json:"maxTokens,omitempty"`
}

// EscalateConfig is the command `mmx approve` runs.
type EscalateConfig struct {
	Command []string `json:"command,omitempty"`
}

// Config is mailbot.json. Every model section is optional.
type Config struct {
	DefaultRoute string          `json:"defaultRoute,omitempty"`
	Receptionist *ModelConfig    `json:"receptionist,omitempty"`
	Answer       *AnswerConfig   `json:"answer,omitempty"`
	Escalate     *EscalateConfig `json:"escalate,omitempty"`

	dir string // the home directory, for relative paths
}

const (
	defaultReceptionistTimeout = 20
	defaultAnswerTimeout       = 120
	defaultAnswerMaxTokens     = 1024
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

func (c *Config) check() error {
	if c.DefaultRoute == "" {
		c.DefaultRoute = RouteNotify
	}
	if !ValidRoute(c.DefaultRoute) {
		return fmt.Errorf("defaultRoute must be notify, answer or escalate, not %q", c.DefaultRoute)
	}
	if r := c.Receptionist; r != nil {
		if err := r.check("receptionist", defaultReceptionistTimeout); err != nil {
			return err
		}
	}
	if a := c.Answer; a != nil {
		if err := a.check("answer", defaultAnswerTimeout); err != nil {
			return err
		}
		if a.MaxTokens <= 0 {
			a.MaxTokens = defaultAnswerMaxTokens
		}
		if a.ContextFile != "" && !filepath.IsAbs(a.ContextFile) {
			a.ContextFile = filepath.Join(c.dir, a.ContextFile)
		}
	}
	if e := c.Escalate; e != nil && len(e.Command) == 0 {
		c.Escalate = nil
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
