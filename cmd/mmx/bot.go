package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/internal/mailbot"
)

var defaultBotProbeURLs = []string{
	"http://127.0.0.1:7777/v1",
	"http://127.0.0.1:7820/v1",
	"http://127.0.0.1:8080/v1",
	"http://127.0.0.1:11434/v1",
}

func (c *cli) botCmd(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(c.stdout, "Usage: mmx bot <init|show> [flags]")
		fmt.Fprintln(c.stdout, "\nSubcommands:")
		fmt.Fprintln(c.stdout, "  init [--url URL] [--receptionist MODEL] [--answer MODEL] [--api-key-env VAR] [--default-route R] [--force]")
		fmt.Fprintln(c.stdout, "       Auto-detect a local emx / OpenAI-compatible server and write mailbot.json")
		fmt.Fprintln(c.stdout, "  show")
		fmt.Fprintln(c.stdout, "       Show the current mailbot.json configuration")
		return nil
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "init":
		return c.botInit(ctx, rest)
	case "show":
		return c.botShow(ctx, rest)
	default:
		return fmt.Errorf("unknown bot subcommand %q (use init or show)", sub)
	}
}

func (c *cli) botShow(_ context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	cfg, err := c.home.LoadConfig()
	if err != nil {
		return err
	}
	path := filepath.Join(c.home.Dir, "mailbot.json")
	_, statErr := os.Stat(path)
	exists := statErr == nil
	if f.json {
		return c.printJSON(map[string]any{
			"path":   path,
			"exists": exists,
			"config": cfg,
		})
	}
	if !exists {
		fmt.Fprintf(c.stdout, "No mailbot.json yet at %s (defaultRoute=%s, no models configured).\n", path, cfg.DefaultRoute)
		fmt.Fprintln(c.stdout, "Run `mmx bot init` to auto-detect a local emx / OpenAI-compatible server.")
		return nil
	}
	fmt.Fprintf(c.stdout, "Config: %s\n", path)
	fmt.Fprintf(c.stdout, "  defaultRoute: %s\n", cfg.DefaultRoute)
	if cfg.Receptionist != nil {
		fmt.Fprintf(c.stdout, "  receptionist: %s @ %s\n", cfg.Receptionist.Model, cfg.Receptionist.URL)
	}
	if cfg.Answer != nil {
		fmt.Fprintf(c.stdout, "  answer:       %s @ %s\n", cfg.Answer.Model, cfg.Answer.URL)
	}
	if cfg.Escalate != nil {
		fmt.Fprintf(c.stdout, "  escalate:     %s\n", strings.Join(cfg.Escalate.Command, " "))
	}
	return nil
}

func (c *cli) botInit(ctx context.Context, args []string) error {
	f := c.flags()
	baseURL := f.String("url", "", "OpenAI-compatible base URL (auto-detects local emx on 127.0.0.1:7777 if omitted)")
	recModel := f.String("receptionist", "", "receptionist model ID (auto-selected from /v1/models if omitted)")
	ansModel := f.String("answer", "", "answer model ID (defaults to receptionist model if omitted)")
	apiKeyEnv := f.String("api-key-env", "", "optional env var name holding the API key (e.g. MMX_RECEPTION_KEY)")
	defRoute := f.String("default-route", mailbot.RouteNotify, "default route for new contacts (notify|answer|escalate)")
	style := f.String("style", "", "answer response style preset (concise|professional|friendly|bulleted|technical)")
	recPrompt := f.String("receptionist-prompt", "", "optional extra triage instructions for the receptionist")
	ansPrompt := f.String("answer-prompt", "", "optional system prompt for the inbox answer model")
	userName := f.String("user-name", "", "your name (shared with receptionist and answer model)")
	userRole := f.String("user-role", "", "your role (e.g. Founder, Engineer)")
	userBio := f.String("user-bio", "", "short bio / operator context")
	force := f.Bool("force", false, "overwrite existing mailbot.json")
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	if !mailbot.ValidRoute(*defRoute) {
		return fmt.Errorf("default-route must be notify, answer or escalate, not %q", *defRoute)
	}
	if !mailbot.ValidResponseStyle(*style) {
		return fmt.Errorf("style must be concise, professional, friendly, bulleted or technical, not %q", *style)
	}

	path := filepath.Join(c.home.Dir, "mailbot.json")
	if !*force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists (pass --force to overwrite)", path)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}

	apiKey := ""
	if envName := strings.TrimSpace(*apiKeyEnv); envName != "" {
		apiKey = strings.TrimSpace(os.Getenv(envName))
	}

	resolvedURL := strings.TrimRight(strings.TrimSpace(*baseURL), "/")
	var models []string
	var detectedVia string
	if resolvedURL == "" {
		for _, candidate := range defaultBotProbeURLs {
			found, ok := probeOpenAIModels(ctx, c.hc, candidate, apiKey)
			if ok {
				resolvedURL = candidate
				models = found
				detectedVia = "auto"
				break
			}
		}
		if resolvedURL == "" {
			return errors.New("no local emx / OpenAI-compatible server found on 127.0.0.1:{7777,7820,8080,11434}; start emx or pass --url URL --receptionist MODEL")
		}
	} else {
		if found, ok := probeOpenAIModels(ctx, c.hc, resolvedURL, apiKey); ok {
			models = found
			detectedVia = "probed"
		}
	}

	chosenRec := strings.TrimSpace(*recModel)
	if chosenRec == "" {
		chosenRec = pickReceptionistModel(models)
		if chosenRec == "" {
			return fmt.Errorf("no models reported by %s/models; pass --receptionist MODEL explicitly", resolvedURL)
		}
	}
	chosenAns := strings.TrimSpace(*ansModel)
	if chosenAns == "" {
		chosenAns = pickAnswerModel(models, chosenRec)
	}

	var profile *mailbot.UserProfile
	if strings.TrimSpace(*userName) != "" || strings.TrimSpace(*userRole) != "" || strings.TrimSpace(*userBio) != "" {
		profile = &mailbot.UserProfile{
			Name: strings.TrimSpace(*userName),
			Role: strings.TrimSpace(*userRole),
			Bio:  strings.TrimSpace(*userBio),
		}
	}

	cfg := mailbot.Config{
		DefaultRoute: *defRoute,
		UserProfile:  profile,
		Receptionist: &mailbot.ModelConfig{
			URL:            resolvedURL,
			Model:          chosenRec,
			APIKeyEnv:      strings.TrimSpace(*apiKeyEnv),
			TimeoutSeconds: 20,
			SystemPrompt:   strings.TrimSpace(*recPrompt),
		},
		Answer: &mailbot.AnswerConfig{
			ModelConfig: mailbot.ModelConfig{
				URL:            resolvedURL,
				Model:          chosenAns,
				APIKeyEnv:      strings.TrimSpace(*apiKeyEnv),
				TimeoutSeconds: 120,
				SystemPrompt:   strings.TrimSpace(*ansPrompt),
			},
			ResponseStyle: strings.TrimSpace(*style),
			MaxTokens:     1024,
		},
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(c.home.Dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	// Verify through LoadConfig so we guarantee the written file passes strict schema checks.
	if _, err := c.home.LoadConfig(); err != nil {
		return err
	}

	if f.json {
		return c.printJSON(map[string]any{
			"path":           path,
			"url":            resolvedURL,
			"detectedVia":    detectedVia,
			"discovered":     models,
			"receptionist":   chosenRec,
			"answer":         chosenAns,
			"defaultRoute":   *defRoute,
			"apiKeyEnv":      strings.TrimSpace(*apiKeyEnv),
		})
	}
	fmt.Fprintf(c.stdout, "Wrote %s\n", path)
	fmt.Fprintf(c.stdout, "  endpoint:     %s\n", resolvedURL)
	fmt.Fprintf(c.stdout, "  receptionist: %s\n", chosenRec)
	fmt.Fprintf(c.stdout, "  answer:       %s\n", chosenAns)
	fmt.Fprintf(c.stdout, "  defaultRoute: %s\n", *defRoute)
	if len(models) > 1 {
		fmt.Fprintf(c.stdout, "  discovered:   %s\n", strings.Join(models, ", "))
	}
	fmt.Fprintln(c.stdout, "\nNext: run `mmx ui` or `mmx serve` to start triaging incoming mail.")
	return nil
}

func probeOpenAIModels(ctx context.Context, hc *http.Client, baseURL, apiKey string) ([]string, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/models", nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("Accept", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := hc
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false
	}
	var body struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, false
	}
	out := make([]string, 0, len(body.Data))
	for _, m := range body.Data {
		if id := strings.TrimSpace(m.ID); id != "" {
			out = append(out, id)
		}
	}
	return out, true
}

func pickReceptionistModel(models []string) string {
	if len(models) == 0 {
		return ""
	}
	priorities := []string{"receptionist", "amail", "gemma-4-12b", "gemma4-12b", "blitz-1"}
	for _, kw := range priorities {
		for _, m := range models {
			if strings.Contains(strings.ToLower(m), kw) {
				return m
			}
		}
	}
	return models[0]
}

func pickAnswerModel(models []string, receptionist string) string {
	for _, m := range models {
		if m != receptionist && !strings.Contains(strings.ToLower(m), "receptionist") {
			return m
		}
	}
	return receptionist
}
