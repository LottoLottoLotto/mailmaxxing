package mailbot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
}

// chat posts one OpenAI-compatible chat completion and returns the first choice's text.
// fields are the request's own settings; the endpoint's extraBody is merged over them.
func chat(ctx context.Context, hc *http.Client, m *ModelConfig, messages []chatMessage, fields map[string]any) (string, error) {
	body := map[string]any{}
	for k, v := range fields {
		body[k] = v
	}
	for k, v := range m.ExtraBody {
		body[k] = v
	}
	body["model"] = m.Model
	body["messages"] = messages
	data, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(m.TimeoutSeconds)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(m.URL, "/")+"/chat/completions", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if m.APIKeyEnv != "" {
		key := os.Getenv(m.APIKeyEnv)
		if key == "" {
			return "", fmt.Errorf("environment variable %s (apiKeyEnv) is empty", m.APIKeyEnv)
		}
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return "", fmt.Errorf("model endpoint answered %d: %s", resp.StatusCode, msg)
	}
	var out chatResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("model endpoint: unreadable response: %w", err)
	}
	if len(out.Choices) == 0 {
		return "", errors.New("model endpoint returned no choices")
	}
	if out.Choices[0].FinishReason == "length" {
		return "", errors.New("model output was cut off at the token limit")
	}
	return stripThinking(out.Choices[0].Message.Content), nil
}

// stripThinking drops a leading <think>…</think> block that reasoning models (Qwen3, R1)
// may emit even when asked not to think.
func stripThinking(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "<think>") {
		if i := strings.Index(s, "</think>"); i >= 0 {
			s = strings.TrimSpace(s[i+len("</think>"):])
		}
	}
	return s
}
