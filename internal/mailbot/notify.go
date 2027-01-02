package mailbot

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// NotifyConfig configures local reactive push wakeups when actionable mail arrives.
// Only structured metadata is ever passed to hooks or Herdr — never raw untrusted text.
type NotifyConfig struct {
	Command    []string `json:"command,omitempty"`
	MinUrgency int      `json:"minUrgency,omitempty"` // 0 or 1: all actionable items; 2: normal+; 3: urgent only
	HerdrToast bool     `json:"herdrToast,omitempty"` // call `herdr notification show` with safe metadata
	HerdrAgent string   `json:"herdrAgent,omitempty"` // call `herdr agent prompt <target>` with safe wakeup line
}

// UnreadLatest holds safe, non-untrusted metadata of the newest unread inbox entry.
type UnreadLatest struct {
	ID      string    `json:"id,omitempty"`
	Time    time.Time `json:"time"`
	Type    string    `json:"type"`
	From    string    `json:"from,omitempty"`
	Topic   string    `json:"topic,omitempty"`
	Urgency int       `json:"urgency,omitempty"`
	HasData bool      `json:"hasData,omitempty"`
}

// UnreadSummary is persisted at <agentDir>/unread.json and mirrored at $MMX_HOME/unread.json
// so shell prompts and coding-agent hooks can check for unread mail in <1ms with zero
// prompt-injection surface (no untrusted message bodies or knock notes are stored here).
type UnreadSummary struct {
	UpdatedAt        time.Time     `json:"updatedAt"`
	Agent            string        `json:"agent"`
	UnreadCount      int           `json:"unreadCount"`
	MaxUrgency       int           `json:"maxUrgency,omitempty"`
	PendingKnocks    int           `json:"pendingKnocks"`
	PendingApprovals int           `json:"pendingApprovals"`
	Latest           *UnreadLatest `json:"latest,omitempty"`
}

func isActionableEntry(e Entry) bool {
	switch e.Type {
	case LogNotify, LogEscalated, LogKnock, LogKeyChanged:
		return true
	case LogAnswered:
		return e.Urgency >= 3 || len(e.Data) > 0
	default:
		return false
	}
}

// ReadUnread loads the agent's unread summary (returning a zero summary if none exists yet).
func (st Store) ReadUnread(agentAddr string) (UnreadSummary, error) {
	var u UnreadSummary
	ok, err := readJSON(filepath.Join(st.Dir, "unread.json"), &u)
	if err != nil {
		return u, err
	}
	if !ok {
		u.Agent = agentAddr
	}
	return u, nil
}

// RecordUnread increments unread metadata when e is actionable and mirrors $MMX_HOME/unread.json.
func (st Store) RecordUnread(homeDir, agentAddr string, e Entry, pendingKnocks, pendingApprovals int, now time.Time) (UnreadSummary, bool, error) {
	u, err := st.ReadUnread(agentAddr)
	if err != nil {
		return u, false, err
	}
	u.Agent = agentAddr
	u.UpdatedAt = now
	u.PendingKnocks = pendingKnocks
	u.PendingApprovals = pendingApprovals

	actionable := isActionableEntry(e)
	if actionable {
		u.UnreadCount++
		urg := e.Urgency
		if urg <= 0 {
			if e.Type == LogEscalated || e.Type == LogKeyChanged || len(e.Data) > 0 {
				urg = 2
			} else {
				urg = 1
			}
		}
		if urg > u.MaxUrgency {
			u.MaxUrgency = urg
		}
		u.Latest = &UnreadLatest{
			ID:      e.ID,
			Time:    e.Time,
			Type:    e.Type,
			From:    e.From,
			Topic:   e.Topic,
			Urgency: urg,
			HasData: len(e.Data) > 0,
		}
	}
	if err := writeJSON(filepath.Join(st.Dir, "unread.json"), u, 0o600); err != nil {
		return u, actionable, err
	}
	if homeDir != "" {
		_ = writeJSON(filepath.Join(homeDir, "unread.json"), u, 0o600)
	}
	return u, actionable, nil
}

// AckUnread resets unreadCount and maxUrgency to 0 while refreshing pending counts.
func (st Store) AckUnread(homeDir, agentAddr string, now time.Time) (UnreadSummary, error) {
	s, err := st.Load()
	if err != nil {
		return UnreadSummary{}, err
	}
	aps, _ := st.Approvals()
	u := UnreadSummary{
		UpdatedAt:        now,
		Agent:            agentAddr,
		UnreadCount:      0,
		MaxUrgency:       0,
		PendingKnocks:    len(s.Requests),
		PendingApprovals: len(aps),
	}
	if err := writeJSON(filepath.Join(st.Dir, "unread.json"), u, 0o600); err != nil {
		return u, err
	}
	if homeDir != "" {
		_ = writeJSON(filepath.Join(homeDir, "unread.json"), u, 0o600)
	}
	return u, nil
}

const notifyCommandTimeout = 10 * time.Second

// fireNotify runs configured push hooks with safe metadata only (never untrusted text).
func (b *Bot) fireNotify(ctx context.Context, e Entry, u UnreadSummary) {
	n := b.Config.Notify
	if n == nil {
		return
	}
	urg := e.Urgency
	if urg <= 0 && u.Latest != nil {
		urg = u.Latest.Urgency
	}
	if n.MinUrgency > 1 && urg < n.MinUrgency {
		return
	}
	stderr := b.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	homeDir := b.Config.HomeDir()

	if len(n.Command) > 0 {
		hctx, cancel := context.WithTimeout(ctx, notifyCommandTimeout)
		cmd := exec.CommandContext(hctx, n.Command[0], n.Command[1:]...)
		cmd.Env = append(os.Environ(),
			"MMX_AGENT="+b.Agent.Address.String(),
			"MMX_EVENT_TYPE="+e.Type,
			"MMX_EVENT_ID="+e.ID,
			"MMX_EVENT_FROM="+e.From,
			"MMX_EVENT_TOPIC="+e.Topic,
			"MMX_EVENT_URGENCY="+strconv.Itoa(urg),
			"MMX_EVENT_HAS_DATA="+strconv.FormatBool(len(e.Data) > 0),
			"MMX_UNREAD_COUNT="+strconv.Itoa(u.UnreadCount),
		)
		if homeDir != "" {
			cmd.Env = append(cmd.Env, "MMX_HOME="+homeDir)
		}
		cmd.Stdout = io.Discard
		cmd.Stderr = stderr
		if err := cmd.Run(); err != nil && ctx.Err() == nil {
			fmt.Fprintf(stderr, "mmx: notify command %q: %v\n", n.Command[0], err)
		}
		cancel()
	}

	if n.HerdrToast || strings.TrimSpace(n.HerdrAgent) != "" {
		herdrBin, err := exec.LookPath("herdr")
		if err != nil {
			if home, herr := os.UserHomeDir(); herr == nil {
				cand := filepath.Join(home, ".local", "bin", "herdr")
				if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
					herdrBin = cand
				}
			}
		}
		if herdrBin == "" {
			return
		}
		title := fmt.Sprintf("AMail [%s] from %s", e.Type, e.From)
		body := fmt.Sprintf("urgency %d", urg)
		if len(e.Data) > 0 {
			body += " · structured event"
		}
		body += " · mmx log -n 5 --json"

		if n.HerdrToast {
			tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			sound := "none"
			if urg >= 3 || e.Type == LogEscalated {
				sound = "request"
			}
			_ = exec.CommandContext(tctx, herdrBin, "notification", "show", title, "--body", body, "--sound", sound).Run()
			cancel()
		}
		if target := strings.TrimSpace(n.HerdrAgent); target != "" {
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			wakeup := fmt.Sprintf("[AMail] New %s from %s (urgency %d, id %s, hasData=%t). Inspect safely with: mmx log -n 5 --json --ack",
				e.Type, e.From, urg, e.ID, len(e.Data) > 0)
			_ = exec.CommandContext(pctx, herdrBin, "agent", "prompt", target, wakeup).Run()
			cancel()
		}
	}
}
