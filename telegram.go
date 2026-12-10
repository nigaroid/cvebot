package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ErrChatGone means Telegram will never deliver to this chat again
// (bot blocked, kicked from the group, chat deleted).
var ErrChatGone = errors.New("chat is no longer reachable")

// Telegram is a minimal Bot API client with built-in rate limiting.
type Telegram struct {
	Token string
	HTTP  *http.Client
	API   string // defaults to https://api.telegram.org; overridden in tests

	mu       sync.Mutex
	lastSend time.Time            // global: Telegram allows ~30 msg/s overall
	lastChat map[string]time.Time // per chat: 1 msg/s private, 20 msg/min groups
}

type tgUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Text string `json:"text"`
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	} `json:"message"`
	ChannelPost *struct {
		Text string `json:"text"`
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	} `json:"channel_post"`
}

type tgResponse struct {
	OK          bool            `json:"ok"`
	ErrorCode   int             `json:"error_code"`
	Description string          `json:"description"`
	Result      json.RawMessage `json:"result"`
	Parameters  struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

func (t *Telegram) call(ctx context.Context, method string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	api := t.API
	if api == "" {
		api = "https://api.telegram.org"
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			api+"/bot"+t.Token+"/"+method, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := t.HTTP.Do(req)
		if err != nil {
			// Never wrap the transport error: its message contains the URL, i.e. the token.
			return fmt.Errorf("telegram %s: request failed", method)
		}
		var r tgResponse
		err = json.NewDecoder(resp.Body).Decode(&r)
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("telegram %s: decode: %w", method, err)
		}
		if r.OK {
			if out != nil {
				return json.Unmarshal(r.Result, out)
			}
			return nil
		}
		switch {
		case r.ErrorCode == http.StatusTooManyRequests && attempt < 3:
			wait := time.Duration(r.Parameters.RetryAfter+1) * time.Second
			backoff(ctx, wait)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		case r.ErrorCode == http.StatusForbidden,
			r.ErrorCode == http.StatusBadRequest && strings.Contains(r.Description, "chat not found"):
			return fmt.Errorf("telegram %s: %s: %w", method, r.Description, ErrChatGone)
		}
		return fmt.Errorf("telegram %s: %s", method, r.Description)
	}
}

// throttle blocks until sending to chatID respects Telegram's limits.
func (t *Telegram) throttle(ctx context.Context, chatID string) {
	gap := time.Second
	if strings.HasPrefix(chatID, "-") || strings.HasPrefix(chatID, "@") {
		gap = 3 * time.Second // groups and channels: 20 messages per minute
	}
	t.mu.Lock()
	if t.lastChat == nil {
		t.lastChat = map[string]time.Time{}
	}
	now := time.Now()
	next := t.lastChat[chatID].Add(gap)
	if g := t.lastSend.Add(40 * time.Millisecond); g.After(next) {
		next = g
	}
	if next.Before(now) {
		next = now
	}
	t.lastChat[chatID] = next
	t.lastSend = next
	t.mu.Unlock()
	backoff(ctx, time.Until(next))
}

func (t *Telegram) Send(ctx context.Context, chatID string, text string) error {
	t.throttle(ctx, chatID)
	return t.call(ctx, "sendMessage", map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}, nil)
}

func (t *Telegram) Updates(ctx context.Context, offset int64, timeoutSec int) ([]tgUpdate, error) {
	var ups []tgUpdate
	err := t.call(ctx, "getUpdates", map[string]any{
		"offset":          offset,
		"timeout":         timeoutSec,
		"allowed_updates": []string{"message", "channel_post"},
	}, &ups)
	return ups, err
}

// SetCommands fills the "/" menu that Telegram shows next to the message box.
func (t *Telegram) SetCommands(ctx context.Context, cmds [][2]string) error {
	list := make([]map[string]string, 0, len(cmds))
	for _, c := range cmds {
		list = append(list, map[string]string{"command": c[0], "description": c[1]})
	}
	return t.call(ctx, "setMyCommands", map[string]any{"commands": list}, nil)
}

// DeleteWebhook removes any webhook so getUpdates (long polling) can work.
// Telegram silently routes updates to a webhook instead of getUpdates otherwise.
func (t *Telegram) DeleteWebhook(ctx context.Context) error {
	return t.call(ctx, "deleteWebhook", map[string]any{"drop_pending_updates": false}, nil)
}

// Me returns the bot's @username, which also verifies the token.
func (t *Telegram) Me(ctx context.Context) (string, error) {
	var me struct {
		Username string `json:"username"`
	}
	err := t.call(ctx, "getMe", map[string]any{}, &me)
	return me.Username, err
}

var severityIcon = map[string]string{
	"CRITICAL": "🟣",
	"HIGH":     "🔴",
	"MEDIUM":   "🟠",
	"LOW":      "🟡",
}

// FormatCVE renders a CVE as a Telegram HTML message (basic, no enrichment).
func FormatCVE(c CVE, header string) string {
	return FormatEnrichedCVE(c, header, nil, nil, nil)
}

// epssBar renders a visual probability bar for EPSS scores.
func epssBar(score float64) string {
	filled := int(score * 10)
	if filled > 10 {
		filled = 10
	}
	bar := strings.Repeat("▓", filled) + strings.Repeat("░", 10-filled)
	return bar
}

// epssRiskLabel returns a human-readable risk label for an EPSS percentile.
func epssRiskLabel(percentile float64) string {
	switch {
	case percentile >= 0.95:
		return "🔥 CRITICAL RISK"
	case percentile >= 0.90:
		return "⚠️ HIGH RISK"
	case percentile >= 0.70:
		return "📊 ELEVATED"
	case percentile >= 0.50:
		return "📉 MODERATE"
	default:
		return "📋 LOW"
	}
}

// FormatEnrichedCVE renders a CVE as a Telegram HTML message with optional
// EPSS score, CISA KEV enrichment data, and GitHub PoC exploit links.
func FormatEnrichedCVE(c CVE, header string, epss *EPSSScore, kev *KEVEntry, pocs []PoCResult) string {
	var b strings.Builder
	if header != "" {
		fmt.Fprintf(&b, "<b>%s</b>", html.EscapeString(header))
		if kev != nil {
			b.WriteString("  🚨 <b>ACTIVELY EXPLOITED</b>")
		}
		b.WriteString("\n\n")
	}
	icon := severityIcon[strings.ToUpper(c.Severity)]
	if icon == "" {
		icon = "⚪"
	}
	fmt.Fprintf(&b, "%s <b><a href=\"%s\">%s</a></b>\n", icon, c.URL(), html.EscapeString(c.ID))

	// CVSS severity line.
	if c.Score > 0 {
		fmt.Fprintf(&b, "<b>CVSS:</b> %s (%.1f)\n", html.EscapeString(c.Severity), c.Score)
	} else {
		b.WriteString("<b>CVSS:</b> not scored yet\n")
	}

	// EPSS enrichment — the differentiator.
	if epss != nil && epss.EPSS > 0 {
		pct := epss.EPSS * 100
		label := epssRiskLabel(epss.Percentile)
		bar := epssBar(epss.EPSS)
		fmt.Fprintf(&b, "<b>EPSS:</b> %.2f%% %s %s (top %.0f%%)\n",
			pct, bar, label, (1-epss.Percentile)*100)
	}

	// CISA KEV enrichment.
	if kev != nil {
		fmt.Fprintf(&b, "\n🚨 <b>CISA KEV — Known Exploited</b>\n")
		if kev.DueDate != "" {
			fmt.Fprintf(&b, "<b>Remediation due:</b> %s\n", html.EscapeString(kev.DueDate))
		}
		if kev.KnownRansomware == "Known" {
			b.WriteString("💀 <b>Used in ransomware campaigns</b>\n")
		}
		if kev.RequiredAction != "" {
			desc := kev.RequiredAction
			if r := []rune(desc); len(r) > 200 {
				desc = string(r[:200]) + "…"
			}
			fmt.Fprintf(&b, "<b>Action:</b> %s\n", html.EscapeString(desc))
		}
	}

	if c.Vector != "" {
		fmt.Fprintf(&b, "<b>Vector:</b> <code>%s</code>\n", html.EscapeString(c.Vector))
	}
	if len(c.CWEs) > 0 {
		fmt.Fprintf(&b, "<b>Weakness:</b> %s\n", html.EscapeString(strings.Join(c.CWEs, ", ")))
	}
	if !c.Published.IsZero() {
		fmt.Fprintf(&b, "<b>Published:</b> %s UTC\n", c.Published.Format("2006-01-02 15:04"))
	}
	desc := c.Description
	if r := []rune(desc); len(r) > 1500 {
		desc = string(r[:1500]) + "…"
	}
	fmt.Fprintf(&b, "\n%s\n", html.EscapeString(desc))
	// PoC exploit links from GitHub.
	if len(pocs) > 0 {
		b.WriteString("\n🧪 <b>Public PoC Exploits:</b>\n")
		for i, poc := range pocs {
			if i >= 3 {
				break
			}
			stars := ""
			if poc.Stars > 0 {
				stars = fmt.Sprintf(" ⭐%d", poc.Stars)
			}
			lang := ""
			if poc.Language != "" {
				lang = fmt.Sprintf(" [%s]", poc.Language)
			}
			fmt.Fprintf(&b, "• <a href=\"%s\">%s</a>%s%s\n",
				html.EscapeString(poc.URL),
				html.EscapeString(poc.Name),
				stars, lang)
		}
		if len(pocs) > 3 {
			fmt.Fprintf(&b, "  <i>+%d more on GitHub</i>\n", len(pocs)-3)
		}
	}

	if len(c.References) > 0 {
		b.WriteString("\n<b>References:</b>\n")
		for i, ref := range c.References {
			if i == 3 {
				break
			}
			fmt.Fprintf(&b, "• %s\n", html.EscapeString(ref))
		}
	}
	return b.String()
}

// backoff sleeps for d unless ctx is cancelled first.
func backoff(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
