package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"
)

// Telegram is a minimal Bot API client (sendMessage + getUpdates).
type Telegram struct {
	Token string
	HTTP  *http.Client
}

type tgUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Text string `json:"text"`
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	} `json:"message"`
}

type tgResponse struct {
	OK          bool            `json:"ok"`
	Description string          `json:"description"`
	Result      json.RawMessage `json:"result"`
}

func (t *Telegram) call(ctx context.Context, method string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://api.telegram.org/bot"+t.Token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.HTTP.Do(req)
	if err != nil {
		// Strip the URL (which contains the token) from transport errors.
		return fmt.Errorf("telegram %s: request failed", method)
	}
	defer resp.Body.Close()
	var r tgResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return fmt.Errorf("telegram %s: decode: %w", method, err)
	}
	if !r.OK {
		return fmt.Errorf("telegram %s: %s", method, r.Description)
	}
	if out != nil {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

func (t *Telegram) Send(ctx context.Context, chatID string, text string) error {
	return t.call(ctx, "sendMessage", map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}, nil)
}

func (t *Telegram) Updates(ctx context.Context, offset int64) ([]tgUpdate, error) {
	var ups []tgUpdate
	err := t.call(ctx, "getUpdates", map[string]any{
		"offset":          offset,
		"timeout":         50,
		"allowed_updates": []string{"message"},
	}, &ups)
	return ups, err
}

var severityIcon = map[string]string{
	"CRITICAL": "🟣",
	"HIGH":     "🔴",
	"MEDIUM":   "🟠",
	"LOW":      "🟡",
}

// FormatCVE renders a CVE as a Telegram HTML message.
func FormatCVE(c CVE, header string) string {
	var b strings.Builder
	if header != "" {
		fmt.Fprintf(&b, "<b>%s</b>\n\n", html.EscapeString(header))
	}
	icon := severityIcon[strings.ToUpper(c.Severity)]
	if icon == "" {
		icon = "⚪"
	}
	fmt.Fprintf(&b, "%s <b><a href=\"%s\">%s</a></b>\n", icon, c.URL(), html.EscapeString(c.ID))
	if c.Score > 0 {
		fmt.Fprintf(&b, "<b>Severity:</b> %s (%.1f)\n", html.EscapeString(c.Severity), c.Score)
	} else {
		b.WriteString("<b>Severity:</b> not scored yet\n")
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
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
