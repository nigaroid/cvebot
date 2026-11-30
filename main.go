// Command cvebot is a Telegram bot that posts one new CVE every day.
//
// Each day at SEND_AT it pulls the CVEs published in the last LOOKBACK window
// from the NVD API, picks the highest-scored one it has not sent before, and
// posts it to every subscribed chat (plus TELEGRAM_CHAT_ID if set).
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // so TIMEZONE works on Windows / scratch containers
)

type Config struct {
	Token     string
	ChatID    string // optional fixed channel/group that always receives the daily CVE
	NVDKey    string
	SendAt    string // HH:MM
	Location  *time.Location
	Lookback  time.Duration
	StateFile string
}

func loadConfig() (Config, error) {
	loadDotEnv(".env")
	c := Config{
		Token:     os.Getenv("TELEGRAM_BOT_TOKEN"),
		ChatID:    os.Getenv("TELEGRAM_CHAT_ID"),
		NVDKey:    os.Getenv("NVD_API_KEY"),
		SendAt:    envOr("SEND_AT", "09:00"),
		StateFile: envOr("STATE_FILE", "data/state.json"),
	}
	loc, err := time.LoadLocation(envOr("TIMEZONE", "UTC"))
	if err != nil {
		return c, fmt.Errorf("TIMEZONE: %w", err)
	}
	c.Location = loc
	at, err := time.Parse("15:04", c.SendAt)
	if err != nil {
		return c, fmt.Errorf("SEND_AT must be HH:MM: %w", err)
	}
	c.SendAt = at.Format("15:04") // normalise "9:00" -> "09:00"
	c.Lookback, err = time.ParseDuration(envOr("LOOKBACK", "24h"))
	if err != nil {
		return c, fmt.Errorf("LOOKBACK: %w", err)
	}
	return c, nil
}

func main() {
	once := flag.Bool("once", false, "send today's CVE once and exit (for cron / GitHub Actions)")
	dryRun := flag.Bool("dry-run", false, "print the CVE that would be sent instead of posting it")
	flag.Parse()

	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	if cfg.Token == "" && !*dryRun {
		log.Fatal("TELEGRAM_BOT_TOKEN is not set (see .env.example)")
	}
	state, err := LoadState(cfg.StateFile)
	if err != nil {
		log.Fatalf("load state: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	b := &Bot{
		cfg:   cfg,
		state: state,
		nvd:   &NVDClient{APIKey: cfg.NVDKey, HTTP: &http.Client{Timeout: 60 * time.Second}},
		tg:    &Telegram{Token: cfg.Token, HTTP: &http.Client{Timeout: 70 * time.Second}},
	}

	if *dryRun {
		c, ok, err := b.nextCVE(ctx)
		if err != nil {
			log.Fatal(err)
		}
		if !ok {
			fmt.Println("no new CVEs found in the lookback window")
			return
		}
		fmt.Println(FormatCVE(c, "CVE of the day"))
		return
	}
	if *once {
		if err := b.sendDaily(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}

	log.Printf("cvebot running: daily CVE at %s %s", cfg.SendAt, cfg.Location)
	go b.pollCommands(ctx)
	b.scheduleLoop(ctx)
	log.Print("shutting down")
}

type Bot struct {
	cfg   Config
	state *State
	nvd   *NVDClient
	tg    *Telegram
}

func (b *Bot) nextCVE(ctx context.Context) (CVE, bool, error) {
	now := time.Now().UTC()
	cves, err := b.nvd.Recent(ctx, now.Add(-b.cfg.Lookback), now)
	if err != nil {
		return CVE{}, false, err
	}
	c, ok := pickCVE(cves, b.state.WasSent)
	return c, ok, nil
}

func (b *Bot) recipients() []string {
	rs := b.state.SubscriberList()
	if b.cfg.ChatID != "" {
		dup := false
		for _, r := range rs {
			if r == b.cfg.ChatID {
				dup = true
			}
		}
		if !dup {
			rs = append(rs, b.cfg.ChatID)
		}
	}
	return rs
}

// sendDaily picks a new CVE and broadcasts it to every recipient.
func (b *Bot) sendDaily(ctx context.Context) error {
	rs := b.recipients()
	if len(rs) == 0 {
		log.Print("no recipients yet: send /start to the bot or set TELEGRAM_CHAT_ID")
		return nil
	}
	c, ok, err := b.nextCVE(ctx)
	if err != nil {
		return fmt.Errorf("fetch CVEs: %w", err)
	}
	day := time.Now().In(b.cfg.Location).Format("2006-01-02")
	if !ok {
		log.Print("no new CVE to send today")
		return b.state.MarkSent("", day)
	}
	msg := FormatCVE(c, "CVE of the day")
	sent := 0
	for _, chat := range rs {
		if err := b.tg.Send(ctx, chat, msg); err != nil {
			log.Printf("send to %s: %v", chat, err)
			continue
		}
		sent++
	}
	log.Printf("sent %s to %d/%d chats", c.ID, sent, len(rs))
	if sent == 0 {
		return fmt.Errorf("could not deliver %s to any chat", c.ID)
	}
	return b.state.MarkSent(c.ID, day)
}

func (b *Bot) nextRun(now time.Time) time.Time {
	t, _ := time.Parse("15:04", b.cfg.SendAt)
	local := now.In(b.cfg.Location)
	run := time.Date(local.Year(), local.Month(), local.Day(), t.Hour(), t.Minute(), 0, 0, b.cfg.Location)
	if !run.After(local) {
		run = run.AddDate(0, 0, 1)
	}
	return run
}

func (b *Bot) scheduleLoop(ctx context.Context) {
	// Catch up if the bot was down at send time today.
	now := time.Now().In(b.cfg.Location)
	today := now.Format("2006-01-02")
	if b.state.LastDailyDay() != today && now.Format("15:04") >= b.cfg.SendAt {
		if err := b.sendDaily(ctx); err != nil {
			log.Printf("daily send: %v", err)
		}
	}
	for {
		next := b.nextRun(time.Now())
		log.Printf("next CVE scheduled for %s", next.Format(time.RFC1123))
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		if err := b.sendDaily(ctx); err != nil {
			log.Printf("daily send: %v", err)
		}
	}
}

const helpText = `I post one fresh CVE every day.

/start – subscribe this chat to the daily CVE
/stop – unsubscribe
/cve – show the top CVE published in the last day right now
/help – this message`

func (b *Bot) pollCommands(ctx context.Context) {
	for ctx.Err() == nil {
		ups, err := b.tg.Updates(ctx, b.state.Offset())
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("getUpdates: %v", err)
				backoff(ctx, 5*time.Second)
			}
			continue
		}
		for _, u := range ups {
			if u.Message != nil {
				b.handle(ctx, strconv.FormatInt(u.Message.Chat.ID, 10), u.Message.Text)
			}
			if err := b.state.SetOffset(u.UpdateID + 1); err != nil {
				log.Printf("save state: %v", err)
			}
		}
	}
}

func (b *Bot) handle(ctx context.Context, chat, text string) {
	cmd := strings.Fields(text)
	if len(cmd) == 0 {
		return
	}
	name := strings.ToLower(strings.SplitN(cmd[0], "@", 2)[0])
	reply := func(msg string) {
		if err := b.tg.Send(ctx, chat, msg); err != nil {
			log.Printf("reply to %s: %v", chat, err)
		}
	}
	switch name {
	case "/start", "/subscribe":
		added, err := b.state.Subscribe(chat)
		switch {
		case err != nil:
			reply("Could not save your subscription, please try again.")
		case added:
			reply(fmt.Sprintf("Subscribed. You'll get a new CVE every day at %s (%s).\n\n%s",
				b.cfg.SendAt, b.cfg.Location, helpText))
		default:
			reply("This chat is already subscribed.")
		}
	case "/stop", "/unsubscribe":
		removed, _ := b.state.Unsubscribe(chat)
		if removed {
			reply("Unsubscribed. Send /start to subscribe again.")
		} else {
			reply("This chat was not subscribed.")
		}
	case "/cve", "/latest":
		now := time.Now().UTC()
		cves, err := b.nvd.Recent(ctx, now.Add(-b.cfg.Lookback), now)
		if err != nil {
			log.Printf("/cve: %v", err)
			reply("NVD is not responding right now, try again in a minute.")
			return
		}
		c, ok := pickCVE(cves, func(string) bool { return false })
		if !ok {
			reply("No CVEs were published in the last day.")
			return
		}
		reply(FormatCVE(c, "Top CVE of the last day"))
	case "/help":
		reply(helpText)
	}
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// loadDotEnv reads KEY=VALUE lines from path without overriding real env vars.
func loadDotEnv(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, exists := os.LookupEnv(k); !exists {
			os.Setenv(k, v)
		}
	}
}
