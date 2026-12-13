// Command cvebot is a Telegram bot that posts CVEs from the NVD.
//
// MODE=realtime (default): polls the NVD every POLL_INTERVAL and posts every
// newly published CVE to each subscribed chat, filtered by that chat's
// /severity setting.
//
// MODE=daily: once a day at SEND_AT, posts the highest-scored CVE published
// in the last LOOKBACK window that has not been sent before.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // so TIMEZONE works on Windows / scratch containers
)

type Config struct {
	Token        string
	ChatID       string // optional fixed channel/group that always receives CVEs
	NVDKey       string
	Mode         string // realtime | daily
	PollInterval time.Duration
	MinScore     float64 // default severity filter for chats that never ran /severity
	SendAt       string  // HH:MM, daily mode
	Location     *time.Location
	Lookback     time.Duration
	StateFile    string
}

func loadConfig() (Config, error) {
	loadDotEnv(".env")
	c := Config{
		Token:     os.Getenv("TELEGRAM_BOT_TOKEN"),
		ChatID:    os.Getenv("TELEGRAM_CHAT_ID"),
		NVDKey:    os.Getenv("NVD_API_KEY"),
		Mode:      strings.ToLower(envOr("MODE", "realtime")),
		SendAt:    envOr("SEND_AT", "09:00"),
		StateFile: envOr("STATE_FILE", "data/state.json"),
	}
	if c.Mode != "realtime" && c.Mode != "daily" {
		return c, fmt.Errorf("MODE must be realtime or daily, got %q", c.Mode)
	}
	var err error
	if c.MinScore, err = parseSeverity(envOr("MIN_SEVERITY", "all")); err != nil {
		return c, fmt.Errorf("MIN_SEVERITY: %w", err)
	}
	if c.PollInterval, err = time.ParseDuration(envOr("POLL_INTERVAL", "5m")); err != nil {
		return c, fmt.Errorf("POLL_INTERVAL: %w", err)
	}
	if c.PollInterval < time.Minute {
		c.PollInterval = time.Minute // be polite to the NVD
	}
	if c.Location, err = time.LoadLocation(envOr("TIMEZONE", "UTC")); err != nil {
		return c, fmt.Errorf("TIMEZONE: %w", err)
	}
	at, err := time.Parse("15:04", c.SendAt)
	if err != nil {
		return c, fmt.Errorf("SEND_AT must be HH:MM: %w", err)
	}
	c.SendAt = at.Format("15:04") // normalise "9:00" -> "09:00"
	if c.Lookback, err = time.ParseDuration(envOr("LOOKBACK", "24h")); err != nil {
		return c, fmt.Errorf("LOOKBACK: %w", err)
	}
	return c, nil
}

func main() {
	once := flag.Bool("once", false, "run one cycle (one poll, or today's daily CVE) and exit; for cron / CI")
	dryRun := flag.Bool("dry-run", false, "print what would be sent instead of posting it")
	flag.Parse()

	useExecutableDir()
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	if cfg.Token == "" && !*dryRun {
		log.Fatal("TELEGRAM_BOT_TOKEN is not set (see .env.example)")
	}
	if !*dryRun {
		setupLogging(envOr("LOG_FILE", "data/cvebot.log"))
		lock, err := acquireInstanceLock(envOr("LOCK_PORT", "47321"))
		if err != nil {
			log.Fatal(err)
		}
		if lock != nil {
			defer lock.Close()
		}
	}
	state, err := LoadState(cfg.StateFile)
	if err != nil {
		log.Fatalf("load state: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpClient := &http.Client{Timeout: 60 * time.Second}
	b := &Bot{
		cfg:   cfg,
		state: state,
		nvd:   &NVDClient{APIKey: cfg.NVDKey, HTTP: httpClient},
		tg:    &Telegram{Token: cfg.Token, HTTP: &http.Client{Timeout: 70 * time.Second}},
		epss:  &EPSSClient{HTTP: httpClient},
		kev:   &KEVCatalog{HTTP: httpClient},
		poc:   &PoCClient{HTTP: httpClient},
	}

	if *dryRun {
		if err := b.dryRun(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}

	name, err := waitForTelegram(ctx, b.tg)
	if err != nil {
		log.Fatal(err)
	}
	if err := b.tg.DeleteWebhook(ctx); err != nil {
		log.Printf("removing webhook: %v", err)
	}
	if err := b.tg.SetCommands(ctx, commandMenu); err != nil {
		log.Printf("setting command menu: %v", err)
	}
	if err := b.kev.Refresh(ctx); err != nil {
		log.Printf("kev catalog: %v", err)
	}

	if *once {
		// Scheduled runs (cron, GitHub Actions) can't long-poll, so answer any
		// /start, /severity... sent since the last run before posting.
		b.handlePendingCommands(ctx)
		if cfg.Mode == "daily" {
			err = b.sendDaily(ctx)
		} else {
			// With no saved state (first run, or a CI cache miss), look back one
			// interval instead of only recording a starting point: otherwise a
			// runner that loses its state every time would never post anything.
			err = b.pollNew(ctx, cfg.PollInterval)
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	go b.pollCommands(ctx)
	if cfg.Mode == "daily" {
		log.Printf("@%s running: daily CVE at %s %s", name, cfg.SendAt, cfg.Location)
		b.dailyLoop(ctx)
	} else {
		log.Printf("@%s running: posting new CVEs every %s", name, cfg.PollInterval)
		b.realtimeLoop(ctx)
	}
	log.Print("shutting down")
}

type Bot struct {
	cfg   Config
	state *State
	nvd   *NVDClient
	tg    *Telegram
	epss  *EPSSClient
	kev   *KEVCatalog
	poc   *PoCClient
}

func (b *Bot) dryRun(ctx context.Context) error {
	now := time.Now().UTC()
	if b.cfg.Mode == "daily" {
		cves, err := b.nvd.Recent(ctx, now.Add(-b.cfg.Lookback), now)
		if err != nil {
			return err
		}
		c, ok := pickCVE(cves, b.state.WasSent)
		if !ok {
			fmt.Println("no new CVEs found in the lookback window")
			return nil
		}
		fmt.Println(FormatCVE(c, "CVE of the day"))
		return nil
	}
	cves, err := b.nvd.Recent(ctx, now.Add(-2*time.Hour), now)
	if err != nil {
		return err
	}
	sortByPublished(cves)
	fmt.Printf("%d CVEs published in the last 2 hours. The newest would be sent as:\n\n", len(cves))
	if len(cves) > 0 {
		fmt.Println(FormatCVE(cves[len(cves)-1], "🆕 New CVE"))
	}
	return nil
}

// recipients returns every chat that should get broadcasts.
func (b *Bot) recipients() []string {
	rs := b.state.SubscriberList()
	if b.cfg.ChatID != "" && !b.state.IsSubscribed(b.cfg.ChatID) {
		rs = append(rs, b.cfg.ChatID)
	}
	return rs
}

// enrichCVE fetches EPSS score and KEV status for a CVE and returns a
// formatted message string with all the enrichment data included.
func (b *Bot) enrichCVE(ctx context.Context, c CVE, header string) string {
	var epssScore *EPSSScore
	var kevEntry *KEVEntry
	var pocs []PoCResult

	// Fetch EPSS score (best-effort).
	if b.epss != nil {
		if score, ok, err := b.epss.Score(ctx, c.ID); err == nil && ok {
			epssScore = &score
		}
	}

	// Check KEV catalog (best-effort, refreshes every 4h).
	if b.kev != nil {
		_ = b.kev.Refresh(ctx)
		if entry, ok := b.kev.IsKEV(c.ID); ok {
			kevEntry = &entry
		}
	}

	// Search GitHub for public PoC exploits (best-effort).
	if b.poc != nil {
		if results, err := b.poc.Search(ctx, c.ID); err == nil {
			pocs = results
		}
	}

	return FormatEnrichedCVE(c, header, epssScore, kevEntry, pocs)
}

// broadcast sends msg to every recipient whose severity filter matches c.
// It returns how many chats received it.
func (b *Bot) broadcast(ctx context.Context, c CVE, header string, useFilter bool) int {
	sent := 0
	msg := b.enrichCVE(ctx, c, header)
	searchText := c.ID + " " + c.Description
	for _, chat := range b.recipients() {
		if useFilter && !matches(c, b.state.ChatMinScore(chat, b.cfg.MinScore)) {
			continue
		}
		if useFilter && !b.state.MatchesWatchlist(chat, searchText) {
			continue
		}
		err := b.tg.Send(ctx, chat, msg)
		switch {
		case err == nil:
			sent++
		case errors.Is(err, ErrChatGone) && chat != b.cfg.ChatID:
			log.Printf("dropping subscriber %s: %v", chat, err)
			b.state.Unsubscribe(chat)
		default:
			log.Printf("send %s to %s: %v", c.ID, chat, err)
		}
		if ctx.Err() != nil {
			break
		}
	}
	return sent
}

// ---- real-time mode --------------------------------------------------------

// The NVD's "published" timestamp can be a little earlier than the moment a
// record becomes visible in the API, so every poll re-reads this much of the
// previous window. Already-sent IDs are skipped, so nothing is posted twice.
const pollOverlap = 30 * time.Minute

func (b *Bot) realtimeLoop(ctx context.Context) {
	for {
		err := safely("poll", func() error { return b.pollNew(ctx, 0) })
		if err != nil && ctx.Err() == nil {
			log.Printf("poll: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(b.cfg.PollInterval):
		}
	}
}

// pollNew posts every CVE published since the previous poll. When there is no
// previous poll, it posts the last `backfill` worth of CVEs (none if 0).
func (b *Bot) pollNew(ctx context.Context, backfill time.Duration) error {
	now := time.Now().UTC()
	last := b.state.LastPollTime()
	if last.IsZero() {
		if backfill <= 0 {
			// First start: begin from now instead of flooding chats with the backlog.
			log.Print("first run: watching for CVEs published from now on")
			return b.state.SetLastPoll(now)
		}
		log.Printf("no saved state: posting CVEs from the last %s", backfill)
		last = now.Add(-backfill).Add(pollOverlap) // the overlap is subtracted below
	}
	since := last.Add(-pollOverlap)
	if now.Sub(since) > b.cfg.Lookback { // after long downtime, cap the catch-up
		since = now.Add(-b.cfg.Lookback)
	}
	cves, err := b.nvd.Recent(ctx, since, now)
	if err != nil {
		return err
	}
	sortByPublished(cves)
	posted := 0
	for _, c := range cves {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if c.Description == "" || b.state.WasSent(c.ID) {
			continue
		}
		b.broadcast(ctx, c, "🆕 New CVE", true)
		if err := b.state.MarkSent(c.ID); err != nil {
			log.Printf("save state: %v", err)
		}
		posted++
	}
	if posted > 0 {
		log.Printf("posted %d new CVEs", posted)
	}
	return b.state.SetLastPoll(now)
}

// ---- daily mode ------------------------------------------------------------

// sendDaily picks a new CVE and broadcasts it to every recipient.
func (b *Bot) sendDaily(ctx context.Context) error {
	day := time.Now().In(b.cfg.Location).Format("2006-01-02")
	if len(b.recipients()) == 0 {
		log.Print("no recipients yet: send /start to the bot or set TELEGRAM_CHAT_ID")
		return nil
	}
	now := time.Now().UTC()
	cves, err := b.nvd.Recent(ctx, now.Add(-b.cfg.Lookback), now)
	if err != nil {
		return fmt.Errorf("fetch CVEs: %w", err)
	}
	c, ok := pickCVE(cves, b.state.WasSent)
	if !ok {
		log.Print("no new CVE to send today")
		return b.state.SetLastDaily(day)
	}
	n := b.broadcast(ctx, c, "CVE of the day", false)
	log.Printf("sent %s to %d chats", c.ID, n)
	if n == 0 {
		return fmt.Errorf("could not deliver %s to any chat", c.ID)
	}
	if err := b.state.MarkSent(c.ID); err != nil {
		return err
	}
	return b.state.SetLastDaily(day)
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

func (b *Bot) dailyLoop(ctx context.Context) {
	// Catch up if the bot was down at send time today.
	now := time.Now().In(b.cfg.Location)
	if b.state.LastDailyDay() != now.Format("2006-01-02") && now.Format("15:04") >= b.cfg.SendAt {
		if err := safely("daily send", func() error { return b.sendDaily(ctx) }); err != nil {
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
		if err := safely("daily send", func() error { return b.sendDaily(ctx) }); err != nil {
			log.Printf("daily send: %v", err)
		}
	}
}

// ---- commands --------------------------------------------------------------

var commandMenu = [][2]string{
	{"start", "Subscribe this chat to CVE alerts"},
	{"stop", "Unsubscribe this chat"},
	{"severity", "Only get CVEs at or above: critical, high, medium, low, all"},
	{"cve", "Show the top CVE of the last 24 hours"},
	{"search", "Look up a CVE by ID: /search CVE-2024-1234"},
	{"poc", "Find PoC exploits: /poc CVE-2024-1234"},
	{"watchlist", "Track vendors/products: /watchlist add apache"},
	{"status", "Show this chat's settings"},
	{"help", "How to use this bot"},
}

func (b *Bot) helpText() string {
	what := "I post every new CVE as soon as the NVD publishes it."
	if b.cfg.Mode == "daily" {
		what = fmt.Sprintf("I post one fresh CVE every day at %s (%s).", b.cfg.SendAt, b.cfg.Location)
	}
	return what + `

<b>Commands:</b>
/start – subscribe this chat
/stop – unsubscribe
/severity high – only CVEs rated high or critical
/cve – show the top CVE of the last 24 hours
/search CVE-2024-1234 – look up any CVE with EPSS + KEV data
/poc CVE-2024-1234 – find public PoC exploits on GitHub
/watchlist – manage vendor/product keyword alerts
/status – this chat's settings
/help – this message

<b>What makes this bot different:</b>
🎯 <b>EPSS scores</b> — real exploit probability (not just CVSS)
🚨 <b>CISA KEV flags</b> — marks actively exploited CVEs
🧪 <b>PoC exploits</b> — links to public GitHub exploit code
📋 <b>Watchlists</b> — only get CVEs for your stack`
}

// handlePendingCommands answers the commands queued since the last run, without waiting.
func (b *Bot) handlePendingCommands(ctx context.Context) {
	ups, err := b.tg.Updates(ctx, b.state.Offset(), 0)
	if err != nil {
		log.Printf("getUpdates: %v", err)
		return
	}
	b.handleUpdates(ctx, ups)
}

// handleSafely answers one command; a panic is logged and the message is
// skipped, so it cannot be redelivered and crash the bot again.
func (b *Bot) handleSafely(ctx context.Context, chat, text string) {
	if err := safely("command "+strconv.Quote(text), func() error { b.handle(ctx, chat, text); return nil }); err != nil {
		log.Print(err)
	}
}

func (b *Bot) handleUpdates(ctx context.Context, ups []tgUpdate) {
	for _, u := range ups {
		switch {
		case u.Message != nil:
			log.Printf("message from chat %d: %q", u.Message.Chat.ID, u.Message.Text)
			b.handleSafely(ctx, strconv.FormatInt(u.Message.Chat.ID, 10), u.Message.Text)
		case u.ChannelPost != nil:
			log.Printf("channel post from chat %d: %q", u.ChannelPost.Chat.ID, u.ChannelPost.Text)
			b.handleSafely(ctx, strconv.FormatInt(u.ChannelPost.Chat.ID, 10), u.ChannelPost.Text)
		}
		if err := b.state.SetOffset(u.UpdateID + 1); err != nil {
			log.Printf("save state: %v", err)
		}
	}
}

func (b *Bot) pollCommands(ctx context.Context) {
	log.Print("listening for commands")
	for ctx.Err() == nil {
		ups, err := b.tg.Updates(ctx, b.state.Offset(), 50)
		if err != nil {
			switch {
			case ctx.Err() != nil:
			case isConflict(err):
				log.Print("Telegram says another program is reading this bot's messages " +
					"(a second copy, the old GitHub workflow, or a webhook). Stop it; retrying in 1 minute.")
				backoff(ctx, time.Minute)
			default:
				log.Printf("getUpdates: %v", err)
				backoff(ctx, 5*time.Second)
			}
			continue
		}
		b.handleUpdates(ctx, ups)
	}
}

func (b *Bot) handle(ctx context.Context, chat, text string) {
	args := strings.Fields(text)
	if len(args) == 0 || !strings.HasPrefix(args[0], "/") {
		return
	}
	name := strings.ToLower(strings.SplitN(args[0], "@", 2)[0])
	reply := func(msg string) {
		if err := b.tg.Send(ctx, chat, msg); err != nil {
			log.Printf("reply to %s: %v", chat, err)
		} else {
			log.Printf("replied to %s (%s)", chat, name)
		}
	}
	switch name {
	case "/start", "/subscribe":
		added, err := b.state.Subscribe(chat)
		switch {
		case err != nil:
			reply("Could not save your subscription, please try again.")
		case added:
			reply("✅ Subscribed. Filter: " + severityLabel(b.state.ChatMinScore(chat, b.cfg.MinScore)) + ".\n\n" + b.helpText())
		default:
			reply("This chat is already subscribed. /status shows its settings.")
		}
	case "/stop", "/unsubscribe":
		if removed, _ := b.state.Unsubscribe(chat); removed {
			reply("Unsubscribed. Send /start to subscribe again.")
		} else {
			reply("This chat was not subscribed.")
		}
	case "/severity", "/filter":
		if len(args) < 2 {
			reply("Current filter: " + severityLabel(b.state.ChatMinScore(chat, b.cfg.MinScore)) +
				".\nUsage: /severity critical | high | medium | low | all  (or a score such as 8.5)")
			return
		}
		v, err := parseSeverity(args[1])
		if err != nil {
			reply("Unknown level. Use critical, high, medium, low, all, or a score from 0 to 10.")
			return
		}
		if err := b.state.SetChatMinScore(chat, v); err != nil {
			reply("Could not save the filter, please try again.")
			return
		}
		msg := "Filter set: " + severityLabel(v) + "."
		if !b.state.IsSubscribed(chat) {
			msg += " Send /start to begin receiving CVEs."
		}
		if v > 0 {
			msg += "\nNote: CVEs that have no CVSS score yet are only sent with /severity all."
		}
		reply(msg)
	case "/status":
		sub := "not subscribed (send /start)"
		if b.state.IsSubscribed(chat) || chat == b.cfg.ChatID {
			sub = "subscribed"
		}
		mode := "real-time, checking the NVD every " + b.cfg.PollInterval.String()
		if b.cfg.Mode == "daily" {
			mode = "one CVE per day at " + b.cfg.SendAt + " " + b.cfg.Location.String()
		}
		ws := b.state.Watchlist(chat)
		watchInfo := "all CVEs (no filter)"
		if len(ws) > 0 {
			watchInfo = strings.Join(ws, ", ")
		}
		reply(fmt.Sprintf("This chat: %s\nFilter: %s\nWatchlist: %s\nMode: %s\nKEV catalog: %d entries",
			sub, severityLabel(b.state.ChatMinScore(chat, b.cfg.MinScore)),
			watchInfo, mode, b.kev.Count()))
	case "/cve", "/latest":
		now := time.Now().UTC()
		cves, err := b.nvd.Recent(ctx, now.Add(-24*time.Hour), now)
		if err != nil {
			log.Printf("/cve: %v", err)
			reply("The NVD is not responding right now, try again in a minute.")
			return
		}
		c, ok := pickCVE(cves, func(string) bool { return false })
		if !ok {
			reply("No CVEs were published in the last 24 hours.")
			return
		}
		reply(b.enrichCVE(ctx, c, "Top CVE of the last 24 hours"))
	case "/search", "/lookup":
		if len(args) < 2 {
			reply("Usage: /search CVE-2024-1234")
			return
		}
		cveID := strings.ToUpper(args[1])
		if !strings.HasPrefix(cveID, "CVE-") {
			cveID = "CVE-" + cveID
		}
		now := time.Now().UTC()
		// Search within a wide window — the NVD keeps records for years.
		cves, err := b.nvd.Recent(ctx, now.Add(-365*24*time.Hour), now)
		if err != nil {
			log.Printf("/search: NVD query: %v", err)
		}
		var found *CVE
		for i := range cves {
			if cves[i].ID == cveID {
				found = &cves[i]
				break
			}
		}
		if found == nil {
			// Try the NVD direct lookup for older CVEs.
			cves2, err := b.nvd.ByID(ctx, cveID)
			if err != nil {
				log.Printf("/search: NVD byID: %v", err)
				reply(fmt.Sprintf("Could not find %s. Check the ID and try again.", cveID))
				return
			}
			if len(cves2) > 0 {
				found = &cves2[0]
			}
		}
		if found == nil {
			reply(fmt.Sprintf("No results for %s.", cveID))
			return
		}
		reply(b.enrichCVE(ctx, *found, "🔍 CVE Lookup"))
	case "/poc", "/exploit", "/pocs":
		if len(args) < 2 {
			reply("Usage: /poc CVE-2024-1234")
			return
		}
		cveID := strings.ToUpper(args[1])
		if !strings.HasPrefix(cveID, "CVE-") {
			cveID = "CVE-" + cveID
		}
		if b.poc == nil {
			reply("PoC search is not available right now.")
			return
		}
		pocs, err := b.poc.Search(ctx, cveID)
		if err != nil {
			log.Printf("/poc: %v", err)
			reply("GitHub search failed. Try again in a minute.")
			return
		}
		if len(pocs) == 0 {
			reply(fmt.Sprintf("No public PoC exploits found for %s on GitHub.", cveID))
			return
		}
		var msg strings.Builder
		fmt.Fprintf(&msg, "🧪 <b>PoC Exploits for %s</b>\n\n", cveID)
		for i, poc := range pocs {
			if i >= 5 {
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
			desc := poc.Description
			if r := []rune(desc); len(r) > 120 {
				desc = string(r[:120]) + "…"
			}
			fmt.Fprintf(&msg, "<b>%d.</b> <a href=\"%s\">%s</a>%s%s\n",
				i+1, poc.URL, poc.Name, stars, lang)
			if desc != "" {
				fmt.Fprintf(&msg, "   %s\n", desc)
			}
			fmt.Fprintf(&msg, "   📅 %s\n\n", poc.CreatedAt.Format("2006-01-02"))
		}
		msg.WriteString("⚠️ <i>Use responsibly — authorized testing only.</i>")
		reply(msg.String())
	case "/watchlist", "/watch":
		if len(args) < 2 {
			ws := b.state.Watchlist(chat)
			if len(ws) == 0 {
				reply("Your watchlist is empty. You receive all CVEs.\n\nUsage:\n/watchlist add apache\n/watchlist add linux kernel\n/watchlist remove apache\n/watchlist clear")
			} else {
				reply("Your watchlist (you only receive CVEs matching these):\n• " + strings.Join(ws, "\n• ") +
					"\n\n/watchlist add &lt;keyword&gt;\n/watchlist remove &lt;keyword&gt;\n/watchlist clear")
			}
			return
		}
		sub := strings.ToLower(args[1])
		keyword := strings.TrimSpace(strings.Join(args[2:], " "))
		switch sub {
		case "add":
			if keyword == "" {
				reply("Usage: /watchlist add apache")
				return
			}
			added, err := b.state.AddWatch(chat, keyword)
			if err != nil {
				reply(fmt.Sprintf("Error: %v", err))
			} else if added {
				reply(fmt.Sprintf("✅ Added \"%s\" to your watchlist. You'll only get CVEs matching your keywords.", keyword))
			} else {
				reply(fmt.Sprintf("\"%s\" is already on your watchlist.", keyword))
			}
		case "remove", "rm", "del", "delete":
			if keyword == "" {
				reply("Usage: /watchlist remove apache")
				return
			}
			removed, _ := b.state.RemoveWatch(chat, keyword)
			if removed {
				ws := b.state.Watchlist(chat)
				if len(ws) == 0 {
					reply(fmt.Sprintf("Removed \"%s\". Watchlist is now empty — you'll get all CVEs.", keyword))
				} else {
					reply(fmt.Sprintf("Removed \"%s\". Remaining: %s", keyword, strings.Join(ws, ", ")))
				}
			} else {
				reply(fmt.Sprintf("\"%s\" is not on your watchlist.", keyword))
			}
		case "clear":
			ws := b.state.Watchlist(chat)
			for _, w := range ws {
				b.state.RemoveWatch(chat, w)
			}
			reply("Watchlist cleared. You'll receive all CVEs again.")
		default:
			// Treat the whole thing as an "add" for convenience.
			kw := strings.TrimSpace(strings.Join(args[1:], " "))
			added, err := b.state.AddWatch(chat, kw)
			if err != nil {
				reply(fmt.Sprintf("Error: %v", err))
			} else if added {
				reply(fmt.Sprintf("✅ Added \"%s\" to your watchlist.", kw))
			} else {
				reply(fmt.Sprintf("\"%s\" is already on your watchlist.", kw))
			}
		}
	case "/help":
		reply(b.helpText())
	}
}

// ---- helpers ---------------------------------------------------------------

func parseSeverity(s string) (float64, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "all", "any", "none", "0":
		return 0, nil
	case "low":
		return 0.1, nil
	case "medium", "moderate":
		return 4, nil
	case "high":
		return 7, nil
	case "critical":
		return 9, nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 || v > 10 {
		return 0, fmt.Errorf("invalid severity %q", s)
	}
	return v, nil
}

func severityLabel(v float64) string {
	switch v {
	case 0:
		return "all CVEs"
	case 0.1:
		return "low and above"
	case 4:
		return "medium and above"
	case 7:
		return "high and critical"
	case 9:
		return "critical only"
	}
	return fmt.Sprintf("CVSS %.1f and above", v)
}

func matches(c CVE, min float64) bool { return min == 0 || c.Score >= min }

func sortByPublished(cves []CVE) {
	sort.SliceStable(cves, func(i, j int) bool { return cves[i].Published.Before(cves[j].Published) })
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
