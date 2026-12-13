package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeNVD serves a fixed set of CVEs in NVD API 2.0 format.
func fakeNVD(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fakeTelegram records sendMessage calls and lets chat "-999" act as a blocked chat.
type fakeTelegram struct {
	mu   sync.Mutex
	sent map[string][]string
}

func (f *fakeTelegram) server(t *testing.T) *httptest.Server {
	f.sent = map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		json.NewDecoder(r.Body).Decode(&p)
		if p.ChatID == "-999" {
			io.WriteString(w, `{"ok":false,"error_code":403,"description":"Forbidden: bot was kicked from the group chat"}`)
			return
		}
		f.mu.Lock()
		f.sent[p.ChatID] = append(f.sent[p.ChatID], p.Text)
		f.mu.Unlock()
		io.WriteString(w, `{"ok":true,"result":{}}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

const sampleNVD = `{"resultsPerPage":3,"startIndex":0,"totalResults":3,"vulnerabilities":[
 {"cve":{"id":"CVE-2026-0001","published":"2026-11-30T10:00:00.000","vulnStatus":"Received",
   "descriptions":[{"lang":"en","value":"Critical <bug> & more"}],
   "metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N"}}]}}},
 {"cve":{"id":"CVE-2026-0002","published":"2026-11-30T09:00:00.000","vulnStatus":"Received",
   "descriptions":[{"lang":"en","value":"Medium bug"}],
   "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":5.3,"baseSeverity":"MEDIUM"}}]}}},
 {"cve":{"id":"CVE-2026-0003","published":"2026-11-30T11:00:00.000","vulnStatus":"Received",
   "descriptions":[{"lang":"en","value":"Not scored yet"}],"metrics":{}}}
]}`

func TestRealtimePoll(t *testing.T) {
	nvdSrv := fakeNVD(t, sampleNVD)
	ft := &fakeTelegram{}
	tgSrv := ft.server(t)

	state, err := LoadState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	state.Subscribe("1")    // gets everything
	state.Subscribe("2")    // high and critical only
	state.Subscribe("-999") // blocked the bot: should be dropped
	state.SetChatMinScore("1", 0)
	state.SetChatMinScore("2", 7)

	b := &Bot{
		cfg:   Config{Mode: "realtime", Lookback: 24 * time.Hour, ChatID: "@channel", MinScore: 9},
		state: state,
		nvd:   &NVDClient{HTTP: http.DefaultClient, Endpoint: nvdSrv.URL},
		tg:    &Telegram{Token: "test", HTTP: http.DefaultClient, API: tgSrv.URL},
	}
	ctx := context.Background()

	// First poll only records the starting point.
	if err := b.pollNew(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if len(ft.sent) != 0 {
		t.Fatalf("first poll should not send, got %v", ft.sent)
	}
	if err := b.pollNew(ctx, 0); err != nil {
		t.Fatal(err)
	}

	got := func(chat string) []string {
		var ids []string
		for _, m := range ft.sent[chat] {
			for _, id := range []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"} {
				if strings.Contains(m, id) {
					ids = append(ids, id)
				}
			}
		}
		return ids
	}
	// Chat 1: all three, oldest first.
	if g := strings.Join(got("1"), ","); g != "CVE-2026-0002,CVE-2026-0001,CVE-2026-0003" {
		t.Errorf("chat 1 got %s", g)
	}
	// Chat 2: only the critical one.
	if g := strings.Join(got("2"), ","); g != "CVE-2026-0001" {
		t.Errorf("chat 2 got %s", g)
	}
	// Channel uses MIN_SEVERITY default (critical).
	if g := strings.Join(got("@channel"), ","); g != "CVE-2026-0001" {
		t.Errorf("channel got %s", g)
	}
	if state.IsSubscribed("-999") {
		t.Error("blocked chat was not unsubscribed")
	}
	if !strings.Contains(ft.sent["1"][1], "Critical &lt;bug&gt; &amp; more") {
		t.Errorf("description not HTML-escaped: %s", ft.sent["1"][1])
	}

	// A further poll must not resend anything.
	before := len(ft.sent["1"])
	if err := b.pollNew(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if len(ft.sent["1"]) != before {
		t.Error("CVEs were sent twice")
	}
}

func TestParseSeverity(t *testing.T) {
	for in, want := range map[string]float64{"all": 0, "HIGH": 7, "critical": 9, "medium": 4, "8.5": 8.5} {
		if v, err := parseSeverity(in); err != nil || v != want {
			t.Errorf("parseSeverity(%q) = %v, %v; want %v", in, v, err, want)
		}
	}
	for _, bad := range []string{"huge", "11", "-1"} {
		if _, err := parseSeverity(bad); err == nil {
			t.Errorf("parseSeverity(%q) should fail", bad)
		}
	}
}

func TestTrimVector(t *testing.T) {
	in := "CVSS:4.0/AV:N/AC:L/E:X/CR:X/U:X"
	if got := trimVector(in); got != "CVSS:4.0/AV:N/AC:L" {
		t.Errorf("trimVector = %s", got)
	}
}

// A CI runner that lost its state (cache miss) must still post, not just
// record a starting point and exit.
func TestOnceWithoutStatePosts(t *testing.T) {
	nvdSrv := fakeNVD(t, sampleNVD)
	ft := &fakeTelegram{}
	tgSrv := ft.server(t)
	state, _ := LoadState(filepath.Join(t.TempDir(), "state.json"))
	b := &Bot{
		cfg:   Config{Mode: "realtime", Lookback: 24 * time.Hour, ChatID: "42", PollInterval: 15 * time.Minute},
		state: state,
		nvd:   &NVDClient{HTTP: http.DefaultClient, Endpoint: nvdSrv.URL},
		tg:    &Telegram{Token: "test", HTTP: http.DefaultClient, API: tgSrv.URL},
	}
	if err := b.pollNew(context.Background(), 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	if n := len(ft.sent["42"]); n != 3 {
		t.Fatalf("stateless run sent %d messages, want 3", n)
	}
}

func TestSingleInstanceLock(t *testing.T) {
	first, err := acquireInstanceLock("47399")
	if err != nil || first == nil {
		t.Fatalf("first lock: %v", err)
	}
	if _, err := acquireInstanceLock("47399"); err == nil {
		t.Fatal("second copy got the lock")
	}
	first.Close()
	again, err := acquireInstanceLock("47399")
	if err != nil {
		t.Fatalf("lock not released after close: %v", err)
	}
	again.Close()
}

func TestSafelyRecoversPanic(t *testing.T) {
	err := safely("test", func() error { var m map[string]int; m["x"] = 1; return nil })
	if err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("want recovered panic, got %v", err)
	}
}
