package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const epssEndpoint = "https://api.first.org/data/v1/epss"

// EPSSScore holds the exploit prediction score for a single CVE.
type EPSSScore struct {
	CVE        string  `json:"cve"`
	EPSS       float64 `json:"epss,string"`
	Percentile float64 `json:"percentile,string"`
}

// EPSSClient queries the FIRST EPSS API for exploit prediction scores.
type EPSSClient struct {
	HTTP     *http.Client
	Endpoint string // defaults to the public FIRST API; overridden in tests

	mu    sync.Mutex
	cache map[string]epssEntry
}

type epssEntry struct {
	score   EPSSScore
	fetched time.Time
}

type epssResponse struct {
	Status     string      `json:"status"`
	StatusCode int         `json:"status-code"`
	Total      int         `json:"total"`
	Data       []EPSSScore `json:"data"`
}

// Lookup fetches EPSS scores for one or more CVE IDs.
// Results are cached for 6 hours to avoid hammering the API.
func (e *EPSSClient) Lookup(ctx context.Context, ids []string) (map[string]EPSSScore, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	e.mu.Lock()
	if e.cache == nil {
		e.cache = make(map[string]epssEntry)
	}

	var need []string
	out := make(map[string]EPSSScore, len(ids))
	now := time.Now()
	for _, id := range ids {
		if ent, ok := e.cache[id]; ok && now.Sub(ent.fetched) < 6*time.Hour {
			out[id] = ent.score
		} else {
			need = append(need, id)
		}
	}
	e.mu.Unlock()

	if len(need) == 0 {
		return out, nil
	}

	// The FIRST API accepts comma-separated CVE IDs, up to 100 per request.
	for i := 0; i < len(need); i += 100 {
		end := i + 100
		if end > len(need) {
			end = len(need)
		}
		batch := need[i:end]
		scores, err := e.fetch(ctx, batch)
		if err != nil {
			return out, fmt.Errorf("epss: %w", err)
		}
		e.mu.Lock()
		for _, s := range scores {
			out[s.CVE] = s
			e.cache[s.CVE] = epssEntry{score: s, fetched: now}
		}
		e.mu.Unlock()
	}
	return out, nil
}

// Score fetches the EPSS score for a single CVE.
func (e *EPSSClient) Score(ctx context.Context, cveID string) (EPSSScore, bool, error) {
	m, err := e.Lookup(ctx, []string{cveID})
	if err != nil {
		return EPSSScore{}, false, err
	}
	s, ok := m[cveID]
	return s, ok, nil
}

func (e *EPSSClient) fetch(ctx context.Context, ids []string) ([]EPSSScore, error) {
	endpoint := e.Endpoint
	if endpoint == "" {
		endpoint = epssEndpoint
	}
	u := endpoint + "?cve=" + strings.Join(ids, ",")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "cvebot/1.0")
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", resp.Status)
	}
	var r epssResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return r.Data, nil
}
