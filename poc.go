package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"time"
)

const githubSearchAPI = "https://api.github.com/search/repositories"

// PoCResult represents a single GitHub repository that is a proof-of-concept
// exploit for a CVE.
type PoCResult struct {
	Name        string    `json:"full_name"`
	Description string    `json:"description"`
	URL         string    `json:"html_url"`
	Stars       int       `json:"stargazers_count"`
	Forks       int       `json:"forks_count"`
	Language    string    `json:"language"`
	UpdatedAt   time.Time `json:"updated_at"`
	CreatedAt   time.Time `json:"created_at"`
}

// PoCClient searches GitHub for proof-of-concept exploit repositories
// matching a CVE ID. Results are cached for 1 hour to stay within
// GitHub's unauthenticated rate limit (10 requests/minute).
type PoCClient struct {
	HTTP     *http.Client
	Endpoint string // override for tests

	mu    sync.Mutex
	cache map[string]pocCacheEntry
}

type pocCacheEntry struct {
	results []PoCResult
	fetched time.Time
}

const pocCacheTTL = 1 * time.Hour

// Search returns GitHub repositories whose name or description contains the
// given CVE ID. Results are sorted by stars (most popular first) and capped
// at 5 to keep Telegram messages readable.
func (p *PoCClient) Search(ctx context.Context, cveID string) ([]PoCResult, error) {
	p.mu.Lock()
	if p.cache == nil {
		p.cache = map[string]pocCacheEntry{}
	}
	if entry, ok := p.cache[cveID]; ok && time.Since(entry.fetched) < pocCacheTTL {
		p.mu.Unlock()
		return entry.results, nil
	}
	p.mu.Unlock()

	endpoint := p.Endpoint
	if endpoint == "" {
		endpoint = githubSearchAPI
	}

	// Search for repos whose name contains the CVE ID (most PoC repos include
	// it) and also try the full query to catch repos that only mention it in
	// the description.
	u := fmt.Sprintf("%s?q=%s+in:name,description,readme&sort=stars&order=desc&per_page=5",
		endpoint, url.QueryEscape(cveID))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "cvebot/1.0")

	resp, err := p.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github search: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		// Rate limited — return empty rather than failing.
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github search: HTTP %d", resp.StatusCode)
	}

	var result struct {
		Items []PoCResult `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("github search: decode: %w", err)
	}

	// Sort by stars descending (GitHub does this too, but be explicit).
	sort.Slice(result.Items, func(i, j int) bool {
		return result.Items[i].Stars > result.Items[j].Stars
	})

	// Cap at 5 results.
	if len(result.Items) > 5 {
		result.Items = result.Items[:5]
	}

	p.mu.Lock()
	p.cache[cveID] = pocCacheEntry{results: result.Items, fetched: time.Now()}
	p.mu.Unlock()

	return result.Items, nil
}
