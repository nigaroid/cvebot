package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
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

// Search returns GitHub repositories that are actual proof-of-concept exploits
// for the given CVE ID. It searches for repos with the CVE ID in their name
// (the convention for PoC repos), then filters to only repos that genuinely
// reference this specific CVE. Results are sorted by stars and capped at 5.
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

	// Search strictly for the CVE ID in the repo name — real PoC repos are
	// almost always named after the CVE (e.g. "CVE-2024-1234-PoC",
	// "CVE-2024-1234"). Searching name+description catches repos like
	// "exploit-CVE-2024-1234" that mention it in both places.
	u := fmt.Sprintf("%s?q=%s+in:name&sort=stars&order=desc&per_page=15",
		endpoint, url.QueryEscape(cveID))

	results, err := p.fetch(ctx, u)
	if err != nil {
		return nil, err
	}

	// Post-filter: only keep repos whose name or description actually contains
	// the exact CVE ID. This eliminates generic security repos that happen to
	// mention many CVEs but aren't specific to this one.
	cveUpper := strings.ToUpper(cveID)
	cveLower := strings.ToLower(cveID)
	var filtered []PoCResult
	for _, r := range results {
		nameLower := strings.ToLower(r.Name)
		descLower := strings.ToLower(r.Description)
		if strings.Contains(nameLower, cveLower) || strings.Contains(descLower, cveLower) {
			// Extra check: the repo name or owner/name should reference this
			// specific CVE, not be a giant collection of all CVEs.
			nameUpper := strings.ToUpper(r.Name)
			if strings.Contains(nameUpper, cveUpper) {
				filtered = append(filtered, r)
			}
		}
	}

	// Sort by stars descending.
	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].Stars > filtered[j].Stars
	})

	// Cap at 5.
	if len(filtered) > 5 {
		filtered = filtered[:5]
	}

	p.mu.Lock()
	p.cache[cveID] = pocCacheEntry{results: filtered, fetched: time.Now()}
	p.mu.Unlock()

	return filtered, nil
}

// fetch performs a single GitHub search API request and returns the items.
func (p *PoCClient) fetch(ctx context.Context, u string) ([]PoCResult, error) {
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
	return result.Items, nil
}
