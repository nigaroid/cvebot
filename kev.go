package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

const kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// KEVEntry is one entry from the CISA KEV catalog.
type KEVEntry struct {
	CVEID             string `json:"cveID"`
	VendorProject     string `json:"vendorProject"`
	Product           string `json:"product"`
	DateAdded         string `json:"dateAdded"`
	ShortDescription  string `json:"shortDescription"`
	RequiredAction    string `json:"requiredAction"`
	DueDate           string `json:"dueDate"`
	KnownRansomware   string `json:"knownRansomwareCampaignUse"`
}

// KEVCatalog downloads and caches the CISA KEV catalog for fast lookups.
type KEVCatalog struct {
	HTTP     *http.Client
	Endpoint string // defaults to CISA; overridden in tests

	mu       sync.RWMutex
	entries  map[string]KEVEntry
	fetched  time.Time
}

type kevResponse struct {
	Title           string     `json:"title"`
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	Count           int        `json:"count"`
	Vulnerabilities []KEVEntry `json:"vulnerabilities"`
}

// Refresh downloads the catalog if stale (older than 4 hours).
func (k *KEVCatalog) Refresh(ctx context.Context) error {
	k.mu.RLock()
	fresh := !k.fetched.IsZero() && time.Since(k.fetched) < 4*time.Hour
	k.mu.RUnlock()
	if fresh {
		return nil
	}

	endpoint := k.Endpoint
	if endpoint == "" {
		endpoint = kevURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "cvebot/1.0")
	resp, err := k.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("kev: request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("kev: unexpected status %s", resp.Status)
	}
	var r kevResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return fmt.Errorf("kev: decode: %w", err)
	}

	m := make(map[string]KEVEntry, len(r.Vulnerabilities))
	for _, v := range r.Vulnerabilities {
		m[v.CVEID] = v
	}

	k.mu.Lock()
	k.entries = m
	k.fetched = time.Now()
	k.mu.Unlock()
	log.Printf("kev: loaded %d entries (catalog %s)", len(m), r.CatalogVersion)
	return nil
}

// IsKEV returns the KEV entry if the CVE is in the catalog.
func (k *KEVCatalog) IsKEV(cveID string) (KEVEntry, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	e, ok := k.entries[cveID]
	return e, ok
}

// Count returns how many entries are in the catalog.
func (k *KEVCatalog) Count() int {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return len(k.entries)
}
