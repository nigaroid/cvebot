package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const nvdEndpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// CVE is the trimmed-down view of an NVD record that the bot cares about.
type CVE struct {
	ID          string
	Published   time.Time
	Description string
	Score       float64 // 0 when no CVSS score has been assigned yet
	Severity    string  // e.g. CRITICAL, HIGH; "UNSCORED" when missing
	Vector      string
	CWEs        []string
	References  []string
}

func (c CVE) URL() string { return "https://nvd.nist.gov/vuln/detail/" + c.ID }

// NVDClient talks to the NVD CVE API 2.0.
type NVDClient struct {
	APIKey   string
	HTTP     *http.Client
	Endpoint string // defaults to the public NVD API; overridden in tests
}

type nvdResponse struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics    map[string][]nvdMetric `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type nvdMetric struct {
	Type         string `json:"type"`         // Primary or Secondary
	BaseSeverity string `json:"baseSeverity"` // CVSS v2 keeps severity here
	CVSSData     struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

// Recent returns all non-rejected CVEs published in [since, until].
func (n *NVDClient) Recent(ctx context.Context, since, until time.Time) ([]CVE, error) {
	const layout = "2006-01-02T15:04:05.000Z"
	var out []CVE
	start := 0
	for {
		q := url.Values{}
		q.Set("pubStartDate", since.UTC().Format(layout))
		q.Set("pubEndDate", until.UTC().Format(layout))
		q.Set("noRejected", "")
		q.Set("resultsPerPage", "2000")
		q.Set("startIndex", strconv.Itoa(start))

		endpoint := n.Endpoint
		if endpoint == "" {
			endpoint = nvdEndpoint
		}
		page, err := n.fetch(ctx, endpoint+"?"+strings.Replace(q.Encode(), "noRejected=", "noRejected", 1))
		if err != nil {
			return nil, err
		}
		for _, v := range page.Vulnerabilities {
			if strings.EqualFold(v.CVE.VulnStatus, "Rejected") {
				continue
			}
			out = append(out, v.CVE.toCVE())
		}
		start += len(page.Vulnerabilities)
		if len(page.Vulnerabilities) == 0 || start >= page.TotalResults {
			break
		}
		// NVD asks clients to pace requests (5 req / 30s without a key).
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(6 * time.Second):
		}
	}
	return out, nil
}

func (n *NVDClient) fetch(ctx context.Context, u string) (*nvdResponse, error) {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt*10) * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "cvebot/1.0")
		if n.APIKey != "" {
			req.Header.Set("apiKey", n.APIKey)
		}
		resp, err := n.HTTP.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("nvd: unexpected status %s", resp.Status)
			if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
				continue
			}
			return nil, lastErr
		}
		var r nvdResponse
		err = json.NewDecoder(resp.Body).Decode(&r)
		resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("nvd: decode: %w", err)
			continue
		}
		return &r, nil
	}
	return nil, lastErr
}

// ByID fetches a single CVE by its ID from the NVD.
func (n *NVDClient) ByID(ctx context.Context, cveID string) ([]CVE, error) {
	endpoint := n.Endpoint
	if endpoint == "" {
		endpoint = nvdEndpoint
	}
	u := endpoint + "?cveId=" + cveID
	page, err := n.fetch(ctx, u)
	if err != nil {
		return nil, err
	}
	var out []CVE
	for _, v := range page.Vulnerabilities {
		out = append(out, v.CVE.toCVE())
	}
	return out, nil
}

func (c nvdCVE) toCVE() CVE {
	out := CVE{ID: c.ID, Severity: "UNSCORED"}
	out.Published, _ = time.Parse("2006-01-02T15:04:05.000", c.Published)
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			out.Description = strings.TrimSpace(d.Value)
			break
		}
	}
	// Prefer the newest CVSS version available; within a version prefer the
	// Primary (NVD) score over Secondary (CNA) scores.
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		ms := c.Metrics[key]
		if len(ms) == 0 {
			continue
		}
		m := ms[0]
		for _, cand := range ms {
			if cand.Type == "Primary" {
				m = cand
				break
			}
		}
		out.Score = m.CVSSData.BaseScore
		out.Severity = m.CVSSData.BaseSeverity
		if out.Severity == "" {
			out.Severity = m.BaseSeverity
		}
		out.Vector = trimVector(m.CVSSData.VectorString)
		break
	}
	seen := map[string]bool{}
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") && !seen[d.Value] {
				seen[d.Value] = true
				out.CWEs = append(out.CWEs, d.Value)
			}
		}
	}
	for _, r := range c.References {
		out.References = append(out.References, r.URL)
	}
	return out
}

// trimVector drops "not defined" (X) metrics, which CVSS 4.0 vectors from
// some CNAs spell out in full, so the message stays readable.
func trimVector(v string) string {
	parts := strings.Split(v, "/")
	kept := parts[:0]
	for _, p := range parts {
		if !strings.HasSuffix(p, ":X") {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "/")
}

// pickCVE chooses the most interesting CVE that has not been sent yet:
// highest CVSS score first, newest first on ties.
func pickCVE(cves []CVE, alreadySent func(string) bool) (CVE, bool) {
	var candidates []CVE
	for _, c := range cves {
		if c.Description == "" || alreadySent(c.ID) {
			continue
		}
		candidates = append(candidates, c)
	}
	if len(candidates) == 0 {
		return CVE{}, false
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].Published.After(candidates[j].Published)
	})
	return candidates[0], true
}
