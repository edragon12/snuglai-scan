// Package updatecheck looks up the latest GitHub Release. It runs when the
// user invokes `snuglai-scan check-update`, or when a scheduled scan is
// installed with the opt-in `--check-update` flag. A default scan never calls it.
package updatecheck

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"snuglai-scan/internal/scan"
)

const (
	DefaultURL   = "https://api.github.com/repos/edragon12/snuglai-scan/releases/latest"
	ReleasesPage = "https://github.com/edragon12/snuglai-scan/releases"
	BrewUpgrade  = "brew upgrade snuglai-scan"
	timeout      = 5 * time.Second
)

// Result is the comparison printed to the user.
type Result struct {
	Current     string
	Latest      string
	UpdateAvail bool
	HTMLURL     string
	Notes       string
}

type ghRelease struct {
	TagName string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
	Name    string `json:"name"`
}

// Check fetches the latest release from url (DefaultURL when empty).
func Check(current, url string, client *http.Client) (Result, error) {
	if url == "" {
		url = DefaultURL
	}
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "snuglai-scan/"+current)
	resp, err := client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Result{}, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return Result{}, fmt.Errorf("no GitHub Release is published yet")
	}
	if resp.StatusCode != http.StatusOK {
		return Result{}, fmt.Errorf("GitHub Releases returned HTTP %d", resp.StatusCode)
	}
	var rel ghRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return Result{}, fmt.Errorf("could not parse GitHub Release: %v", err)
	}
	latest := strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
	cur := strings.TrimPrefix(strings.TrimSpace(current), "v")
	html := rel.HTMLURL
	if html == "" {
		html = ReleasesPage
	}
	return Result{
		Current:     cur,
		Latest:      latest,
		UpdateAvail: scan.VersionLess(cur, latest),
		HTMLURL:     html,
	}, nil
}

// Notice is the one-line update message used by scheduled scans and notifications.
func Notice(r Result) string {
	if !r.UpdateAvail || r.Latest == "" {
		return ""
	}
	return fmt.Sprintf("Update available: v%s (current: v%s) — run %s or see Releases", r.Latest, r.Current, BrewUpgrade)
}

// Format is the human-readable check-update output, including upgrade instructions.
func Format(r Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "snuglai-scan %s\n", r.Current)
	if r.Latest == "" {
		b.WriteString("Could not determine the latest release.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Latest release: %s\n", r.Latest)
	if r.UpdateAvail {
		fmt.Fprintf(&b, "Update available: %s -> %s\n", r.Current, r.Latest)
		b.WriteString("Upgrade with Homebrew:\n  " + BrewUpgrade + "\n")
		b.WriteString("Or download from GitHub Releases:\n  " + ReleasesPage + "\n")
		if r.HTMLURL != "" && r.HTMLURL != ReleasesPage {
			b.WriteString("This release:\n  " + r.HTMLURL + "\n")
		}
	} else {
		b.WriteString("You are up to date.\n")
		b.WriteString("Releases: " + ReleasesPage + "\n")
	}
	return b.String()
}
