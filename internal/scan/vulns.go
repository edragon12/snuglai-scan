package scan

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"snuglai-scan/internal/model"
)

//go:embed vulns.json
var vulnJSON []byte

type vulnEntry struct {
	ID              string   `json:"id"`
	Product         string   `json:"product"`
	Display         string   `json:"display"`
	CVE             string   `json:"cve"`
	IntroducedIn    string   `json:"introduced_in,omitempty"` // first affected version; empty = any version below FixedIn
	FixedIn         string   `json:"fixed_in"`
	LastAffected    string   `json:"last_affected,omitempty"` // inclusive last affected version; used when no fixed release is confirmed
	Affected        []string `json:"affected,omitempty"`      // exact affected versions; used when no fixed release exists
	AnyVersion      bool     `json:"any_version,omitempty"`   // every installed version is affected (no patched release)
	GHSA            string   `json:"ghsa,omitempty"`
	Severity        string   `json:"severity"`
	ExposedSeverity string   `json:"exposed_severity"`
	Title           string   `json:"title"`
	Summary         string   `json:"summary"`
	Fix             string   `json:"fix"`
	Source          string   `json:"source"`
	Verified        bool     `json:"verified"`
}

type vulnTable struct {
	Note    string      `json:"_note"`
	Updated string      `json:"updated"`
	Entries []vulnEntry `json:"entries"`
}

func loadVulns() vulnTable {
	var t vulnTable
	_ = json.Unmarshal(vulnJSON, &t)
	return t
}

func vulnNote() string {
	t := loadVulns()
	return fmt.Sprintf("Known-vulnerability table (updated %s, %d entries) is a curated advisory list maintained by Snuglai; verify against vendor advisories before acting.", t.Updated, len(t.Entries))
}

var verNum = regexp.MustCompile(`\d+`)

// ParseVersion extracts the leading numeric components ("v0.34.1-rc2" -> [0 34 1], "main-v1.108.9" -> [1 108 9]).
func ParseVersion(v string) []int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "main-")) // LiteLLM release tags: main-v1.108.9
	v = strings.TrimPrefix(v, "v")
	// cut at first character that is not digit or dot
	end := 0
	for end < len(v) && (v[end] == '.' || (v[end] >= '0' && v[end] <= '9')) {
		end++
	}
	var out []int
	for _, p := range strings.Split(v[:end], ".") {
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(verNum.FindString(p))
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}

// VersionLess reports a < b. Missing components count as 0. Unparseable -> false.
func VersionLess(a, b string) bool {
	x, y := ParseVersion(a), ParseVersion(b)
	if len(x) == 0 || len(y) == 0 {
		return false
	}
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			return p < q
		}
	}
	return false
}

type versionObs struct {
	Product string
	Version string
	Source  string
	Exposed bool
}

func (s *Scanner) observe(product, version, source string, exposed bool) {
	s.obs = append(s.obs, versionObs{product, version, source, exposed})
}

func (s *Scanner) checkVersions() {
	tbl := loadVulns()
	type key struct{ p, v string }
	grouped := map[key]*versionObs{}
	srcs := map[key][]string{}
	var order []key
	for _, o := range s.obs {
		k := key{o.Product, o.Version}
		if g, ok := grouped[k]; ok {
			g.Exposed = g.Exposed || o.Exposed
		} else {
			c := o
			grouped[k] = &c
			order = append(order, k)
		}
		srcs[k] = append(srcs[k], o.Source)
	}
	for _, k := range order {
		o := grouped[k]
		for _, e := range tbl.Entries {
			if e.Product != k.p {
				continue
			}
			if o.Version == "" || !versionAffected(o.Version, e) {
				continue
			}
			sev, _ := model.ParseSeverity(e.Severity)
			if o.Exposed {
				if es, ok := model.ParseSeverity(e.ExposedSeverity); ok && es > sev {
					sev = es
				}
			}
			detected := fmt.Sprintf("%s version %s detected (fixed in %s)", e.Display, o.Version, e.FixedIn)
			if e.IntroducedIn != "" {
				detected = fmt.Sprintf("%s version %s detected (affected from %s, fixed in %s)", e.Display, o.Version, e.IntroducedIn, e.FixedIn)
			}
			if e.AnyVersion {
				detected = fmt.Sprintf("%s version %s detected (every installed version is affected; no patched release is published)", e.Display, o.Version)
			} else if len(e.Affected) > 0 {
				detected = fmt.Sprintf("%s version %s detected (affected versions %s", e.Display, o.Version, strings.Join(e.Affected, ", "))
				if e.FixedIn == "" {
					detected += "; no upstream fix confirmed yet)"
				} else {
					detected += "; fixed in " + e.FixedIn + ")"
				}
			} else if e.LastAffected != "" {
				if e.IntroducedIn != "" {
					detected = fmt.Sprintf("%s version %s detected (affected from %s through %s; no upstream fix confirmed yet)", e.Display, o.Version, e.IntroducedIn, e.LastAffected)
				} else {
					detected = fmt.Sprintf("%s version %s detected (affected through %s; no upstream fix confirmed yet)", e.Display, o.Version, e.LastAffected)
				}
			} else if e.FixedIn == "" {
				detected = fmt.Sprintf("%s version %s detected (no upstream fix confirmed yet)", e.Display, o.Version)
			}
			ev := []string{
				detected,
				"seen via: " + strings.Join(dedupe(srcs[k]), "; "),
			}
			if o.Exposed {
				ev = append(ev, "the running service is listening beyond localhost, which raises severity")
			}
			ev = append(ev, "advisory data: "+e.Source+" (verified="+strconv.FormatBool(e.Verified)+")")
			f := model.Finding{
				Rule: "vuln." + e.ID, Check: "vulnerabilities", Severity: sev, Title: e.Title,
				Evidence: ev, Impact: e.Summary, Fix: e.Fix,
				Key: "vuln|" + e.ID + "|" + o.Version,
			}
			if e.CVE != "" {
				f.Refs = append(f.Refs, e.CVE)
			}
			if e.GHSA != "" {
				f.Refs = append(f.Refs, e.GHSA)
			}
			s.add(f)
		}
	}
}

func (s *Scanner) checkVersionsAndLibreChat() {
	s.checkVersions()
	s.annotateLibreChatFindings()
	s.annotateKiloCLIFindings()
}

// versionAffected reports whether ver is inside the advisory range:
// introduced_in <= ver < fixed_in. Missing introduced_in means every version below fixed_in.
// When LastAffected is set, the range is inclusive: introduced_in <= ver <= last_affected.
// When Affected lists exact versions, only those versions match (used when no fix is published).
// AnyVersion matches every non-empty observation, including an unpinned MCP spec.
func versionAffected(ver string, e vulnEntry) bool {
	if ver == "" {
		return false
	}
	if e.AnyVersion {
		return true
	}
	if len(ParseVersion(ver)) == 0 {
		return false
	}
	if len(e.Affected) > 0 {
		for _, a := range e.Affected {
			if versionsEqual(ver, a) {
				return true
			}
		}
		return false
	}
	if e.LastAffected != "" {
		if e.IntroducedIn != "" && VersionLess(ver, e.IntroducedIn) {
			return false
		}
		return !VersionLess(e.LastAffected, ver)
	}
	if e.FixedIn == "" {
		return false
	}
	if e.IntroducedIn != "" && VersionLess(ver, e.IntroducedIn) {
		return false
	}
	return VersionLess(ver, e.FixedIn)
}

func versionsEqual(a, b string) bool {
	x, y := ParseVersion(a), ParseVersion(b)
	if len(x) == 0 || len(y) == 0 {
		return false
	}
	n := len(x)
	if len(y) > n {
		n = len(y)
	}
	for i := 0; i < n; i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			return false
		}
	}
	return true
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range in {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
