package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"snuglai-scan/internal/model"
)

// Best-effort Chrome Web Store IDs of popular AI assistants. IDs are not verified
// against the store; the name heuristic below is the main matcher.
var aiExtIDs = map[string]string{
	"difoiogjjojoaoomphldepapgpbgkhkb": "Sider",
	"camppjleccjaphfdbohjdohecfnoikec": "Merlin",
	"ofpnmcalabcbjgholdjcjblkibolbppb": "Monica",
	"mhnlakgilnojmhinhkckjpncpbhabphi": "MaxAI",
	"eanggfilgoajaocelnaflolkadkeghjp": "HARPA AI",
	"hlgbcneanomplepojfcnclggenpcoldo": "Perplexity",
	"fcoeoabgfenejglbffodgkkbkcdhcgfn": "Claude",
	"pdnenlnelpdomajfejgapbdpmjkfpjkp": "ChatGPT Writer",
	"ojnbohmppadfgpejeebfnmnknjdlckgj": "AIPRM",
}

var aiNameRe = regexp.MustCompile(`(?i)(\bchat ?gpt\b|\bgpt[- ]?[345o]\b|\bopenai\b|\banthropic\b|\bclaude\b|\bgemini\b|\bcopilot\b|\bperplexity\b|\bdeepseek\b|\bgrok\b|\bllm\b|\bAI\b|\bA\.I\.|ai assistant|ai chat|ai writ|ai summar|\bbard\b|\bmonica\b|\bsider\b|\bmerlin\b|\bmaxai\b|\bharpa\b|\bollama\b)`)

type chromiumBrowser struct{ Name, Rel string }

func (s *Scanner) chromiumRoots() []chromiumBrowser {
	switch s.cfg.OS {
	case "darwin":
		b := "Library/Application Support/"
		return []chromiumBrowser{{"Chrome", b + "Google/Chrome"}, {"Brave", b + "BraveSoftware/Brave-Browser"}, {"Edge", b + "Microsoft Edge"}, {"Chromium", b + "Chromium"}, {"Arc", b + "Arc/User Data"}, {"Vivaldi", b + "Vivaldi"}}
	case "windows":
		b := "AppData/Local/"
		return []chromiumBrowser{{"Chrome", b + "Google/Chrome/User Data"}, {"Brave", b + "BraveSoftware/Brave-Browser/User Data"}, {"Edge", b + "Microsoft/Edge/User Data"}}
	default:
		return []chromiumBrowser{{"Chrome", ".config/google-chrome"}, {"Brave", ".config/BraveSoftware/Brave-Browser"}, {"Edge", ".config/microsoft-edge"}, {"Chromium", ".config/chromium"}, {"Chromium (snap)", "snap/chromium/common/chromium"}, {"Vivaldi", ".config/vivaldi"}}
	}
}

type manifest struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	DefaultLocale  string `json:"default_locale"`
	Permissions    []any  `json:"permissions"`
	HostPerms      []any  `json:"host_permissions"`
	ContentScripts []struct {
		Matches []string `json:"matches"`
	} `json:"content_scripts"`
}

func strs(in []any) []string {
	var o []string
	for _, v := range in {
		if s, ok := v.(string); ok {
			o = append(o, s)
		}
	}
	return o
}

func resolveName(dir string, m manifest) string {
	n := m.Name
	if strings.HasPrefix(n, "__MSG_") && strings.HasSuffix(n, "__") {
		key := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(n, "__MSG_"), "__"))
		loc := m.DefaultLocale
		if loc == "" {
			loc = "en"
		}
		for _, l := range []string{loc, "en", "en_US"} {
			b, err := os.ReadFile(filepath.Join(dir, "_locales", l, "messages.json"))
			if err != nil {
				continue
			}
			var msgs map[string]struct {
				Message string `json:"message"`
			}
			if json.Unmarshal(b, &msgs) == nil {
				for k, v := range msgs {
					if strings.ToLower(k) == key && v.Message != "" {
						return v.Message
					}
				}
			}
		}
	}
	return n
}

func isBroad(m manifest) (bool, []string) {
	all := append(strs(m.Permissions), strs(m.HostPerms)...)
	for _, cs := range m.ContentScripts {
		all = append(all, cs.Matches...)
	}
	broad := false
	var sensitive []string
	for _, p := range all {
		switch p {
		case "<all_urls>", "*://*/*", "http://*/*", "https://*/*":
			broad = true
		case "cookies", "webRequest", "nativeMessaging", "history", "debugger", "clipboardRead", "tabs", "scripting", "downloads":
			sensitive = append(sensitive, p)
		}
	}
	return broad, dedupe(sensitive)
}

func (s *Scanner) checkBrowserExtensions() {
	for _, b := range s.chromiumRoots() {
		root := s.home(b.Rel)
		profiles, err := os.ReadDir(root)
		if !s.readable(err) {
			continue
		}
		for _, pr := range profiles {
			if !pr.IsDir() || !(pr.Name() == "Default" || strings.HasPrefix(pr.Name(), "Profile ")) {
				continue
			}
			extRoot := filepath.Join(root, pr.Name(), "Extensions")
			ids, err := os.ReadDir(extRoot)
			if !s.readable(err) {
				continue
			}
			for _, id := range ids {
				if !id.IsDir() {
					continue
				}
				vers, _ := os.ReadDir(filepath.Join(extRoot, id.Name()))
				var latest string
				for _, v := range vers {
					if v.IsDir() && v.Name() > latest {
						latest = v.Name()
					}
				}
				if latest == "" {
					continue
				}
				dir := filepath.Join(extRoot, id.Name(), latest)
				raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
				if err != nil {
					continue
				}
				var m manifest
				if json.Unmarshal(raw, &m) != nil {
					continue
				}
				name := resolveName(dir, m)
				match := ""
				if n, ok := aiExtIDs[id.Name()]; ok {
					match = "known id (" + n + ")"
				} else if aiNameRe.MatchString(name) {
					match = "name heuristic"
				}
				if match == "" {
					continue
				}
				broad, sens := isBroad(m)
				s.noteExtension(model.Extension{Browser: b.Name, Profile: pr.Name(), ID: id.Name(), Name: name, Version: m.Version, Match: match, Broad: broad}, sens, filepath.Join(extRoot, id.Name()))
			}
		}
	}
	// Firefox
	ffRoots := []string{s.home(".mozilla/firefox"), s.home("Library/Application Support/Firefox/Profiles"), s.home("snap/firefox/common/.mozilla/firefox"), s.home("AppData/Roaming/Mozilla/Firefox/Profiles")}
	for _, root := range ffRoots {
		profiles, err := os.ReadDir(root)
		if !s.readable(err) {
			continue
		}
		for _, pr := range profiles {
			raw, err := os.ReadFile(filepath.Join(root, pr.Name(), "extensions.json"))
			if err != nil {
				continue
			}
			var doc struct {
				Addons []struct {
					ID            string `json:"id"`
					Type          string `json:"type"`
					Active        bool   `json:"active"`
					Location      string `json:"location"`
					Version       string `json:"version"`
					DefaultLocale struct {
						Name string `json:"name"`
					} `json:"defaultLocale"`
				} `json:"addons"`
			}
			if json.Unmarshal(raw, &doc) != nil {
				continue
			}
			for _, a := range doc.Addons {
				if a.Type != "extension" || a.Location == "app-builtin" || a.Location == "app-system-defaults" || strings.HasSuffix(a.Location, "builtin") {
					continue
				}
				if !aiNameRe.MatchString(a.DefaultLocale.Name) {
					continue
				}
				s.noteExtension(model.Extension{Browser: "Firefox", Profile: pr.Name(), ID: a.ID, Name: a.DefaultLocale.Name, Version: a.Version, Match: "name heuristic"}, nil, filepath.Join(root, pr.Name(), "extensions.json"))
			}
		}
	}
}

func (s *Scanner) noteExtension(e model.Extension, sensitive []string, path string) {
	s.rep.Inventory.BrowserExtensions = append(s.rep.Inventory.BrowserExtensions, e)
	sev := model.Info
	ev := []string{fmt.Sprintf("%s profile %q: %s v%s (id %s, matched by %s)", e.Browser, e.Profile, e.Name, e.Version, e.ID, e.Match)}
	if e.Broad {
		sev = model.Low
		ev = append(ev, "permissions: can read/modify content on ALL websites")
		if len(sensitive) > 0 {
			sev = model.Medium
			ev = append(ev, "also requests: "+strings.Join(sensitive, ", "))
		}
	}
	s.add(model.Finding{
		Rule: "browser-ext.ai", Check: "browser-extensions", Severity: sev,
		Title: fmt.Sprintf("AI browser extension: %s (%s)", e.Name, e.Browser), Path: s.display(path), Evidence: ev,
		Impact: "AI browser extensions typically read page content (including webmail, CRM and banking pages) and send it to a third-party model provider. Broad site access means everything you view can be exfiltrated if the extension is malicious or compromised.",
		Fix:    "Remove extensions that are not approved. For approved ones, restrict site access to specific sites in the browser's extension settings and manage them via browser policy.",
		Key:    "ext|" + e.Browser + "|" + e.Profile + "|" + e.ID,
	})
}

var _ = sort.Strings
