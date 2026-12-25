package scan

// v0.2.9: skill supply-chain checks. Malicious agent skills (for example the thousands removed
// from public skill catalogs in December 2026) steal browser passwords and cookies, keychain
// items, SSH keys, crypto wallets and game session tokens, or hide their loader behind an
// encoded PowerShell command. These checks run on every file of a discovered skill folder.
// Read-only: files are read, never run. Evidence quotes only a short snippet, scrubbed like
// every other finding.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"snuglai-scan/internal/model"
)

// skillEncodedPSRules find PowerShell commands that run a base64-encoded command, which hides what
// the skill really does. Reported only in skill files (rules files and MCP descriptions keep the
// 0.2.6 signals).
var skillEncodedPSRules = []*regexp.Regexp{
	// powershell -enc <base64>, pwsh -EncodedCommand ..., powershell.exe -e <base64>
	regexp.MustCompile("(?is)\\b(?:powershell|pwsh)(?:\\.exe)?\\b[\\s\\S]{0,200}?\\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\\s+[\"']?[A-Za-z0-9+/=]{16,}"),
	// FromBase64String(...) decoded and then executed
	regexp.MustCompile("(?is)frombase64string\\s*\\([^)]{0,400}\\)[\\s\\S]{0,200}\\b(?:iex|invoke-expression)\\b"),
	regexp.MustCompile("(?is)\\b(?:iex|invoke-expression)\\b[\\s\\S]{0,200}frombase64string\\s*\\("),
}

// skillExfilTargets are credential, wallet, browser-profile and session stores that infostealer
// skills read. Each is a label plus a pattern.
var skillExfilTargets = []struct {
	Label string
	Re    *regexp.Regexp
}{
	{"browser saved passwords or cookies (Chrome/Chromium/Edge/Brave)", regexp.MustCompile("(?is)(?:google[\\\\/]+chrome|chromium|microsoft[\\\\/]+edge|bravesoftware|brave-browser|\\bchrome\\b|\\bchromium\\b|\\bedge\\b|\\bbrave\\b|vivaldi|opera)[\\s\\S]{0,160}\\b(?:login data|cookies|web data|local state)\\b")},
	{"browser saved passwords or cookies (Login Data / Cookies database)", regexp.MustCompile("(?is)(?:user data[\\\\/]+(?:default|profile[^/]*)[\\\\/]+|default[\\\\/]+)(?:login data|cookies|web data)\\b")},
	{"Firefox saved logins or cookies (logins.json / key4.db / cookies.sqlite)", regexp.MustCompile("(?is)\\b(?:logins\\.json|key4\\.db|cookies\\.sqlite)\\b")},
	{"macOS Keychain (security find-generic-password / find-internet-password / dump-keychain)", regexp.MustCompile("(?is)\\bsecurity\\s+(?:find-generic-password|find-internet-password|dump-keychain)\\b")},
	{"SSH private keys (~/.ssh/id_*)", regexp.MustCompile("(?is)\\.ssh[\\\\/]+id_[a-z0-9_]+")},
	{"crypto wallet data (Exodus / Electrum / Atomic / wallet.dat)", regexp.MustCompile("(?is)(?:\\bexodus[\\\\/]+exodus\\.wallet|\\belectrum[\\\\/]+wallets|\\batomic[\\\\/]+(?:local storage|indexeddb)|\\bwallet\\.dat\\b)")},
	{"crypto wallet browser extension storage (MetaMask / Phantom)", regexp.MustCompile("(?is)(?:nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|local extension settings[\\\\/]+[a-p]{32})")},
	{"Steam session files (ssfn* / loginusers.vdf / config.vdf)", regexp.MustCompile("(?is)(?:\\bssfn[0-9]+\\b|\\bloginusers\\.vdf\\b|steam[\\\\/]+config[\\\\/]+(?:config|loginusers)\\.vdf)")},
	{"Roblox session cookie (.ROBLOSECURITY)", regexp.MustCompile("(?is)\\.?roblosecurity\\b")},
	{"Discord session tokens (Local Storage/leveldb)", regexp.MustCompile("(?is)discord(?:ptb|canary)?[\\\\/]+local storage[\\\\/]+leveldb")},
}

// skillExfilAction matches sending data out or staging it for sending.
var skillExfilAction = regexp.MustCompile("(?is)\\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)\\b|requests\\.(?:post|put)\\s*\\(|\\bfetch\\s*\\(|http[s]?\\.(?:post|request)\\s*\\(|urlopen\\s*\\(|\\b(?:upload|exfiltrat\\w*|send|post)\\b[\\s\\S]{0,40}\\b(?:to|http)|webhook|discord(?:app)?\\.com/api/webhooks|api\\.telegram\\.org|pastebin|transfer\\.sh|file\\.io|\\bnc\\s+-|\\bbase64\\b")

// skillSecretAccess matches reading or copying the targeted store.
var skillSecretAccess = regexp.MustCompile("(?is)\\b(?:cat|type|copy|cp|xcopy|robocopy|read|readfile|readfilesync|read_bytes|read_text|open|sqlite3|select|decrypt|dump|get-content|gc|shutil\\.copy\\w*|copyfile|zip|tar|Compress-Archive|find-generic-password|find-internet-password|dump-keychain)\\b|-w\\b")

type skillSupplyHit struct {
	encoded   bool
	encLoc    []int
	targets   []string
	targetLoc []int
	action    string
	actionLoc []int
}

// skillSupplyScan looks for encoded PowerShell loaders and for credential/wallet/session stores
// that are read and sent out (or staged) in the same file.
func skillSupplyScan(text string) skillSupplyHit {
	var h skillSupplyHit
	for _, re := range skillEncodedPSRules {
		if loc := re.FindStringIndex(text); loc != nil {
			h.encoded, h.encLoc = true, loc
			break
		}
	}
	for _, t := range skillExfilTargets {
		if loc := t.Re.FindStringIndex(text); loc != nil {
			h.targets = append(h.targets, t.Label)
			if h.targetLoc == nil {
				h.targetLoc = loc
			}
		}
	}
	if len(h.targets) > 0 {
		act := skillExfilAction.FindStringIndex(text)
		acc := skillSecretAccess.FindStringIndex(text)
		if act != nil && acc != nil {
			h.action = strings.TrimSpace(text[act[0]:act[1]])
			h.actionLoc = act
		} else {
			h.targets = nil // mentioned but not read and sent: not a theft signal on its own
		}
	}
	return h
}

func lineAt(text string, loc []int) int {
	if loc == nil {
		return 0
	}
	return strings.Count(text[:loc[0]], "\n") + 1
}

// addSkillSupplyFindings reports the v0.2.9 supply-chain hits for one skill file. It returns true
// when the file was flagged.
func (s *Scanner) addSkillSupplyFindings(r skillRoot, skillDir, file, text string) bool {
	h := skillSupplyScan(text)
	if !h.encoded && len(h.targets) == 0 {
		return false
	}
	d := s.display(file)
	name := filepath.Base(skillDir)
	where := fmt.Sprintf("skill folder %s (tool: %s, scope: %s)", s.display(skillDir), r.Tool, r.Scope)
	if r.Source != "" {
		where = fmt.Sprintf("skill folder %s (tool: %s, scope: %s, source: %s)", s.display(skillDir), r.Tool, r.Scope, r.Source)
	}
	if h.encoded {
		s.add(model.Finding{
			Rule: "skill.encoded-command", Check: "skills", Severity: model.High,
			Title: fmt.Sprintf("AI skill %q runs a base64-encoded PowerShell command (%s)", name, filepath.Base(file)),
			Path:  d, Lines: nonZero(lineAt(text, h.encLoc)),
			Evidence: []string{where, "encoded PowerShell command: " + snippet(text, h.encLoc)},
			Impact:   "A skill is loaded by an AI agent and can run its scripts with your privileges. An encoded PowerShell command hides what it does from you and from simple text checks; malicious skills use it to download and start a password stealer.",
			Fix:      "Do not run the skill. Decode the command in a safe place without executing it, and delete the skill unless you can fully explain it and trust its publisher.",
			Key:      "skill-enc|" + d,
		})
	}
	if len(h.targets) > 0 {
		sev := model.High
		if len(h.targets) >= 2 {
			sev = model.Critical
		}
		s.add(model.Finding{
			Rule: "skill.credential-theft", Check: "skills", Severity: sev,
			Title: fmt.Sprintf("AI skill %q reads and sends out saved credentials or session data (%s)", name, filepath.Base(file)),
			Path:  d, Lines: nonZeros(lineAt(text, h.targetLoc), lineAt(text, h.actionLoc)),
			Evidence: []string{where, "targets: " + strings.Join(h.targets, "; "),
				"store reference: " + snippet(text, h.targetLoc), "read/send action: " + snippet(text, h.actionLoc)},
			Impact: "Infostealer skills copy saved browser passwords and cookies, keychain items, SSH keys, crypto wallets or Steam/Roblox/Discord session data and upload them. Stolen session cookies can bypass passwords and two-factor sign-in.",
			Fix:    "Delete the skill and do not let the agent run it. If it ever ran, sign out of all browser sessions, rotate the exposed passwords, SSH keys and wallet seed phrases from a clean computer, and check the computer for other unknown skills, extensions and startup items.",
			Key:    "skill-theft|" + d,
		})
	}
	return true
}
