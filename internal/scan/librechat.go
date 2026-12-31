package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// libreChatAuth is a secret-free summary of Discord / OpenID / Azure user-key
// settings read from a detected LibreChat install. Values from .env and
// librechat.yaml are never copied into findings.
type libreChatAuth struct {
	ConfigRead        bool
	DiscordEnabled    bool
	OpenIDEnabled     bool
	AzureUserProvided bool
	Sources           []string
}

func (s *Scanner) observeLibreChatInstalls() {
	candidates := []string{
		s.home("LibreChat"),
		s.home("librechat"),
		s.home("src", "LibreChat"),
		s.home("src", "librechat"),
		s.home("projects", "LibreChat"),
		s.home("projects", "librechat"),
		s.home("code", "LibreChat"),
		s.home("code", "librechat"),
	}
	for _, p := range s.walk.composeFiles {
		dir := filepath.Dir(p)
		if composeMentionsLibreChat(p) {
			candidates = append(candidates, dir)
			if strings.EqualFold(filepath.Base(dir), "docker") {
				candidates = append(candidates, filepath.Dir(dir))
			}
		}
	}
	for _, p := range s.walk.libreChatRoots {
		candidates = append(candidates, p)
	}
	seen := map[string]bool{}
	for _, root := range candidates {
		if root == "" || seen[root] || !isDir(root) {
			continue
		}
		seen[root] = true
		if ver := libreChatVersionAt(root); ver != "" {
			s.observe("librechat", ver, "LibreChat checkout "+s.display(root), false)
		}
		s.noteLibreChatConfig(root)
	}
}

func composeMentionsLibreChat(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 1<<20 {
		return false
	}
	return strings.Contains(strings.ToLower(string(b)), "librechat")
}

func libreChatVersionAt(root string) string {
	for _, rel := range []string{"package.json", "api/package.json"} {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || len(b) > 1<<20 {
			continue
		}
		var meta npmPackageJSON
		if json.Unmarshal(b, &meta) != nil || meta.Version == "" {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(meta.Name))
		if name != "" && name != "librechat" && !strings.HasPrefix(name, "@librechat/") {
			continue
		}
		if name == "" && rel != "package.json" {
			continue
		}
		if name == "" {
			// Unnamed root package.json is accepted only when the checkout
			// looks like LibreChat (librechat.yaml or a sibling api tree).
			if !exists(filepath.Join(root, "librechat.yaml")) && !isDir(filepath.Join(root, "api")) {
				continue
			}
		}
		return meta.Version
	}
	return ""
}

func (s *Scanner) noteLibreChatConfig(root string) {
	obs := readLibreChatAuth(root)
	if !obs.ConfigRead {
		return
	}
	s.libreChat.ConfigRead = true
	s.libreChat.DiscordEnabled = s.libreChat.DiscordEnabled || obs.DiscordEnabled
	s.libreChat.OpenIDEnabled = s.libreChat.OpenIDEnabled || obs.OpenIDEnabled
	s.libreChat.AzureUserProvided = s.libreChat.AzureUserProvided || obs.AzureUserProvided
	for _, src := range obs.Sources {
		s.libreChat.Sources = append(s.libreChat.Sources, s.display(src))
	}
}

func readLibreChatAuth(root string) libreChatAuth {
	var obs libreChatAuth
	env := map[string]string{}
	for _, name := range []string{".env", ".env.local"} {
		p := filepath.Join(root, name)
		if mergeLibreChatEnv(p, env) {
			obs.ConfigRead = true
			obs.Sources = append(obs.Sources, p)
		}
	}
	yamlPath := filepath.Join(root, "librechat.yaml")
	yamlDiscord, yamlOpenID, yamlOK := readLibreChatYAMLFlags(yamlPath)
	if yamlOK {
		obs.ConfigRead = true
		obs.Sources = append(obs.Sources, yamlPath)
	}
	composeDiscord, composeOpenID, composeAzure, composeSrc := readLibreChatComposeFlags(root)
	if composeSrc != "" {
		obs.ConfigRead = true
		obs.Sources = append(obs.Sources, composeSrc)
		for k, v := range composeEnvFromFile(composeSrc) {
			if _, exists := env[k]; !exists {
				env[k] = v
			}
		}
	}
	if !obs.ConfigRead {
		return obs
	}
	social := envFlagTrue(env, "ALLOW_SOCIAL_LOGIN") || envFlagTrue(env, "ALLOW_SOCIAL_REGISTRATION")
	obs.DiscordEnabled = yamlDiscord || composeDiscord || (social && envValueSet(env, "DISCORD_CLIENT_ID"))
	obs.OpenIDEnabled = yamlOpenID || composeOpenID || (envValueSet(env, "OPENID_CLIENT_ID") && envValueSet(env, "OPENID_ISSUER"))
	obs.AzureUserProvided = composeAzure || strings.EqualFold(strings.TrimSpace(env["AZURE_API_KEY"]), "user_provided")
	return obs
}

func readLibreChatComposeFlags(root string) (discord, openid, azure bool, src string) {
	for _, name := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} {
		p := filepath.Join(root, name)
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		text := string(b)
		if !strings.Contains(strings.ToLower(text), "librechat") {
			continue
		}
		env := composeEnvFromText(text)
		social := envFlagTrue(env, "ALLOW_SOCIAL_LOGIN") || envFlagTrue(env, "ALLOW_SOCIAL_REGISTRATION")
		discord = social && envValueSet(env, "DISCORD_CLIENT_ID")
		openid = envValueSet(env, "OPENID_CLIENT_ID") && envValueSet(env, "OPENID_ISSUER")
		azure = strings.EqualFold(strings.TrimSpace(env["AZURE_API_KEY"]), "user_provided")
		return discord, openid, azure, p
	}
	return false, false, false, ""
}

func composeEnvFromFile(path string) map[string]string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 1<<20 {
		return nil
	}
	return composeEnvFromText(string(b))
}

func composeEnvFromText(text string) map[string]string {
	env := map[string]string{}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		ln = strings.TrimPrefix(ln, "- ")
		key, val, ok := strings.Cut(ln, "=")
		if !ok {
			key, val, ok = strings.Cut(ln, ":")
		}
		if !ok {
			continue
		}
		key = strings.ToUpper(strings.TrimSpace(strings.Trim(key, `"'`)))
		switch key {
		case "ALLOW_SOCIAL_LOGIN", "ALLOW_SOCIAL_REGISTRATION", "DISCORD_CLIENT_ID", "OPENID_CLIENT_ID", "OPENID_ISSUER", "AZURE_API_KEY":
			env[key] = unquoteEnv(val)
		}
	}
	return env
}

func mergeLibreChatEnv(path string, env map[string]string) bool {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 1<<20 {
		return false
	}
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if strings.HasPrefix(ln, "export ") {
			ln = strings.TrimSpace(strings.TrimPrefix(ln, "export "))
		}
		key, val, ok := strings.Cut(ln, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		env[strings.ToUpper(key)] = unquoteEnv(val)
	}
	return true
}

func unquoteEnv(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}

func envFlagTrue(env map[string]string, key string) bool {
	switch strings.ToLower(strings.TrimSpace(env[key])) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func envValueSet(env map[string]string, key string) bool {
	v := strings.TrimSpace(env[key])
	return v != "" && !strings.EqualFold(v, "false") && v != "0"
}

func readLibreChatYAMLFlags(path string) (discord, openid, ok bool) {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 1<<20 {
		return false, false, false
	}
	text := strings.ToLower(string(b))
	// Only inspect whether Discord or OpenID appear as social login names.
	// Do not copy issuer URLs, client IDs, or other config values.
	if strings.Contains(text, "sociallogins") || strings.Contains(text, "social_logins") {
		discord = yamlMentionsLogin(text, "discord")
		openid = yamlMentionsLogin(text, "openid")
	}
	return discord, openid, true
}

func yamlMentionsLogin(text, name string) bool {
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if strings.Contains(ln, name) && (strings.Contains(ln, "sociallogin") || strings.Contains(ln, "-") || strings.Contains(ln, "[")) {
			return true
		}
	}
	return false
}

func (s *Scanner) annotateLibreChatFindings() {
	noteAuth := s.libreChatFindingNote(true)
	noteAzure := s.libreChatFindingNote(false)
	for i := range s.rep.Findings {
		f := &s.rep.Findings[i]
		switch f.Rule {
		case "vuln.LIBRECHAT-001":
			if noteAuth != "" {
				f.Evidence = append(f.Evidence, noteAuth)
			}
		case "vuln.LIBRECHAT-002":
			f.Evidence = append(f.Evidence, "this issue requires a logged-in LibreChat user")
			if noteAzure != "" {
				f.Evidence = append(f.Evidence, noteAzure)
			}
		}
	}
}

func (s *Scanner) libreChatFindingNote(auth bool) string {
	if !s.libreChat.ConfigRead {
		if auth {
			return "LibreChat Discord/OpenID login settings were not readable from a detected install (.env or librechat.yaml); config values are never reported"
		}
		return "LibreChat Azure user-key settings were not readable from a detected install; config values are never reported"
	}
	src := strings.Join(dedupe(s.libreChat.Sources), ", ")
	if auth {
		discord := "not enabled"
		if s.libreChat.DiscordEnabled {
			discord = "enabled"
		}
		openid := "not enabled"
		if s.libreChat.OpenIDEnabled {
			openid = "enabled"
		}
		return "LibreChat config at " + src + ": Discord login " + discord + "; OpenID login " + openid + " (values and secrets are not reported)"
	}
	azure := "not detected"
	if s.libreChat.AzureUserProvided {
		azure = "detected"
	}
	return "LibreChat config at " + src + ": user-provided Azure keys " + azure + " (values and secrets are not reported)"
}

func libreChatConfigBody(b []byte) bool {
	m := jsonObj(b)
	if m == nil {
		return false
	}
	if strings.Contains(strings.ToLower(field(m, "appTitle")), "librechat") {
		return true
	}
	if hasKey(m, "socialLogins") && (hasKey(m, "discordLoginEnabled") || hasKey(m, "openidLoginEnabled") || hasKey(m, "emailLoginEnabled")) {
		return true
	}
	return false
}

func libreChatVersionFromConfig(b []byte) string {
	m := jsonObj(b)
	if m == nil {
		return ""
	}
	if v := field(m, "buildInfo", "version"); v != "" && len(ParseVersion(v)) > 0 {
		return v
	}
	if v := field(m, "version"); v != "" && len(ParseVersion(v)) > 0 {
		return v
	}
	return ""
}

func (s *Scanner) noteLibreChatProbeConfig(b []byte) {
	m := jsonObj(b)
	if m == nil {
		return
	}
	s.libreChat.ConfigRead = true
	s.libreChat.Sources = append(s.libreChat.Sources, "loopback /api/config")
	if v, ok := m["discordLoginEnabled"].(bool); ok {
		s.libreChat.DiscordEnabled = s.libreChat.DiscordEnabled || v
	} else if socialLoginsContain(m, "discord") {
		s.libreChat.DiscordEnabled = true
	}
	if v, ok := m["openidLoginEnabled"].(bool); ok {
		s.libreChat.OpenIDEnabled = s.libreChat.OpenIDEnabled || v
	} else if socialLoginsContain(m, "openid") {
		s.libreChat.OpenIDEnabled = true
	}
}

func socialLoginsContain(m map[string]any, name string) bool {
	raw, ok := m["socialLogins"]
	if !ok {
		return false
	}
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.EqualFold(s, name) {
				return true
			}
		}
	case []string:
		for _, s := range v {
			if strings.EqualFold(s, name) {
				return true
			}
		}
	}
	return false
}
