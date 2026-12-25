package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"snuglai-scan/internal/model"
)

// v0.2.6: Claude Code managed settings, the admin-owned policy file that a user (or an agent
// running as the user) cannot override. The file is only read and stat-ed; nothing is written and
// the write-access question is answered with access(2). Setting values are never copied into the
// report except from a fixed list of safe words.
//
// Paths (Anthropic, "Deploy managed settings", code.claude.com/docs/en/managed-settings, checked
// 2 Dec 2026): macOS /Library/Application Support/ClaudeCode/, Linux and WSL /etc/claude-code/,
// Windows C:\Program Files\ClaudeCode\. The older Windows path C:\ProgramData\ClaudeCode\ is NOT
// read by current Claude Code; a file there is reported as ignored. The tests use the existing
// --sysroot prefix (default "/") to point these paths at a fixture; there is no other override.

const managedFile = "managed-settings.json"

func (s *Scanner) claudeCodeDetected() bool {
	for _, a := range s.rep.Inventory.Apps {
		if a.ID == "claude-code" {
			return true
		}
	}
	for _, e := range s.rep.Inventory.Editors {
		if strings.HasPrefix(e, "Claude Code") {
			return true
		}
	}
	return false
}

func (s *Scanner) canWrite(path string) (bool, bool) {
	if s.cfg.CanWrite != nil {
		return s.cfg.CanWrite(path)
	}
	return osCanWrite(path)
}

func ownerWord(st os.FileInfo) string {
	uid, ok := fileOwnerUID(st)
	switch {
	case !ok:
		return "unknown"
	case uid == 0:
		return "root"
	case uid == os.Geteuid():
		return "the current user"
	}
	return "another user"
}

func yn(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

var safeModes = map[string]bool{"default": true, "acceptEdits": true, "plan": true, "bypassPermissions": true, "dontAsk": true, "auto": true}

func (s *Scanner) checkManagedSettings() {
	dir := s.managedDirClaude()
	file := filepath.Join(dir, managedFile)
	dropDir := filepath.Join(dir, "managed-settings.d")
	disp := s.display(file)
	detected := s.claudeCodeDetected()

	st, ferr := os.Stat(file)
	hasFile := ferr == nil && st.Mode().IsRegular()
	dropins := 0
	if ents, err := os.ReadDir(dropDir); err == nil {
		for _, e := range ents {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				dropins++
			}
		}
	}
	mcpManaged := isRegular(filepath.Join(dir, "managed-mcp.json"))

	// the older Windows location is ignored by current Claude Code
	if s.cfg.OS == "windows" {
		legacy := s.sys("ProgramData/ClaudeCode/" + managedFile)
		if s.cfg.SysRoot == "/" {
			legacy = `C:\ProgramData\ClaudeCode\` + managedFile
		}
		if isRegular(legacy) {
			s.add(model.Finding{
				Rule: "agent.managed-settings-legacy-path", Check: "agents", Severity: model.Low,
				Title: "Claude Code managed settings are in a folder that current Claude Code no longer reads", Path: s.display(legacy),
				Evidence: []string{"file: " + s.display(legacy), "current location: " + s.display(file)},
				Impact:   "Policy placed in the old ProgramData folder does nothing: Claude Code ignores it, so the restrictions you think are enforced are not.",
				Fix:      "Move the file to C:\\Program Files\\ClaudeCode\\managed-settings.json (an admin-only folder) and check /status in Claude Code shows the managed settings source.",
				Key:      "managed-legacy|" + s.display(legacy),
			})
		}
	}

	if !hasFile && dropins == 0 {
		// macOS configuration profile (MDM): present means the policy is delivered another way
		if s.cfg.OS == "darwin" && isRegular(s.sys("Library/Managed Preferences/com.anthropic.claudecode.plist")) {
			s.add(model.Finding{
				Rule: "agent.managed-settings", Check: "agents", Severity: model.Info,
				Title: "Claude Code policy is delivered by a macOS configuration profile", Path: "/Library/Managed Preferences/com.anthropic.claudecode.plist",
				Evidence: []string{"a managed-preferences profile for com.anthropic.claudecode is installed (its contents were not read)"},
				Impact:   "A configuration profile is admin-controlled, which is the right way to lock Claude Code settings.",
				Fix:      "Confirm the profile disables bypass-permissions mode and carries deny rules for secrets (run /status in Claude Code).",
				Key:      "managed-mdm",
			})
			return
		}
		if !detected {
			return
		}
		s.add(model.Finding{
			Rule: "agent.managed-settings-missing", Check: "agents", Severity: model.Low,
			Title: "Claude Code has no admin-managed settings file on this computer", Path: disp,
			Evidence: []string{
				"Claude Code is installed, but " + disp + " does not exist",
				"checked only the file-based location (and a macOS configuration profile); policy delivered through the Windows registry or the claude.ai admin console is not visible to this scan",
			},
			Impact: "Without managed settings, every Claude Code rule lives in files the user, a project or the agent itself can edit: anyone (or any prompt injection) can switch on bypass-permissions mode or add broad allow rules. Admin-managed settings sit above all of those and cannot be overridden.",
			Fix:    "Deploy a managed-settings.json that disables bypass-permissions mode and denies access to secrets, owned by root/Administrator so a normal user cannot edit it.",
			Key:    "managed-missing",
		})
		return
	}

	// a managed policy exists: summarize a few safe facts about it
	var doc map[string]any
	var ev []string
	asset := model.AgentAsset{Type: model.AssetManagedPolicy, Path: disp, Tool: "Claude Code", Scope: "system", Items: 1 + dropins}
	if !hasFile {
		asset.Path, asset.Items = s.display(dropDir), dropins
	} else {
		asset.Size = st.Size()
		if st.Size() > 1<<20 {
			ev = append(ev, "the file is larger than 1 MB: settings not summarized")
		} else if b, err := s.readFileGuarded(file); err == nil {
			if json.Unmarshal([]byte(stripJSONC(string(b))), &doc) != nil {
				doc = nil
				ev = append(ev, "the file could not be parsed as JSON: Claude Code may ignore it")
			}
		}
	}
	bypassOff := false
	if doc != nil {
		perm, _ := doc["permissions"].(map[string]any)
		mode := "not set"
		if m, ok := perm["defaultMode"].(string); ok {
			if safeModes[m] {
				mode = m
			} else {
				mode = "set (non-standard value)"
			}
		}
		bypassOff = toStr(perm["disableBypassPermissionsMode"]) == "disable"
		denies, _ := perm["deny"].([]any)
		ev = append(ev,
			"permissions.defaultMode: "+mode,
			"permissions.disableBypassPermissionsMode = \"disable\": "+yn(bypassOff),
			fmt.Sprintf("deny rules present: %s (%d)", yn(len(denies) > 0), len(denies)),
			"allowManagedPermissionRulesOnly: "+yn(doc["allowManagedPermissionRulesOnly"] == true),
		)
	} else if hasFile && len(ev) == 0 {
		ev = append(ev, "the file could not be read: settings not summarized")
	}
	if dropins > 0 {
		ev = append(ev, fmt.Sprintf("managed-settings.d drop-in files: %d (merged after the main file; not summarized)", dropins))
	}
	if mcpManaged {
		ev = append(ev, "managed-mcp.json present: yes")
	}

	// who can edit it?
	var writeEv []string
	editable := false
	check := func(label, p string) {
		pst, err := os.Stat(p)
		if err != nil {
			return
		}
		writeEv = append(writeEv, fmt.Sprintf("%s %s: owner %s", label, s.display(p), ownerWord(pst)))
		if can, known := s.canWrite(p); known {
			writeEv = append(writeEv, fmt.Sprintf("current user can write to the %s: %s", label, yn(can)))
			if can {
				editable = true
			}
		} else {
			writeEv = append(writeEv, "write access to the "+label+" could not be determined on this system")
		}
		if s.cfg.OS != "windows" && pst.Mode().Perm()&0o002 != 0 {
			writeEv = append(writeEv, fmt.Sprintf("the %s is writable by any local user (mode %04o)", label, pst.Mode().Perm()))
			editable = true
		}
	}
	if hasFile {
		check("file", file)
	}
	check("folder", dir)
	if dropins > 0 {
		check("drop-in folder", dropDir)
	}
	if editable {
		s.add(model.Finding{
			Rule: "agent.managed-settings-writable", Check: "agents", Severity: model.Medium,
			Title: "Claude Code managed settings can be edited by a normal user", Path: asset.Path,
			Evidence: writeEv,
			Impact:   "Managed settings are only a control if the people and agents they restrict cannot change them. If the file or its folder is writable by the user (or by an agent running as the user), the policy can be removed or weakened.",
			Fix:      "Make the file and its folder owned by root/Administrator and not writable by anyone else.",
			Key:      "managed-writable",
		})
	}

	title, sev := "Claude Code managed settings are in place", model.Info
	if doc != nil && !bypassOff {
		title, sev = "Claude Code managed settings are in place but do not disable bypass-permissions mode", model.Low
	}
	s.add(model.Finding{
		Rule: "agent.managed-settings", Check: "agents", Severity: sev, Title: title, Path: asset.Path,
		Evidence: append(ev, writeEv...),
		Impact:   "Admin-managed settings override user, project and local settings. A file that leaves bypass-permissions mode available lets a user, a project file or a prompt injection switch off every approval prompt.",
		Fix:      "Add permissions.disableBypassPermissionsMode = \"disable\" and deny rules for secrets, and keep the file root/Administrator-owned.",
		Key:      "managed-present",
	})
	s.addAsset(asset)
}
