package scan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"snuglai-scan/internal/model"
)

// addRemediation gives every finding an ordered, step-by-step "how to fix" list (the
// `remediation` field in the JSON, the "How to fix" section in the HTML). The one-line `fix`
// summary is kept as is. Steps only ever mention paths, ports and image names that the scan
// already reports; they never contain secret values.
func (s *Scanner) addRemediation() {
	for i := range s.rep.Findings {
		f := &s.rep.Findings[i]
		if len(f.Remediation) > 0 {
			continue
		}
		steps := s.remediationFor(f)
		if len(steps) == 0 && f.Fix != "" {
			steps = []string{f.Fix}
		}
		f.Remediation = steps
	}
}

// contentSignalSteps adds fix steps for the 0.2.6 content signals (download-and-run commands and
// encoded blobs) when the finding's evidence mentions them. They apply to rules files, MCP tool
// descriptions and skill files alike.
func contentSignalSteps(f *model.Finding) []string {
	var steps []string
	if evHas(f, "download-and-run") {
		steps = append(steps, "Delete or rewrite each command that downloads code and runs it in one step (`curl ... | sh`, `bash <(curl ...)`, `iwr ... | iex`, `base64 -d | sh`). If something really must be installed, download the file, check its checksum or signature, read it, then run it as a separate step.")
	}
	if evHas(f, "encoded blob") {
		steps = append(steps, "Find the long encoded block (base64 or hex) in the file, decode it in a safe place (not by running it) and read it. If it is not something you can explain, remove it. Real images and data belong in separate files, not inline in instructions.")
	}
	return steps
}

func evHas(f *model.Finding, sub string) bool {
	for _, e := range f.Evidence {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

func (s *Scanner) remediationFor(f *model.Finding) []string {
	r := f.Rule
	switch {
	case strings.HasPrefix(r, "secret."), r == "mcp.plaintext-secret":
		return s.fixPlaintextKey(f)
	case r == "hygiene.ollama-host":
		return s.fixOllamaHost(f)
	case r == "hygiene.ollama-origins":
		return fixOllamaOrigins(f, s.cfg.OS)
	case r == "hygiene.ollama-models-writable":
		return []string{
			"Find out which account runs Ollama: `ps -o user= -C ollama` (Linux) or `ps -o user= -p $(pgrep -x ollama)` (macOS). Ollama installed by the Linux installer runs as the `ollama` user; the desktop app runs as you.",
			"Remove write access for everyone else: `chmod -R go-w " + f.Path + "`.",
			"Make sure the owner is that account: `sudo chown -R <ollama-user>:<ollama-group> " + f.Path + "` (skip this step for a per-user install under your home folder).",
			"Check the parent folders too: `ls -ld " + f.Path + " \"$(dirname " + f.Path + ")\"`. Neither should show a `w` for group or other (no `rwxrwxrwx`).",
			"Re-pull any model you do not trust the origin of: `ollama rm <model>` then `ollama pull <model>`.",
			"Run snuglai-scan again; this finding should be gone.",
		}
	case r == "hygiene.ollama-third-party-registry":
		return []string{
			"List what is installed and where it came from: `ollama list` (names starting with `hf.co/` or another host come from outside the default registry).",
			"For each model, confirm the publisher is a source you trust (check the Hugging Face / registry page and its recent commits).",
			"Remove models you cannot vouch for: `ollama rm <model>`.",
			"Prefer the official library (`ollama pull llama3.2`) or a model your team has reviewed; write the approved list down.",
		}
	case r == "gguf.trailing-payload":
		return []string{
			"Do not load or share this model file (`" + f.Path + "`). Note where it came from (Ollama pull, Hugging Face download, LM Studio...).",
			"Compute its hash: `shasum -a 256 " + f.Path + "` (Linux: `sha256sum`), and compare it with the SHA-256 the original publisher lists. A mismatch means the file was changed.",
			"Delete it: remove the file, or for an Ollama blob run `ollama rm <model>` (find the model with `ollama list`).",
			"Download the model again only from the original publisher or the official Ollama library, then run snuglai-scan again.",
			"If the evidence names an executable, script or archive, treat the computer as possibly compromised: check for unknown programs, scheduled tasks and startup items, and change passwords and keys used on it.",
		}
	case r == "gguf.chat-template":
		return []string{
			"Stop using this model (`" + f.Path + "`) until its chat template is replaced or the model is removed.",
			"Look at the template named in the evidence without running it (for example with GGUF Radar by @Root0ne, or `llama-cli --model <file>` metadata tools). Hidden Unicode shows up in a Unicode-aware viewer.",
			"If the template is not the publisher's official one, delete the model and download it again from the original publisher; or override the template with the official one in your runtime (Ollama `TEMPLATE` in a Modelfile, llama.cpp `--chat-template`).",
			"Review shell history, agent logs and scheduled tasks for commands that ran while this model was in use, and rotate any keys an agent could have read.",
			"Run snuglai-scan again to confirm the finding is gone.",
		}
	case r == "gguf.malformed":
		return []string{
			"Check whether the download of `" + f.Path + "` finished (compare the file size and SHA-256 with the publisher's).",
			"Delete the file (Ollama: `ollama rm <model>`) and download it again from the original publisher.",
			"Update the tool that loads models (Ollama, LM Studio, llama.cpp, Jan, GPT4All) so known loader bugs are fixed.",
			"Run snuglai-scan again to confirm.",
		}
	case r == "service.vibe-kanban-host-origin":
		return []string{
			"Confirm the finding with a loopback-only check: `curl -s -D - -o /dev/null -H \"Host: vk-rebind.snuglai-scan.invalid\" -H \"Origin: http://vk-rebind.snuglai-scan.invalid\" http://127.0.0.1:<port>/api/info`. A 200 response means the rebound Host was accepted; 0.1.47 and later answer 403.",
			"Upgrade Vibe Kanban to 0.1.47 or later: `npx vibe-kanban@latest` or `npm install -g vibe-kanban@0.1.47`.",
			"Keep the server bound to 127.0.0.1 and stop it when you are not using it.",
			"Until it is upgraded, avoid untrusted websites: DNS rebinding can make a page send Host and Origin set to the attacker's domain.",
		}
	case r == "service.origin-null-cors":
		return originNullCORSRemediation(f)
	case r == "service.airplay-receiver":
		return []string{
			"No action is required for the AI risk score. This is the built-in macOS AirPlay Receiver (ControlCenter), not Guaardvark.",
			"To stop it, open System Settings > General > AirDrop & Handoff and turn off AirPlay Receiver.",
			"Confirm the owner with `lsof -nP +c 0 -iTCP:5000 -sTCP:LISTEN` and the same command for port 7000.",
		}
	case strings.HasPrefix(r, "service."):
		return s.fixService(f)
	case r == "docker.floating-tag":
		return fixFloatingTag(f)
	case r == "docker.ai-image":
		return []string{
			"Record the image and where it is used in your AI-tools inventory.",
			"Publish its ports on localhost only: `docker run -p 127.0.0.1:<host-port>:<container-port> ...` or `ports: [\"127.0.0.1:<host-port>:<container-port>\"]` in docker-compose.yml.",
			"Keep it current: pin a version tag, review release notes, then `docker compose pull && docker compose up -d`.",
		}
	case strings.HasPrefix(r, "vuln."):
		return s.fixVuln(f)
	case r == "browser-ext.ai":
		return fixBrowserExt(f)
	case r == "mcp.world-writable":
		return []string{
			"Remove write access for group and other: `chmod 600 " + f.Path + "`.",
			"Check the folder it lives in: `ls -ld \"$(dirname " + f.Path + ")\"` and run `chmod go-w` on it if it is writable by others.",
			"Open the file and delete any MCP server entry you did not add yourself; restart the AI client afterwards.",
			"Treat the file as possibly tampered with: re-check every server's command and URL, and rotate any keys the servers use.",
		}
	case r == "mcp.unpinned":
		if strings.Contains(f.Title, "container image") {
			return []string{
				"Find the image the server starts (see the evidence) and look up the version you want on its registry page.",
				"Edit the MCP config (`" + f.Path + "`) and replace the bare or `:latest` image with a version tag, for example `image:1.2.3`, or better a digest `image@sha256:<digest>` (get it with `docker buildx imagetools inspect <image>:<tag>`).",
				"Restart the AI client so it launches the pinned image.",
				"Put a reminder in your calendar to review and bump the version on purpose, after reading the release notes.",
			}
		}
		return []string{
			"Pick the exact version you have reviewed (`npm view <package> version` or `pip index versions <package>`).",
			"Edit the MCP config (`" + f.Path + "`) and put that version in the package spec, for example `npx -y package@1.2.3` or `uvx package==1.2.3`.",
			"Better still: install it once (`npm install -g package@1.2.3` or `pipx install package==1.2.3`) and point `command` at the installed binary so nothing is downloaded on launch.",
			"Restart the AI client, and update the version only after reading the release notes.",
		}
	case r == "mcp.tool-poisoning":
		return append(contentSignalSteps(f), []string{
			"Disable or remove the server `" + extractQuoted(f.Title) + "` in `" + f.Path + "` and restart the AI client.",
			"Read the full tool descriptions in the evidence and in the server's source or package; look for hidden Unicode, instructions to read files, call other tools or hide actions.",
			"Reinstall it only from the publisher's official repository or registry, pinned to a version you reviewed.",
			"Turn off auto-approve for this server's tools so every call needs your approval.",
			"If the server ever ran with access to keys or files, rotate those keys.",
		}...)
	case r == "mcp.shell-access":
		return []string{
			"Decide whether anyone really needs a model to run shell commands. If not, delete the server `" + extractQuoted(f.Title) + "` from `" + f.Path + "` and restart the AI client.",
			"If you must keep it: run it inside a container or VM with no access to your home folder, keys or the network.",
			"Configure an allow-list of commands (or use a read-only/diagnostic tool instead of a general shell).",
			"Require manual approval for every call (turn off auto-approve / `alwaysAllow` for this server).",
		}
	case r == "mcp.filesystem-root":
		return []string{
			"Edit the server `" + extractQuoted(f.Title) + "` in `" + f.Path + "` and replace the broad folder(s) in its arguments with specific project folders only.",
			"Never grant your home folder, `/` or `C:\\`; keep out folders such as `~/.ssh`, `~/.aws`, `~/.config` and browser profiles.",
			"If the server supports a read-only mode, enable it.",
			"Restart the AI client and ask it to list its accessible folders to confirm the change.",
		}
	case r == "mcp.container-privileged":
		return []string{
			"Edit the container arguments of the server `" + extractQuoted(f.Title) + "` in `" + f.Path + "`.",
			"Remove `--privileged`, `--pid=host`, `--net=host` and any `-v /var/run/docker.sock:/var/run/docker.sock` mount.",
			"Mount only the folders the tool needs, read-only where possible: `-v /path/to/project:/work:ro`.",
			"Add `--cap-drop=ALL --security-opt no-new-privileges` and run as a non-root user (`--user 1000:1000`).",
			"Restart the AI client and re-run snuglai-scan.",
		}
	case r == "mcp.http-remote":
		return []string{
			"Switch the server URL in `" + f.Path + "` from `http://` to `https://` if the host supports it (check it has a valid certificate).",
			"If the server only speaks HTTP, do not use it across a network: tunnel it with SSH (`ssh -N -L 8123:localhost:8123 user@host`) or a VPN, and point the config at `http://127.0.0.1:8123`.",
			"Rotate any token that was sent over plain HTTP.",
			"Restart the AI client and confirm the server still connects.",
		}
	case r == "mcp.inventory":
		return []string{
			"Write down the MCP servers in this file and who approved each one.",
			"Remove servers you no longer use, and pin the versions of the rest.",
			"Before opening a downloaded repository in an AI client, check it for project-level MCP files (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`).",
		}
	case r == "rules.injection":
		return append(contentSignalSteps(f), []string{
			"Open `" + f.Path + "` in an editor that shows hidden characters (VS Code: Settings > \"Render Control Characters\" and \"Unicode Highlight\"), or run `cat -v` on it.",
			"Delete invisible Unicode characters and any instruction that tells the AI to contact a URL, read secrets, hide actions or ignore earlier rules.",
			"Check where the file came from with `git log -p -- " + f.Path + "` and who last changed it; if you did not write it, treat the repository as untrusted.",
			"Review other rules files in the same project (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`).",
		}...)
	case r == "skill.injection":
		return append(contentSignalSteps(f), []string{
			"Open the flagged file `" + f.Path + "` in an editor that shows hidden characters (VS Code: Settings > \"Render Control Characters\" and \"Unicode Highlight\"), or run `cat -v` on it, and read the whole skill folder, not just SKILL.md: the scripts next to it run with your privileges.",
			"Find where the skill came from (the skill folder's `source` in this report, a plugin marketplace, a git repository, a download). If you cannot name a publisher you trust, delete the whole skill folder and restart the AI tool.",
			"If you keep it: remove the flagged lines, pin the plugin or repository to a reviewed version, and turn off automatic updates for it until you have read each change.",
			"For skills you install from outside your company, put them in a project folder you review in git rather than in `~/.claude/skills` or `~/.agents/skills`, which load for every project.",
			"If the skill ever ran with access to keys or files, rotate those keys.",
		}...)
	case r == "skill.credential-theft":
		return []string{
			"Do not let the agent use this skill again. Open `" + f.Path + "` without running it and read what it copies and where it sends it (the evidence names the stores and the send command).",
			"Find where the skill came from (the skill folder in this report). Delete the whole skill folder, and check the other skills folders listed in the inventory for the same files.",
			"If the skill ever ran: from a clean device, sign out of all sessions and change the passwords saved in the browser, rotate SSH keys and any API keys on this computer, and move crypto wallets to a new seed phrase if wallet files were read.",
			"Look for other traces: unknown browser extensions, launch agents / scheduled tasks, and new skills or MCP servers you did not add.",
			"Install skills only from publishers you trust, review their scripts before first use, and run snuglai-scan again to confirm the finding is gone.",
		}
	case r == "skill.encoded-command":
		return []string{
			"Do not run this skill. Decode the base64 in `" + f.Path + "` without executing it (macOS/Linux: copy the encoded text and run `" + "echo '<text>' | base64 -d`" + "; Windows: `" + "[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<text>'))`" + ") and read what it does.",
			"If the decoded command downloads or runs anything you cannot explain, delete the whole skill folder and check the computer for unknown programs, scheduled tasks and startup items.",
			"If the skill ever ran, treat the computer as possibly compromised and rotate passwords and keys it could have read.",
			"Run snuglai-scan again to confirm the finding is gone.",
		}
	case r == "agent.auto-approve":
		return []string{
			"Open `" + f.Path + "` and turn off the auto-approve / YOLO / unrestricted setting named in the evidence (or change it in the tool's settings screen, which writes this file).",
			"Keep auto-approval only for specific, safe commands (for example `" + "git status`" + ", `" + "npm test`" + ") and add deny rules for secrets folders and network tools.",
			"Restart the AI tool so the change takes effect, then run snuglai-scan again to confirm the finding is gone.",
			"If someone needs a fully autonomous agent, run it in a disposable container or VM that holds no personal or production credentials.",
		}
	case r == "agent.managed-settings-missing":
		return []string{
			"Decide who owns Claude Code policy for this computer (IT/security, or you if it is a personal machine).",
			"Create `managed-settings.json` with at least: `{ \"permissions\": { \"disableBypassPermissionsMode\": \"disable\", \"deny\": [\"Read(~/.ssh/**)\", \"Read(~/.aws/**)\", \"Read(./.env)\"] }, \"allowManagedPermissionRulesOnly\": true }`. `disableBypassPermissionsMode: \"disable\"` stops anyone switching on the mode that skips every approval prompt.",
			"Install it as an administrator in the system folder for this OS: macOS `/Library/Application Support/ClaudeCode/managed-settings.json`, Linux and WSL `/etc/claude-code/managed-settings.json`, Windows `C:\\Program Files\\ClaudeCode\\managed-settings.json` (not the old ProgramData folder). On a fleet, push it with your MDM (Jamf, Intune, Group Policy) or use the macOS configuration profile / Windows registry policy instead.",
			"Make it admin-owned so a normal user cannot edit it: `sudo chown root:wheel` (macOS) or `sudo chown root:root` (Linux) on the file and its folder, then `sudo chmod 644` on the file and `sudo chmod 755` on the folder. On Windows leave write access to Administrators/SYSTEM only.",
			"Open Claude Code and run `/status`: the Setting sources line should show the enterprise managed settings. Run snuglai-scan again; this finding should be gone.",
		}
	case r == "agent.managed-settings-writable":
		dir := f.Path
		if filepath.Base(dir) == managedFile {
			dir = filepath.Dir(dir)
		}
		return []string{
			"Check the owner and modes (macOS/Linux): `ls -ld \"" + dir + "\" \"" + dir + "/managed-settings.json\"`. Both should be owned by root and show no `w` for group or other.",
			"Fix them as an administrator: `sudo chown -R root:wheel \"" + dir + "\"` (macOS) or `sudo chown -R root:root \"" + dir + "\"` (Linux), then `sudo chmod 755 \"" + dir + "\"` and `sudo chmod 644 \"" + dir + "/managed-settings.json\"`.",
			"Windows: in the folder's Security tab remove write access for Users and for your own account, leaving Administrators and SYSTEM.",
			"Do not run Claude Code, or any coding agent, from an account that is an administrator or in the group that owns this folder.",
			"Run snuglai-scan again; this finding should be gone.",
		}
	case r == "agent.managed-settings":
		return []string{
			"Edit the managed file as an administrator and add `\"permissions\": { \"disableBypassPermissionsMode\": \"disable\" }` so nobody can turn on bypass-permissions mode.",
			"Add deny rules for secrets (for example `Read(~/.ssh/**)`, `Read(~/.aws/**)`, `Read(./.env)`) and consider `allowManagedPermissionRulesOnly: true`.",
			"Keep the file and its folder root/Administrator-owned, then run `/status` in Claude Code to confirm the policy applied.",
		}
	case r == "agent.managed-settings-legacy-path":
		return []string{
			"Copy the file to `C:\\Program Files\\ClaudeCode\\managed-settings.json` from an elevated (Administrator) prompt, keeping write access for Administrators/SYSTEM only.",
			"Delete the old copy in `C:\\ProgramData\\ClaudeCode` so nobody assumes it is in force.",
			"Run `/status` in Claude Code and confirm the Setting sources line shows the managed settings.",
		}
	case strings.HasPrefix(r, "app."):
		return []string{
			"Check whether this AI tool is on your approved-tools list.",
			"If it is approved: record the version and owner in your AI-use inventory and keep it updated.",
			"If it is not: quit it and uninstall it (macOS: drag the app to the Bin; Windows: Settings > Apps; Linux: your package manager).",
			"Delete its stored data and remove any API keys you created for it.",
		}
	case r == "cred.aws-static-key":
		return []string{
			"Find which IAM user owns each key: `aws iam get-access-key-last-used --access-key-id <key id>` (the key ID is in `" + f.Path + "`; it is not shown in this report).",
			"Switch this computer to short-lived credentials: `aws configure sso` (IAM Identity Center), or keep the keys out of plain text with aws-vault / `credential_process`.",
			"In the IAM console, deactivate the old access key, check that nothing breaks, then delete it (IAM > Users > Security credentials).",
			"Delete the `aws_access_key_id` / `aws_secret_access_key` lines from `" + f.Path + "`.",
			"Keep AI coding agents out of `~/.aws` (for Claude Code add a deny rule such as `Read(~/.aws/**)`).",
		}
	case r == "cred.gcp-service-account-key":
		return []string{
			"Identify the service account and key from the evidence (client_email, private key id).",
			"In the Google Cloud console go to IAM & Admin > Service accounts > (account) > Keys and delete that key.",
			"Delete `" + f.Path + "` (and any copies, e.g. in git history: `git log --all -- '" + filepath.Base(f.Path) + "'`).",
			"Use short-lived credentials instead: `gcloud auth application-default login`, service-account impersonation (`--impersonate-service-account`) or workload identity federation.",
			"Review the account's roles and remove anything it does not need (least privilege).",
		}
	case r == "agent.permission-bypass":
		switch {
		case strings.Contains(f.Path, "settings"):
			return []string{
				"Open `" + f.Path + "` and remove `\"defaultMode\": \"bypassPermissions\"` (or set it to `\"default\"`).",
				"Allow only the specific commands the project needs, e.g. `\"Bash(npm test:*)\"`, instead of bypassing prompts.",
				"Add deny rules for secrets, e.g. `\"Read(~/.ssh/**)\"`, `\"Read(~/.aws/**)\"`, `\"Read(./.env)\"`.",
				"If someone needs a fully autonomous agent, run it in a disposable container or VM that holds no personal or production credentials.",
			}
		case strings.Contains(f.Path, ".codex"):
			return []string{
				"Open `" + f.Path + "` and set `approval_policy = \"on-request\"` and `sandbox_mode = \"workspace-write\"` (or delete both lines to use the defaults).",
				"For unattended runs, use a disposable container or VM without your credentials instead of `danger-full-access`.",
			}
		default:
			return []string{
				"Open `" + f.Path + "` and remove the approvals-off flag from line " + findingLine(f) + " (or delete the alias).",
				"Run `source " + f.Path + "` or open a new terminal so the change takes effect.",
				"Keep fully autonomous runs for disposable containers or VMs that hold no personal or production credentials.",
			}
		}
	case r == "agent.broad-allow":
		return []string{
			"Open `" + f.Path + "` and replace the blanket `Bash` allow rule with the specific commands the project needs (e.g. `\"Bash(npm test:*)\"`, `\"Bash(git diff:*)\"`).",
			"Add deny rules for secrets folders and for network tools you do not want run unprompted (e.g. `\"Bash(curl:*)\"`).",
		}
	case r == "agent.scheduled":
		steps := []string{"Find the owner of this job and confirm it is still needed; if nobody owns it, stop it."}
		switch {
		case strings.Contains(f.Path, "LaunchAgents"):
			steps = append(steps, "Stop and remove it: `launchctl bootout gui/$(id -u) "+f.Path+"`, then delete `"+f.Path+"`.")
		case strings.Contains(f.Path, "systemd"):
			unit := strings.TrimSuffix(filepath.Base(f.Path), ".service")
			steps = append(steps, "Stop and remove it: `systemctl --user disable --now "+unit+".timer "+unit+".service`, then delete the unit files and run `systemctl --user daemon-reload`.")
		default:
			steps = append(steps, "Edit the schedule with `crontab -e` and delete or comment out the line shown in the evidence.")
		}
		steps = append(steps,
			"If you keep it: remove any approvals-off flag, give it a dedicated least-privilege token, and record the agent, its owner and its token in your AI inventory.",
			"Make sure its output and actions are logged somewhere someone reads.")
		return steps
	case r == "git.personal-identity":
		return []string{
			"Set your company identity for work repositories: `git config --global user.email you@<company domain>`, or use an `includeIf \"gitdir:~/work/\"` block to use it only in work folders.",
			"Check that company repositories have company remotes only: `git remote -v` in each work repository.",
			"Sign in to the company's git host with your company (SSO) account, not a personal one.",
		}
	case r == "editor-ext":
		return []string{
			"Open the extensions view in the editor and review each AI extension listed in the evidence.",
			"Uninstall extensions that are not approved.",
			"For approved agent extensions, turn off auto-run / auto-approve for commands and file edits.",
			"Check what each extension sends to its provider (privacy / telemetry settings) and exclude sensitive folders where the extension allows it.",
		}
	}
	return nil
}

func extractQuoted(title string) string {
	if i := strings.IndexByte(title, '"'); i >= 0 {
		if j := strings.IndexByte(title[i+1:], '"'); j >= 0 {
			return title[i+1 : i+1+j]
		}
	}
	return "<server>"
}

// ---- plaintext keys ---------------------------------------------------------------------------

func (s *Scanner) fixPlaintextKey(f *model.Finding) []string {
	where := f.Path
	if len(f.Lines) > 0 {
		where = fmt.Sprintf("%s (line %s)", f.Path, joinInts(f.Lines))
	}
	history := evHas(f, kindDesc["history"])
	transcript := evHas(f, kindDesc["ai-log"])
	win := s.cfg.OS == "windows"
	steps := []string{
		"Rotate the key first. Sign in to the provider that issued it (the finding's evidence names the key type), create a new key, then revoke the old one. Do this even if the finding is Medium: the old key is readable by anything running as you.",
		"Check the provider's usage or billing page for activity you do not recognise; if you see any, tell your security contact.",
	}
	switch {
	case history:
		steps = append(steps,
			"Remove the key from the history file `"+where+"`: open it and delete the matching line(s), or clear the file entirely if you do not need it (`: > "+f.Path+"`). Then close all terminals so they do not write the old history back.",
			"From now on, never type a key on a command line. Read it from the keychain (next step) or let the tool prompt for it.")
	case transcript:
		steps = append(steps,
			"Delete the transcript or snapshot that contains the key: `"+where+"` (or the whole conversation in the AI tool's history).",
			"Do not paste keys into AI chats. Reference an environment variable or secret manager instead.")
	default:
		steps = append(steps, "Delete the plaintext value from `"+where+"` and replace it with a reference to an environment variable or secret manager entry (never a literal key).")
	}
	switch s.cfg.OS {
	case "darwin":
		steps = append(steps, "Store the new key in the macOS Keychain: `security add-generic-password -a \"$USER\" -s my-ai-key -w` (it prompts for the value, so it never enters your history). Read it at run time: `export OPENAI_API_KEY=\"$(security find-generic-password -s my-ai-key -w)\"` (use the variable name your tool expects).")
	case "windows":
		steps = append(steps, "Store the new key in Windows Credential Manager or a password manager (for example the PowerShell SecretManagement module: `Set-Secret -Name my-ai-key`), and read it at run time: `$env:OPENAI_API_KEY = Get-Secret -Name my-ai-key -AsPlainText` (use the variable name your tool expects).")
	default:
		steps = append(steps, "Store the new key in the desktop keyring: `secret-tool store --label=my-ai-key service my-ai-key` (it prompts for the value). Read it at run time: `export OPENAI_API_KEY=\"$(secret-tool lookup service my-ai-key)\"` (use the variable name your tool expects). On servers, use your secrets manager (Vault, AWS/GCP Secret Manager, 1Password CLI `op run`) to inject it as an environment variable.")
	}
	if win {
		steps = append(steps, "Restrict who can open the file (if it must keep a secret): `icacls \""+f.Path+"\" /inheritance:r /grant:r \"%USERNAME%:F\"`. Windows file permissions were not checked by this scan, which is why the severity was not lowered.")
	} else {
		steps = append(steps, "If a file must hold a secret, make it private: `chmod 600 "+f.Path+"` and keep its folder at `chmod 700` (at least not group/other-writable). Owner-only permissions lower the severity to Medium, but they do not replace rotating the key and moving it out of the file.")
	}
	steps = append(steps,
		"If the file is inside a git repository, check whether it was ever committed: `git log --all -S'<first 6 characters of the old key>' --oneline`. Rotating the key already protects you; to also purge history use `git filter-repo`, and never commit the file again (add it to `.gitignore`).",
		"Run snuglai-scan again to confirm the finding is gone.")
	return steps
}

// ---- Ollama ----------------------------------------------------------------------------------

func (s *Scanner) fixOllamaHost(f *model.Finding) []string {
	p := f.Path
	src := ""
	switch {
	case strings.Contains(p, "systemd"):
		src = "systemd"
	case strings.Contains(p, "LaunchAgents") || strings.Contains(p, "LaunchDaemons") || strings.HasSuffix(p, ".plist"):
		src = "plist"
	case strings.Contains(p, "rc") || strings.Contains(p, "profile") || strings.Contains(p, "environment"):
		src = "shell"
	}
	if src == "" {
		switch s.cfg.OS {
		case "darwin":
			src = "plist"
		case "windows":
			src = "windows"
		default:
			src = "systemd"
		}
	}
	file := p
	if i := strings.LastIndex(file, ":"); i > 0 && regexp.MustCompile(`^\d+$`).MatchString(file[i+1:]) {
		file = file[:i]
	}
	var steps []string
	if file == "" {
		steps = append(steps, "Find where it is set: `systemctl cat ollama` (Linux service), `launchctl getenv OLLAMA_HOST` (macOS), your shell startup files (`grep -n OLLAMA_HOST ~/.zshrc ~/.bashrc ~/.profile`), or Environment Variables (Windows).")
	}
	switch src {
	case "systemd":
		edit := "Open the override file: `sudo systemctl edit ollama`."
		if file != "" {
			edit = "Open the override file: `sudo systemctl edit ollama` (or edit `" + file + "`)."
		}
		steps = append(steps, edit)
		steps = append(steps,
			"Set the line to `Environment=\"OLLAMA_HOST=127.0.0.1:11434\"` under `[Service]` (or delete the `OLLAMA_HOST` line to use the default).",
			"Apply it: `sudo systemctl daemon-reload && sudo systemctl restart ollama`.")
	case "plist":
		steps = append(steps, "Quit Ollama (menu bar icon > Quit Ollama).")
		if file != "" {
			steps = append(steps,
				"Set the variable for apps you launch: `launchctl setenv OLLAMA_HOST 127.0.0.1:11434`. It is set in `"+file+"`: edit the `OLLAMA_HOST` value there instead, or delete the key.",
				"Start Ollama again (open the Ollama app) and, for a launch agent, reload it: `launchctl unload "+file+" && launchctl load "+file+"`.")
		} else {
			steps = append(steps,
				"Set the variable for apps you launch: `launchctl setenv OLLAMA_HOST 127.0.0.1:11434` (or `launchctl unsetenv OLLAMA_HOST` to use the default).",
				"Start Ollama again (open the Ollama app).")
		}
	case "shell":
		steps = append(steps,
			"Open `"+file+"` and change the line to `export OLLAMA_HOST=127.0.0.1:11434` (or delete it).",
			"Open a new terminal (or run `source "+file+"`) and restart Ollama: stop `ollama serve` and start it again.",
			"If Ollama also runs as a service, check its own settings: `systemctl cat ollama` (Linux) or the launch agent (macOS) for another `OLLAMA_HOST`.")
	default:
		steps = append(steps,
			"Open Settings > System > About > Advanced system settings > Environment Variables and set `OLLAMA_HOST` to `127.0.0.1:11434` (or remove it).",
			"Quit Ollama from the system tray and start it again.")
	}
	steps = append(steps, "Check the result: `curl -s http://127.0.0.1:11434/api/version` should answer, and from another computer `curl -m 3 http://<this-computer-ip>:11434/api/version` should fail. On this computer, `lsof -nP -iTCP:11434 -sTCP:LISTEN` (macOS/Linux) must show `127.0.0.1:11434`, not `*:11434`.",
		"If other computers genuinely need Ollama: keep it on localhost and put it behind a VPN (for example Tailscale: bind to the Tailscale address only) or an authenticating reverse proxy (nginx/Caddy with basic auth or SSO and HTTPS).",
		"As a second layer, restrict the port with the firewall: Linux `sudo ufw deny 11434` (or `sudo ufw allow in on tailscale0 to any port 11434` for tailnet only); macOS: System Settings > Network > Firewall; Windows: `New-NetFirewallRule -DisplayName \"Block Ollama\" -Direction Inbound -LocalPort 11434 -Protocol TCP -Action Block`.")
	return steps
}

func fixOllamaOrigins(f *model.Finding, goos string) []string {
	return []string{
		"Open the place where it is set (`" + f.Path + "`).",
		"Replace `OLLAMA_ORIGINS=*` with only the sites that need browser access, for example `OLLAMA_ORIGINS=http://localhost:3000,https://chat.example.com`, or delete the line to use the default (localhost only).",
		"Apply it: Linux `sudo systemctl daemon-reload && sudo systemctl restart ollama`; macOS quit and reopen Ollama (after `launchctl setenv OLLAMA_ORIGINS \"<list>\"` if you use it); Windows restart Ollama from the tray.",
		"Test: `curl -s -H \"Origin: https://evil.example\" -i http://127.0.0.1:11434/api/version` should not return an `Access-Control-Allow-Origin` header for the unlisted site.",
	}
}

// ---- exposed services -----------------------------------------------------------------------------

func svcPort(f *model.Finding) string {
	return strings.TrimPrefix(f.Path, "tcp/")
}

func (s *Scanner) fixService(f *model.Finding) []string {
	id := strings.TrimPrefix(f.Rule, "service.")
	port := svcPort(f)
	if f.Severity == model.Info {
		return []string{
			"No change is needed if this service is approved and meant to be used on this computer only.",
			"Keep it that way: confirm it stays bound to `127.0.0.1` (`lsof -nP -iTCP:" + port + " -sTCP:LISTEN` on macOS/Linux, `netstat -ano | findstr :" + port + "` on Windows).",
			"Keep the software up to date; local-only services are still reachable by any local program and by malicious web pages.",
		}
	}
	verify := "Check it: `lsof -nP -iTCP:" + port + " -sTCP:LISTEN` (macOS/Linux) or `netstat -ano | findstr :" + port + "` (Windows) must show `127.0.0.1:" + port + "`, not `*:" + port + "` or `0.0.0.0:" + port + "`. From another computer the port should be unreachable."
	vpn := "If other people or computers must reach it, keep it on localhost and add a VPN (for example Tailscale) or an authenticating reverse proxy with HTTPS (Caddy or nginx with SSO/basic auth)."
	fw := "Add a firewall rule as a second layer: Linux `sudo ufw deny " + port + "`; macOS System Settings > Network > Firewall; Windows `New-NetFirewallRule -DisplayName \"Block AI port " + port + "\" -Direction Inbound -LocalPort " + port + " -Protocol TCP -Action Block`."
	if f.Severity == model.Low { // unconfirmed
		return []string{
			"Find what is listening: `lsof -nP -iTCP:" + port + " -sTCP:LISTEN` (macOS/Linux) or `netstat -ano | findstr :" + port + "` (Windows; match the PID in Task Manager).",
			"If it is not an AI service, no action is needed for this scan.",
			"If it is an AI service, restart it bound to `127.0.0.1` (see its settings or `--host 127.0.0.1`).",
			fw,
			verify,
		}
	}
	switch id {
	case "ollama":
		return s.fixOllamaHost(&model.Finding{Path: ""})
	case "open-webui":
		return []string{
			"If it runs in Docker, republish the port on localhost only: `docker run -p 127.0.0.1:" + port + ":8080 ...` or in docker-compose.yml `ports: [\"127.0.0.1:" + port + ":8080\"]`, then `docker compose up -d`.",
			"If it runs from pip, start it with `open-webui serve --host 127.0.0.1`.",
			"In Admin Settings > General, turn off \"Enable New Sign Ups\" (or set `ENABLE_SIGNUP=False`), set the default user role to `pending`, and use strong admin passwords or SSO.",
			"Front it with an authenticating reverse proxy that serves HTTPS if remote access is needed.",
			verify,
		}
	case "langflow":
		return []string{
			"Start Langflow bound to localhost: `LANGFLOW_HOST=127.0.0.1 langflow run` (or `--host 127.0.0.1`).",
			"Turn authentication on: `LANGFLOW_AUTO_LOGIN=False` plus `LANGFLOW_SUPERUSER` / `LANGFLOW_SUPERUSER_PASSWORD` set from a secrets manager.",
			"Upgrade to the latest release: `pip install -U langflow`.",
			vpn,
			verify,
		}
	case "comfyui":
		return []string{
			"Stop ComfyUI and start it without `--listen 0.0.0.0`: `python main.py --listen 127.0.0.1` (the default).",
			"ComfyUI has no login. If remote access is needed, put it behind a VPN or an authenticating reverse proxy.",
			"Review the custom nodes you have installed; they run code as you.",
			verify,
		}
	case "lm-studio":
		return []string{
			"Open LM Studio > Developer (server) tab.",
			"Turn off \"Serve on Local Network\" so the server binds to localhost only.",
			"Stop and start the server.",
			verify,
		}
	case "litellm":
		return []string{
			"Start the proxy on localhost: `litellm --host 127.0.0.1 --port " + port + "` (or publish the container as `127.0.0.1:" + port + ":4000`).",
			"Set a master key in the proxy config from a secrets manager (`general_settings: master_key: os.environ/LITELLM_MASTER_KEY`) so every call needs a token.",
			"Upgrade to the latest release and pin the version.",
			vpn,
			verify,
		}
	case "vllm":
		return []string{
			"Start the server bound to localhost: `vllm serve <model> --host 127.0.0.1 --port " + port + "`.",
			"Require a key: `--api-key <key from your secrets manager>`.",
			vpn,
			verify,
		}
	case "ui-tars-mcp":
		return []string{
			"Stop the UI-TARS MCP HTTP server, or restart it bound to localhost only.",
			"Bind the listener to `127.0.0.1` and require Host and Origin checks. Do not publish the port on a LAN, VPN, or the internet.",
			"Remove `mcp-http-server`, `@agent-infra/mcp-server-commands`, and `@agent-infra/mcp-server-filesystem` if unused. No patched npm release is published (CVE-2026-81735).",
			verify,
		}
	case "pulumi-mcp":
		return []string{
			"Stop the Pulumi MCP HTTP server, or restart it bound to localhost only.",
			"Upgrade `@pulumi/mcp-server` to 0.3.0 or later. Prefer stdio transport. If HTTP must stay, bind to `127.0.0.1`.",
			"If the HTTP listener was reachable beyond localhost, rotate the Pulumi access token and any cloud credentials the server process could use.",
			verify,
		}
	case "kilo-cli":
		return []string{
			"Upgrade Kilo CLI to 7.4.1 or later: `npm install -g @kilocode/cli@7.4.1`, `brew upgrade kilo`, or re-run the official installer.",
			"Restart the Kilo daemon so it no longer uses the hard-coded kilo:kilo login.",
			"Keep the daemon bound to `127.0.0.1` on ports 4097-4116. Do not publish those ports on a LAN, VPN, or the internet.",
			verify,
		}
	case "guaardvark":
		return []string{
			"Upgrade Guaardvark to 3.7.0 or later: update the git checkout and restart, `pip install -U 'guaardvark>=3.7.0'`, or pull a pinned `guaardvark/guaardvark:3.7.0` (or newer) image.",
			"Keep the backend on `127.0.0.1` (publish `127.0.0.1:5000:5000`). A listener reachable beyond localhost raises urgency for CVE-2026-163464 and CVE-2026-163465.",
			vpn,
			verify,
		}
	case "dots-ocr-batch":
		return []string{
			"Stop the dots.ocr batch Gradio demo, or restart it bound to localhost only.",
			"Edit `demo/demo_gradio_batch.py` and change both `server_name=\"0.0.0.0\"` values to `server_name=\"127.0.0.1\"`.",
			"Do not publish the demo port on a LAN, VPN, or the internet. The demo has no login and is unpatched (CVE-2026-160205).",
			verify,
		}
	}
	return []string{
		"Restart the service bound to `127.0.0.1` instead of all interfaces (look for a `--host`, `--listen` or `HOST` setting, or publish a container port as `127.0.0.1:" + port + ":<container-port>`).",
		vpn,
		fw,
		verify,
	}
}

// ---- Docker -----------------------------------------------------------------------------------------

func fixFloatingTag(f *model.Finding) []string {
	img := f.Path
	return []string{
		"Find the version you are running now: `docker image inspect " + img + " --format '{{.Id}} {{index .RepoDigests 0}}'` and `docker inspect <container> --format '{{.Config.Image}}'`.",
		"Look up the release you want on the publisher's page (for example the GitHub releases of the project) and read the release notes.",
		"Edit the file that starts it (see the evidence for the compose file or script) and replace the floating tag with a version, for example `image: " + img + ":<version>`, or better a digest: `image: " + img + "@sha256:<digest>` (get the digest with `docker buildx imagetools inspect " + img + ":<version>`).",
		"Apply it: `docker compose pull && docker compose up -d` (or recreate the container with `docker run`).",
		"Upgrade on purpose from now on (monthly, or when a security advisory appears); Dependabot/Renovate can open update pull requests for pinned images.",
	}
}

// ---- known-vulnerability findings ------------------------------------------------------------------------------

var fixedInRe = regexp.MustCompile(`fixed in ([0-9][0-9A-Za-z.\-]*)`)

func (s *Scanner) fixVuln(f *model.Finding) []string {
	fixed := "the fixed version"
	for _, e := range f.Evidence {
		if m := fixedInRe.FindStringSubmatch(e); m != nil {
			fixed = m[1]
		}
	}
	id := strings.ToUpper(strings.TrimPrefix(f.Rule, "vuln."))
	var up []string
	switch {
	case strings.HasPrefix(id, "OLLAMA"):
		up = []string{
			"Linux: re-run the official installer, which upgrades in place: `curl -fsSL https://ollama.com/install.sh | sh`, then `sudo systemctl restart ollama`.",
			"macOS / Windows: open the Ollama menu or tray icon and choose \"Restart to update\", or download the latest installer from ollama.com and run it.",
			"Docker: `docker pull ollama/ollama:" + fixed + "` (or newer), then recreate the container.",
			"Check the result: `ollama --version` should print " + fixed + " or newer.",
		}
	case strings.HasPrefix(id, "OPENWEBUI"):
		up = []string{
			"pip: `pip install -U open-webui`, then restart `open-webui serve`.",
			"Docker: `docker pull ghcr.io/open-webui/open-webui:v" + fixed + "` (or newer; pin the tag, not `:main`), then `docker compose up -d`.",
			"Check the result: Settings > About in the web interface (or `pip show open-webui`) should show " + fixed + " or newer.",
		}
	case strings.HasPrefix(id, "LITELLM"):
		up = []string{
			"pip: `pip install -U 'litellm[proxy]'`, then restart the proxy (`litellm --config <your config>`).",
			"Docker: pull a pinned `ghcr.io/berriai/litellm` (or `litellm-database`) image at version " + fixed + " or newer (tags look like `main-v" + fixed + "`), then `docker compose up -d`.",
			"Until the upgrade is done keep the proxy on `127.0.0.1` and leave `allow_client_side_credentials` and `forward_llm_provider_auth_headers` off.",
			"Check the result: `curl -s http://127.0.0.1:4000/health/readiness` should report `litellm_version` " + fixed + " or newer.",
		}
	case strings.HasPrefix(id, "LANGFLOW"):
		up = []string{
			"pip/uv: `pip install -U langflow` (or `uv pip install -U langflow`), then restart it.",
			"Docker: pull the `langflowai/langflow` image at version " + fixed + " or newer and recreate the container.",
			"Until the upgrade is done keep Langflow on `127.0.0.1` (`LANGFLOW_HOST=127.0.0.1`).",
			"Check the result: `langflow --version` should show " + fixed + " or newer.",
		}
	case strings.HasPrefix(id, "MAGNITUDE"):
		up = []string{
			"Upgrade the Magnitude CLI to " + fixed + " or later: `magnitude update install`, or reinstall from https://magnitude.dev/download.",
			"If you installed the npm package: `npm install -g @magnitudedev/cli@" + fixed + "` (the public npm line stopped at 0.0.15; prefer the official installer for " + fixed + "+).",
			"Restart the local service (`magnitude serve`) and confirm `magnitude --version` prints " + fixed + " or newer.",
			"Until the upgrade is done, stop the local service and avoid untrusted websites; a sandboxed page can otherwise reach `/health` and `/rpc`.",
		}
	case strings.HasPrefix(id, "AIJAIL"):
		up = []string{
			"Upgrade ai-jail to " + fixed + " or later: `brew upgrade ai-jail`, `cargo install --locked ai-jail`, or install the current GitHub release / `.deb`.",
			"Check the result: `ai-jail --version` should print " + fixed + " or newer.",
			"Until the upgrade is done, do not rely on `--protect-git-metadata` for untrusted projects.",
			"After any jailed session on an affected version, inspect `.git/hooks`, `.git/config`, `.git/commondir`, and worktree `.git` files before running git on the host.",
		}
	case strings.HasPrefix(id, "LLMDROUTER"):
		up = []string{
			"Pull a pinned `ghcr.io/llm-d/llm-d-router-disagg-sidecar` image newer than v1.1.0 (first release after the last affected 1.1.0) and recreate the pods.",
			"Also upgrade the matching llm-d-router endpoint-picker / coordinator images if they share the same release line.",
			"Until the upgrade is done, keep pd-sidecar off untrusted networks and limit who can send inference requests with `prompt_logprobs`.",
			"Check the result: the running image tag should be newer than 1.1.0.",
		}
	case strings.HasPrefix(id, "CRUSH"):
		up = []string{
			"Upgrade Crush to " + fixed + " or later: `npm install -g @charmland/crush@" + fixed + "`, `brew upgrade charmbracelet/tap/crush`, or install the current GitHub release.",
			"If you installed with Go: `go install github.com/charmbracelet/crush@v" + fixed + "` (or newer).",
			"Check the result: `crush --version` should print " + fixed + " or newer.",
			"Until the upgrade is done, do not open untrusted repositories in Crush; a crafted filename can turn auto-approved `git grep` into command execution.",
		}
	case strings.HasPrefix(id, "VIBEKANBAN"):
		up = []string{
			"Upgrade Vibe Kanban to " + fixed + " or later: `npx vibe-kanban@latest`, or `npm install -g vibe-kanban@" + fixed + "`.",
			"If you installed a standalone binary or Homebrew formula, replace it with the " + fixed + "+ release.",
			"Restart Vibe Kanban and confirm the version is " + fixed + " or newer.",
			"Until the upgrade is done, stop Vibe Kanban when you are not using it and do not browse untrusted sites while the local API is running.",
		}
	case strings.HasPrefix(id, "JUPYTERMCP"):
		up = []string{
			"Upgrade jupyter-mcp-server to " + fixed + " or later: `pip install -U 'jupyter-mcp-server>=" + fixed + "'`, `uvx jupyter-mcp-server==" + fixed + "`, or pin the MCP config to that version.",
			"Docker: pull a pinned `datalayer/jupyter-mcp-server:" + fixed + "` (or newer) image and recreate the container.",
			"Until the upgrade is done, leave the `jupyter.connect` capability off so `connect_to_jupyter` cannot repoint the backend.",
			"Check the result: `pip show jupyter-mcp-server` (or the image tag / MCP pin) should show " + fixed + " or newer.",
		}
	case strings.HasPrefix(id, "OBSIDIANMCP"):
		up = []string{
			"Upgrade Semantic Notes Vault MCP to " + fixed + " or later in every vault: Obsidian Settings > Community plugins, or replace `.obsidian/plugins/semantic-vault-mcp` with the " + fixed + " release from aaronsb/obsidian-mcp-plugin.",
			"Confirm `manifest.json` in that plugin folder shows version " + fixed + " or newer, then reload Obsidian.",
			"Until the upgrade is done, turn off the `bases` tool in the plugin's tool visibility settings and do not open untrusted shared or synced vaults.",
		}
	case strings.HasPrefix(id, "DIFY"):
		up = []string{
			"No upstream fix is confirmed yet for CVE-2026-160079. Do not wait on a version number that has not been published.",
			"Restrict access to this Dify instance: keep it on `127.0.0.1` or a private network, and put an authenticating reverse proxy or VPN in front if others must reach it.",
			"Isolate `dify-agent` execution bindings from untrusted callers and from the host filesystem as far as the deployment allows.",
			"Watch the Dify releases and advisories for a vendor patch, then upgrade every Dify image (api, web, agent backend) together.",
		}
	case strings.HasPrefix(id, "UITARS"):
		up = []string{
			"Remove the packages if unused: `npm uninstall -g mcp-http-server @agent-infra/mcp-server-commands @agent-infra/mcp-server-filesystem`.",
			"If a server must stay, bind it to `127.0.0.1` only and require Host and Origin checks. Do not listen on `0.0.0.0` or `::`.",
			"Remove matching MCP client entries (Claude Desktop, Cursor, and project `.mcp.json` files) that launch these packages.",
			"No patched npm release is published for CVE-2026-81735 or GHSA-h392-jwjc-v348. Do not wait on a version bump.",
		}
	case strings.HasPrefix(id, "MCPSDK"):
		up = []string{
			"On the 1.x line, upgrade `@modelcontextprotocol/sdk` to 1.30.1 or later: `npm install @modelcontextprotocol/sdk@1.30.1`.",
			"On the 2.x line, upgrade to 2.1.0 or later: `npm install @modelcontextprotocol/sdk@2.1.0`.",
			"Rebuild or restart any MCP server that bundles the SDK, then confirm `node -p \"require('@modelcontextprotocol/sdk/package.json').version\"` in that project.",
			"Until the upgrade is done, keep the MCP HTTP listener on `127.0.0.1` and off untrusted networks.",
		}
	case strings.HasPrefix(id, "GMAILMCP"):
		up = []string{
			"Disable or remove `@gongrzhe/server-gmail-autoauth-mcp` from MCP client configs (Claude Desktop, Cursor, `.mcp.json`) until a patched npm release exists.",
			"If it must stay, do not call `download_attachment` on mail from untrusted senders.",
			"Uninstall the global package if present: `npm uninstall -g @gongrzhe/server-gmail-autoauth-mcp`.",
			"No patched npm release is published for CVE-2026-161558. Do not wait on a version bump.",
		}
	case strings.HasPrefix(id, "PULUMIMCP"):
		up = []string{
			"Upgrade `@pulumi/mcp-server` to " + fixed + " or later: `npm install -g @pulumi/mcp-server@" + fixed + "`, or pin the MCP client config to that version.",
			"Prefer stdio transport (`npx @pulumi/mcp-server@" + fixed + " stdio`). If HTTP must stay, bind to `127.0.0.1` and do not listen on `0.0.0.0` or `::`.",
			"If a vulnerable HTTP listener was reachable beyond localhost, rotate the Pulumi access token and any cloud credentials the server process could use.",
			"Check the result: the installed package or MCP pin should show " + fixed + " or newer.",
		}
	case strings.HasPrefix(id, "KILOCLI"):
		up = []string{
			"Upgrade Kilo CLI to " + fixed + " or later: `npm install -g @kilocode/cli@" + fixed + "`, `brew upgrade kilo`, or re-run `curl -fsSL https://kilo.ai/cli/install | bash`.",
			"Restart the background daemon after the upgrade so it no longer accepts the hard-coded kilo:kilo login.",
			"Until the upgrade is done, stop the daemon when you are not using Kilo and do not browse untrusted sites while it is running. Keep ports 4097-4116 on 127.0.0.1.",
			"Check the result: `kilo --version` should print " + fixed + " or newer.",
		}
	case strings.HasPrefix(id, "GUAARDVARK"):
		up = []string{
			"Upgrade Guaardvark to 3.7.0 or later so both CVE-2026-163464 (fixed in 3.6.0) and CVE-2026-163465 (fixed in 3.7.0) are closed: update the git checkout to the v3.7.0 release (or newer) and restart, `pip install -U 'guaardvark>=3.7.0'`, or pull a pinned `guaardvark/guaardvark` image at 3.7.0 or newer.",
			"Until the upgrade is done, keep the backend on `127.0.0.1` and off untrusted networks. Exposure beyond localhost raises urgency.",
			"Do not call `/api/swarm/launch` or `/api/plugins` from untrusted hosts while an affected version is running.",
			"Check the result: the checkout `VERSION` file, `pip show guaardvark`, the image tag, or `GET http://127.0.0.1:5000/api/health` should show 3.7.0 or newer.",
		}
	case strings.HasPrefix(id, "LIBRECHAT") && strings.HasSuffix(id, "001"):
		up = []string{
			"Upgrade LibreChat to " + fixed + " or later: pull `ghcr.io/danny-avila/librechat:v" + fixed + "` (or newer; pin the tag, not `:latest`), or update a git checkout to the v" + fixed + " release and rebuild.",
			"Until the upgrade is done, disable Discord and OpenID login (`ALLOW_SOCIAL_LOGIN=false`, and remove Discord/OpenID from `socialLogins` in `librechat.yaml`) or require the identity provider to supply verified emails.",
			"Keep LibreChat on `127.0.0.1` (publish `127.0.0.1:3080:3080`) unless it must be reachable.",
			"Check the result: the image tag, checkout `package.json` version, or Settings > About should show " + fixed + " or newer.",
		}
	case strings.HasPrefix(id, "LIBRECHAT"):
		up = []string{
			"Upgrade LibreChat to " + fixed + " or later: pull `ghcr.io/danny-avila/librechat:v" + fixed + "` (or newer; pin the tag, not `:latest`), or update a git checkout to the v" + fixed + " release and rebuild.",
			"This issue requires a logged-in LibreChat user. Until the upgrade is done, do not set `AZURE_API_KEY=user_provided`, and do not put secrets in `endpoints.all.headers`.",
			"Keep LibreChat on `127.0.0.1` (publish `127.0.0.1:3080:3080`) unless it must be reachable.",
			"Check the result: the image tag, checkout `package.json` version, or Settings > About should show " + fixed + " or newer.",
		}
	case strings.HasPrefix(id, "BENTOML"):
		up = []string{
			"Only build or containerize Bentos you trust. Do not run `bentoml containerize` or `docker build` on archives from untrusted sources.",
			"No upstream fix is confirmed yet for CVE-2026-162155, CVE-2026-162157, or CVE-2026-162158. PyPI latest is 1.4.40, which is still inside the affected ranges.",
			"Upgrade BentoML once a fixed release is published. Do not treat 1.4.40 or any later unpublished version as a confirmed fix.",
			"Until then, keep untrusted Bento archives off build hosts that hold registry, cloud, or CI secrets.",
		}
	case strings.HasPrefix(id, "ADALFLOW"):
		up = []string{
			"Uninstall the affected packages: `pip uninstall -y adalflow adalflow-runtime adalflow-common`.",
			"If you still need AdalFlow, pin the last clean release: `pip install 'adalflow==1.1.4'` or a later clean release after the incident is closed.",
			"Rotate every credential that was present on this machine while the backdoored package was installed: cloud keys, API keys, tokens, and session cookies.",
			"Check shell history, CI logs, and outbound connections for unexpected uploads after 24 Dec 2026.",
		}
	default:
		up = []string{"Upgrade to " + fixed + " or later using the vendor's instructions: " + f.Fix}
	}
	steps := []string{"Back up anything you care about (for Ollama and Open WebUI, the models and data folders), and note the version you run now (see the evidence)."}
	steps = append(steps, up...)
	if strings.HasPrefix(id, "DIFY") {
		steps = append(steps,
			"Re-run snuglai-scan after you isolate the instance; the finding remains until the detected version is no longer 1.20.0 or 1.21.0.")
		return steps
	}
	if strings.HasPrefix(id, "BENTOML") {
		steps = append(steps,
			"Re-run snuglai-scan after you stop building untrusted Bentos or after a confirmed fixed release is installed; the finding remains while an affected version is still installed.")
		return steps
	}
	if strings.HasPrefix(id, "UITARS") || strings.HasPrefix(id, "GMAILMCP") || strings.HasPrefix(id, "ADALFLOW") {
		steps = append(steps,
			"Re-run snuglai-scan after removal or isolation; the finding remains while the affected package is still installed.")
		return steps
	}
	steps = append(steps,
		"Read the release notes for breaking changes, and restart anything that depends on it.",
		"Run snuglai-scan again; the finding disappears once the detected version is at or above "+fixed+".")
	return steps
}

// ---- browser extensions -------------------------------------------------------------------------------------

func fixBrowserExt(f *model.Finding) []string {
	b := "your browser"
	open := "open the browser's extensions page"
	for _, name := range []string{"Chrome", "Edge", "Brave", "Firefox", "Chromium", "Vivaldi", "Opera"} {
		if strings.Contains(f.Title, "("+name+")") {
			b = name
			switch name {
			case "Firefox":
				open = "open `about:addons`"
			case "Edge":
				open = "open `edge://extensions`"
			case "Brave":
				open = "open `brave://extensions`"
			default:
				open = "open `chrome://extensions`"
			}
		}
	}
	steps := []string{
		"In " + b + ", " + open + " and find the extension named in the finding.",
		"If it is not approved, click Remove and confirm.",
	}
	if f.Severity >= model.Low {
		steps = append(steps,
			"If it is approved: open its Details, set Site access to \"On click\" or \"On specific sites\" (Firefox: Permissions tab, turn off \"Access your data for all websites\"), and allow only the sites it needs.",
			"Do not use it on webmail, CRM, banking or admin pages.")
	}
	steps = append(steps,
		"For a team: manage extensions with browser policy (Chrome/Edge `ExtensionInstallAllowlist` and `ExtensionSettings`, Firefox `policies.json`) so only approved extensions can be installed.",
		"Run snuglai-scan again to confirm.")
	return steps
}

func findingLine(f *model.Finding) string {
	if len(f.Lines) > 0 {
		return fmt.Sprint(f.Lines[0])
	}
	return "shown in the evidence"
}
