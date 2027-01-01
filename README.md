# snuglai-scan

**The open-source CLI behind the [Snuglai AI Risk Audit](https://snuglai.com).**

`snuglai-scan` is a single, static, read-only binary that scans the computer it runs on for AI-related security risks and writes a scored report (HTML + JSON, and optionally PDF). It is built for small companies that use AI tools and coding agents but don't have an enterprise security team.

- **Read-only scan.** A scan never installs, changes, or deletes anything it inspects. It only writes its own report files. `schedule install` / `schedule remove` write or delete the OS scheduler job you asked for.
- **No telemetry.** It does not phone home, upload reports, or auto-update.
- **Offline by default.** A regular scan is **100% offline**. The only network activity is optional `GET` requests to `127.0.0.1` to identify local AI services (disable with `--no-probe`). Outbound calls happen only if you pass `--notify-*`, `--slack-pdf`, or run `snuglai-scan check-update`. `--explain` is a separate opt-in that talks only to Ollama on loopback.
- **Secrets are never printed.** For a leaked key it records only the type, file, line number, vendor prefix, length, and a short hash fingerprint.
- **Mostly standard library.** Written in Go. PDF reports use the pure-Go [`github.com/go-pdf/fpdf`](https://github.com/go-pdf/fpdf) library (MIT). There is no Chrome or wkhtmltopdf dependency, and the same binary still cross-compiles for darwin, linux, and windows.

## What it checks

- **AI apps and extensions** installed on the machine (ChatGPT, Claude, Cursor, Windsurf, Ollama, LM Studio, Open WebUI, Langflow, ComfyUI, Magnitude CLI, ai-jail, llm-d-router, Charmbracelet Crush, Dify, LibreChat, Kilo CLI, Guaardvark, Vibe Kanban, jupyter-mcp-server, Semantic Notes Vault MCP, ByteDance UI-TARS MCP servers, MCP TypeScript SDK, Gmail MCP Server, AdalFlow, Pulumi MCP Server, BentoML, Copilot/Continue/Cline, browser AI extensions, and more)
- **Local AI services** that are listening, and whether they are reachable beyond localhost
- **Origin: null CORS reflection** on already-discovered local AI HTTP services (loopback GET only; `--no-probe` disables it)
- **Vibe Kanban Host/Origin DNS-rebinding check** on a discovered local Vibe Kanban API (loopback GET only; `--no-probe` disables it)
- **UI-TARS MCP HTTP listener exposure** when a detected UI-TARS / Agent Infra MCP server is bound beyond localhost (identification from the process/command line; optional loopback GET; `--no-probe` disables the probe)
- **Pulumi MCP HTTP listener exposure** when a detected Pulumi MCP server is bound beyond localhost and the installed or pinned version is still affected (same listener aggregation as the UI-TARS check; optional loopback GET; `--no-probe` disables the probe)
- **Known-vulnerable versions** of local AI tools, using a curated advisory table (`internal/scan/vulns.json`)
- **AI API keys and cloud credentials in plaintext** (dotfiles, shell history, `.env` files, AI-tool transcripts, AWS/GCP/GitHub credentials)
- **Risky MCP server configurations** and tool descriptions (tool poisoning, sensitive-file references)
- **AI skills, instruction files, and agent settings** (prompt-injection text, download-and-run commands, encoded blobs, hidden Unicode, approval bypass / "YOLO" modes, unattended scheduled agents)
- **Local GGUF model files** (hidden data after the weights, suspicious chat templates, malformed headers)
- **AI container images** on floating tags such as `:latest` or `:main`
- A **passive network map** built only from what the computer already knows (no pinging or scanning of other hosts)
- A **labeled connection map** of local programs, listening ports, and peers (this computer, LAN, Tailnet, internet), with firewall context when it can be read without root

## Install

### Homebrew (macOS and Linux)

```bash
brew install edragon12/tap/snuglai-scan
```

### Download a release

Download the archive for your platform from [GitHub Releases](https://github.com/edragon12/snuglai-scan/releases):

| File | Platform |
| --- | --- |
| `snuglai-scan_<version>_darwin-arm64.tar.gz` | macOS, Apple Silicon |
| `snuglai-scan_<version>_darwin-amd64.tar.gz` | macOS, Intel |
| `snuglai-scan_<version>_linux-amd64.tar.gz` | Linux x86-64 |
| `snuglai-scan_<version>_linux-arm64.tar.gz` | Linux ARM64 |
| `snuglai-scan_<version>_windows_amd64.zip` | Windows x86-64 (unsigned; Windows SmartScreen may warn on first run) |

Verify the download against `SHA256SUMS` from the same release:

```bash
sha256sum -c SHA256SUMS --ignore-missing      # Linux
shasum -a 256 -c SHA256SUMS --ignore-missing  # macOS
```

### Build from source

```bash
git clone https://github.com/edragon12/snuglai-scan.git
cd snuglai-scan
go build -o snuglai-scan ./cmd/snuglai-scan     # requires Go 1.22+
```

## Sample Report

These screenshots are from a fictional demo workstation (zero real personal data or keys).

![Snuglai AI Risk Audit executive summary for Acme Studio Workstation Demo, score 71/100 grade C](docs/screenshots/sample-report-hero.png)

<details>
<summary>Detailed findings & remediation steps</summary>

![Detailed findings for an exposed Ollama listener and a redacted fake OpenAI key, with step-by-step remediation](docs/screenshots/sample-report-findings.png)

</details>

## Quickstart

Run it as your normal user (not root):

```bash
snuglai-scan --out ~/snuglai-report --client "Example Co"
```

On Windows (PowerShell), run `.\snuglai-scan.exe --out .\snuglai-report --client "Example Co"`. The Windows `.exe` is not code-signed yet, so SmartScreen may show "Windows protected your PC"; check the file against `SHA256SUMS`, then choose **More info** and **Run anyway** if you trust the download.

Then open the HTML report:

```bash
open ~/snuglai-report/*.html        # macOS
xdg-open ~/snuglai-report/*.html    # Linux
```

On macOS, the scan may ask for permission to read protected folders. Allow it for a complete scan, or deny it and those paths are listed as unreadable in the report.

### Stay updated

New AI CVE checks ship in GitHub Releases. `snuglai-scan` stays offline by default. Subscribe to new releases on the channel you already use:

| Channel | Subscribe |
| --- | --- |
| **GitHub** | On [edragon12/snuglai-scan](https://github.com/edragon12/snuglai-scan), click **Watch → Custom → Releases** |
| **RSS / Atom** | [`https://github.com/edragon12/snuglai-scan/releases.atom`](https://github.com/edragon12/snuglai-scan/releases.atom) |
| **Slack** | `/feed subscribe https://github.com/edragon12/snuglai-scan/releases.atom` (built-in RSS app), or `/github subscribe edragon12/snuglai-scan releases` (GitHub for Slack) |
| **Microsoft Teams / Discord** | Point a Teams RSS workflow or Discord RSS bot at `https://github.com/edragon12/snuglai-scan/releases.atom` |

Upgrade with `brew upgrade snuglai-scan`, or run `snuglai-scan check-update` to see whether a newer release exists.

A default scan never checks for updates. Scheduled scans can opt in with `schedule install --check-update`.

### Useful flags

```
--out DIR          where to write the .html and .json reports (default ./snuglai-report)
--client NAME      company name shown on the report cover
--prepared-by TEXT who prepared the audit, shown on the cover
--contact TEXT     contact line in the report footer
--json-only        skip the HTML report
--pdf [PATH]       also write a PDF report (same score, grade, and findings as the HTML report)
--no-probe         never contact 127.0.0.1
--no-docker        do not run `docker ps`
--exec-versions    run `ollama --version` to read the installed version
--fail-on SEV      exit 2 if any finding is at or above info|low|medium|high|critical
--timeout DUR      overall time limit (default 5m); writes a partial report if reached
--baseline FILE    compare with a previous snuglai-scan JSON report and add "Changes since baseline"
--explain          opt-in: rewrite critical and high findings in plain English with a local Ollama model
--explain-model    installed Ollama model to use with --explain (default: a sensible installed model)
--explain-host     loopback Ollama address for --explain (default: OLLAMA_HOST or 127.0.0.1:11434)
--quiet --no-color --version
```

### Plain-English explanations (`--explain`)

`--explain` is **off by default**. A scan without it stays fully offline (apart from optional localhost probes) and writes the same reports as before.

When you pass `--explain`, `snuglai-scan` asks a model **already installed** in your local Ollama to rewrite each **critical and high** finding in plain English: what it means, why it matters, and what to do first. The scanner's rules still decide every finding, severity, and score. The model cannot add, hide, reorder, or re-score findings. If Ollama is missing, slow, has no models, or returns unusable text, the scan still finishes and writes the normal report. Dropped rewrites are counted on the single stderr note with a short reason; model text is not printed there.

```bash
snuglai-scan --out ~/snuglai-report --explain
snuglai-scan --out ~/snuglai-report --explain --explain-model llama3.2:3b
```

Privacy for `--explain`:

- It talks only to Ollama on loopback (`127.0.0.1` or `localhost`, default port 11434). A non-loopback `OLLAMA_HOST` or `--explain-host` is refused.
- It never downloads or pulls a model.
- It sends only the finding title, severity, impact, fix, and remediation text. It does **not** send file paths, line numbers, evidence, file contents, hostnames, usernames, or secret values. The prompt is also passed through the scanner's redaction helpers.
- The HTML report shows each accepted rewrite in an **In plain English** box under the original fix steps, labeled as AI-written by the named local model and possibly imperfect. JSON reports add optional `explanation` and `explanation_model` fields. Slack, webhook, and email summaries are unchanged.


### Scheduled scans

`snuglai-scan` can register a **user-level** job with the operating system's own scheduler. It does not install a background daemon.

```bash
snuglai-scan schedule install --every daily --at 09:00 --out ~/snuglai-report
snuglai-scan schedule status
snuglai-scan schedule remove
```

| OS | What gets installed |
| --- | --- |
| macOS | `~/Library/LaunchAgents/com.snuglai.scan.plist` |
| Linux | `~/.config/systemd/user/snuglai-scan.{service,timer}`, or a user crontab block if `systemctl --user` is unavailable |
| Windows | Task Scheduler task `SnuglaiScan` |

`--every` is `daily` or `weekly`. `--at` defaults to `09:00`. Each scheduled run writes a new timestamped report and compares it with the previous JSON in that folder (`snuglai-baseline.json`), so you can see new and fixed findings over time. `schedule remove` unloads the job and **does not delete past reports**.

You can pass the same opt-in notification flags to `schedule install`. Webhook URLs, Slack bot tokens, channel IDs, and SMTP secrets are stored in `~/.config/snuglai-scan/notify.env` (mode 0600), never on the scheduler command line.

`--pdf` on `schedule install` / `schedule run` writes a timestamped PDF next to the HTML and JSON reports in `--out`. `--slack-pdf` uploads that PDF (see [Slack PDF upload](#slack-pdf-upload)). Example launchd / scheduled flag line:

```bash
snuglai-scan schedule install --every daily --at 09:00 --out ~/snuglai-report --pdf --slack-pdf --notify-slack --notify-on-change
```

`schedule install --check-update` is also opt-in (default off). When enabled, each scheduled run asks GitHub Releases whether a newer version exists. Network errors are ignored so a failed check never breaks the scan. If an update is available, the CLI log and any Slack/webhook/email notification include a line such as `Update available: vX.Y.Z (current: vA.B.C) — run brew upgrade snuglai-scan or see Releases`. An available update alone does **not** trigger `--notify-on-change`; that gate still looks only at new findings and score changes. When a notification is sent, the update notice is included.

### Opt-in notifications

A default scan never sends a notification and never opens an outbound connection for one. Notifications run only when you pass a `--notify-*` flag:

```bash
# Slack incoming webhook (or set SNUGLAI_SLACK_WEBHOOK)
snuglai-scan --out ~/snuglai-report --notify-slack

# Discord / Teams / n8n / custom JSON receiver (or set SNUGLAI_WEBHOOK_URL)
snuglai-scan --out ~/snuglai-report --notify-webhook https://example.invalid/hook

# Email: SMTP secrets come only from the environment, never from CLI args
export SNUGLAI_SMTP_HOST=smtp.example.com
export SNUGLAI_SMTP_PORT=587
export SNUGLAI_SMTP_USER=scan@example.com
export SNUGLAI_SMTP_PASS=...          # never pass this as a flag
export SNUGLAI_SMTP_FROM=scan@example.com
snuglai-scan --out ~/snuglai-report --notify-email --email-to ops@example.com

# Stay quiet unless something changed since the last report
snuglai-scan --out ~/snuglai-report --baseline ~/snuglai-report/previous.json \
  --notify-slack --notify-on-change
```

The Slack, webhook, and email **summary** includes the hostname, score/grade, severity counts, baseline new/fixed counts, and the top finding titles. When a scheduled run used `--check-update` and a newer release exists, the summary also includes the update notice. It never includes secret values, credentials, evidence snippets, or file contents. Email attaches the HTML report (already redacted). `--notify-on-change` needs `--baseline`; it skips the send when there are 0 new findings and the score did not decrease. An available update does not override that skip. `--slack-pdf` uses the same skip rule.

### PDF report

`--pdf` writes a PDF with the same score, grade, and findings as the HTML report: each finding ranked by severity, with title, evidence location, impact, and fix, plus the `--explain` text when that flag was used. Secret values stay redacted, using the same scrubber as the HTML and JSON reports.

```bash
snuglai-scan --out ~/snuglai-report --client "Example Co" --pdf ~/snuglai-report/audit.pdf
snuglai-scan --out ~/snuglai-report --pdf          # writes next to the HTML and JSON files
```

A default scan does not write a PDF. `--json-only` still skips HTML; `--pdf` can be combined with it.

### Slack PDF upload

Incoming webhooks cannot upload files. `--notify-slack` still posts the short text summary and is unchanged. `--slack-pdf` is a separate opt-in that uploads the PDF with a Slack bot token.

1. Create a Slack app at [api.slack.com/apps](https://api.slack.com/apps).
2. Under **OAuth & Permissions**, add the bot token scope `files:write`.
3. Install the app to the workspace and copy the **Bot User OAuth Token** (`xoxb-…`).
4. Invite the bot to the destination channel (`/invite @YourApp`).
5. Copy the channel ID (channel details → the ID that starts with `C`, or `G` for a private channel).

Set the token and channel in the environment, or in `~/.config/snuglai-scan/notify.env` (mode 0600) for scheduled runs:

```bash
export SNUGLAI_SLACK_BOT_TOKEN=xoxb-...    # never pass the token as a flag
export SNUGLAI_SLACK_CHANNEL=C0123456789
snuglai-scan --out ~/snuglai-report --pdf --slack-pdf
```

`--slack-pdf` writes a PDF if `--pdf` was not already requested, then uploads it with Slack's current external flow (`files.getUploadURLExternal`, POST the bytes, `files.completeUploadExternal`) and a short secret-free summary as the initial comment. The bot token is never logged. Missing `files:write`, `not_in_channel`, and `invalid_auth` produce a clear error. `--notify-on-change` skips the upload when nothing changed.

### How to hear about updates

A default scan never checks for updates. To learn that a new version exists:

1. Subscribe to new releases on GitHub, RSS/Atom, Slack, Teams, or Discord. See [Stay updated](#stay-updated).
2. Run `snuglai-scan check-update` when you want to know. It asks GitHub Releases whether a newer version exists and prints upgrade instructions (`brew upgrade snuglai-scan` and the [GitHub Releases](https://github.com/edragon12/snuglai-scan/releases) URL).
3. Optionally install scheduled scans with `--check-update` so a newer release is mentioned in the scheduled log and in any notification that is sent.
4. If you installed with Homebrew: `brew upgrade snuglai-scan`.

```bash
snuglai-scan check-update
```

Exit codes: `0` ok, `1` error, `2` findings at or above `--fail-on`.

## Sample output

Terminal summary from a demo machine with planted issues (shortened):

```
Snuglai AI Risk Audit  (snuglai-scan v0.3.5)
Client: Example Co

AI risk score: 0/100 (grade F)
   Critical 4   High 29  Medium 20  Low 6  Info 16

AIR-001 [CRITICAL] Possible tool-description poisoning in MCP server "weather"
        at ~/.cursor/mcp.json
AIR-003 [CRITICAL] Suspicious content in AI skill "pdf-helper" (SKILL.md)
        at ~/.claude/skills/pdf-helper/SKILL.md
AIR-006 [HIGH] Claude Code runs with every permission prompt bypassed
        at ~/.claude/settings.json
AIR-010 [HIGH] OLLAMA_HOST binds Ollama to all/non-loopback interfaces
        at /etc/systemd/system/ollama.service.d/override.conf:2
...
Secret values are never printed or stored: only type, location and a hash fingerprint.
```

The HTML report opens with an executive summary for business owners (score, grade, top risks in plain English, what to do first), then a network map and a labeled connection map, then every finding with its location, redacted evidence, impact, and step-by-step fix. It is a single file and can be printed to PDF from any browser. `--pdf` writes a native PDF with the same score, grade, findings, and a compact connection table. See the [Sample Report](#sample-report) screenshots above.

The connection map labels each local program (Ollama, Open WebUI, LiteLLM, n8n, or the process name), its listening ports, and who is talking to it. Loopback stays on this computer; RFC1918 and link-local peers are Local network; `100.64.0.0/10` and `fd7a:115c:a1e0::/48` are Tailnet. Hide loopback or show AI services only; hover or click for details. A plain table sits under the graph for print, PDF, and readers without JavaScript.

![Labeled connection map from a demo workstation showing Ollama, Open WebUI, LiteLLM, n8n, a LAN peer, and a Tailnet peer](docs/screenshots/sample-report-connections.png)

Learn more about the [Snuglai AI Risk Audit](https://snuglai.com/ai-risk-audit.html).

## Privacy and safety

| Guarantee | Detail |
| --- | --- |
| Read-only | Does not modify files, settings, services, or installed software |
| No telemetry | No analytics, no uploads, no automatic update checks |
| Offline by default | A regular scan makes optional `GET` requests to `127.0.0.1` only. `--notify-*`, `--slack-pdf`, and `check-update` are the only features that contact other hosts, and only when you opt in. `--explain` is opt-in and talks only to local Ollama on loopback |
| Secret redaction | Secret values are never printed or written to reports |
| Confidential reports | Reports include hostname, username, file paths, and local network details. Share them only with the computer's owner |

Only run `snuglai-scan` on computers you own or are authorized to assess.

## Limits

`snuglai-scan` is a point-in-time check, not antivirus or continuous monitoring. It does not scan source code for hardcoded keys, browser storage or keychains, process memory, or the Windows registry, and it does not test whether a found key is still valid. The vulnerability table is a short curated list. Content checks on skills and instruction files are heuristics and can produce false positives. A score of 100 means nothing was found by these checks, not that the computer is guaranteed secure. See `SPEC.md` for details.

## Need a fleet-wide audit?

The CLI checks one computer at a time. For an audit across every laptop and server in your company, a prioritized remediation plan, a findings walkthrough, and scheduled re-checks, visit **[snuglai.com/ai-risk-audit.html](https://snuglai.com/ai-risk-audit.html)** to request a **Snuglai AI Risk Audit**.

## What's new in 0.3.5

- Labeled connection map in the HTML, JSON, and PDF reports: programs, listening ports, and peers grouped as This computer, Local network, Tailnet, and Internet. Collection stays read-only and non-root. See [Sample output](#sample-output).
- Known-vulnerability checks for Kilo CLI before 7.4.1 (`CVE-2026-163694`): the background daemon accepts hard-coded `kilo:kilo` credentials on local ports 4097-4116. Detection uses the npm package `@kilocode/cli`, Homebrew, git checkouts, and install paths. An optional loopback GET never sends credentials. `--no-probe` skips the probe.
- Known-vulnerability checks for Guaardvark before 3.6.0 (`CVE-2026-163464`, unauthenticated swarm launch) and before 3.7.0 (`CVE-2026-163465`, unauthenticated plugin control). Detection uses Docker/compose image tags, git checkouts (`VERSION`), pip metadata, a Guaardvark process or command line, and an optional loopback `/api/health` GET. Ports 5000 and 5055 are not treated as Guaardvark when the owner is macOS AirPlay Receiver (`ControlCenter`) or another identified non-Guaardvark process. Exposure beyond localhost raises urgency. `--no-probe` skips the probe.
- macOS AirPlay Receiver on ports 5000 and 7000 is reported as Info instead of a possible Guaardvark finding. The connection map shows full process names instead of lsof-truncated ones. See [CHANGELOG.md](CHANGELOG.md).

## What's new in 0.3.4

- Opt-in `--pdf` writes a PDF report with the same score, grade, and findings as the HTML report. `--slack-pdf` uploads that PDF with a Slack bot token (`files:write`) and channel ID. Incoming-webhook text notifications are unchanged. See [PDF report](#pdf-report), [Slack PDF upload](#slack-pdf-upload), and [CHANGELOG.md](CHANGELOG.md).

## What's new in 0.3.3

- Opt-in `--explain` rewrites each critical and high finding in plain English using a model already installed in local Ollama. `--explain-model` picks the model; `--explain-host` may point at a loopback Ollama address. A default scan stays offline and unchanged. See [Plain-English explanations](#plain-english-explanations---explain).
- `--explain` sends `think: false` so thinking models spend the token budget on the explanation, keeps answers up to 120 words, and names a short drop reason on stderr. `service.origin-null-cors` uses Magnitude CLI wording only for Magnitude CLI; other services such as Open WebUI get generic impact and remediation.
- Known-vulnerability checks for LibreChat before 0.9.0: Discord/OpenID authentication bypass (`CVE-2026-162891`) and logged-in Azure `azureOpenAIBasePath` SSRF (`CVE-2026-162898`). Detection uses Docker/compose image tags, git checkouts (`package.json`), and an optional loopback `/api/config` GET. `--no-probe` skips the probe. If a detected install's `.env` or `librechat.yaml` can be read, the finding notes whether Discord or OpenID login appears enabled, without printing config values or secrets. See [CHANGELOG.md](CHANGELOG.md).

## What's new in 0.3.2

- Known-vulnerability checks for Charmbracelet Crush (`CVE-2026-160396`) and Dify 1.20.0 / 1.21.0 (`CVE-2026-160079`), plus detection of an exposed dots.ocr batch Gradio demo (`CVE-2026-160205`).
- Known-vulnerability checks for Vibe Kanban (`CVE-2026-160695`), jupyter-mcp-server (`CVE-2026-160650`), and Semantic Notes Vault MCP (`CVE-2026-160654`). A loopback Host/Origin probe flags a Vibe Kanban API that still accepts a DNS-rebinding Host; `--no-probe` skips it.
- Known-vulnerability checks for ByteDance UI-TARS MCP servers (`CVE-2026-81735`, `GHSA-h392-jwjc-v348`), MCP TypeScript SDK (`CVE-2026-160880`), Gmail MCP Server (`CVE-2026-161558`), and the AdalFlow PyPI supply-chain backdoor. A UI-TARS MCP HTTP listener bound beyond localhost is flagged Critical; `--no-probe` skips the optional loopback identification GET.
- Known-vulnerability checks for Pulumi MCP Server (`CVE-2026-82515`, `CVE-2026-82516`) and BentoML Dockerfile injection (`CVE-2026-162155`, `CVE-2026-162157`, `CVE-2026-162158`). A Pulumi MCP HTTP listener bound beyond localhost is flagged Critical when the version is still affected; `--no-probe` skips the optional loopback identification GET. BentoML findings apply when building or containerizing an untrusted Bento; no fixed release is confirmed.
- README subscribe options for GitHub, RSS/Atom, Slack, Teams, and Discord. See [CHANGELOG.md](CHANGELOG.md).

## What's new in 0.3.1

- Known-vulnerability checks for Magnitude CLI (`CVE-2026-160023`), ai-jail (`CVE-2026-160020`), and llm-d-router (`CVE-2026-160128`).
- Loopback `Origin: null` CORS reflection check on local AI HTTP services already found by the scan.

## What's new in 0.3.0

- Native scheduled scans (`schedule install|status|remove`) using launchd, systemd/cron, or Task Scheduler, with automatic baseline comparison.
- Opt-in Slack, webhook, and email notifications. A default scan stays 100% offline.
- Opt-in `check-update` so you can see whether a newer release is available. See [CHANGELOG.md](CHANGELOG.md).

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add checks, run tests, and submit verified vulnerability entries.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE).

