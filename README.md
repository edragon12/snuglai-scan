# snuglai-scan

**The open-source CLI behind the [Snuglai AI Risk Audit](https://snuglai.com).**

`snuglai-scan` is a single, static, read-only binary that scans the computer it runs on for AI-related security risks and writes a scored report (HTML + JSON). It is built for small companies that use AI tools and coding agents but don't have an enterprise security team.

- **Read-only.** It never installs, changes, or deletes anything. It only writes its own report files.
- **No telemetry.** It does not phone home, upload reports, or auto-update.
- **Local only.** The only network activity is optional `GET` requests to `127.0.0.1` to identify local AI services (disable with `--no-probe`).
- **Secrets are never printed.** For a leaked key it records only the type, file, line number, vendor prefix, length, and a short hash fingerprint.
- **No dependencies.** Written in Go with the standard library only.

## What it checks

- **AI apps and extensions** installed on the machine (ChatGPT, Claude, Cursor, Windsurf, Ollama, LM Studio, Open WebUI, Langflow, ComfyUI, Copilot/Continue/Cline, browser AI extensions, and more)
- **Local AI services** that are listening, and whether they are reachable beyond localhost
- **Known-vulnerable versions** of local AI tools, using a curated advisory table (`internal/scan/vulns.json`)
- **AI API keys and cloud credentials in plaintext** (dotfiles, shell history, `.env` files, AI-tool transcripts, AWS/GCP/GitHub credentials)
- **Risky MCP server configurations** and tool descriptions (tool poisoning, sensitive-file references)
- **AI skills, instruction files, and agent settings** (prompt-injection text, download-and-run commands, encoded blobs, hidden Unicode, approval bypass / "YOLO" modes, unattended scheduled agents)
- **Local GGUF model files** (hidden data after the weights, suspicious chat templates, malformed headers)
- **AI container images** on floating tags such as `:latest` or `:main`
- A **passive network map** built only from what the computer already knows (no pinging or scanning of other hosts)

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

### Useful flags

```
--out DIR          where to write the .html and .json reports (default ./snuglai-report)
--client NAME      company name shown on the report cover
--prepared-by TEXT who prepared the audit, shown on the cover
--contact TEXT     contact line in the report footer
--json-only        skip the HTML report
--no-probe         never contact 127.0.0.1
--no-docker        do not run `docker ps`
--exec-versions    run `ollama --version` to read the installed version
--fail-on SEV      exit 2 if any finding is at or above info|low|medium|high|critical
--timeout DUR      overall time limit (default 5m); writes a partial report if reached
--baseline FILE    compare with a previous snuglai-scan JSON report and add "Changes since baseline"
--quiet --no-color --version
```

Exit codes: `0` ok, `1` error, `2` findings at or above `--fail-on`.

## Sample output

Terminal summary from a demo machine with planted issues (shortened):

```
Snuglai AI Risk Audit  (snuglai-scan v0.2.10)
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

The HTML report opens with an executive summary for business owners (score, grade, top risks in plain English, what to do first), then lists every finding with its location, redacted evidence, impact, and step-by-step fix. It is a single file and can be printed to PDF from any browser.

Learn more about the [Snuglai AI Risk Audit](https://snuglai.com/ai-risk-audit.html).

## Privacy and safety

| Guarantee | Detail |
| --- | --- |
| Read-only | Does not modify files, settings, services, or installed software |
| No telemetry | No analytics, no uploads, no update checks |
| Local network only | Optional `GET` requests to `127.0.0.1` only; never contacts other hosts |
| Secret redaction | Secret values are never printed or written to reports |
| Confidential reports | Reports include hostname, username, file paths, and local network details. Share them only with the computer's owner |

Only run `snuglai-scan` on computers you own or are authorized to assess.

## Limits

`snuglai-scan` is a point-in-time check, not antivirus or continuous monitoring. It does not scan source code for hardcoded keys, browser storage or keychains, process memory, or the Windows registry, and it does not test whether a found key is still valid. The vulnerability table is a short curated list. Content checks on skills and instruction files are heuristics and can produce false positives. A score of 100 means nothing was found by these checks, not that the computer is guaranteed secure. See `SPEC.md` for details.

## Need a fleet-wide audit?

The CLI checks one computer at a time. For an audit across every laptop and server in your company, a prioritized remediation plan, a findings walkthrough, and scheduled re-checks, visit **[snuglai.com/ai-risk-audit.html](https://snuglai.com/ai-risk-audit.html)** to request a **Snuglai AI Risk Audit**.

## What's new in 0.2.10

- Every HTML report ends with a short note that it was generated by `snuglai-scan`, the free and open-source local AI risk scanner, with a link to the [Snuglai AI Risk Audit](https://snuglai.com/ai-risk-audit.html) for teams and businesses that want a done-for-you audit or remediation help.
- `snuglai-scan --help` now links to the source repository and the AI Risk Audit page.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add checks, run tests, and submit verified vulnerability entries.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE).

