# Changelog

All notable changes to `snuglai-scan` are documented here.

## Unreleased

## 0.3.5 — 2027-01-01

### Fixed

- Port 5000 / 5055 is attributed to Guaardvark only when the owning process, command line, container image, or a safe loopback probe confirms Guaardvark. macOS AirPlay Receiver (`ControlCenter`, including the lsof-truncated name `ControlCe`) listening on `*:5000` and `*:7000` is labeled `macOS AirPlay Receiver` in the inventory and connection map. An all-interfaces AirPlay bind is an Info note and does not affect the score. Other port-only product guesses no longer override a known owning process such as nginx on port 3000.
- Connection-map process names are no longer truncated to lsof's default 9-character COMMAND column (`ControlCe`, `Grok B`, `identitys`, `python3.1`). The scanner asks lsof for full names (`+c 0`) and, when needed, looks up the executable by PID (`ps` on macOS, `/proc` on Linux, `tasklist` on Windows). The map draws a capped label and keeps the full name on hover.

### Added

- Labeled connection map in the HTML, JSON, and PDF reports. The existing network section now lists every local listener and established TCP connection this computer already knows about: programs (recognized product names such as Ollama, Open WebUI, LiteLLM, and n8n when known), listening ports, and peers grouped as This computer, Local network, Tailnet, and Internet. Repeated connections are aggregated with a count. Exposure is colored localhost-only / LAN-or-Tailnet / all-interfaces-or-internet, and nodes with findings link to the finding. Collection stays read-only and non-root (`/proc/net/tcp*`, `lsof`, `netstat`) with timeouts; there is no packet capture and no outbound traffic. Firewall state is read without sudo (macOS application firewall, Linux ufw/nft, Windows netsh) or shown as unknown. The HTML map is self-contained inline SVG/JS/CSS with hide-loopback and AI-only filters, hover/click details, and a plain table fallback. IPv6 peers stay hidden unless `--show-ipv6`.
- Vulnerability-table entries and version checks for Kilo CLI `@kilocode/cli` before 7.4.1 (`CVE-2026-163694`, High): the background daemon accepts hard-coded `kilo:kilo` credentials on local ports 4097-4116. A malicious web page can use DNS rebinding to reach it, approve tool permissions, and run commands as the local user. Fixed in 7.4.1.
- Detection of Kilo CLI from the global npm package `@kilocode/cli`, the npx cache, Homebrew formula `kilo`, git checkouts (`packages/opencode/package.json`), install paths (`~/.kilo`, `~/.config/kilo`, binary `kilo` / `kilocode`). The scan does not execute the binary. An optional listener note covers ports 4097-4116. The optional loopback GET `/global/health` never sends credentials and never logs in. `daemon.json` is not read. `--no-probe` skips the probe.
- Vulnerability-table entries and version checks for Guaardvark before 3.6.0 (`CVE-2026-163464`, Critical: unauthenticated swarm coding-agent launch) and before 3.7.0 (`CVE-2026-163465`, Critical: unauthenticated plugin control and chat traffic redirection). Upgrade to 3.7.0 to close both. CVE/NVD/VulnCheck ranges are used; the vendor GitHub advisory GHSA-r8wc-h9f9-7fj8 lists no CVE, rates the combined issues High (CVSS 8.8), and uses a combined affected range of `<= 3.6.0` patched in 3.7.0, while its patch notes say swarm launch was fixed in 3.6.0 and plugin control in 3.7.0.
- Detection of Guaardvark from Docker/compose image tags (`guaardvark/guaardvark`), git checkouts (`VERSION`), pip / uv / pipx metadata, and listeners on ports 5000 and 5055 when the owning process, command line, container image, or a loopback probe confirms Guaardvark. An optional loopback GET `/api/health` or `/api/version` may confirm identity and read a version. The probe never sends an API key and never calls swarm or plugin routes. `--no-probe` skips it. Exposure beyond localhost raises urgency.

### Changed

- Source builds report `0.3.5`.
- `scripts/build.sh` defaults `VERSION` to `0.3.5`.

## 0.3.4 — 2026-12-31

### Added

- Opt-in `--pdf [path]` writes a PDF report with the same score, grade, and findings as the HTML report: findings ranked by severity with title, evidence location, impact, and fix, plus `--explain` text when present. Rendering uses the pure-Go `github.com/go-pdf/fpdf` library (MIT), so there is no Chrome or wkhtmltopdf dependency and cross-compiles stay cgo-free. Secret values are redacted with the same scrubber as the HTML and JSON reports.
- `schedule install --pdf` and `schedule run --pdf` write a timestamped PDF next to the existing scheduled HTML and JSON reports.
- Opt-in `--slack-pdf` uploads the PDF to Slack with `SNUGLAI_SLACK_BOT_TOKEN` (bot token, `files:write` scope) and `SNUGLAI_SLACK_CHANNEL`. Both are also read from `~/.config/snuglai-scan/notify.env`. Upload uses Slack's external flow (`files.getUploadURLExternal`, POST the bytes, `files.completeUploadExternal`) and a short secret-free initial comment. Incoming-webhook `--notify-slack` text notifications are unchanged and independent. `--notify-on-change` skips the upload when there are 0 new findings and the score did not decrease. The bot token is never logged.

### Changed

- Source builds report `0.3.4`.
- `scripts/build.sh` defaults `VERSION` to `0.3.4`.

## 0.3.3 — 2026-12-31

### Added

- Opt-in `--explain` rewrites each critical and high finding in plain English using a model already installed in local Ollama. Deterministic rules still decide every finding, severity, and score. The explanation is a readable layer on top, shown in the HTML report under the original fix steps and as optional `explanation` / `explanation_model` fields in JSON.
- `--explain-model` selects an installed Ollama model. If omitted, snuglai-scan picks a sensible installed default and names it on stderr. `--explain-host` may point at a loopback Ollama address; a non-loopback `--explain-host` or `OLLAMA_HOST` is refused and the scan continues without explanations.
- `--explain` talks only to loopback (`127.0.0.1` / `localhost`, default port 11434), never pulls or downloads a model, and never sends finding paths, evidence, file contents, hostnames, or usernames. The prompt is passed through the existing redaction helpers. Model output that invents a command, version number, URL, or package name not present in that finding's own fix or remediation text is discarded. If Ollama is missing, slow, or errors, the scan still writes the normal report.
- Vulnerability-table entries and version checks for LibreChat before 0.9.0: `CVE-2026-162891` (Critical) Discord/OpenID authentication bypass via unverified provider emails, and `CVE-2026-162898` (Medium) logged-in SSRF via user-provided `azureOpenAIBasePath`. Both are fixed in 0.9.0.
- Detection of LibreChat from Docker/compose image tags, git checkouts (`package.json` name and version), common install paths, and a listener on port 3080. An optional loopback GET `/api/config` may confirm identity and read a version only when that endpoint exposes one. The probe never logs in or attempts an auth bypass, and `--no-probe` skips it.
- When a detected LibreChat install has a readable `.env` or `librechat.yaml`, the authentication-bypass finding notes whether Discord or OpenID login appears enabled. Config values and secrets are never printed.

### Fixed

- `--explain` now sends `think: false` on `/api/chat` so thinking models spend the token budget on the explanation. If Ollama rejects `think` for a model, the request is retried once without it. Empty replies, including `done_reason=length` after thinking used the limit, are treated as a distinct failure. `num_predict` is 300; the per-finding timeout and total budget are unchanged.
- The `--explain` prompt asks for about 40–80 words in 2–4 sentences. The hard cap is 120 words and 900 characters so good answers from larger models are kept. Invented-token checks are unchanged.
- When `--explain` drops a rewrite, the single stderr note includes a short reason such as empty reply, too long, invented fix text, or timed out. Model text and finding data are never printed there.
- `service.origin-null-cors` uses Magnitude CLI wording (`runBash`, 0.1.4) only when the detected service is Magnitude CLI. Other services such as Open WebUI get generic impact and remediation: a page could read responses from the local service; upgrade to a release that rejects `Origin: null`; keep it bound to `127.0.0.1`; avoid untrusted sites.

### Changed

- Source builds report `0.3.3`.
- `scripts/build.sh` defaults `VERSION` to `0.3.3`.

## 0.3.2 — 2026-12-30

### Added

- Vulnerability-table entries and version checks for Pulumi MCP Server `@pulumi/mcp-server` `>= 0.1.6` and `< 0.3.0` (`CVE-2026-82515`, Critical) and `< 0.3.0` (`CVE-2026-82516`, Medium), and for BentoML `1.3.10` through `1.4.40` (`CVE-2026-162158`), `1.4.31` through `1.4.40` (`CVE-2026-162157`), and `1.4.31` plus `1.4.36` through `1.4.40` (`CVE-2026-162155`). No BentoML fixed release is confirmed.
- Detection of `@pulumi/mcp-server` from global npm installs, the npx cache, project `node_modules` trees already reached by the home walk, and pinned MCP client configs. Detection of `bentoml` from Python dist-info / uv / pipx metadata.
- Detection of a Pulumi MCP HTTP listener from the process command line, flagged Critical when bound beyond localhost and the version is still affected. Identification reuses the UI-TARS MCP listener aggregation. An optional loopback GET may confirm identity; it never POSTs or runs a command, and `--no-probe` skips it.
- Vulnerability-table entries and version checks for ByteDance UI-TARS MCP packages `mcp-http-server`, `@agent-infra/mcp-server-commands`, and `@agent-infra/mcp-server-filesystem` (any installed version; `CVE-2026-81735` and `GHSA-h392-jwjc-v348`), MCP TypeScript SDK `@modelcontextprotocol/sdk` `>= 1.10.0` and `< 1.30.1` or `>= 2.0.0` and `< 2.1.0` (`CVE-2026-160880`), Gmail MCP Server `@gongrzhe/server-gmail-autoauth-mcp` `1.1.10` / `1.1.11` (`CVE-2026-161558`), and AdalFlow `1.1.5` through `1.1.13` plus any installed `adalflow-runtime` or `adalflow-common`.
- Detection of those packages from global npm installs, the npx cache, project `node_modules` trees already reached by the home walk (without recursing into `node_modules`), pinned and unpinned MCP client configs, and Python dist-info / uv / pipx metadata.
- Detection of a UI-TARS / Agent Infra MCP HTTP listener from the process command line, flagged Critical when bound beyond localhost. An optional loopback GET may confirm identity; it never POSTs or runs a command, and `--no-probe` skips it.
- Vulnerability-table entries and version checks for Vibe Kanban `< 0.1.47` (`CVE-2026-160695`), jupyter-mcp-server `>= 0.22.1` and `< 2.2.6` (`CVE-2026-160650`), and Semantic Notes Vault MCP / Obsidian MCP plugin `< 0.13.4` (`CVE-2026-160654`).
- Detection of those products from npm/npx/Homebrew/cargo metadata, Python dist-info / uv / pipx installs, pinned MCP package specs, Docker/compose image tags, and Obsidian vault plugin manifests (`semantic-vault-mcp`).
- A non-destructive Vibe Kanban Host/Origin check (`service.vibe-kanban-host-origin`) that sends a loopback GET `/api/info` with a rebound Host and matching Origin. The probe never opens the terminal WebSocket or writes config, and `--no-probe` skips it.
- Vulnerability-table entries and version checks for Charmbracelet Crush `< 1.2.0` (`CVE-2026-160396`) and Dify `1.20.0` / `1.21.0` (`CVE-2026-160079`). Dify has no confirmed upstream fix yet; the matcher accepts an exact `affected` version list.
- Detection of Crush from install paths and package metadata, and of Dify from install paths, version files, and container image tags.
- Detection of the unpatched dots.ocr batch Gradio demo (`CVE-2026-160205`) from listening-process command lines, flagged Critical when the demo is reachable beyond localhost. Identification probes stay on `127.0.0.1` and are skipped by `--no-probe`.
- Matcher support for `last_affected` (inclusive closed ranges with no confirmed fix) and an exact `affected` version list.

### Changed

- README "Stay updated" lists GitHub, RSS/Atom, Slack, Microsoft Teams, and Discord subscribe options.
- Source builds report `0.3.2`. `scripts/e2e.sh` reads the binary's reported version instead of hardcoding a release number, so a stamped build and a plain source build both pass.
- `scripts/build.sh` defaults `VERSION` to `0.3.2`.

## 0.3.1

### Added

- Vulnerability-table entries and version checks for Magnitude CLI `< 0.1.4` (`CVE-2026-160023`), ai-jail `>= 3.8.0` and `< 3.10.2` (`CVE-2026-160020`), and llm-d-router `>= 0.4.0` and `<= 1.1.0` (`CVE-2026-160128`).
- Detection of those CLIs from install paths, npm/cargo/Homebrew metadata, container image tags, and (for Magnitude) a loopback `/health` probe.
- A non-destructive `Origin: null` CORS reflection check (`service.origin-null-cors`) against local AI HTTP services already discovered on this machine. The probe is a loopback GET, treats `Access-Control-Allow-Origin: *` as a different policy, and is skipped by `--no-probe`.
- Opt-in `schedule install --check-update` / `schedule run --check-update`. Default scheduled scans stay offline. When enabled, a failed GitHub Releases check never fails the scan; if a newer release exists, the log and any notification include an update notice. `--notify-on-change` still keys off findings and score only.
- The release workflow skips `gh release create` when `v${VERSION}` already exists, so pushing a tag for a manually published signed release does not fail the job.

## 0.3.0

### Added

- **Native scheduled scans.** `snuglai-scan schedule install|status|remove` registers a user-level job with the OS scheduler (macOS launchd, Linux systemd user timer or crontab fallback, Windows Task Scheduler). There is no custom daemon. Scheduled runs pass `--baseline` at the previous JSON report in the output folder (stable copy: `snuglai-baseline.json`) so recurring scans track new and fixed findings.
- **Opt-in report notifications.** `--notify-slack`, `--notify-webhook`, and `--notify-email` / `--email-to` send a secret-free summary after a scan. Slack and webhook URLs may be passed on the flag or read from `SNUGLAI_SLACK_WEBHOOK` / `SNUGLAI_WEBHOOK_URL`. SMTP credentials are read only from `SNUGLAI_SMTP_*` environment variables. `--notify-on-change` suppresses a notification when a baseline comparison shows 0 new findings and the score did not decrease.
- **Opt-in update check.** `snuglai-scan check-update` queries GitHub Releases and prints whether a newer version is available, with `brew upgrade snuglai-scan` and the Releases URL. It never runs during a scan.

### Unchanged

- A default `snuglai-scan` run remains **100% offline**. It makes no outbound network calls except optional `GET` requests to `127.0.0.1` (disable with `--no-probe`). Notifications and the update check run only when you ask for them.

## 0.2.10

- HTML reports include a footer note linking to the Snuglai AI Risk Audit.
- `--help` links to the source repository and the AI Risk Audit page.
