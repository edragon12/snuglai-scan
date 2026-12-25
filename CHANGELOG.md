# Changelog

All notable changes to `snuglai-scan` are documented here.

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
