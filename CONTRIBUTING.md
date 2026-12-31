# Contributing to snuglai-scan

Thanks for helping improve `snuglai-scan`. Bug reports, new checks, false-positive fixes, and verified vulnerability-table updates are all welcome.

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).

## Development setup

Requirements: Go 1.22 or later. PDF reports use `github.com/go-pdf/fpdf` (MIT); other packages use the Go standard library.

```bash
git clone https://github.com/edragon12/snuglai-scan.git
cd snuglai-scan
go vet ./...
go test -race ./...
```

Build binaries for every supported platform:

```bash
./scripts/build.sh          # writes dist/
```

Run the end-to-end leak check (builds a fixture home with planted **fake** secrets and fails if any of them appear in any output):

```bash
./scripts/build.sh && ./scripts/e2e.sh
```

## Project layout

| Path | Purpose |
| --- | --- |
| `cmd/snuglai-scan/` | CLI entry point and flags |
| `cmd/mkfixture/` | Builds the planted-secret fixture home used by tests |
| `internal/scan/` | Checks (apps, services, secrets, MCP, skills, agents, models, containers, network, vulnerabilities) |
| `internal/scan/vulns.json` | Curated vulnerability table (embedded at build time) |
| `internal/redact/` | Secret scrubbing applied to all output |
| `internal/report/` | HTML, JSON, PDF, and terminal report rendering |
| `internal/schedule/` | Native OS scheduled-scan templates and install/status/remove |
| `internal/notify/` | Opt-in Slack, webhook, email, and Slack PDF notifications |
| `internal/updatecheck/` | Opt-in GitHub Releases update check |
| `internal/explain/` | Opt-in plain-English finding rewrites via local loopback Ollama |
| `internal/fixture/` | Test fixture data |
| `docs/` | Supporting documentation |

## Rules every change must follow

These are hard requirements. Tests enforce most of them.

1. **Read-only.** A check must never write, modify, delete, or execute the files it inspects. The only files a scan writes are its own reports. Scheduler files are written only by `schedule install` / `schedule remove`.
2. **No network beyond localhost on a default scan.** A regular scan must never contact remote hosts. Localhost probes must stay `GET` requests to `127.0.0.1` and must respect `--no-probe`. Outbound calls are allowed only for explicit opt-in paths: `--notify-*`, `--slack-pdf`, `snuglai-scan check-update`, and scheduled scans installed with `--check-update`. `--explain` is opt-in and may contact Ollama only on loopback; it must never pull a model or send paths, evidence, or secrets.
3. **Never output a secret.** Report only the secret type, path (home shown as `~`), line number, vendor prefix, length, and a short hash fingerprint. Pass strings through the redaction package. PDF reports use the same scrubber; tests plant a fake secret and assert it does not appear in the PDF bytes.
4. **Never hang.** Reads of files and folders must use the existing timeouts, and the overall `--timeout` must be respected.
5. **Keep the JSON schema stable.** Add fields; do not rename or remove existing ones.

## Adding a new check

1. Open an issue first for larger checks so the rule ID, severity, and scope can be agreed.
2. Add the check in the appropriate file under `internal/scan/` (or a new file), and register it in the scan flow in `internal/scan/scan.go`.
3. Give findings a stable rule name (for example `skill.download-and-run`) and a severity consistent with the severity model in `SPEC.md`.
4. Add plain-language impact text and step-by-step remediation (see `internal/scan/remediation.go`).
5. Add test fixtures. If the check looks for secrets or sensitive content, plant **fake** values in `internal/fixture/` and assert that none of them (or fragments) appear in any output.
6. Add unit tests for both true positives and likely false positives.
7. Update `README.md` (and `SPEC.md` if behavior changes) with a short "What's new" note.
8. Run `go vet ./...`, `go test -race ./...`, and `./scripts/e2e.sh`.

## Submitting vulnerability-table entries

The embedded table `internal/scan/vulns.json` lists known-vulnerable versions of local AI products that the scanner can detect. To add or update an entry:

1. Find the advisory in **OSV** (<https://osv.dev>) or the **GitHub Advisory Database** (<https://github.com/advisories>), and confirm it against the vendor's own advisory or release notes.
2. Confirm the affected version range and the fixed version for each maintained release line.
3. Add an object to `entries` with these fields:

   | Field | Meaning |
   | --- | --- |
   | `id` | `PRODUCT-NNN`, for example `LITELLM-002` |
   | `product` | Lowercase product key used by the scanner, for example `litellm` |
   | `display` | Product name shown in the report |
   | `cve` | CVE ID, if assigned |
   | `introduced_in` | Optional first affected version. Empty means every version below `fixed_in` |
   | `fixed_in` | First fixed version. Leave empty only when no upstream fix is confirmed |
   | `last_affected` | Optional inclusive last affected version. Used with `introduced_in` when the advisory names a closed range and no fixed release is confirmed |
   | `affected` | Optional list of exact affected versions. When set, only those versions match |
   | `severity` | `critical`, `high`, `medium`, or `low` |
   | `exposed_severity` | Severity to use when the service is reachable beyond localhost |
   | `title`, `summary`, `fix` | Plain-language text for the report |
   | `source` | Advisory IDs checked, for example `GHSA-xxxx-xxxx-xxxx and CVE-YYYY-NNNNN, checked YYYY-MM-DD` |
   | `verified` | `true` only if you checked the entry against the vendor advisory or CVE record |

4. Update the top-level `"updated"` date.
5. Add or adjust a test in `internal/scan/` that covers the new version boundary.
6. In the pull request, link the OSV, GHSA, or vendor advisory you used.

Note: the matcher supports one `fixed_in` per entry, plus an optional `introduced_in` lower bound (`introduced_in <= version < fixed_in`). An optional `last_affected` bound matches `introduced_in <= version <= last_affected` when no fixed release is confirmed. An optional `affected` list matches exact versions only, which is how an advisory with no published fix is recorded. If a product has different fixes on several release lines, say so in the entry text and in the pull request.

## Pull requests

- Keep pull requests focused on one change.
- Describe what changed, why, and how you tested it.
- Make sure CI passes (`go vet`, `go test -race`, cross-compilation).
- Do not commit binaries, reports from real machines, client material, or any secrets.

## Reporting security issues

Please do not open public issues for security vulnerabilities. See [SECURITY.md](SECURITY.md).
