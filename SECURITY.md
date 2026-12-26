# Security policy

## Reporting a vulnerability

If you believe you have found a security vulnerability in `snuglai-scan`, please report it privately:

- **Email:** [mtully@snuglai.com](mailto:mtully@snuglai.com)
- Please do **not** open a public GitHub issue for security problems.

Include, if you can:

- the `snuglai-scan` version (`snuglai-scan --version`) and operating system
- a description of the issue and its impact
- steps to reproduce, using **fake** data only

Please do not include real API keys, passwords, or other secrets in your report. If a report file is needed, redact it first.

### What to expect

| Step | Target |
| --- | --- |
| Acknowledgement of your report | within 3 business days |
| Initial assessment | within 10 business days |
| Fix or mitigation for confirmed issues | depends on severity; we will keep you updated |

We will credit reporters who want to be credited once a fix is released.

## Supported versions

Only the latest release receives security fixes.

## Privacy and safety guarantees of the scanner

`snuglai-scan` is designed to be safe to run on a computer you own or are authorized to assess:

- **No telemetry.** The scanner does not phone home, does not send reports anywhere, and has no analytics or auto-update. `snuglai-scan check-update` contacts GitHub Releases only when you run that command. Scheduled scans contact GitHub Releases only when installed with the opt-in `--check-update` flag.
- **Read-only scan.** A scan does not install, modify, or delete files it inspects, change settings, or start or stop services. It only writes its own report files to the output directory. `schedule install` and `schedule remove` write or remove the OS scheduler job you requested.
- **Offline by default.** A regular scan's only network activity is optional `GET` requests to `127.0.0.1` to identify local AI services. These can be disabled with `--no-probe`. The scan never contacts other hosts and does not scan the network. Outbound notification or update-check traffic happens only when you pass `--notify-*`, run `check-update`, or install a schedule with `--check-update`. Notification payloads never include secret values, credentials, or file contents.
- **Secrets are never printed or stored.** When a key is found, the report records only its type, file, line number, vendor prefix, length, and a short one-way hash fingerprint.
- **Reports are confidential.** A report contains the hostname, username, file paths, and a passive view of the local network. Share reports only with the owner of the computer.

If you find behavior that breaks any of these guarantees, please treat it as a security issue and report it as described above.

## Verifying downloads

Each GitHub Release includes a `SHA256SUMS` file. Verify downloads before running them:

```bash
sha256sum -c SHA256SUMS --ignore-missing      # Linux
shasum -a 256 -c SHA256SUMS --ignore-missing  # macOS
```

Only run binaries downloaded from the official GitHub Releases page or installed with Homebrew from the official tap (`edragon12/tap`).
