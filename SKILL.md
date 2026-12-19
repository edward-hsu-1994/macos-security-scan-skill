---
name: macos-security-scan
description: >-
  Run a read-only macOS execution environment security scan to check for
  information-stealing malware (such as AMOS / Atomic Stealer), suspicious
  LaunchDaemons/LaunchAgents, hidden home-directory implants, compromised
  developer tools, or suspicious shell history commands. Use when the user asks
  to audit Mac security, check for infostealers/malware, or investigate a
  suspected compromise.
---

# macOS Execution Environment Security Scan

Perform a strictly **read-only** security audit of a macOS machine using the
bundled triage script, then analyze only the flagged anomalies and summary to
produce a clear report.

## Non-Negotiable Rules

- **Read-only throughout**: Do NOT modify or delete any file, stop/unload any
  service, or execute remediation until the user explicitly confirms.
- **Never read secret/password contents**: Never open or print the contents of
  files such as `.pass`, `.netrc`, `.npmrc`, SSH keys, or plaintext API keys.
  Only inspect metadata (`stat`, `file`, `codesign`) for unknown/sensitive files.
- **Run the bundled script first**: Do not manually recreate the 4 checks with
  ad-hoc shell commands; let [`scripts/scan.py`](./scripts/scan.py) collect and
  filter the deterministic evidence in a single call.

## Procedure

### 1. Run the Read-Only Triage Script

Execute the bundled script (Python 3 standard library only, no dependencies):

```bash
python3 ./scripts/scan.py
```

*(Resolve `./scripts/scan.py` relative to this `SKILL.md`'s directory.)*

What the script checks automatically:
1. **Auto-start services**: `/Library/LaunchDaemons`, `/Library/LaunchAgents`,
   `~/Library/LaunchAgents`, `/Library/PrivilegedHelperTools`, `crontab`, and
   `launchctl print` for any flagged service.
2. **Hidden implants & staging areas**: Known stealer names (`.mainhelper`,
   `.agent`, `.helper`, `.pass`, `.username`, `.id`, etc.), hidden executables
   in `~`, `/private/tmp`, `/Users/Shared`, and suspicious shell rc lines
   (with secret values automatically redacted).
3. **Timeline & QuarantineEventsV2**: Automatically triggered (±30 min window)
   when high-signal suspicious artifacts are found.
4. **Installation source & dev tool signatures**: Deduplicated/redacted scan of
   `~/.zsh_history`, `~/.bash_history`, `~/.zsh_sessions`, plus `codesign`
   verification of common developer tools (`claude`, `codex`, `agy`, `node`,
   `python3`, `uv`, `git`, `go`, `dotnet`, `docker`, etc.).

### 2. Targeted Follow-Up (Only If Needed)

- If the user suspects a specific time or file, run a manual timeline:
  ```bash
  python3 ./scripts/scan.py --around "YYYY-MM-DD HH:MM:SS" --window 30
  # or
  python3 ./scripts/scan.py --file /path/to/suspicious/file
  ```
- Only pass `--verbose` if you need the full list of clean services, dotfiles,
  or `launchctl list` jobs to investigate a lead.
- For any **flagged** item (e.g., an unrecognized vendor Developer ID, a
  script-based LaunchDaemon, an unfamiliar domain in shell history, or an
  unsigned binary), apply security judgment to distinguish benign software
  (such as official updaters, signed vendor scripts, or Homebrew ad-hoc bottles
  on Apple Silicon) from genuine infostealer indicators.

### 3. Deliver the Report

Compile the findings into a concise report with these four sections:

1. **Conclusion & Confidence**: Whether the machine appears compromised and why
   (note read-only/on-disk scope limitations where relevant).
2. **Suspicious Items**: Path (as clickable `file://` link), creation time, and
   reason each item is suspicious (or state clearly if none were found, with a
   brief summary of verified checks).
3. **Suspected Time of Compromise & Context**: Exact timestamp and what was
   being installed/downloaded at that time (or `None identified`).
4. **Recommended Next Steps**: What to delete, which passwords/keys to rotate,
   and optional security hygiene notes (such as plaintext API keys flagged in
   shell rc files or Gatekeeper `xattr` bypasses).

Do **not** execute any remediation yet. Wait for the user to confirm.
