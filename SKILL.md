---
name: macos-security-scan
description: >-
  Run a read-only, secret-safe macOS execution environment security scan to
  check for information-stealing malware (AMOS / Atomic Stealer, Banshee,
  Poseidon, ClickFix droppers), suspicious LaunchDaemons/LaunchAgents, app
  login items, running processes from temp/DMG/hidden paths, hidden implants,
  exfil staging, PATH hijacking, and tampered developer or AI-agent toolchains.
  Use when the user asks to audit Mac security, check for infostealers/malware,
  or investigate a suspected compromise.
---

# macOS Execution Environment Security Scan

Perform a strictly **read-only** and **secret-safe** security audit of a macOS
machine using [`scripts/scan.py`](./scripts/scan.py), then apply security
judgment to the structured findings to deliver a clear report.

## Non-Negotiable Rules

1. **Read-only throughout**: Do NOT modify, create, chmod, or delete any file,
   unload/stop any service, kill any process, or execute remediation until the
   user explicitly confirms.
2. **Never read user secrets (Zero-Secret-Leak Policy)**:
   - **Tier 1 — Credential stores (NEVER open)**: Never call `read_file`, `cat`,
     `head`, `grep`, `strings`, `plutil -p`, or `sqlite3` on credential paths:
     `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.azure`,
     `~/.config/{gh,gcloud,op,doctl,fly,wrangler,stripe,rclone,...}`,
     `~/Library/Keychains`, `~/Library/Cookies`, `~/Library/Safari`,
     browser/wallet/password-manager profiles, `.env*`, `.netrc`, `.npmrc`,
     `.pypirc`, `.git-credentials`, `.boto`, `.s3cfg`, `auth.json`,
     `*credentials*`, `*secret*`, `*token*`, `.pass`, `.username`, `*.pem`,
     `*.key`, `*.p12`, `*.kdbx`, `wallet.dat`, `/etc/kcpassword`.
   - **Tier 2 — Mixed user configs (delegate ONLY to `scan.py`)**: Never open
     shell startup files (`~/.zshrc`, `~/.zprofile`, `~/.zshenv`, `~/.bashrc`,
     `config.fish`), shell history (`~/.zsh_history`, `~/.bash_history`,
     `fish_history`), `~/.gitconfig`, or AI agent / MCP configs
     (`~/.claude.json`, `~/.claude/settings*.json`, `mcp_config.json`,
     `hooks.json`, `~/.codex/config.toml`) directly—even if `scan.py` flags a
     line in them. `scan.py` already parses them locally in memory, drops
     `env`/`headers`/secret values, and redacts any free text before printing.
   - **Never run secret-dumping commands**: Never run `env`, `printenv`, `set`,
     `export`, `ps eww`, raw `launchctl print` (dumps environment blocks),
     `security find-*` / `dump-keychain`, `sfltool dumpbtm`, or broad
     `defaults read`.
3. **Run the bundled script first**: Do not manually recreate checks with
   ad-hoc shell commands; let [`scripts/scan.py`](./scripts/scan.py) collect and
   filter all deterministic evidence in one parallelized pass.

## Procedure

### 1. Run the Read-Only Triage Script

Execute [`scripts/scan.py`](./scripts/scan.py) (Python 3.9+ stdlib only):

```bash
python3 ./scripts/scan.py
```

*(Resolve `./scripts/scan.py` relative to this `SKILL.md`'s directory. If the
user asks for maximum privacy with zero parsing of shell history, rc files,
process arguments, or agent configs, pass `--strict-privacy`.)*

What `scan.py` checks automatically:
- **0. Baseline & Coverage**: SIP, Gatekeeper, FileVault, Application Firewall,
  XProtect version, Full Disk Access availability, auto-login (`kcpassword`
  existence only), and `/Library/Managed Preferences` forced browser policies
  (extensions, proxy, search hijack).
- **1. Persistence**: `/Library/LaunchDaemons`, `/Library/LaunchAgents`,
  `~/Library/LaunchAgents` (hidden plists, writable root plists/targets,
  `DYLD_*` env injection, `ProgramArguments`, Apple impersonation, script
  targets + `exec` chain verification, safe `launchctl` state summary),
  app-bundled services & LoginItems (`Contents/Library/{LaunchAgents,LaunchDaemons,LoginItems}`),
  `/Library/PrivilegedHelperTools`, LoginHook/LogoutHook, StartupItems,
  `crontab`, and user/system shell startup files + files they `source`.
- **2. Implants & Staging Areas**: Known stealer filenames (`.mainhelper`,
  `.agent`, `.helper`, `.pass`, `.username`, etc. — metadata only), hidden
  executables & risky symlinks in `~`, loose executables in `~/Library` and
  `~/Library/Application Support`, and recursive (depth 3) scan of
  `/private/tmp`, `/private/var/tmp`, and `/Users/Shared` for Mach-O binaries,
  executable scripts, app bundles, and staged copies of browser/keychain/wallet
  files (`Login Data`, `Cookies`, `key4.db`, `login.keychain-db`, `wallet.dat`).
- **3. Running Processes**: Live executables running from temp folders,
  `/Users/Shared`, mounted `/Volumes/*` DMGs, or hidden directories without
  trusted signatures, plus active process argument indicators (`osascript`
  password prompts, `dscl -authonly`, `curl` zip/tmp uploads, keychain dumps).
- **4. Developer Toolchain & AI Agents**: Timestamped `zsh` / `bash` / `fish`
  history (ClickFix `pbpaste | sh`, `base64 -d | sh`, reverse shells,
  `dscl -authonly`, quarantine bypasses, `curl | sh` calibrated against known
  official installer domains), `$PATH` hygiene & shadowing of protected
  commands (`sudo`, `ssh`, `security`, `osascript`, etc.), `codesign` +
  notarization checks on Mach-O dev tools (verifying Homebrew `INSTALL_RECEIPT.json`
  for expected ad-hoc binaries) **and** detection of unmanaged script wrappers,
  global Git hooks / `fsmonitor` / credential helpers, and Claude / Codex /
  Cursor / Gemini / Antigravity / VS Code hooks & MCP server commands.
- **5. Timeline & QuarantineEventsV2**: Recent (14-day) persistence & installer
  download context by default, plus automatic `±30m` filesystem + shell history
  + `QuarantineEventsV2` timeline around any `HIGH` finding with a timestamp.

### 2. Targeted Follow-Up & Triage Judgment (Only If Needed)

- If the user suspects a specific timestamp or file, run a targeted timeline:
  ```bash
  python3 ./scripts/scan.py --around "YYYY-MM-DD HH:MM:SS" --window 30
  python3 ./scripts/scan.py --file /path/to/suspicious/file
  ```
- Pass `--since-days 30` to widen recent context, or `--verbose` only if you
  need the full clean inventory to investigate a specific lead.
- If inspecting a **flagged executable binary** further, stick strictly to
  metadata/signature tools (`codesign -dv --verbose=4`, `otool -L`, `xattr -l`,
  `stat -x`, `shasum -a 256`)—never open credential or Tier-2 user files.
- Distinguish genuine threats from benign developer quirks:
  - **Self-updating vendor apps** (e.g., Steam, JetBrains, antivirus updaters)
    often modify resources inside their own `.app` bundle, causing strict
    `codesign --verify` resource-seal errors while retaining a valid known
    `Developer ID Application` authority. Contrast these with unsigned,
    ad-hoc, Apple-impersonating, or temp/hidden-path binaries.
  - **Script-wrapped Daemons** (e.g., ZeroTier `launch.sh`) that `exec` a
    validly Developer-ID-signed Mach-O binary in the same vendor folder are
    downgraded to `LOW` automatically; verify the vendor identity and script
    preview.
  - **Official CLI installers** (`curl ... | sh` from known official vendor
    domains) vs. unfamiliar domains, IP URLs, `base64 -d`, or `pbpaste | sh`.

### 3. Deliver the Report

Compile findings into a concise report with these four sections:

1. **Conclusion, Confidence & Coverage**: Whether the machine shows signs of
   compromise and why, noting scan coverage (e.g., non-root visibility, Full
   Disk Access status, `--strict-privacy` skips if used).
2. **Suspicious / Notable Items**: Clickable `file://` link, severity,
   timestamp, SHA-256 (when provided), and clear explanation for each `HIGH` /
   `MEDIUM` item (or state clearly if none were found, summarizing what was
   verified).
3. **Suspected Time of Compromise & Context**: Exact timestamp and correlated
   downloads / commands / filesystem births (or `None identified`).
4. **Recommended Next Steps**: Concrete remediation actions (files/services to
   remove, credentials to rotate if compromised) and optional hygiene notes
   (e.g., moving plaintext API keys out of `.zshrc`, fixing relative `$PATH`
   entries, or re-installing apps with broken signatures).

Do **not** execute any remediation until the user explicitly confirms.
