---
name: macos-security-scan
description: >-
  Run a read-only, secret-safe macOS execution environment security scan across
  any Intel or Apple Silicon Mac (macOS 10.15+) to check for information-stealing
  malware (AMOS / Atomic Stealer, Banshee, Poseidon, ClickFix droppers),
  suspicious LaunchDaemons/LaunchAgents, app login items, running processes from
  temp/DMG/hidden paths, hidden implants, exfil staging, PATH hijacking, and
  tampered developer or AI-agent toolchains. Use when the user asks to audit Mac
  security, check for infostealers/malware, or investigate a suspected compromise.
---

# macOS Execution Environment Security Scan

Perform a strictly **read-only**, **secret-safe**, and **cross-macOS portable**
security audit using [`scripts/scan.py`](./scripts/scan.py), then apply security
judgment to deliver a structured report following the **Scan Report Template**
below.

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
     line in them. `scan.py` parses them locally in memory, drops
     `env`/`headers`/secret values, and redacts free text before printing.
   - **Never run secret-dumping commands**: Never run `env`, `printenv`, `set`,
     `export`, `ps eww`, raw `launchctl print` (dumps environment blocks),
     `security find-*` / `dump-keychain`, `sfltool dumpbtm`, or broad
     `defaults read`.
3. **Run the bundled script first**: Do not manually recreate checks with
   ad-hoc shell commands; let [`scripts/scan.py`](./scripts/scan.py) collect and
   filter all deterministic evidence in one parallelized pass.

## Optional Host UI Tools (Use When Available)

This skill works in any terminal or AI client. If the host agent environment
exposes interactive UI tools, use them to improve visibility and interaction
(and fall back smoothly to plain text when unavailable):

- **Live Progress Checklist Tool** (e.g., `update_steps`, `TodoWrite`, or
  similar task-progress tools):
  - At the start of a scan, publish a concise 3–4 step checklist (e.g.,
    *Run read-only security scan* → *Triage findings & run targeted follow-up* →
    *Deliver security report*) and update each step's status (`in_progress` →
    `done` / `skipped`) as you progress.
- **Interactive Choice / Question Card Tool** (e.g., `ask`, `ask_question`,
  `AskUserQuestion`, or similar multiple-choice/form prompt tools):
  - **Before the scan (only when privacy mode is genuinely ambiguous)**: If the
    user explicitly expresses privacy concerns without picking a mode, ask
    between `standard` vs. `--strict-privacy`. Do **not** add a confirmation
    prompt before a routine scan.
  - **Do NOT ask about next steps right after `scan.py` finishes**: Complete
    targeted read-only follow-ups automatically when needed for triage, and
    produce the full Scan Report before asking what to do next.
  - **MUST use the tool when available**: Once the report is ready (HTML
    visual generated or Markdown report written), invoke the interactive choice
    tool to present tailored, read-only-first next actions based on the actual
    findings (e.g., finishing with no changes, running a 30-day / verbose pass,
    inspecting a flagged item's timeline, or reviewing hardening/remediation
    steps). Do **not** silently fall back to a plain-text bullet list when the
    host exposes an interactive choice tool.
    - Include a 1–2 line verdict and finding-count summary inside the prompt or
      form context (e.g., a `<p>` block in an HTML `ask` form) so the user can
      decide even if the host pauses final-text streaming until submission.
    - Fall back to plain-text options **only** when no interactive choice tool
      exists in the host environment.
  - Never treat selecting a follow-up inspection as permission to delete files
    or stop services—remediation still requires explicit confirmation.
- **Inline Interactive HTML Visuals (Preferred When Supported)**:
  - If the host environment supports inline interactive HTML rendering (e.g.,
    Orca Chat Visuals via `ORCA_CHAT_SCRATCH_DIR`), **prefer** delivering the
    Scan Report as an inline HTML page. Treat
    [`report-example.html`](./report-example.html) as a layout and styling
    reference only—adapt sections, cards, and visualizations to fit what the
    scan actually finds (e.g., expand prominent `HIGH` / compromise-timeline /
    IOC blocks when active threats appear, or add/omit sections for unusual
    findings such as managed policies, hijacked `$PATH`, suspicious MCP hooks,
    or clean baselines).
  - **Do NOT duplicate the report in Markdown text**: After embedding the HTML
    report, write only a 1–2 sentence lead-in (verdict, finding counts, and
    zero-secret confirmation). Never repeat the baseline table, findings list,
    or timeline in plain text. Present next steps via the interactive choice
    tool when available (plain-text options only if no such tool exists). Fall
    back to the Markdown Scan Report Template only when inline HTML is
    unavailable.

## Procedure

### 1. Run the Portable Read-Only Triage Script

*(If a live progress checklist tool is available, mark the scan step
`in_progress` in parallel with running the script.)*

Resolve `<SKILL_DIR>` to the directory containing this `SKILL.md` (never assume
the current working directory is `<SKILL_DIR>`). Locate a real Python 3.8+
interpreter without triggering macOS's GUI *"Install Command Line Developer
Tools"* popup on Macs without Xcode CLT:

```bash
SKILL_DIR="<directory containing this SKILL.md>"
PY=$(for p in "$(command -v python3)" /opt/homebrew/bin/python3 /usr/local/bin/python3 /opt/local/bin/python3 /Library/Frameworks/Python.framework/Versions/Current/bin/python3 /usr/bin/python3; do
  [ -n "$p" ] && [ -x "$p" ] || continue
  case "$p" in /usr/bin/*) xcode-select -p >/dev/null 2>&1 || continue ;; esac
  "$p" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null && { printf '%s\n' "$p"; break; }
done)
[ -n "$PY" ] && "$PY" "$SKILL_DIR/scripts/scan.py" || echo "ERROR: No Python 3.8+ runtime found (Xcode CLT not installed)."
```

*(If the user requests maximum privacy with zero parsing of shell history, rc
files, process arguments, git config, or AI configs, append `--strict-privacy`.)*

What `scan.py` checks across Intel (`x86_64`) and Apple Silicon (`arm64`) Macs:
- **0. Baseline & Coverage**: SIP, Gatekeeper, FileVault, Application Firewall,
  XProtect version (with legacy path fallback), Full Disk Access detection,
  auto-login (`kcpassword` existence only), and `/Library/Managed Preferences`
  forced browser policies.
- **1. Persistence**: `/Library/LaunchDaemons`, `/Library/LaunchAgents`,
  `~/Library/LaunchAgents` (hidden plists, writable root services, `DYLD_*`
  injection, `ProgramArguments`, Apple impersonation, script `exec` chain
  verification, `gui/<uid>` + headless SSH `user/<uid>` `launchctl` summary),
  app-bundled services & LoginItems (`/Applications`, `/Applications/Setapp`,
  `~/Applications`), `PrivilegedHelperTools`, LoginHook/LogoutHook,
  StartupItems, `crontab` (`SUDO_USER`-aware), and user/system shell startup
  files + sourced scripts.
- **2. Implants & Staging Areas**: Known stealer filenames (`.mainhelper`,
  `.agent`, `.helper`, `.pass`, `.username`, etc. — metadata only), hidden
  executables & risky symlinks in `~`, loose executables in `~/Library` and
  `~/Library/Application Support`, and depth-3 scan of `/private/tmp`,
  `/private/var/tmp`, and `/Users/Shared` for binaries, scripts, `.app` bundles,
  and staged browser/keychain/wallet copies (`Login Data`, `Cookies`, `key4.db`,
  `login.keychain-db`, `wallet.dat` — detected by name without opening).
- **3. Running Processes**: Live executables running from temp folders,
  `/Users/Shared`, mounted `/Volumes/*` DMGs, or hidden directories without
  trusted signatures, plus active `osascript` password dialogs, `dscl -authonly`,
  `curl` archive uploads, and keychain dumps.
- **4. Developer Toolchain & AI Agents**: Timestamped `zsh` / `bash` / `fish`
  history, `$PATH` hygiene & shadowing of protected commands (`sudo`, `ssh`,
  `security`, `osascript`, etc.), `codesign` + notarization verification across
  Apple Silicon & Intel Homebrew (`INSTALL_RECEIPT.json`), MacPorts, Conda, Nix,
  `uv`, `cargo`, `go` (accounting for unsigned `x86_64` vs. ad-hoc `arm64`
  builds) + unmanaged script wrapper detection, CLT-safe Git config/hook audit,
  and Claude / Codex / Cursor / Gemini / Antigravity / VS Code hooks & MCP
  configs.
- **5. Timeline & QuarantineEventsV2**: Recent (14-day) persistence & installer
  download context, plus automatic `±30m` filesystem + shell history +
  `QuarantineEventsV2` timeline around any `HIGH` finding with a timestamp
  (avoiding `~/Downloads` directory scans that would trigger macOS TCC popups).

### 2. Targeted Follow-Up & Cross-macOS Triage Judgment

- For a suspected timestamp or file, run a targeted timeline:
  ```bash
  "$PY" "$SKILL_DIR/scripts/scan.py" --around "YYYY-MM-DD HH:MM:SS" --window 30
  "$PY" "$SKILL_DIR/scripts/scan.py" --file /path/to/suspicious/file
  ```
- Pass `--since-days 30` to widen recent context, or `--verbose` only when
  investigating a specific lead.
- If inspecting a **flagged executable binary** further, use only metadata /
  signature commands (`codesign -dv --verbose=4`, `otool -L`, `xattr -l`,
  `stat -x`, `shasum -a 256`)—never open credential or Tier-2 user files.
- Apply cross-macOS security judgment to avoid false alarms:
  - **Self-updating vendor apps** (e.g., Steam, JetBrains, antivirus updaters)
    often modify resources inside their `.app` bundle, failing strict
    `codesign --verify` resource seals while retaining a valid known
    `Developer ID Application` authority. Contrast these with unsigned,
    Apple-impersonating, or temp/hidden-path binaries.
  - **Intel (`x86_64`) & Rosetta binaries**: Local compiler output and package
    managers (Homebrew `/usr/local/Cellar`, MacPorts, Conda, Cargo, Go) are
    commonly unsigned on `x86_64` (unlike `arm64`, where linker ad-hoc signing
    is mandatory). `scan.py` verifies package receipts/markers automatically;
    treat stray unsigned binaries outside managed trees with higher scrutiny.
  - **Script-wrapped Daemons** that `exec` a validly Developer-ID-signed Mach-O
    binary in the same vendor directory are benign vendor launchers; verify the
    signer identity and redacted preview.
  - **Official CLI installers** (`curl ... | sh` from verified vendor domains)
    vs. unfamiliar domains, raw IPs, `base64 -d | sh`, or `pbpaste | sh`.

### 3. Deliver the Report (Required Scan Report Template)

Respond in the **same language as the user** (translate section headings and
labels naturally while preserving exact paths, timestamps, signers, hashes, and
clickable `[basename](file:///absolute/path)` links).

If inline HTML is supported, put this structure inside the HTML report—using
[`report-example.html`](./report-example.html) strictly as a visual reference
and adapting sections flexibly whenever new or unexpected findings warrant
it—and **do NOT repeat it in Markdown text** (only include a 1–2 line summary
alongside the embed). Otherwise, output this Markdown structure directly:

```markdown
# macOS Security Scan Report

- **Verdict**: <No Compromise Detected | Needs Manual Review | Likely Compromised>
- **Confidence**: <High | Medium | Low> — <1-sentence reason, incl. visibility limits>
- **Environment**: `<hostname>` | macOS `<version>` (`<arch>`) | User: `<user>` (`root=<bool>`)
- **Privacy & Coverage**: Mode=`<standard|strict-privacy>` | Full Disk Access=`<yes|no>` | Credential files opened=`0`

---

## 1. System Security Baseline

| Control | Status | Assessment |
| :--- | :--- | :--- |
| SIP (`csrutil`) | `<enabled/disabled>` | `<OK / Risk note>` |
| Gatekeeper (`spctl`) | `<enabled/disabled>` | `<OK / Risk note>` |
| FileVault | `<on/off>` | `<OK / Hygiene note>` |
| Application Firewall | `<enabled/disabled>` | `<OK / Hygiene note>` |
| XProtect | `<version>` | `<OK>` |
| Managed Browser Policies | `<none / domains>` | `<OK / Verify MDM>` |

## 2. Suspicious & Notable Findings

### High / Medium Priority
*(If none: state "None — all inspected services, running processes, staging folders, and developer tools passed verification.")*
- **[`<SEVERITY>`] `<Title>`** — [basename](file:///absolute/path)
  - **Timestamp**: `<created/executed YYYY-MM-DD HH:MM:SS>`
  - **Evidence**: `<signer / command / launchctl state / SHA-256 if flagged>`
  - **Triage Assessment**: `<Malicious indicator vs. Likely benign vendor quirk & why>`

### Low Priority & Hygiene Notes
- **[`LOW`] `<Title>`** — [basename](file:///absolute/path) — `<brief explanation>`

## 3. Compromise Timeline & Recent Context

- **Suspected Time of Compromise**: `<YYYY-MM-DD HH:MM:SS & correlated download/command, or "None identified">`
- **Recent Activity (Last `<N>` Days)**: `<count>` new persistence items, `<count>` installer downloads (`QuarantineEventsV2`), `<summary of verified dev tools & AI agent hooks/MCP servers>`.

## 4. Recommended Next Steps *(Read-Only — No Changes Made)*

1. **Immediate Remediation** *(requires your confirmation before any action)*: `<specific files/plists/processes to remove, or "No remediation required.">`
2. **Credential Rotation**: `<which keys/passwords to rotate if compromised, or hygiene advice for any plaintext rc variable names spotted>`
3. **Optional Hardening**: `<e.g., grant Full Disk Access for deeper ~/Library coverage, fix relative $PATH entry, re-sign/reinstall broken vendor bundle, etc.>`
```

### 4. Offer Interactive Next Steps (After the Report Is Ready)

Do **not** execute any remediation until the user explicitly confirms.

- **Strict order**: Complete triage and produce the full Section 3 Scan Report
  **first** (write the HTML report file when inline HTML is supported, or
  prepare the Markdown report). **Never** invoke `ask` / `ask_question` /
  `AskUserQuestion` immediately after `scan.py` returns or in place of the
  report.
- **Always use the interactive choice tool when available**:
  - Do **not** skip the tool or fall back to plain-text bullet options just
    because a tool is blocking or because the turn is about to end (an agent
    cannot start a separate "follow-up turn" on its own after replying).
  - Call the host's interactive choice tool (`ask`, `ask_question`,
    `AskUserQuestion`, etc.) with 2–4 tailored, read-only-first options based
    on the actual findings (e.g., *Done — no further action (Recommended when
    clean)*, *Inspect timeline around a flagged item*, *Run deeper 30-day /
    verbose scan*, *Review hardening/remediation steps*).
  - Include a brief 1–2 line verdict + finding-count summary inside the tool
    prompt/form (and mention the report is attached/shown) so the user has
    decision context even if the tool blocks before the final reply renders.
  - Only if the host environment has **no** interactive choice tool at all,
    append those 2–4 concise follow-up options as plain text at the end of the
    report.
