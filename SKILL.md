---
name: macos-security-scan
description: >-
  Run a comprehensive read-only, secret-safe one-pass macOS execution environment
  security scan across any Intel or Apple Silicon Mac (macOS 10.15+) covering
  information-stealing malware (AMOS / Atomic Stealer, Banshee, Poseidon, ClickFix
  droppers), suspicious LaunchDaemons/LaunchAgents, app login items, running
  processes from temp/DMG/hidden paths with strict app-bundle codesign
  verification, hidden implants, exfil staging, PATH hijacking, tampered developer
  or AI-agent toolchains, installed Agent Skills static auditing (scripts, Mach-O
  binaries, sensitive symlinks, SKILL.md high-risk cues) plus GitHub repository
  provenance/star checks, and installed-package CVE/update auditing. Use when the
  user asks to audit Mac security, check for infostealers/malware, inspect installed
  package vulnerabilities or outdated tools, audit installed AI Agent Skills or
  their GitHub repository health/stars, or investigate a suspected compromise.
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
3. **Run the full bundled script first (one pass)**: Do not manually recreate
   checks with ad-hoc shell commands, and never split the scan into stages asking
   the user whether to run `--deep`, `--packages`, `--check-skill-repos`, or
   further read-only triage. [`scripts/scan.py`](./scripts/scan.py) collects and
   filters all deterministic evidence in one parallelized pass with `--deep`,
   `--packages`, and `--check-skill-repos` **enabled by default**. Pass any
   additional runtime/workspace skill directories known from context via the
   repeatable `--skill-dir <path>` flag on that very first command, and complete
   all relevant read-only follow-ups in the same turn before delivering the report.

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
    prompt before a routine scan, and do not ask whether to enable `--deep`,
    `--packages`, or `--check-skill-repos`—the default full scan already runs
    all of them.
  - **Never block the report behind a prompt**: Complete targeted read-only
    follow-ups and deliver the full rendered report (inline HTML visual embed
    directive or Markdown report) **before** prompting for next steps. Because
    tools like `ask` block the turn until submitted—and pause rendering of the
    final reply (including `::orca-visual{...}` embeds)—do **NOT** call a
    blocking interactive choice tool in the same turn that generates or delivers
    the report.
  - Use a blocking interactive choice tool **only** when (a) asking for privacy
    mode before scanning, (b) the user asks for an interactive follow-up menu
    after already seeing the report, or (c) confirming a specific remediation
    action before executing it.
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
    or clean baselines). Because sandboxed HTML iframes often block `file://`
    navigation, include one-click copy-path buttons alongside file paths and
    severity filter pills when there are multiple findings.
  - **Do NOT duplicate the report in Markdown text**: After embedding the HTML
    report, write only a 1–2 sentence lead-in (verdict, finding counts, and
    zero-secret confirmation; optionally wrapped in one matching GFM verdict
    alert) plus 2–4 concise, read-only-first next-step options in plain text
    below the embed. Never repeat the baseline table, findings list, or
    timeline in plain text, and do **NOT** call a blocking prompt tool
    (`ask`) before the user sees the embed. Fall back to the Markdown Scan
    Report Template only when inline HTML is unavailable.
- **GFM Alerts for Report Callouts (Orca Chat & GitHub Native)**:
  Use **GitHub Flavored Markdown (GFM) Alerts** (`> [!NOTE]`, `> [!TIP]`,
  `> [!IMPORTANT]`, `> [!WARNING]`, `> [!CAUTION]`) selectively in Markdown
  reports—and optionally for a single 1–2 sentence verdict lead-in alongside an
  inline HTML embed—so verdicts, read-only guarantees, contextual caveats, and
  high-risk containment warnings stand out cleanly in Orca Chat and GitHub
  while degrading gracefully to readable standard blockquotes in plain-text
  terminals:
  - `> [!CAUTION]` — **Confirmed Compromise / High-Risk Containment**: top
    verdict banner when Verdict is `Likely Compromised`; Section 5 containment
    warning (isolate network before deleting artifacts, preserve SHA-256 /
    timestamps, unload LaunchAgents/LaunchDaemons before deleting plists, never
    rotate credentials on a potentially compromised Mac, require explicit
    confirmation before destructive actions).
  - `> [!WARNING]` — **Needs Manual Review / Actionable Security Risk**: top
    verdict banner when Verdict is `Needs Manual Review` (unresolved
    HIGH/MEDIUM findings, disabled core security controls like
    SIP/Gatekeeper/Firewall, high-severity CVEs / pending security updates, or
    suspicious/disabled skill repos); conditional callout under Findings or
    Package Inventory when urgent patching or manual audit is needed.
  - `> [!IMPORTANT]` — **Read-Only Boundary & Critical Coverage Notice**: in
    Recommended Next Steps to reinforce strictly read-only execution (0 files
    modified, 0 services unloaded, 0 processes killed, 0 credential files
    opened; explicit confirmation required before any remediation), and to
    highlight major coverage limits when applicable (e.g., `Full Disk Access=no`).
  - `> [!NOTE]` — **Clean Verdict & Contextual Caveats**: top verdict banner
    when Verdict is `No Compromise Detected` (clean summary + zero-secret
    confirmation); contextual caveats where relevant (e.g., OSV.dev does not
    fully index Homebrew CVEs, or low GitHub stars / `404` / `local_only` is a
    review-priority signal rather than proof of malware).
  - `> [!TIP]` — **Optional Hardening & Workflow Best Practices**: under
    Recommended Next Steps (separated from `[!IMPORTANT]` by the numbered
    steps) for practical hardening/workflow tips (e.g., granting Full Disk
    Access for deeper coverage, enabling FileVault/Firewall, saving a
    `--format json` baseline for `--diff`, updating outdated packages, or
    pinning `npx`/`uvx` versions).
  - **Anti-fatigue & formatting rules**: Use selectively (**2–4 alerts per
    report**); never wrap every paragraph in an alert. **Never place two GFM
    alerts back-to-back** (always separate with a heading, table, list, or
    paragraph) and **never nest** an alert inside another alert or blockquote.
    **Preserve the exact English GFM markers** (`[!NOTE]`, `[!TIP]`,
    `[!IMPORTANT]`, `[!WARNING]`, `[!CAUTION]`) even when translating the
    alert body into the user's language, so Orca Chat and GitHub render styled
    callouts natively. When delivering via inline HTML (`::orca-visual`), a
    single matching verdict GFM alert (`[!NOTE]`, `[!WARNING]`, or
    `[!CAUTION]`) may be used for the 1–2 sentence lead-in if helpful, still
    without duplicating report body content.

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

**Full scan by default (single pass)**: A bare
`"$PY" "$SKILL_DIR/scripts/scan.py"` runs the **full scan** in one pass — strict
`codesign --verify --strict` on running `/Applications` processes (`deep`),
local package inventory + CVE/update audit (`packages`), GitHub repository
provenance/star checks for installed Agent Skills (`skill-repos`), and the
14-day timeline / `QuarantineEventsV2` context are all enabled by default. Do
not ask the user whether to add `--deep`, `--packages`, or
`--check-skill-repos`; they already ran. Use the opt-out / privacy flags **only**
when the user explicitly requests strict privacy, offline-only operation, or a
narrower/faster scan:

- `--strict-privacy`: maximum privacy (metadata + signatures only; skips Tier-2
  text reads, process arguments, and `QuarantineEventsV2` history; forces
  package and skill-repo checks to `strict-privacy-offline` with zero outbound
  network calls).
- `--offline`: full local scan with zero outbound network queries (packages and
  skill repos still run locally, in `offline` mode).
- `--no-deep`, `--no-packages`, `--no-skill-repos` (alias
  `--no-check-skill-repos`): disable the corresponding default check for a
  narrower/faster scan.

**Extra skill directories (`--skill-dir`)**: The script automatically discovers
installed Agent Skills across standard macOS global/plugin skill directories
(`~/.agents/skills`, `~/.claude/skills`, `~/.gemini/skills`,
`~/.codex/skills`, `~/.cursor/skills`, `~/.omp/agent/skills`, etc., plus
`~/.claude/plugins`, `~/.gemini/config/plugins`, `~/.codex/plugins`). Automatically
pass every additional runtime/workspace skill directory known from context (for
example a workspace `.agents/skills` or `.claude/skills`, or a host's
builtin/custom skills folder) with the repeatable `--skill-dir <path>` flag on
the **initial** scan command (parent directory of multiple skills, or a single
directory containing `SKILL.md`).

**GitHub provenance & star checks (`--check-skill-repos`, on by default)**: It
queries `https://api.github.com/repos/{owner}/{repo}` unauthenticated with zero
tokens (never `GITHUB_TOKEN` or `~/.config/gh`) and reports stars/trust tier,
archived, disabled, 404/not-found, and transferred repositories. It stays
offline under `--strict-privacy` or `--offline` (offline runs still report local
provenance and static findings), and can be skipped with `--no-skill-repos`.

What `scan.py` checks across Intel (`x86_64`) and Apple Silicon (`arm64`) Macs:
- **0. Baseline, Network & Coverage**: SIP, Gatekeeper, FileVault, Application
  Firewall, XProtect version (with legacy path fallback), Full Disk Access
  detection, auto-login (`kcpassword` existence only), `/Library/Managed
  Preferences` forced browser policies, `/etc/hosts` domain hijacks, active
  system proxies (`scutil --proxy`), custom Admin Trust Settings Root CAs
  (`security dump-trust-settings -d`), and active System/Network Extensions
  (`systemextensionsctl list`).
- **1. Persistence**: `/Library/LaunchDaemons`, `/Library/LaunchAgents`,
  `~/Library/LaunchAgents` (hidden plists, writable root services, `DYLD_*`
  injection, `ProgramArguments`, wrapper launchers like `open`/`nohup`/`arch`,
  shebangless interpreter scripts, Apple impersonation, script `exec` chain
  verification, `gui/<uid>` + headless SSH `user/<uid>` `launchctl` summary,
  and plist-less running `launchctl` job cross-checks),
  app-bundled `SMAppService` binaries & LoginItems (`/Applications`,
  `/Applications/Setapp`, `~/Applications`), `PrivilegedHelperTools`,
  `SecurityAgentPlugins`, system-wide browser External Extensions,
  LoginHook/LogoutHook, StartupItems, `crontab` (`SUDO_USER`-aware), and
  user/system shell startup files (`$ZDOTDIR`, Fish `conf.d`, and conditional
  sourced scripts).
- **2. Implants & Staging Areas**: Known stealer filenames (`.mainhelper`,
  `.agent`, `.helper`, `.pass`, `.username`, etc. — metadata only), hidden
  executables & risky symlinks in `~`, loose executables and hidden
  subdirectories in `~/Library` and `~/Library/Application Support`, and deep
  scans of `/private/tmp`, `/private/var/tmp`, `/Users/Shared`, and per-user
  `$TMPDIR` for binaries, scripts, `.app` bundles, and staged
  browser/keychain/wallet copies (`Login Data`, `Cookies`, `key4.db`,
  `login.keychain-db`, `wallet.dat` — detected by name without opening).
- **3. Running Processes**: Live executables running from temp folders,
  `/Users/Shared`, mounted `/Volumes/*` DMGs, or hidden directories without
  trusted signatures (including executables unlinked/deleted from disk while
  running), untrusted processes listening on TCP ports (`lsof`), strict
  `codesign --verify --strict` on running `/Applications` processes (enabled by
  default; disable with `--no-deep`), plus active `osascript` password dialogs
  or Apple Notes/shell exfiltration, `dscl -authonly`, `curl` archive/stdin
  uploads, reverse shells, and keychain dumps.
- **4. Developer Toolchain & AI Agents**: Timestamped `zsh` / `bash` / `fish`
  history, `$PATH` & `/etc/paths.d/*` hygiene and shadowing of protected
  commands (`sudo`, `ssh`, `security`, `osascript`, etc. — including inactive
  interactive-shell bin dirs), `codesign` + notarization verification across
  Apple Silicon & Intel Homebrew (`INSTALL_RECEIPT.json`), MacPorts, Conda, Nix,
  `uv`, `cargo`, `go` (accounting for unsigned `x86_64` vs. ad-hoc `arm64`
  builds) + unmanaged script wrapper detection, Python `site-packages/*.pth`
  startup code execution audit, CLT-safe Git config/hook audit, Claude /
  Codex / Cursor / Gemini / Antigravity / Zed / Continue / VS Code hooks & MCP
  configs (including interpreter-run hook scripts, local Mach-O binaries,
  plaintext remote `http://` MCP URLs, and unpinned `npx`/`uvx` packages), and
  installed **AI Agent Skills** discovered under standard macOS agent/plugin
  skill directories plus repeatable `--skill-dir <path>` additions (deduplicated
  by `realpath`): static auditing of skill scripts (download-exec, obfuscated
  exec, credential/keychain harvesting, persistence/config tampering, network
  exfiltration, insecure HTTP), untrusted Mach-O binaries, dangerous symlinks,
  hidden Unicode/bidi smuggling in `SKILL.md`, risky commands, and
  prompt-injection/exfiltration cues. Upstream GitHub `owner/repo` provenance is
  extracted offline from `.git/config`, skill lockfiles, `package.json`, or
  `SKILL.md` frontmatter; `--check-skill-repos` (enabled by default, disable with
  `--no-skill-repos`) queries only
  `https://api.github.com/repos/{owner}/{repo}` (unauthenticated, zero tokens)
  for repository health (active/archived/disabled/404/transferred) and star-based
  trust tiers.
- **5. Timeline & QuarantineEventsV2**: Recent (14-day) persistence & installer
  download context — including URL-less browser quarantine events accounted by
  agent and recently quarantined `/Applications` app bundles correlated via
  zero-TCC `com.apple.quarantine` xattr metadata (with redacted `WhereFroms` in
  standard mode) — plus automatic `±30m` filesystem + shell history +
  `QuarantineEventsV2` timeline around any `HIGH` finding with a timestamp
  (avoiding `~/Downloads` directory scans that would trigger macOS TCC popups).
- **6. Local Package Inventory, CVE & Update Audit (`--packages`, on by default;
  disable with `--no-packages`)**:
  Read-only inventory across Homebrew (Cellar & Caskroom, dual-arch),
  macOS `softwareupdate` & `/Applications` / Mac App Store (`mas`), Python
  global (`pip`, `pipx`, `uv tool`), Node global (`npm`, `pnpm`, `bun` — zero
  `~/.npmrc` reads), Rust (`~/.cargo/.crates2.json`), Go (`go version -m` +
  runtime `stdlib`), MacPorts, Conda, and RubyGems. When online (and not in
  `--strict-privacy` or `--offline`), queries only allowlisted HTTPS endpoints
  (`api.osv.dev`, `formulae.brew.sh`, `pypi.org`, `registry.npmjs.org`,
  `crates.io`, `rubygems.org`, `proxy.golang.org`) sending strictly
  `(ecosystem, name, version)`. Surfaces CVEs, Homebrew `disabled`/`deprecated`
  packages, and pending macOS updates in main `findings`, while keeping regular
  version updates in `## Package Inventory & Updates` (and explicitly noting
  that OSV.dev does not fully index Homebrew CVEs).

### 2. Automatic Read-Only Follow-Up Triage & Cross-macOS Judgment

Complete every relevant read-only follow-up **automatically in the same turn,
before rendering the report** — do not stop to ask the user whether to run
`--deep`, `--packages`, `--check-skill-repos`, or read-only triage of flagged
items. The initial full scan already ran those checks; close the loop now:

- **Flagged executable binary**: inspect with read-only metadata / signature
  commands only (`codesign -dv --verbose=4`, `otool -L`, `xattr -l`, `stat -x`,
  `shasum -a 256`) — never open credential or Tier-2 user files.
- **Flagged Agent Skill / `SKILL.md`**: read flagged skill scripts and
  `SKILL.md` read-only (never open Tier-1 credentials or secret stores). In
  particular, review unverified / low-star (`< 10`) / `404` / `local_only`
  third-party skills that ship executable scripts before trusting or recommending
  them. Distinguish genuine malice from a legitimate security/devops tool (for
  example `linux-security-scan`, whose scripts may intentionally reference
  `~/.ssh`, LaunchAgents, or `security` commands as audit targets). Check intent,
  data flow, and whether the script only reads/checks rather than silently
  exfiltrates or modifies user files.
- **Suspicious `MEDIUM` timestamp**: run a read-only `--around` / `--file`
  timeline lookup if that timestamp was not already covered by the automatic
  `±30m` timeline.

*(Only when a targeted/custom CLI invocation is genuinely warranted:)*
```bash
"$PY" "$SKILL_DIR/scripts/scan.py" --around "YYYY-MM-DD HH:MM:SS" --window 30
"$PY" "$SKILL_DIR/scripts/scan.py" --file /path/to/suspicious/file
"$PY" "$SKILL_DIR/scripts/scan.py" --skill-dir /path/to/skills
"$PY" "$SKILL_DIR/scripts/scan.py" --skill-dir /path/to/skills --offline
"$PY" "$SKILL_DIR/scripts/scan.py" --strict-privacy
"$PY" "$SKILL_DIR/scripts/scan.py" --no-deep --no-packages --no-skill-repos
"$PY" "$SKILL_DIR/scripts/scan.py" --diff /path/to/previous-baseline.json
"$PY" "$SKILL_DIR/scripts/scan.py" --since-days 30 --verbose
```
- Use `--offline` when the user wants the full local scan with zero outbound
  queries, `--strict-privacy` for metadata/signatures only, and
  `--no-deep` / `--no-packages` / `--no-skill-repos` only for an explicitly
  requested narrower or faster scan. Pass `--since-days 30` to widen recent
  context, `--diff <prev.json>` to compare against a prior `--format json`
  snapshot, or `--verbose` when investigating a specific lead.
- **Agent Skill & GitHub Provenance Interpretation**:
  - Interpret GitHub repository results:
    - Star trust tiers: `>= 500` = **high**, `50–499` = **moderate**,
      `10–49` = **low**, `< 10` = **very low**.
    - `404` = repository deleted, renamed, or private (private repos also return
      404 to unauthenticated API queries); `archived` = unmaintained; `disabled`
      = GitHub disabled the repo (e.g. ToS/malware takedown — treat as high
      priority); `transferred` = redirects to a different `owner/repo` (verify
      the new owner); `local_only` = no GitHub provenance found locally.
  - Explicitly treat low stars or `local_only` as a **review-priority signal,
    not proof of malware** (personal/custom skills naturally have low stars).
    Low-star / 404 / local-only combined with suspicious script patterns
    (`skill_script_*`, `skill_md_*`) requires high-priority manual code audit.
  - Report the read-only review findings for unverified / low-star / `404` /
    `local_only` third-party skills as part of the report—do not defer them to a
    later turn.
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
it—and **do NOT repeat it in Markdown text** (only include a 1–2 line summary,
optionally wrapped in one matching GFM verdict alert, alongside the embed).
Otherwise, output this Markdown structure directly, applying the **GFM Alerts**
mapping, anti-fatigue rules, and exact English markers defined in **Optional
Host UI Tools** (2–4 selective, non-consecutive alerts; translate the alert
body, never the marker).

```markdown
# macOS Security Scan Report

> [!NOTE | !WARNING | !CAUTION]
> *(Pick exactly one marker matching Verdict — `[!NOTE]` for `No Compromise Detected`, `[!WARNING]` for `Needs Manual Review`, `[!CAUTION]` for `Likely Compromised`)*
> **Verdict: `<No Compromise Detected | Needs Manual Review | Likely Compromised>`** — `<1–2 sentence summary>` | **Confidence: `<High | Medium | Low>`** — `<1-sentence reason, incl. visibility limits>` | **Credential files opened: `0`**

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

### Agent Skills & GitHub Provenance *(include whenever installed skills were found or the skill-repository check ran — on by default in the full scan; omit only when `--no-skill-repos` was requested)*
| Skill | Canonical Path | GitHub Repo | Stars / Status | Script / SKILL.md Verdict |
| :--- | :--- | :--- | :--- | :--- |
| `<skill name>` | `<realpath>` | `<owner/repo or local_only / builtin>` | `<stars + trust tier, archived / disabled / 404 / transferred / not checked>` | `<clean / flagged: skill_script_* / skill_md_* / manual review needed>` |

*(Optional conditional alert — include only when relevant; delete this block if nothing applies:)*

> [!NOTE]
> `<Contextual caveat — e.g., OSV.dev does not fully index Homebrew CVEs, or low GitHub stars / 404 / local_only is a review-priority signal rather than proof of malware. Replace the marker with [!WARNING] when high-severity CVEs or disabled/suspicious skill repos were found.>`

## 3. Compromise Timeline & Recent Context

- **Suspected Time of Compromise**: `<YYYY-MM-DD HH:MM:SS & correlated download/command, or "None identified">`
- **Recent Activity (Last `<N>` Days)**: `<count>` new persistence items, `<count>` installer downloads (`QuarantineEventsV2`), `<summary of verified dev tools & AI agent hooks/MCP servers>`.
- **Package Inventory & Updates *(include whenever the package audit ran — on by default in the full scan; omit only when `--no-packages` was requested)***: `<installed counts by ecosystem, pending macOS updates, outdated package summary, and Homebrew OSV coverage caveat>`.

## 4. Recommended Next Steps *(Read-Only — No Changes Made)*

> [!IMPORTANT]
> **Read-Only Scan**: 0 files modified, 0 services unloaded, 0 processes killed, and 0 credential files opened. Explicit confirmation is required before executing any remediation or hardening change. *(When `Full Disk Access=no`, note limited visibility into `~/Library` and other TCC-protected areas.)*

1. **Immediate Remediation** *(requires your confirmation before any action)*: `<specific files/plists/processes to remove, or "No remediation required.">`
2. **Credential Rotation**: `<which keys/passwords to rotate if compromised, or hygiene advice for any plaintext rc variable names spotted>`
3. **Optional Hardening**: `<e.g., grant Full Disk Access for deeper ~/Library coverage, fix relative $PATH entry, re-sign/reinstall broken vendor bundle, etc.>`

> [!TIP]
> Save a clean JSON baseline (`python3 scripts/scan.py --format json > baseline.json`) for future `--diff` drift detection, grant Full Disk Access for deeper `~/Library` coverage, enable FileVault / Application Firewall, update outdated packages, and pin `npx`/`uvx` versions where possible.
```

### 4. Offer Next Steps (After the Report Is Rendered)

Do **not** execute any remediation until the user explicitly confirms.

- **Strict order (report first, choices second)**: Always finish rendering the
  full Section 3 Scan Report in the reply first—when using inline HTML (e.g.,
  Orca Chat Visuals), write the HTML file and emit the embed directive (e.g.,
  `::orca-visual{file="..." title="..."}`) in the final assistant message so
  the user actually sees the report immediately.
- **Do NOT block delivery with `ask` / `ask_question` / `AskUserQuestion`**:
  Writing the HTML file does **not** display it; blocking choice tools stall
  the turn before the embed or Markdown report renders. Append 2–4 tailored,
  read-only-first follow-up options as plain text right below the report.
- **Never offer checks that already ran**: The default full scan already ran
  `--deep`, `--packages`, `--check-skill-repos`, and same-turn read-only triage
  of flagged items. Do **not** ask the user whether to run those unless they
  explicitly opted out (`--no-deep`, `--no-packages`, `--no-skill-repos`) or
  ran offline / `--strict-privacy` and want the skipped online portion. Offer
  only genuinely post-report options, e.g. *Done — no further action*, *Review
  / confirm specific hardening or remediation steps*, *Save JSON baseline for
  future `--diff`*, or *Widen recent context to `--since-days 30`* when useful.
- **When to use an interactive choice tool**: Only in a **subsequent** turn
  after the report has already been shown (e.g., if the user wants to pick
  among follow-up checks or must explicitly confirm remediation actions), or
  before scanning if privacy mode is genuinely ambiguous.

### 5. Incident Response & Containment Guide *(Only If Active Compromise Is Found)*

> [!CAUTION]
> **Contain before cleanup — never rotate credentials on a potentially compromised Mac.** Remain strictly read-only until the user explicitly confirms every mutating step. Disconnect Wi-Fi / Ethernet first if active exfiltration, C2 listeners, or a running implant is present, preserve SHA-256 hashes and timestamps, unload LaunchAgents/LaunchDaemons before deleting plists, and rotate credentials only from a separate clean device.

Still **read-only until the user explicitly confirms** every destructive step.
When a scan reveals confirmed `HIGH` active malware or infostealer exfiltration,
recommend containment in this exact order:

1. **Isolate before deleting**: If active exfiltration, C2 listeners, or a
   running implant is present, advise disconnecting Wi-Fi / Ethernet first so
   additional data cannot leave the host while preserving evidence.
2. **Preserve triage evidence**: Record flagged binary SHA-256 hashes, file
   paths, timestamps, and the `±30m` timeline before removing artifacts.
3. **Safe macOS removal order (only after explicit confirmation)**:
   - Unload LaunchAgents/LaunchDaemons cleanly (`launchctl bootout gui/<uid>
     <plist>` or `sudo launchctl bootout system <plist>`) **before** deleting
     the plist so `KeepAlive` does not immediately respawn the implant.
   - Terminate the remaining PID(s), remove the implant binary/staging folder,
     and clean any injected lines in shell rc files, Git config, Python `.pth`,
     or AI agent hooks/MCP configs.
   - Have the user verify **System Settings → General → Login Items &
     Extensions** and `profiles list` for rogue BTM entries or MDM profiles.
4. **Rotate credentials from a separate clean device**: Never rotate passwords
   or API keys on a Mac that may still have an active implant. Prioritize:
   macOS login / Apple Account password (especially if a fake `osascript`
   prompt or `dscl -authonly` ran), browser-saved passwords & active web
   sessions (revoke cookies), SSH keys, cloud/CLI tokens (AWS, GCP, GitHub,
   npm, PyPI), password-manager vaults, and crypto wallets.
