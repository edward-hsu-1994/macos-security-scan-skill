<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <img src="assets/wordmark.svg" alt="macOS Security Scan Skill" height="56">
  </picture>
</p>

<p align="center">
  Read-only, secret-safe macOS infostealer &amp; developer-toolchain security audit skill for Intel and Apple Silicon Macs.
</p>

<p align="center">
  English · <a href="README.zh-TW.md">繁體中文</a>
</p>

---

A read-only, secret-safe AI Agent Skill and standalone CLI triage script (`v2.6.1`) for auditing any Intel (`x86_64`) or Apple Silicon (`arm64`) Mac (macOS 10.15+) against information-stealing malware (AMOS / Atomic Stealer, Banshee, Poseidon, ClickFix droppers), developer / AI-agent supply-chain tampering, and installed AI Agent Skills (scripts, binaries, symlinks, `SKILL.md`). A bare `python3 scripts/scan.py` runs the **full scan in one pass**: deep strict `codesign` verification of running `/Applications` processes (`--deep`), local package inventory with CVE/update auditing (`--packages`), and GitHub repository provenance/star checks for installed skills (`--check-skill-repos`) are all enabled by default; opt out with `--no-deep`, `--no-packages`, or `--no-skill-repos`, or keep everything local with `--offline` / `--strict-privacy`.

## Why a Script + Skill?

Most steps in a macOS security triage are deterministic. Running them in a parallelized Python 3.8+ standard-library script before handing structured findings to the AI agent:

- **Protects user secrets in code** — enforces a hard file-access gate (`_guard()`) so credential files are never opened, drops `env`/`headers`/secret values in memory, and scrubs free text before stdout reaches the LLM context.
- **Runs fast & saves tokens** — the core offline checks finish in ~2.5s via parallel `codesign` checks and magic-byte sniffing, emitting severity-ranked (`HIGH` / `MEDIUM` / `LOW`) findings instead of hundreds of lines of clean output; the default full scan overlaps package and skill-repository checks in the same parallel pass.
- **Lets the AI focus on judgment** — distinguishing self-updating vendor bundle quirks, signed daemon wrappers, and official installers from real infostealer persistence or PATH/toolchain hijacks.

## Zero-Secret-Leak Privacy Architecture

All file reads in [`scripts/scan.py`](./scripts/scan.py), [`scripts/packages.py`](./scripts/packages.py), and [`scripts/skill_repos.py`](./scripts/skill_repos.py) are enforced by AST-audited tests (`TestSourceAudit`) to go exclusively through five guarded readers (and `scan.py` is AST-verified to contain zero network client imports; `packages.py` / `skill_repos.py` have zero direct file opens):

1. **Tier 1 — Credential Stores (Never Opened, Symlink- & APFS-Case-Aware)**
   `is_sensitive_path()` resolves symlinks first, normalizes case for case-insensitive APFS, and blocks `open()` on SSH, AWS, GPG, kube, Docker, Azure, gcloud, GitHub CLI, 1Password/op, cloud CLIs (`doctl`, `fly`, `wrangler`, `vercel`, `netlify`, `supabase`, `stripe`, `ngrok`, `rclone`), keychains, cookies, Safari/Chrome/Brave/Edge/Arc/Firefox profiles, password managers, crypto wallets, `.env*`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `.boto`, `.s3cfg`, `auth.json`, `*credentials*`, `*secret*`, `.pass`, `.username`, `*.pem`, `*.key`, `*.p12`, `*.kdbx`, and `/etc/kcpassword`. Only `lstat` metadata is inspected.
2. **Tier 2 — Mixed Configs (In-Memory Structural Parse + Redaction)**
   Files that may incidentally contain secrets (shell rc files, shell history, LaunchD plists/scripts, Git config, AI agent / MCP configs, process arguments) only emit allowlisted structural fields (`EnvironmentVariables` keys only, MCP `command`/`args`/sanitized `url` without `env` or `headers`, variable names only for plaintext rc exports). Free text passes through multi-layer `redact()` scrubbing (known token prefixes, `KEY=VALUE`, CLI flags, positional password commands like `dscl -authonly` / `security -w` / `curl -u`, URL userinfo & query tokens, and high-entropy token scrubbing).
3. **`--strict-privacy` Mode**
   Skips all Tier-2 text reads, process arguments, and `QuarantineEventsV2` download history entirely, running purely on filesystem metadata, code signatures, and binary magic bytes.
4. **No Secret-Dumping Subprocesses or Prompts**
   Never runs `env`, `printenv`, `security find-*`, `sfltool`, or broad `defaults read`, forces `/dev/null` user configs on any fallback package CLI so `~/.npmrc` / `~/.pypirc` are never touched, and binds `stdin=/dev/null` on every subprocess.
5. **Allowlisted HTTPS Package Boundary (`--packages`, on by default)**
   `scripts/scan.py` itself has **zero network imports**; the default full scan lazily loads `scripts/packages.py`, which queries an AST-enforced allowlist of HTTPS endpoints (`api.osv.dev`, `formulae.brew.sh`, `pypi.org`, `registry.npmjs.org`, `crates.io`, `rubygems.org`, `proxy.golang.org`) sending strictly `(ecosystem, package_name, version)` — never paths, usernames, hostnames, or configs. `--no-packages` skips the package check entirely; `--offline` or `--strict-privacy` runs it local-only (`offline` / `strict-privacy-offline` mode) and forces 100% zero outbound network calls, as does `--no-packages --no-skill-repos`.
6. **GitHub Repository Provenance Boundary (`--check-skill-repos`, on by default)**
   Local skill provenance (`.git/config`, skill lockfiles, `package.json`, `SKILL.md` frontmatter) is extracted offline with zero secrets. In the default full scan (unless `--offline` or `--strict-privacy`), `scripts/skill_repos.py` sends unauthenticated `GET https://api.github.com/repos/{owner}/{repo}` requests — an AST-enforced exact host allowlist (`api.github.com`, including redirects), zero tokens (`GITHUB_TOKEN` / `~/.config/gh` are never read), no `Authorization` header, 8s timeout, and 512 KiB response cap. `--no-skill-repos` skips the check entirely; `--offline` or `--strict-privacy` keeps it local-only (`offline` / `strict-privacy-offline` mode) with zero network calls.

## Universal Cross-macOS Portability

- **macOS 10.15+ & Python 3.8+ stdlib only** — zero third-party packages; includes a built-in TOML fallback when Python `<3.11` lacks `tomllib`, and auto-detects whether older `codesign` supports `--check-notarization`.
- **Apple Silicon (`arm64`), Intel (`x86_64`), and Rosetta 2** — inspects Mach-O header CPU slices directly so unsigned `x86_64` package-manager/compiler binaries on Intel or Rosetta are not falsely flagged as tampered `arm64` binaries.
- **Works without Xcode Command Line Tools & triggers zero GUI popups** — checks `xcode-select -p` before invoking `/usr/bin/git` (falling back to a pure-Python `.gitconfig` parser so `xcrun` never pops up an install dialog) and avoids TCC-gated folders like `~/Downloads` (using `QuarantineEventsV2` instead).
- **Broad ecosystem support** — Apple Silicon & Intel Homebrew (`/opt/homebrew` & `/usr/local`, verified via `INSTALL_RECEIPT.json`), MacPorts (`/opt/local`, verified via `macports.conf`), Conda/Miniforge (`conda-meta`), Nix, Setapp, `uv`, `cargo`, `go`, `nvm`/`fnm`/`mise`/`asdf`/`pyenv`.
- **`sudo`, Headless SSH & Multi-Locale Ready** — resolves `SUDO_USER` when run under `sudo` (so `~` and `gui/<uid>` target the real user instead of `/var/root`), falls back from `gui/<uid>` to `user/<uid>` on headless SSH Macs, and forces `LC_MESSAGES=C` for locale-independent CLI parsing while preserving UTF-8 paths.

## Scan Coverage

| Check | What Is Audited |
| :--- | :--- |
| **0. Baseline, Network & Coverage** | SIP, Gatekeeper, FileVault, Application Firewall, XProtect version, Full Disk Access detection, auto-login (`kcpassword` existence), `/Library/Managed Preferences` forced browser policies, `/etc/hosts` domain hijacks, active system proxies (`scutil --proxy`), custom Admin Trust Settings Root CAs, active System/Network Extensions |
| **1. Persistence** | LaunchDaemons & LaunchAgents (hidden plists, user-writable root services, `DYLD_*` injection, `ProgramArguments`, wrapper launchers like `open`/`nohup`/`arch`, shebangless interpreter scripts, Apple impersonation, script `exec` target verification, safe `launchctl` state & plist-less running job cross-check), app-bundled `SMAppService` binary signatures & LoginItems, `PrivilegedHelperTools`, `SecurityAgentPlugins`, system-wide browser External Extensions, LoginHook/LogoutHook, StartupItems, `crontab`, user/system shell rc files (`$ZDOTDIR`, Fish `conf.d`, conditional `source`) |
| **2. Implants & Staging** | Known stealer dotfiles in `~` (metadata only), hidden executables & risky symlinks in `~`, loose executables & hidden subdirectories in `~/Library` & `~/Library/Application Support`, deep scan of `/private/tmp`, `/private/var/tmp`, `/Users/Shared`, and per-user `$TMPDIR` for binaries, scripts, `.app` bundles, and copied browser/keychain/wallet data (`Login Data`, `Cookies`, `key4.db`, `wallet.dat`) |
| **3. Running Processes** | Processes running from temp dirs, `/Users/Shared`, mounted `/Volumes/*` DMGs, or hidden paths without trusted signatures (including executables deleted from disk while running), untrusted processes listening on TCP ports (`lsof`), strict `codesign --verify --strict` for running `/Applications` (enabled by default; disable with `--no-deep`); live `osascript` password dialogs or Apple Notes/shell exfil, `dscl -authonly`, `curl` archive/stdin uploads, reverse shells, keychain dumps |
| **4. Toolchain & AI Agents** | Timestamped `zsh` / `bash` / `fish` history (ClickFix `pbpaste \| sh`, `base64 -d \| sh`, reverse shells, quarantine bypasses, `curl \| sh`), `$PATH` & `/etc/paths.d/*` hygiene & shadowing of protected commands (including inactive interactive-shell bin dirs), dev tool `codesign` + notarization + Homebrew `INSTALL_RECEIPT.json` verification + unmanaged script wrappers, Python `site-packages/*.pth` startup execution, Git global hooks / `fsmonitor` / credential helpers, Claude / Codex / Cursor / Gemini / Antigravity / Zed / Continue / VS Code hooks & MCP configs (incl. interpreter-run scripts, Mach-O binaries, plaintext `http://` MCP URLs, unpinned `npx`/`uvx`), and installed **AI Agent Skills** discovered under standard agent/plugin directories plus repeatable `--skill-dir <path>` (realpath-deduplicated): script static audit (download-exec, obfuscated exec, credential/keychain access, persistence/config tampering, network exfiltration, insecure HTTP), untrusted Mach-O binaries, dangerous symlinks, `SKILL.md` hidden Unicode/bidi, risky commands, and prompt-injection cues; local GitHub provenance from `.git/config`, lockfiles, `package.json`, and frontmatter (self-scanner repo skipped from false-positive script/doc findings) |
| **5. Timeline** | Recent (14-day) persistence & installer `QuarantineEventsV2` summary (including URL-less browser quarantine events accounted per agent) and recently quarantined `/Applications` app bundles via zero-TCC `com.apple.quarantine` xattr metadata (with redacted `WhereFroms` in standard mode), plus automatic `±30m` filesystem + shell history + `QuarantineEventsV2` timeline on `HIGH` findings (or manual `--around` / `--file`) |
| **6. Package Audit (`--packages`, on by default; disable with `--no-packages`)** | Read-only inventory across Homebrew (Cellar & Caskroom, dual-arch), macOS `softwareupdate` & `/Applications` / `mas`, Python (`pip`, `pipx`, `uv tool`), Node (`npm`, `pnpm`, `bun`), Rust (`cargo`), Go (`go version -m` + `stdlib`), MacPorts, Conda, and RubyGems; OSV.dev batch CVE checks (with pure-stdlib CVSS v3 scoring), Homebrew `deprecated`/`disabled` lifecycle checks (noting OSV.dev does not fully index Homebrew CVEs), and available version updates. `--offline` / `--strict-privacy` runs it local-only (`offline` / `strict-privacy-offline` mode) with zero network calls |
| **7. Installed Agent Skills & GitHub Provenance (`--check-skill-repos`, on by default; disable with `--no-skill-repos` / `--no-check-skill-repos`)** | Deduplicated skill discovery across 16 standard macOS global skill directories, plugin-embedded skill trees (`~/.claude/plugins`, `~/.gemini/config/plugins`, `~/.codex/plugins`), and repeatable `--skill-dir` additions; offline provenance priority (`.git/config` → skill lockfile → `package.json` → `SKILL.md` frontmatter → `builtin`/`local_only`); unauthenticated `api.github.com` repository audit reporting stars/trust tiers (`>=500` high, `50–499` moderate, `10–49` low, `<10` very low), archived, disabled, 404/not-found, transferred, repo age, and escalating low-trust repos that also have static script/`SKILL.md` findings. `--offline` / `--strict-privacy` keeps it local-only with zero network calls |

## Report Delivery & Optional Host UI

The skill works in any terminal or AI client using the structured Markdown report template in [`SKILL.md`](./SKILL.md), and automatically takes advantage of richer host UI tools when available:

- **Live progress checklist** — tracks scan, triage, and report-delivery steps when supported by the host.
- **Inline interactive HTML report** — preferred when supported (for example, Orca Chat Visuals), using [`report-example.html`](./report-example.html) strictly as a layout reference and adapting sections to actual findings without duplicating the report in Markdown text.
- **GFM Alerts** — Markdown reports use native **GitHub Flavored Markdown Alerts** (`[!NOTE]`, `[!TIP]`, `[!IMPORTANT]`, `[!WARNING]`, `[!CAUTION]`) selectively (2–4 per report, never consecutive or nested) for verdicts, coverage caveats, read-only boundaries, hardening tips, and containment warnings; they render natively in Orca Chat and GitHub and fall back cleanly to plain-Markdown blockquotes in terminals.
- **Non-blocking delivery** — never calls blocking interactive choice tools (`ask`, `ask_question`, `AskUserQuestion`) in the same turn that generates or renders the report; appends 2–4 read-only-first next-step options in plain text below the report, reserving blocking prompts for ambiguous pre-scan privacy mode, post-report follow-up turns, or remediation confirmation.

## Directory Structure

```text
macos-security-scan-skill/
├── .github/
│   └── workflows/
│       └── ci.yml            # macOS CI workflow (unit tests, AST audit, smoke checks)
├── assets/
│   ├── wordmark.svg          # Light-mode wordmark
│   └── wordmark-dark.svg     # Dark-mode wordmark
├── SKILL.md                  # AI Skill instructions, report template, host UI rules & zero-secret rules
├── report-example.html       # Anonymized inline HTML report layout example
├── scripts/
│   ├── scan.py               # Read-only macOS full-scan triage script (zero network imports; Python 3.8+ stdlib only)
│   ├── packages.py           # Lazy-loaded package inventory, OSV.dev CVE & update auditor (default; --no-packages to skip)
│   └── skill_repos.py        # Lazy-loaded GitHub provenance & star auditor (default; --no-skill-repos to skip; api.github.com only)
├── tests/
│   ├── test_scan.py          # Unit tests & AST file-access / offline-boundary privacy audits (incl. Agent Skills)
│   ├── test_packages.py      # Offline mocked unit tests for collectors, CVSS v3, OSV & updates
│   └── test_skill_repos.py   # Offline mocked unit tests for GitHub allowlist, star tiers, statuses & local provenance checks
├── LICENSE                   # MIT License
├── README.md                 # English documentation
└── README.zh-TW.md           # Traditional Chinese documentation
```

## Manual Usage

```bash
# Full scan by default: deep app codesign + packages + skill-repos + 14-day window
python3 scripts/scan.py

# Full local scan with zero outbound network queries (packages/skill-repos run local-only)
python3 scripts/scan.py --offline

# Maximum privacy: local metadata/signatures only and zero outbound network queries
python3 scripts/scan.py --strict-privacy

# Fast core-only offline triage (~2.5s)
python3 scripts/scan.py --no-deep --no-packages --no-skill-repos

# Opt out of individual default checks
python3 scripts/scan.py --no-deep
python3 scripts/scan.py --no-packages
python3 scripts/scan.py --no-skill-repos

# Include full clean inventories and all LOW findings
python3 scripts/scan.py --verbose

# Structured JSON output (also usable as a baseline snapshot for --diff)
python3 scripts/scan.py --format json > baseline.json

# Read-only diff against a previous baseline JSON snapshot
python3 scripts/scan.py --diff baseline.json

# Include extra runtime/workspace skill directories (repeatable)
python3 scripts/scan.py --skill-dir ./workspace/.agents/skills
python3 scripts/scan.py --skill-dir ~/.claude/skills --strict-privacy

# Widen the recent persistence/download window (default: 14 days)
python3 scripts/scan.py --since-days 30

# Skip automatic ±30m timeline expansion on HIGH findings
python3 scripts/scan.py --no-auto-timeline

# Targeted timeline + QuarantineEventsV2 lookup around a timestamp or file
python3 scripts/scan.py --around "2026-12-19 10:30:00" --window 30
python3 scripts/scan.py --file ~/.somefile

# Run the unit test & privacy audit suite
python3 -m unittest discover -s tests -v
```

## Global Installation

> [!IMPORTANT]
> **Verify trust before installing any Skill.** Always confirm that a Skill comes from a trusted source before installing or enabling it—including this repository. You can also ask your AI assistant to review its `SKILL.md` and bundled scripts read-only beforehand to inspect what commands it runs and verify there is no unexpected behavior.

Works in any AI client that supports the `SKILL.md` convention. Symlink this repository into your client's global skills directory:

```bash
# Shared agent skills directory
ln -s ~/SourceCodes/macos-security-scan-skill ~/.agents/skills/macos-security-scan

# Antigravity
ln -s ~/SourceCodes/macos-security-scan-skill ~/.gemini/config/skills/macos-security-scan
```
