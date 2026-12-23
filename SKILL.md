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
security audit using [`scripts/scan.py`](./scripts/scan.py), optionally author a
schema-validated triage overlay (`triage.json`), and render the final report with
[`scripts/render_report.py`](./scripts/render_report.py).

The agent **never hand-authors HTML, CSS, or JavaScript**. The renderer owns every
label, layout, section slot, severity metric, and GFM alert. The agent owns only
security judgment and the triage overlay prose.

## Non-Negotiable Rules

1. **Read-only throughout**: Do NOT modify, create, chmod, or delete any file,
   unload/stop any service, kill any process, or execute remediation on the
   **audited system** until the user explicitly confirms.
   - Producing workflow artifacts — `scan.json`, `triage.json`, and the rendered
     report — inside `$ORCA_CHAT_SCRATCH_DIR` (when running in Orca) or at an
     explicit `--output` path is permitted and is not a system modification.
   - stdout/stdin pipelines (`scan.py | render_report.py`) are equally valid when
     no scratch folder is available.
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
   all relevant read-only follow-ups in the same turn before rendering the report.
4. **Never edit `report-example.html` by hand**: it is a generated artifact.
   Regenerate it only with `scripts/render_report.py` from the two fixtures in
   `tests/fixtures/` (see `README.md`).

## Deterministic Report Pipeline

```text
scripts/scan.py --format json
        |
        v
scan.json ───────────────┐
                         ├──▶ render_report.py: validate + redact + normalize + finding keys
optional triage.json ────┘
                                      |
                                      v
                        deterministic ReportView
                            |                  |
                            v                  v
                    locked inline HTML   locked GFM Markdown
```

Renderer contract (`scripts/render_report.py`, Python 3.8+ stdlib only, zero
network imports, zero subprocesses, zero third-party packages):

- `--scan-json PATH` (default `-` = stdin) and optional `--triage-json PATH`
  (`-` is not accepted)
- `--format {html,markdown}` (default `html`)
- `--lang {en,zh-TW}` (default `en`); when triage is supplied its `language`
  must exactly match
- `--output PATH` (default `-` = stdout); HTML must end in `.html`, Markdown in
  `.md` or `.markdown`; the parent directory must already exist
- `--title TEXT` (1–120 code points after trimming) overrides only the visible
  document title
- `--version` prints `2.7.0`

Exit codes: `0` success, `2` usage error, `3` input I/O/size/sensitive-path
refusal, `4` JSON syntax/schema/contract error, `5` output I/O/alias/suffix/
sensitive-path/500 KiB budget error.

### No-Triage Mode Is First-Class

Omitting `--triage-json` is fully supported. The renderer then uses deterministic
defaults: verdict `Needs Manual Review` when any HIGH or MEDIUM finding exists,
otherwise `No Compromise Detected` (LOW-only findings remain hygiene notes);
confidence is `Low` when strict privacy is enabled, Full Disk Access is not
known `True`, any check/package/skill-repo error exists, or Tier-2 items were
skipped, otherwise `Medium`; triage prose uses locked localized templates. The
renderer never auto-declares `Likely Compromised`—that verdict requires an
explicit triage overlay.

### Triage Overlay Schema (`triage.json`)

The agent may author only schema-valid triage JSON. Unknown properties, `null` in
place of omitted fields, duplicate assessment keys, wrong types, unsupported
enums, or a language mismatch are rejected with exit code 4. A schema-valid
assessment whose `finding_key` is not present in the current scan is ignored with
a deterministic warning and rendered as a stale-triage note.

```json
{
  "schema_version": 1,
  "language": "en",
  "verdict": "Needs Manual Review",
  "confidence": "Medium",
  "verdict_summary": "One or more findings require manual review.",
  "confidence_reason": "Full Disk Access was unavailable and two MEDIUM findings remain unresolved.",
  "suspected_compromise_time": "None identified",
  "finding_assessments": [
    {
      "finding_key": "f_<64 lowercase SHA-256 hex characters>",
      "disposition": "needs_review",
      "assessment": "Explain why this is malicious, suspicious, benign, or unresolved.",
      "recommended_action": "Read-only-first next action; never an automatically executed command."
    }
  ],
  "recommended_next_steps": {
    "immediate_remediation": ["Specific artifact or manual action requiring confirmation."],
    "credential_rotation": ["Specific credential class and safe rotation location."],
    "optional_hardening": ["Specific non-urgent hardening action."]
  }
}
```

Field rules:

- `schema_version`: required integer `1` (booleans rejected).
- `language`: required `en` or `zh-TW`; must match `--lang`.
- `verdict`: optional exact enum `No Compromise Detected`, `Needs Manual Review`,
  `Likely Compromised`.
- `confidence`: optional exact enum `High`, `Medium`, `Low`.
- `verdict_summary` ≤ 1,200 code points; `confidence_reason` ≤ 600;
  `suspected_compromise_time` ≤ 300; each must be a non-empty string when present.
- `finding_assessments`: optional array ≤ 2,000 entries, unique keys matching
  `^f_[0-9a-f]{64}$`. Each entry requires a non-empty `assessment` (≤ 4,000 code
  points); optional `disposition` enum `malicious`, `suspicious`, `needs_review`
  (default), `likely_benign`, `benign`, `informational`; optional
  `recommended_action` (≤ 2,000 code points).
- `recommended_next_steps`: optional object with only `immediate_remediation`,
  `credential_rotation`, `optional_hardening`; each ≤ 20 non-empty strings of at
  most 1,000 code points. Input order is retained as priority order.

Use the `finding_key` values already emitted in the scan JSON (`finding()` adds
them; older scan JSON is keyed by the identical algorithm). Keys depend only on
`check`, `code`, `path`, and `title`—not on severity, timestamps, detail order,
array order, or process randomness.

## Report Structure & Determinism

The renderer emits a fixed structure in both languages and both formats:

1. Header & verdict banner (metadata order fixed: scanner version, scan time,
   duration, hostname, macOS version/architecture, user/root, privacy mode)
2. KPI strip: exactly four cards — `HIGH`, `MEDIUM`, `LOW`, localized
   `Credentials Opened` (always `0`; refused credential paths are shown under
   coverage)
3. Scan Coverage strip
4. Baseline Diff (conditional, unnumbered, immediately after Coverage whenever
   `diff` exists, including error/no-change states)
5. Section 1: System Security Baseline (10 fixed rows; missing values show
   localized `Unknown`)
6. Section 2: Findings (filter pills, search, HIGH/MEDIUM cards, collapsible LOW
   notes, stale-triage and truncation notes)
7. Section 3: Agent Skills & GitHub Provenance
8. Section 4: Package Inventory & Updates
9. Section 5: Timeline & Recent Context
10. Section 6: Recommended Next Steps (read-only boundary notice + the three
    structured lists)
11. Section 7: Incident Response & Containment Guide (only for internal verdict
    `Likely Compromised`, after Section 6)

Sections 1–6 always render, including empty and opted-out states. The canonical
severity metric string is exactly `HIGH: X | MEDIUM: Y | LOW: Z`; abbreviated or
mixed-case forms are forbidden. Counts are recomputed from findings, never trusted
from `scan.summary`. HTML and Markdown share one normalized view model, so counts,
verdicts, finding keys, sorting, and standard empty states cannot diverge.

- **HTML**: self-contained inline CSS/JS, restrictive CSP, no external resources,
  no `100vh`, no `:root` token overrides, paired fallbacks for every Orca CSS
  token, no outer padding/max-width/centering/card/border on `html`, `body`, or
  the outermost `<main>`, and a hard 500 KiB UTF-8 ceiling with deterministic
  per-section byte budgets and explicit omission counts.
- **Markdown**: locked GFM structure. Non-compromised reports contain exactly 3
  alerts (verdict `NOTE`/`WARNING`, `IMPORTANT`, `TIP`); compromised reports
  contain exactly 4 (verdict `CAUTION`, `IMPORTANT`, `TIP`, Section 7 `CAUTION`).
  Alerts are top-level, never nested or consecutive. Markers stay English in
  both languages.
- **Determinism**: no clocks, locale, timezone, randomness, environment reads, or
  filesystem metadata enter presentation. Identical inputs produce byte-identical
  output regardless of JSON key order, finding order, `PYTHONHASHSEED`, or `TZ`.
- **Privacy**: scanner strings pass through `scan.redact_known`; triage prose
  passes through `scan.redact`; the final document receives a `scan.redact_known`
  safety net after context-specific escaping. Sensitive scan/triage/output paths
  and input/output aliases are refused.

## Host UI & Orca Visual Delivery

This skill works in any terminal or AI client. When the host exposes Orca Chat
Visuals (`ORCA_CHAT_SCRATCH_DIR` is set), prefer delivering the rendered HTML as
an inline visual.

- **Keep workflow artifacts inside the chat scratch folder**:
  `ORCA_CHAT_SCRATCH_DIR` holds `scan.json`, `triage.json`, and the rendered
  HTML. When it is unset or unwritable, pipe JSON through stdin/stdout or write to
  an explicit `--output` path outside the audited system.
- **One complete HTML file per visual, direct child of the scratch folder, under
  500 KiB, new bare safe filename every run** (letters, digits, `.`, `_`, `-`,
  ending in `.html`; e.g. `macos-security-scan-7c1e.html`). Never reuse a prior
  filename and never pass a path to `::orca-visual`.
- **Do not hand-author HTML/CSS/JS** and do not adapt layout: the renderer's output
  already satisfies every Orca inline-visual constraint.
- **Exact lead-in before the embed (two sentences; do not repeat the report
  afterward)**:

  English:
  ```text
  Verdict: **<localized verdict>** (Confidence: <localized confidence>); **HIGH: X | MEDIUM: Y | LOW: Z**. The read-only scan opened **0 credential files**; the report below contains the full evidence and recommended next steps.
  ```

  Traditional Chinese:
  ```text
  判定：**<localized verdict>**（信心：<localized confidence>）；**HIGH: X | MEDIUM: Y | LOW: Z**。本次唯讀掃描開啟的憑證檔案數為 **0**；完整證據與後續建議請見下方報告。
  ```

- **Embed directive** (alone on its own line, outside code fences, bare filename
  only, localized report title):
  ```text
  ::orca-visual{file="macos-security-scan-<unique>.html" title="<localized report title>"}
  ```

- **After the embed**: retain only 2–4 concise plain-text, read-only-first
  follow-up options. Never duplicate the baseline table, findings list, or
  timeline in prose. Do **not** call a blocking question tool (`ask`,
  `ask_question`, `AskUserQuestion`) before the embed is delivered; use blocking
  prompts only for genuinely ambiguous pre-scan privacy mode, post-report
  follow-ups, or explicit remediation confirmation.
- **Fallback when inline HTML is unavailable**: render with
  `--format markdown --lang <en|zh-TW>` and output that document verbatim rather
  than writing a custom report.

## Procedure

### 1. Run the Portable Read-Only Scan Script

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
[ -n "$PY" ] || echo "ERROR: No Python 3.8+ runtime found (Xcode CLT not installed)."
```

Save the JSON evidence in the chat scratch folder when available, or pipe it:

```bash
RUN_DIR="${ORCA_CHAT_SCRATCH_DIR:-}"
if [ -n "$RUN_DIR" ] && [ -d "$RUN_DIR" ]; then
  "$PY" "$SKILL_DIR/scripts/scan.py" --format json > "$RUN_DIR/scan.json"
else
  "$PY" "$SKILL_DIR/scripts/scan.py" --format json | "$PY" "$SKILL_DIR/scripts/render_report.py" --format html --lang en
fi
```

**Full scan by default (single pass)**: a bare `scan.py` runs strict
`codesign --verify --strict` on running `/Applications` processes (`deep`), local
package inventory + CVE/update audit (`packages`), GitHub repository
provenance/star checks for installed Agent Skills (`skill-repos`), and the 14-day
timeline / `QuarantineEventsV2` context. Do not ask whether to add `--deep`,
`--packages`, or `--check-skill-repos`; they already ran. Use opt-out/privacy
flags only when the user explicitly requests them:

- `--strict-privacy`: metadata + signatures only; skips Tier-2 text reads,
  process arguments, and `QuarantineEventsV2`; forces package and skill-repo
  checks offline with zero outbound network calls.
- `--offline`: full local scan with zero outbound network queries.
- `--no-deep`, `--no-packages`, `--no-skill-repos`: disable one default check.
- `--skill-dir PATH`: repeatable extra runtime/workspace skill directories; pass
  every known directory on the **initial** scan command.
- `--diff PREV.json`, `--since-days N`, `--around`, `--file`, `--verbose` as
  described in `README.md`.

What `scan.py` checks:

- **0. Baseline, Network & Coverage**: SIP, Gatekeeper, FileVault, Application
  Firewall, XProtect, Full Disk Access, auto-login (`kcpassword` existence only),
  managed browser policies, `/etc/hosts` hijacks, active proxies, custom Admin
  Trust Root CAs, active System/Network Extensions.
- **1. Persistence**: LaunchDaemons/LaunchAgents (hidden plists, writable root
  services, `DYLD_*`, wrappers, shebangless scripts, Apple impersonation, `exec`
  chains, safe `launchctl` state, plist-less jobs), app-bundled `SMAppService`
  binaries & LoginItems, `PrivilegedHelperTools`, `SecurityAgentPlugins`,
  browser External Extensions, Login/Logout hooks, StartupItems, `crontab`, shell
  startup files.
- **2. Implants & Staging**: known stealer dotfiles (metadata only), hidden
  executables and risky symlinks in `~`/`~/Library`, deep scan of `/private/tmp`,
  `/private/var/tmp`, `/Users/Shared`, and per-user `$TMPDIR` for binaries,
  scripts, `.app` bundles, and staged browser/keychain/wallet copies (name-based,
  never opened).
- **3. Running Processes**: live executables from temp/Shared/DMG/hidden paths
  without trusted signatures, untrusted TCP listeners, strict `codesign` on
  running `/Applications` processes, `osascript` password dialogs, `dscl
  -authonly`, archive/stdin uploads, reverse shells, keychain dumps.
- **4. Developer Toolchain & AI Agents**: shell history, `$PATH` hygiene and
  shadowing, dev-tool signature/notarization/receipt verification, unmanaged
  script wrappers, Python `.pth` startup execution, Git config/hooks, AI agent
  hooks & MCP configs, and installed **AI Agent Skills** static auditing (scripts,
  Mach-O binaries, symlinks, `SKILL.md` cues) plus GitHub provenance/star checks
  (`>=500` high, `50–499` moderate, `10–49` low, `<10` very low; `archived`,
  `disabled`, `404`, `transferred`, `local_only`).
- **5. Timeline & Recent Context**: 14-day persistence and installer
  `QuarantineEventsV2` summary (including URL-less browser events), recently
  quarantined apps via zero-TCC `com.apple.quarantine` metadata, and automatic
  `±30m` timeline around HIGH findings (or manual `--around`/`--file`).
- **6. Package Inventory, CVE & Updates**: Homebrew, macOS `softwareupdate` and
  `/Applications`, Python, Node, Rust, Go, MacPorts, Conda, RubyGems; allowlisted
  HTTPS queries to OSV.dev / ecosystem registries; Homebrew lifecycle flags and
  available updates (OSV.dev does not fully index Homebrew CVEs).
- **7. Agent Skills & GitHub Provenance**: deduplicated skill discovery across
  standard macOS skill/plugin directories plus `--skill-dir`; offline provenance
  priority (`.git/config` → lockfile → `package.json` → `SKILL.md` frontmatter →
  `builtin`/`local_only`); unauthenticated `api.github.com` repository audit with
  zero tokens.

### 2. Automatic Read-Only Follow-Up Triage & Judgment

Complete relevant read-only follow-ups **automatically in the same turn, before
rendering**, without asking whether to run default checks:

- **Flagged executable binary**: inspect with read-only metadata/signature
  commands only (`codesign -dv --verbose=4`, `otool -L`, `xattr -l`, `stat -x`,
  `shasum -a 256`)—never open credential or Tier-2 user files.
- **Flagged Agent Skill / `SKILL.md`**: read flagged skill scripts and
  `SKILL.md` read-only. Review unverified / low-star / `404` / `local_only`
  third-party skills that ship scripts before trusting them. Distinguish genuine
  malice from legitimate security/devops tooling. Low stars or `local_only` are
  a review-priority signal, not proof of malware.
- **Suspicious `MEDIUM` timestamp**: run a read-only `--around` / `--file`
  timeline lookup if not already covered.
- **Cross-macOS judgment**: recognize self-updating vendor apps with valid
  Developer ID authority but broken resource seals; unsigned `x86_64`/Rosetta
  package-manager binaries vs. ad-hoc `arm64`; vendor launcher scripts that
  `exec` a validly signed binary; official CLI installers vs. `base64 -d | sh`
  or `pbpaste | sh`. Never suppress evidence: record the judgment in triage
  prose while keeping severity/counts as reported by the scanner.

### 3. Author the Optional Triage Overlay

Write `triage.json` inside `$ORCA_CHAT_SCRATCH_DIR` (preferred in Orca) or an
explicit scratch path. Use this template shape (no extra properties):

```json
{
  "schema_version": 1,
  "language": "en",
  "verdict": "Needs Manual Review",
  "confidence": "Medium",
  "verdict_summary": "One or more findings require manual review.",
  "confidence_reason": "Full Disk Access was unavailable and two MEDIUM findings remain unresolved.",
  "suspected_compromise_time": "None identified",
  "finding_assessments": [
    {
      "finding_key": "f_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "disposition": "likely_benign",
      "assessment": "Concrete explanation grounded in the evidence.",
      "recommended_action": "Read-only-first next action; never an automatically executed command."
    }
  ],
  "recommended_next_steps": {
    "immediate_remediation": ["Specific manual action requiring confirmation."],
    "credential_rotation": ["Specific credential class or a statement that none is indicated."],
    "optional_hardening": ["Specific non-urgent hardening action."]
  }
}
```

Rules:

- `language` must match `--lang` exactly.
- `verdict` is one of `No Compromise Detected`, `Needs Manual Review`,
  `Likely Compromised`; use `Likely Compromised` only for explicit evidence.
- `finding_key` values come from `scan.json`; assessment prose is not
  auto-translated and must match the overlay language.
- Triage changes judgment, prose, verdict, and next steps only. It never changes
  scanner evidence, severity, finding counts, coverage, or the credential KPI.
- The agent may omit `triage.json` entirely; deterministic defaults are complete.

### 4. Render the Report

Orca HTML visual (English or Traditional Chinese), with a new bare filename:

```bash
"$PY" "$SKILL_DIR/scripts/render_report.py" \
  --scan-json "$RUN_DIR/scan.json" \
  --triage-json "$RUN_DIR/triage.json" \
  --format html --lang en \
  --output "$RUN_DIR/macos-security-scan-<unique>.html"
```

Markdown pipeline through stdin/stdout:

```bash
"$PY" "$SKILL_DIR/scripts/scan.py" --format json | \
  "$PY" "$SKILL_DIR/scripts/render_report.py" --format markdown --lang zh-TW
```

Targeted/optional scan invocations:

```bash
"$PY" "$SKILL_DIR/scripts/scan.py" --around "YYYY-MM-DD HH:MM:SS" --window 30
"$PY" "$SKILL_DIR/scripts/scan.py" --file /path/to/suspicious/file
"$PY" "$SKILL_DIR/scripts/scan.py" --skill-dir /path/to/skills
"$PY" "$SKILL_DIR/scripts/scan.py" --diff /path/to/previous-baseline.json
"$PY" "$SKILL_DIR/scripts/scan.py" --since-days 30 --verbose
```

### 5. Deliver the Report

- **Orca inline visual**: emit the exact two-sentence localized lead-in, then the
  `::orca-visual{file="macos-security-scan-<unique>.html" title="<localized report title>"}`
  directive on its own line outside code fences, then 2–4 concise read-only-first
  follow-up options. Do not repeat report sections in prose. Do not call a
  blocking question tool before the embed.
- **Other clients / Markdown fallback**: output the renderer's Markdown verbatim
  (it already includes the GFM alerts and fixed sections), then 2–4 concise
  read-only-first options.
- **Never offer checks that already ran**: the default full scan already ran
  `--deep`, `--packages`, `--check-skill-repos`, and same-turn read-only triage.
  Offer only post-report options such as *Done — no further action*, *Review /
  confirm specific hardening or remediation*, *Save JSON baseline for future
  `--diff`*, or *Widen recent context to `--since-days 30`*.
- **Remediation requires explicit confirmation**: until the user confirms, remain
  read-only. When the report verdict is `Likely Compromised`, Section 7 of the
  rendered report already gives the fixed containment order (isolate before
  deleting, preserve hashes/timestamps, unload LaunchAgents/LaunchDaemons before
  removing plists, verify Login Items/configuration profiles, and rotate
  credentials only from a separate clean device); point to it rather than
  inventing a different sequence.
- **Generated example rule**: [`report-example.html`](./report-example.html) is
  produced only by `render_report.py` from
  `tests/fixtures/report_example_scan.json` and
  `tests/fixtures/report_example_triage.json`; never hand-edit it.
