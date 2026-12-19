# macos-security-scan-skill

A read-only Antigravity Skill (and standalone CLI triage script) for auditing a macOS execution environment for information-stealing malware indicators (such as AMOS / Atomic Stealer).

## Why a Script + Skill?

Most steps in a macOS security scan (listing LaunchDaemons/LaunchAgents, verifying `codesign` signatures, checking hidden executables in `~`, scanning shell history, querying `QuarantineEventsV2`) are deterministic. Running them in a single Python standard-library script:

- **Saves tokens** by printing a compact summary plus only flagged anomalies (rather than dumping hundreds of lines of clean `codesign` output).
- **Enforces read-only safety in code** — never opens password/credential files (`.pass`, `.netrc`, etc.) and automatically redacts secret values from shell rc/history output.
- **Lets the AI focus on judgment** — evaluating unrecognized developer signatures, domains, script-based services, and timeline context.

## Directory Structure

```text
macos-security-scan-skill/
├── SKILL.md          # Antigravity Skill instructions
├── scripts/
│   └── scan.py       # Read-only macOS triage script (Python 3 stdlib only)
└── README.md
```

## Manual Usage

```bash
# Standard compact scan (Checks 1, 2, 4; auto-runs Check 3 timeline if anomalies found)
python3 scripts/scan.py

# Include all clean/verified entries
python3 scripts/scan.py --verbose

# JSON output
python3 scripts/scan.py --format json

# Manual timeline + QuarantineEventsV2 scan around a timestamp or file
python3 scripts/scan.py --around "2026-12-19 10:30:00" --window 30
python3 scripts/scan.py --file ~/.somefile
```

## Global Installation (Antigravity)

Symlink this repository into your global Antigravity skills directory:

```bash
ln -s ~/SourceCodes/macos-security-scan-skill ~/.gemini/config/skills/macos-security-scan
```
