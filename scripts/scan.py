#!/usr/bin/env python3
"""
macOS Execution Environment Security Scan (Read-Only) - v2

Deterministic, read-only triage for macOS infostealer indicators (AMOS / Atomic,
Banshee, Poseidon, Cuckoo, ClickFix-style droppers) and developer supply-chain
tampering:

  0. Baseline & coverage   SIP / Gatekeeper / FileVault / firewall / XProtect,
                           Full Disk Access, managed browser policies
  1. Persistence           LaunchDaemons/Agents (+ hidden plists, DYLD env,
                           ProgramArguments), app-bundled services,
                           PrivilegedHelperTools, login hooks, StartupItems,
                           crontab, shell startup files (+ files they source)
  2. Implants & staging    Known stealer artifacts / hidden executables in ~,
                           loose executables in ~/Library, deep scan of
                           /private/tmp, /private/var/tmp, /Users/Shared
                           (incl. copied browser/keychain data)
  3. Running processes     Executables running from temp / mounted DMGs /
                           hidden paths, fake password prompts, curl uploads,
                           plus strict `codesign --verify --strict` on running
                           /Applications processes (enabled by default; disable
                           with --no-deep)
  4. Developer toolchain   Shell history (with timestamps), dev tool signatures
                           (Mach-O + script wrappers), PATH hijack, git config
                           hooks, AI agent hooks / MCP servers
  4b. Installed Agent Skills
                           Discovery across standard macOS agent/plugin skill
                           directories plus repeatable --skill-dir paths;
                           static auditing of scripts, Mach-O binaries, symlinks
                           and SKILL.md; offline GitHub provenance extraction
  5. Timeline              Auto-triggered on HIGH findings (or manual): file
                           births, history commands, QuarantineEventsV2
  6. Packages              Local package inventory, CVE advisories (OSV.dev /
                           Homebrew lifecycle), pending macOS updates and
                           available version updates (enabled by default;
                           disable with --no-packages)
  7. Skill repositories    Unauthenticated GitHub provenance / star / repo
                           health checks for installed Agent Skills (enabled by
                           default; disable with --no-skill-repos)

FULL-SCAN-BY-DEFAULT
  A bare `python3 scripts/scan.py` runs every runnable check in one pass:
  `--deep`, `--packages`, and `--check-skill-repos` default to enabled
  (--since-days defaults to 14). Opt out with --no-deep, --no-packages,
  --no-skill-repos, or force all outbound queries local with --offline /
  --strict-privacy. The legacy opt-in flags (`--deep`, `--packages`,
  `--check-skill-repos`) remain accepted for backward compatibility.

PRIVACY & SAFETY GUARANTEES (enforced in code; covered by tests/test_scan.py)
  * Strictly read-only: never writes, deletes, chmods, unloads or kills.
  * scripts/scan.py itself imports zero network clients; package and skill-repo
    network modules are lazily loaded only when those checks run online.
  * Outbound HTTPS is limited to AST-enforced allowlists: scripts/packages.py
    (api.osv.dev, formulae.brew.sh, pypi.org, registry.npmjs.org, crates.io,
    rubygems.org, proxy.golang.org) sends only (ecosystem, package_name,
    version); scripts/skill_repos.py queries only unauthenticated
    api.github.com with zero tokens. --offline, --strict-privacy, or
    --no-packages --no-skill-repos guarantee zero outbound network calls.
  * Tier 1 - credential stores are NEVER opened: every file read goes through
    _guard(), which refuses SSH/AWS/GPG/kube/docker/gh/gcloud dirs, keychains,
    browser & wallet & password-manager profiles, .env/.netrc/.npmrc/.pypirc/
    .git-credentials, private keys, stealer dump files (.pass, .username) ...
    (symlinks are resolved before the check). Only lstat metadata is used.
  * Tier 2 - files that may *incidentally* contain a secret (shell rc/history,
    launchd scripts, git/agent configs, process arguments) are parsed in
    memory; only allowlisted structural fields are emitted (env/header values
    are never extracted) and all free text passes through redact().
    --strict-privacy skips Tier 2 entirely.
  * Final output passes through a last-line token scrubber (redact_known()).
  * Never runs secret-dumping commands (env, printenv, security find-*,
    defaults read <domain>, sfltool, raw launchctl print output).
  * Never prompts: stdin is /dev/null for every subprocess.

Python 3.8+ standard library only.
"""

from __future__ import annotations

import argparse
import atexit
import concurrent.futures
import ctypes
import datetime
import fnmatch
import functools
import hashlib
import json
import os
import platform
import plistlib
import pwd
import re
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Iterator

try:  # Python 3.11+
    import tomllib  # type: ignore
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore

VERSION = "2.7.0"


def _resolve_target_user() -> tuple:
    """Resolve (home_path, target_uid, target_user). Under `sudo`, target the invoking human user instead of /var/root."""
    euid = os.getuid()
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if euid == 0 and sudo_user and sudo_user != "root":
        try:
            pw = pwd.getpwnam(sudo_user)
            if pw.pw_dir and os.path.isdir(pw.pw_dir):
                return Path(pw.pw_dir), pw.pw_uid, sudo_user
        except KeyError:
            pass
    try:
        pw = pwd.getpwuid(euid)
        return Path(pw.pw_dir or Path.home()), euid, pw.pw_name
    except KeyError:
        return Path.home(), euid, os.environ.get("USER", str(euid))


HOME, TARGET_UID, TARGET_USER = _resolve_target_user()
HOME_S = str(HOME)
UID = os.getuid()

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"
SEV_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3}

STRICT_PRIVACY = False
_STATE_LOCK = threading.Lock()
_SKIPPED_TIER2: set = set()
_BLOCKED_READS: set = set()


def _reset_run_state() -> None:
    with _STATE_LOCK:
        _SKIPPED_TIER2.clear()
        _BLOCKED_READS.clear()


def _record_skipped_tier2(purpose: str) -> None:
    with _STATE_LOCK:
        _SKIPPED_TIER2.add(purpose)


def _record_blocked_read(path: str) -> None:
    with _STATE_LOCK:
        _BLOCKED_READS.add(path)


IO_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=12)
atexit.register(IO_POOL.shutdown, wait=False)


# ===========================================================================
# Privacy guard: the ONLY place in this file allowed to open files.
# ===========================================================================
SENSITIVE_HOME_DIRS = (
    ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".oci",
    ".password-store", ".terraform.d", ".electrum", ".bitcoin", ".ethereum",
    ".heroku", ".vercel", ".netlify", ".supabase", ".railway", ".fly",
    ".wrangler", ".ngrok2", ".m2", ".composer",
    ".config/gcloud", ".config/gh", ".config/op", ".config/hub",
    ".config/rclone", ".config/github-copilot", ".config/solana",
    ".config/doctl", ".config/fly", ".config/netlify", ".config/supabase",
    ".config/railway", ".config/wrangler", ".config/heroku", ".config/ngrok",
    ".config/stripe",
    ".local/share/keyrings", ".local/share/atuin",
    "Library/Keychains", "Library/Cookies", "Library/Mail", "Library/Messages",
    "Library/Safari", "Library/Accounts", "Library/Passes",
    "Library/Application Support/ngrok",
    "Library/Application Support/com.vercel.cli",
    "Library/Preferences/.wrangler",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Google/Chrome Beta",
    "Library/Application Support/Google/Chrome Canary",
    "Library/Application Support/Chromium",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/Firefox",
    "Library/Application Support/Arc",
    "Library/Application Support/Vivaldi",
    "Library/Application Support/com.operasoftware.Opera",
    "Library/Application Support/Yandex",
    "Library/Application Support/1Password",
    "Library/Application Support/Bitwarden",
    "Library/Application Support/KeePassXC",
    "Library/Application Support/Exodus",
    "Library/Application Support/atomic",
    "Library/Application Support/Electrum",
    "Library/Application Support/Ledger Live",
    "Library/Application Support/Coinomi",
    "Library/Application Support/Guarda",
    "Library/Application Support/Telegram Desktop",
    "Library/Application Support/discord",
    "Library/Application Support/Signal",
    "Library/Group Containers/2BUA8C4S2C.com.1password",
    "Library/Group Containers/group.com.apple.notes",
    "Library/Containers/com.apple.Notes",
)
SENSITIVE_ABS_PREFIXES = (
    "/Library/Keychains", "/private/var/db/dslocal", "/var/db/dslocal",
    "/private/etc/master.passwd", "/etc/master.passwd",
    "/private/etc/kcpassword", "/etc/kcpassword",
)
SENSITIVE_NAME_GLOBS = (
    ".netrc", ".npmrc", ".pypirc", ".git-credentials", ".pgpass", ".my.cnf",
    ".mylogin.cnf", ".pass", ".username", ".env", ".env.*", "*.env", ".envrc",
    ".vault-token", "credentials", "credentials.*", "auth.json",
    "oauth_creds.json", "google_accounts.json", "token.json", "tokens.json",
    ".credentials.json", "secrets.*", "*secret*", "id_rsa*", "id_dsa*",
    "id_ecdsa*", "id_ed25519*", "*.pem", "*.key", "*.p12", "*.pfx", "*.p8",
    "*.kdbx", "*.keychain", "*.keychain-db", "wallet.dat", "key3.db",
    "key4.db", "logins.json", "login data", "login data for account",
    "cookies", "cookies.sqlite", "web data", "local state", "*.ovpn",
    "kubeconfig", "kcpassword", "master.passwd",
    ".boto", ".s3cfg", ".smbcredentials", ".davfs2", "gradle.properties",
    "settings-security.xml", "*.jks", "*.keystore", "*.age", "age-keys.txt",
)


class SensitiveReadBlocked(PermissionError):
    """Raised when code attempts to open a Tier-1 credential path."""


def _path_candidates(path: Any) -> list:
    raw = os.path.abspath(os.path.expanduser(str(path)))
    cands = [raw]
    try:
        real = os.path.realpath(raw)
        if real != raw:
            cands.append(real)
    except OSError:
        pass
    return cands


def is_sensitive_path(path: Any, home: Any = None) -> bool:
    """True if `path` (or its symlink target) is a credential store we must never open.
    Uses case-folded comparisons so case-insensitive APFS aliases (e.g. ~/.SSH or ~/library/keychains) cannot bypass the guard."""
    home_s = os.path.abspath(str(home or HOME_S))
    sep = os.sep
    for cand in _path_candidates(path):
        name = os.path.basename(cand).casefold()
        if any(fnmatch.fnmatchcase(name, g) for g in SENSITIVE_NAME_GLOBS):
            return True
        cand_cf = cand.casefold()
        for d in SENSITIVE_HOME_DIRS:
            full_cf = os.path.join(home_s, d).casefold()
            if cand_cf == full_cf or cand_cf.startswith(full_cf + sep):
                return True
        for pre in SENSITIVE_ABS_PREFIXES:
            pre_cf = pre.casefold()
            if cand_cf == pre_cf or cand_cf.startswith(pre_cf + sep):
                return True
    return False


def _guard(path: Any) -> None:
    if is_sensitive_path(path):
        _record_blocked_read(str(path))
        raise SensitiveReadBlocked(str(path))


def _regular_size(path: Any) -> Any:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_size if stat.S_ISREG(st.st_mode) else None


def safe_read_head(path: Any, n: int = 512) -> Any:
    """Tier 1-safe binary sniff (magic bytes / shebang). Allowed in strict mode."""
    try:
        _guard(path)
    except SensitiveReadBlocked:
        return None
    if _regular_size(path) is None:
        return None
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return None


def safe_read_text(path: Any, max_bytes: int = 262144, purpose: str = "text", allow_in_strict: bool = False) -> Any:
    """Tier 2 read: may incidentally contain secrets; callers must only emit redacted fields."""
    if STRICT_PRIVACY and not allow_in_strict:
        _record_skipped_tier2(purpose)
        return None
    try:
        _guard(path)
    except SensitiveReadBlocked:
        return None
    if _regular_size(path) is None:
        return None
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes)
    except OSError:
        return None
    return data.decode("utf-8", errors="replace")


def safe_load_plist(path: Any, max_bytes: int = 8 * 1024 * 1024) -> Any:
    """Load a configuration plist. Returns None if unreadable/blocked; raises ValueError on parse error."""
    try:
        _guard(path)
    except SensitiveReadBlocked:
        return None
    size = _regular_size(path)
    if size is None or size > max_bytes:
        return None
    try:
        with open(path, "rb") as fh:
            return plistlib.load(fh)
    except OSError:
        return None
    except Exception as exc:  # plistlib.InvalidFileException, ExpatError, ...
        raise ValueError(str(exc)[:160]) from None


def safe_load_json(path: Any, purpose: str, max_bytes: int = 16 * 1024 * 1024, allow_in_strict: bool = False) -> Any:
    text = safe_read_text(path, max_bytes, purpose, allow_in_strict=allow_in_strict)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def safe_sha256(path: Any, max_bytes: int = 512 * 1024 * 1024) -> Any:
    """Hash an executable/implant for threat-intel lookup (never for credential files)."""
    try:
        _guard(path)
    except SensitiveReadBlocked:
        return None
    size = _regular_size(path)
    if size is None or size > max_bytes:
        return None
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def safe_query_sqlite(path: Any, sql: str, params: tuple) -> list:
    """Read-only SQLite query (used only for QuarantineEventsV2 download history)."""
    _guard(path)
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()

XATTR_NOFOLLOW = 0x0001
_LIBC_GETXATTR: Any = None
_LIBC_GETXATTR_LOADED = False


def _get_libc_getxattr() -> Any:
    """Lazily resolve macOS libc getxattr; returns None on non-darwin or failure."""
    global _LIBC_GETXATTR, _LIBC_GETXATTR_LOADED
    if _LIBC_GETXATTR_LOADED:
        return _LIBC_GETXATTR
    _LIBC_GETXATTR_LOADED = True
    if sys.platform != "darwin":
        return None
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        fn = libc.getxattr
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
                       ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
        fn.restype = ctypes.c_ssize_t
        _LIBC_GETXATTR = fn
    except Exception:
        _LIBC_GETXATTR = None
    return _LIBC_GETXATTR


def safe_getxattr(path: Any, attr: str, max_bytes: int = 16384) -> Any:
    """Read a macOS extended attribute without following symlinks (never for sensitive paths)."""
    try:
        _guard(path)
    except SensitiveReadBlocked:
        return None
    if sys.platform != "darwin":
        return None
    fn = _get_libc_getxattr()
    if fn is None:
        return None
    try:
        bpath = os.fsencode(str(path))
        battr = str(attr).encode("utf-8")
    except (TypeError, ValueError):
        return None
    try:
        size = fn(bpath, battr, None, 0, 0, XATTR_NOFOLLOW)
        if size < 0 or size > max_bytes:
            return None
        if size == 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        n = fn(bpath, battr, buf, size, 0, XATTR_NOFOLLOW)
        if n < 0 or n > max_bytes:
            return None
        return bytes(buf.raw[:n])
    except Exception:
        return None


# ===========================================================================
# Redaction
# ===========================================================================
_KNOWN_TOKEN_RES = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"\bsk-(?:ant-|proj-|or-|live-|test-)?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}"),
    re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}"),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}"),
    re.compile(r"\bnpm_[A-Za-z0-9]{30,}"),
    re.compile(r"\bpypi-[A-Za-z0-9_\-]{30,}"),
    re.compile(r"\bdop_v1_[a-f0-9]{40,}"),
    re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"),
]
_VAL = r"(?:\"[^\"]*\"|'[^']*'|[^\s'\";&|]+)"
_CONTEXT_RES = [
    # Authorization-style headers
    (re.compile(r"(?i)(\b(?:proxy-)?authorization\s*[:=]\s*)(?:(?:bearer|basic|token|digest)\s+)?" + _VAL), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\b(?:x-api-key|api-key|x-auth-token|x-goog-api-key|cookie|set-cookie)\s*[:=]\s*)" + _VAL), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\b(?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=\-]{8,}"), r"\1[REDACTED]"),
    # NAME=value / name: value for secret-looking names (segment-bounded to avoid PWD/SSH_AUTH_SOCK/TOKENIZERS_*)
    (re.compile(
        r"(?i)(\b(?!(?:PWD|OLDPWD|SSH_AUTH_SOCK|GPG_AGENT_INFO)\b)"
        r"(?!(?:[A-Z0-9]+[_.\-])*(?:PUBLIC[_.\-]?KEYS?|KEYMAPS?|KEYBIND\w*|KEYBOARD\w*|KEYCHAIN\w*)(?:[_.\-][A-Z0-9]+)*[\"']?\s*[=:])"
        r"(?:[A-Z0-9]+[_.\-])*"
        r"(?:API[_.\-]?KEYS?|SECRETS?|TOKENS?|PASSWORDS?|PASSWDS?|PASSPHRASES?|PRIVATE[_.\-]?KEYS?|"
        r"ACCESS[_.\-]?KEYS?|CLIENT[_.\-]?SECRETS?|AUTH[_.\-]?TOKENS?|CREDENTIALS?|BEARER|PAT|PWD|KEYS?)"
        r"(?:[_.\-][A-Z0-9]+)*[\"']?\s*[=:]\s*)" + _VAL),
     r"\1[REDACTED]"),
    # CLI flags & positional password commands (dscl -authonly, security -w/-p/-P, curl -u, sshpass -p, openssl -pass)
    (re.compile(
        r"(?i)((?:^|\s)--?(?:password|passwd|pass|pwd|token|api[-_]?key|secret|client[-_]?secret|"
        r"access[-_]?key|auth[-_]?token|private[-_]?key|oauth2[-_]?bearer|key)(?:=|\s+))" + _VAL), r"\1[REDACTED]"),
    (re.compile(r"(\bdscl\s+\S+\s+-authonly\s+\S+\s+)" + _VAL), r"\1[REDACTED]"),
    (re.compile(r"(\bdscl\s+\S+\s+-passwd\s+\S+\s+)" + _VAL + r"(?:\s+" + _VAL + r")?"), r"\1[REDACTED]"),
    (re.compile(r"(\bsecurity\s+(?:unlock-keychain|(?:add|find)-(?:generic|internet)-password|import)\b[^\n;|&]*?\s-[wpP]\s*)" + _VAL),
     r"\1[REDACTED]"),
    (re.compile(r"(\bsshpass\s+-p\s*)" + _VAL), r"\1[REDACTED]"),
    (re.compile(r"(\bcurl\b[^\n;|&]*?\s(?:-u|--user)(?:=|\s+))" + _VAL), r"\1[REDACTED]"),
    (re.compile(r"(\bopenssl\b[^\n;|&]*?\s-(?:pass|passin|passout)\s+pass:)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(\b(?:mysql\S*\s(?:.*\s)?-p|redis-cli\b[^\n;|&]*?\s-a\s+))" + _VAL), r"\1[REDACTED]"),
    # URL userinfo (both user:pass@ on any scheme and single-token@ on http/https) and secret query params
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.\-]*://)[^/\s:@'\"]+:[^/\s@'\"]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)(\bhttps?://)[^/\s@'\"]+@"), r"\1[REDACTED]@"),
    (re.compile(
        r"(?i)([?&](?:token|access_token|refresh_token|id_token|key|api_key|apikey|secret|password|pass|"
        r"sig|signature|auth|code|client_secret|x-amz-signature|x-amz-credential|x-amz-security-token)=)[^&\s'\"#]+"),
     r"\1[REDACTED]"),
]
_GENERIC_TOKEN_RE = re.compile(
    r"(?<![\w/.\-@:])(?=[A-Za-z0-9_\-+/=]*\d)(?=[A-Za-z0-9_\-+/=]*[A-Za-z])"
    r"[A-Za-z0-9_\-+=][A-Za-z0-9_\-+/=]{31,}(?![\w/.\-])"
)


def redact_known(text: str) -> str:
    """Prefix-specific token scrubber; safe to run over the whole report (paths/hashes untouched)."""
    for rx in _KNOWN_TOKEN_RES:
        text = rx.sub("[REDACTED]", text)
    return text


def redact(text: Any) -> str:
    """Aggressive redaction for free text (commands, args, script previews, rc lines, URLs)."""
    if text is None:
        return ""
    text = str(text)
    for rx, repl in _CONTEXT_RES:
        text = rx.sub(repl, text)
    text = redact_known(text)
    return _GENERIC_TOKEN_RE.sub("[REDACTED]", text)


def redact_url(url: Any) -> str:
    """Keep scheme://host/path only; drop credentials, query string and fragment."""
    if not url:
        return ""
    s = str(url)
    try:
        parts = urllib.parse.urlsplit(s)
    except ValueError:
        return redact(s)
    if not parts.scheme or not parts.netloc:
        return redact(s)[:200]
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    out = f"{parts.scheme}://{host}{redact(parts.path)}"
    if parts.query:
        out += "?[query-redacted]"
    return out[:300]


# ===========================================================================
# Generic helpers
# ===========================================================================
def fmt_ts(ts: Any) -> str:
    if ts is None:
        return "N/A"
    try:
        return datetime.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError, TypeError):
        return "N/A"


def run_cmd(cmd: list, timeout: int = 15) -> tuple:
    env = dict(os.environ)
    env["LC_MESSAGES"] = "C"  # deterministic English CLI output while preserving UTF-8 paths
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, errors="replace",
            timeout=timeout, stdin=subprocess.DEVNULL, env=env,
        )
        return res.returncode, res.stdout, res.stderr
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired:
        return -2, "", "timeout"
    except Exception as exc:  # pragma: no cover
        return -1, "", str(exc)


def run_user_cmd(cmd: list, timeout: int = 15) -> tuple:
    """Run a read-only user-scoped package CLI with credential-bearing config files disabled.
    Under `sudo` (euid == 0, TARGET_UID != 0), refuses to run user-writable binaries as root and
    drops privileges to TARGET_UID via `sudo -n -u` when executing system/root-owned package binaries.
    """
    if not cmd:
        return 127, "", "empty command"
    exe = os.path.realpath(cmd[0])
    actual_cmd = list(cmd)
    if UID == 0 and TARGET_UID != 0:
        try:
            st = os.stat(exe)
            if st.st_uid != 0 or (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
                return -3, "", "skipped user-writable binary while running as root"
        except OSError:
            return 127, "", "not found"
        actual_cmd = ["/usr/bin/sudo", "-n", "-u", TARGET_USER, "--"] + actual_cmd

    env = {
        k: v for k, v in os.environ.items()
        if not k.startswith(("NPM_CONFIG_", "PIP_INDEX_", "PIP_EXTRA_INDEX_", "UV_INDEX_"))
    }
    env["LC_MESSAGES"] = "C"
    env["HOME"] = HOME_S
    env["PIP_CONFIG_FILE"] = "/dev/null"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    env["NPM_CONFIG_USERCONFIG"] = "/dev/null"
    env["NPM_CONFIG_GLOBALCONFIG"] = "/dev/null"
    try:
        res = subprocess.run(
            actual_cmd, capture_output=True, text=True, errors="replace",
            timeout=timeout, stdin=subprocess.DEVNULL, env=env,
        )
        return res.returncode, res.stdout, res.stderr
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired:
        return -2, "", "timeout"
    except Exception as exc:  # pragma: no cover
        return -1, "", str(exc)


def finding_key(f: dict) -> str:
    """Stable deterministic finding identity for triage attachment (no index/time/severity/detail)."""
    identity = {
        "check": str(f.get("check") or ""),
        "code": str(f.get("code") or ""),
        "path": str(f.get("path") or ""),
        "title": str(f.get("title") or ""),
    }
    blob = json.dumps(identity, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "f_" + hashlib.sha256(blob).hexdigest()


def finding(severity: str, check: str, code: str, title: str, path: Any = None,
            time_epoch: Any = None, time_kind: str = "created", **detail: Any) -> dict:
    f: dict = {"severity": severity, "check": check, "code": code, "title": title}
    if path:
        f["path"] = str(path)
    f["finding_key"] = finding_key(f)
    if time_epoch:
        f["time"] = fmt_ts(time_epoch)
        f["time_epoch"] = time_epoch
        f["time_kind"] = time_kind
    clean = {k: v for k, v in detail.items() if v not in (None, "", [], {})}
    if clean:
        f["detail"] = clean
    return f


def compact_preview(text: str, limit: int = 300) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#") or ln.startswith("#!")]
    return redact(" ; ".join(lines))[:limit]


def birth(st: os.stat_result) -> Any:
    return getattr(st, "st_birthtime", None)


def pmap(fn: Any, items: list) -> list:
    return list(IO_POOL.map(fn, items)) if items else []


# ===========================================================================
# File classification & code signing
# ===========================================================================
MACHO_MAGICS = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}
FAT_MAGICS = {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"}


def sniff_kind(path: Any) -> str:
    """'macho' | 'script' | 'other' | 'missing' | 'blocked' (reads <=512 magic bytes only)."""
    if is_sensitive_path(path):
        return "blocked"
    if _regular_size(path) is None:
        return "missing"
    head = safe_read_head(path, 512)
    if not head:
        return "other"
    if head[:4] in MACHO_MAGICS:
        return "macho"
    if head[:4] in FAT_MAGICS:
        nfat = int.from_bytes(head[4:8], "big" if head[:2] == b"\xca\xfe" else "little")
        return "macho" if 0 < nfat < 40 else "other"  # CAFEBABE is also Java .class
    if head.startswith(b"#!"):
        return "script"
    return "other"


def macho_has_arm64(path: Any) -> bool:
    """True if a Mach-O file is arm64 or universal containing an arm64 slice (reads <=512 header bytes)."""
    head = safe_read_head(path, 512)
    if not head or len(head) < 8:
        return False
    CPU_ARM64 = 0x0100000C
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return int.from_bytes(head[4:8], "little") == CPU_ARM64
    if head[:4] in (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        return int.from_bytes(head[4:8], "big") == CPU_ARM64
    if head[:4] == b"\xca\xfe\xba\xbe":
        nfat = int.from_bytes(head[4:8], "big")
        if 0 < nfat < 40:
            for i in range(nfat):
                off = 8 + i * 20
                if off + 4 <= len(head) and int.from_bytes(head[off:off + 4], "big") == CPU_ARM64:
                    return True
    return False


TRUSTED_SIG = ("apple", "app_store", "developer_id")
_CODESIGN_HAS_NOTARIZATION: Any = True  # flipped to False on older macOS if flag is unsupported


@functools.lru_cache(maxsize=None)
def inspect_codesign(path: str, light: bool = False) -> dict:
    """codesign metadata + strict verification + notarization (Developer ID only).
    light=True skips verification (fast authority lookup)."""
    global _CODESIGN_HAS_NOTARIZATION
    info: dict = {
        "signed": False, "valid": False, "adhoc": False, "linker_signed": False,
        "identifier": None, "authorities": [], "team_id": None, "notarized": None, "error": None,
    }
    if is_sensitive_path(path):
        info["error"] = "skipped_sensitive_path"
        return info
    rc, out, err = run_cmd(["codesign", "-dv", "--verbose=2", path], timeout=20)
    combined = f"{err}\n{out}"
    if "not signed at all" in combined:
        info["error"] = "not signed"
        return info
    if rc != 0:
        lines = [ln for ln in combined.strip().splitlines() if ln.strip()]
        info["error"] = (lines[-1] if lines else f"codesign exited {rc}")[:200]
        return info
    info["signed"] = True
    for line in combined.splitlines():
        if line.startswith("Identifier="):
            info["identifier"] = line.split("=", 1)[1].strip()
        elif line.startswith("Authority="):
            info["authorities"].append(line.split("=", 1)[1].strip())
        elif line.startswith("TeamIdentifier="):
            val = line.split("=", 1)[1].strip()
            info["team_id"] = None if val == "not set" else val
        elif line.startswith("Signature=adhoc"):
            info["adhoc"] = True
        elif line.startswith("CodeDirectory") and "flags=" in line:
            if "adhoc" in line:
                info["adhoc"] = True
            if "linker-signed" in line:
                info["linker_signed"] = True
    if light:
        info["valid"] = None
        return info
    is_devid = any(a.startswith("Developer ID Application:") for a in info["authorities"])
    notarization_checked = False
    if is_devid and _CODESIGN_HAS_NOTARIZATION:
        rc1, o1, e1 = run_cmd(["codesign", "--verify", "--strict", "--check-notarization", path], timeout=45)
        msg1 = f"{e1}\n{o1}"
        if any(tok in msg1 for tok in ("unrecognized option", "invalid option", "Usage:")):
            _CODESIGN_HAS_NOTARIZATION = False
        elif rc1 == 0:
            info["valid"], info["notarized"] = True, True
            return info
        else:
            notarization_checked = True
    rc2, _, e2 = run_cmd(["codesign", "--verify", "--strict", path], timeout=60)
    if rc2 == 0:
        info["valid"] = True
        if is_devid and notarization_checked:
            info["notarized"] = False
    else:
        info["valid"] = False
        lines = [ln for ln in (e2 or "").strip().splitlines() if ln.strip()]
        info["error"] = "verify_timeout" if rc2 == -2 else (lines[-1] if lines else f"verify exited {rc2}")[:200]
    return info


def sig_class(cs: dict) -> str:
    if not cs or not cs.get("signed"):
        return "unsigned"
    if cs.get("valid") is False:
        return "invalid"
    auths = cs.get("authorities") or []
    if any(a.startswith("Developer ID Application:") for a in auths):
        return "developer_id"
    if "Apple Mac OS Application Signing" in auths:
        return "app_store"
    if any(a in ("Software Signing", "macOS Software Signing") for a in auths) and "Apple Root CA" in auths:
        return "apple"
    if cs.get("adhoc"):
        return "adhoc"
    return "other"


def signer_label(cs: dict) -> str:
    auths = (cs or {}).get("authorities") or []
    if auths:
        return auths[0].replace("Developer ID Application: ", "")
    if (cs or {}).get("adhoc"):
        return "adhoc"
    return "unsigned" if not (cs or {}).get("signed") else "unknown"


def sig_summary(cs: dict) -> dict:
    return {
        "class": sig_class(cs), "signer": signer_label(cs), "team_id": cs.get("team_id"),
        "notarized": cs.get("notarized"), "error": cs.get("error"),
    }


MANAGED_TREE_MARKERS = (
    "/node_modules/", "/.local/share/uv/", "/.local/pipx/", "/.bun/install/", "/.cargo/",
    "/.rustup/", "/site-packages/", "/.nvm/versions/", "/.pyenv/", "/.rbenv/", "/.asdf/",
    "/.local/share/mise/", "/.volta/", "/.fnm/", "/Library/pnpm/", "/.yarn/", "/pypoetry/",
    "/.sdkman/", "/.deno/", "/.pub-cache/",
    "/Library/Frameworks/Python.framework/", "/opt/homebrew/Library/", "/opt/homebrew/lib/",
    "/usr/local/Homebrew/", "/usr/local/lib/node_modules/", "/nix/store/", "/run/current-system/sw/",
    ".app/Contents/", "/.orbstack/", "/go/pkg/mod/",
    "/Library/Developer/CommandLineTools/",
)
# Homebrew's own entry point lives in the git-managed prefix, not in a keg (Apple Silicon + Intel).
HOMEBREW_ENTRYPOINTS = {"/opt/homebrew/bin/brew", "/usr/local/Homebrew/bin/brew", "/home/linuxbrew/.linuxbrew/bin/brew"}
CONDA_DIR_NAMES = ("miniforge3", "mambaforge", "miniconda3", "anaconda3", "micromamba", "miniconda", "anaconda")
SYSTEM_PREFIXES = (
    "/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/usr/share/",
    "/bin/", "/sbin/", "/Library/Apple/", "/private/var/run/com.apple.security.cryptexd/",
    "/System/Volumes/Preboot/Cryptexes/",
)


def homebrew_keg_ok(realpath: str) -> bool:
    """True if path is inside a Homebrew keg that has an INSTALL_RECEIPT.json (Apple Silicon or Intel)."""
    for prefix in ("/opt/homebrew/Cellar/", "/usr/local/Cellar/"):
        if realpath.startswith(prefix):
            parts = realpath[len(prefix):].split("/")
            return len(parts) >= 2 and os.path.exists(os.path.join(prefix, parts[0], parts[1], "INSTALL_RECEIPT.json"))
    return realpath.startswith(("/opt/homebrew/Caskroom/", "/usr/local/Caskroom/"))


def macports_ok(realpath: str) -> bool:
    """True if path belongs to a genuine MacPorts installation (/opt/local with macports.conf)."""
    return realpath.startswith("/opt/local/") and os.path.isfile("/opt/local/etc/macports/macports.conf")


def conda_env_ok(realpath: str) -> bool:
    """True if path lives inside a real Conda/Miniforge/Mamba installation (verified via conda-meta)."""
    for marker in CONDA_DIR_NAMES:
        token = f"/{marker}/"
        if token in realpath:
            root = realpath.split(token, 1)[0] + token.rstrip("/")
            return os.path.isdir(os.path.join(root, "conda-meta"))
    return False


def in_managed_tree(realpath: str) -> bool:
    is_legacy_intel_brew = realpath == "/usr/local/bin/brew" and os.path.isdir("/usr/local/Homebrew")
    return (homebrew_keg_ok(realpath) or macports_ok(realpath) or conda_env_ok(realpath)
            or realpath in HOMEBREW_ENTRYPOINTS or is_legacy_intel_brew
            or any(m in realpath for m in MANAGED_TREE_MARKERS))


def expected_adhoc(realpath: str, cls: str = "adhoc") -> bool:
    """Package-manager / local compiler binaries are ad-hoc on arm64, and often unsigned on x86_64 / Rosetta."""
    in_pkg_dir = (
        homebrew_keg_ok(realpath)
        or macports_ok(realpath)
        or conda_env_ok(realpath)
        or any(m in realpath for m in ("/.local/share/uv/", "/.cargo/", "/.rustup/", "/nix/store/", "/go/pkg/mod/",
                                       "/node_modules/", "/.bun/install/", "/.pyenv/versions/", "/.asdf/installs/",
                                       "/.local/share/mise/installs/"))
        or realpath.startswith(os.path.join(HOME_S, "go", "bin") + "/")
    )
    if not in_pkg_dir:
        return False
    if cls == "adhoc":
        return True
    if cls == "unsigned":
        # Intel Macs and x86_64-only Mach-O binaries under Rosetta do not get linker ad-hoc signatures.
        return platform.machine() == "x86_64" or not macho_has_arm64(realpath)
    return False


def is_benign_homebrew_adhoc_quirk(realpath: str, cs: dict) -> bool:
    """Homebrew keg framework binaries (e.g. Python.app) on arm64 often carry ad-hoc signatures lacking sealed resources."""
    return (
        sig_class(cs) == "invalid"
        and bool(cs.get("adhoc"))
        and homebrew_keg_ok(realpath)
        and "code has no resources" in (cs.get("error") or "").lower()
    )


HIGH_RISK_LOCATIONS = ("temp_dir", "users_shared", "mounted_volume", "per_user_temp", "hidden_file_in_home")


def location_risk(path: Any, home: Any = None) -> Any:
    home_s = os.path.abspath(str(home or HOME_S))
    for c in _path_candidates(path):
        if c.startswith(("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/")):
            return "temp_dir"
        if c.startswith("/Users/Shared/"):
            return "users_shared"
        if c.startswith("/Volumes/"):
            return "mounted_volume"
        if re.match(r"^/(?:private/)?var/folders/[^/]+/[^/]+/T/", c):
            return "per_user_temp"
        if os.path.dirname(c) == home_s and os.path.basename(c).startswith("."):
            return "hidden_file_in_home"
    for c in _path_candidates(path):
        if c.startswith(home_s + "/"):
            parts = c[len(home_s) + 1:].split("/")[:-1]
            if any(p.startswith(".") for p in parts) and not in_managed_tree(c):
                return "hidden_dir_in_home"
    return None


SUSPICIOUS_CMD_RE = re.compile(
    r"(\b(?:curl|wget)\b[^\n]*(?:\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/)?(?:ba|z|da|k)?sh\b|\s-o\s*['\"]?(?:/tmp|/private/tmp|/Users/Shared|~/\.|\$HOME/\.))"
    r"|base64\s+(?:-\w*[dD]\b|--decode)"
    r"|\bosascript\b"
    r"|/dev/tcp/|\bnc\b\s+(?:-\w+\s+)*-\w*e\b"
    r"|(?:^|[\s'\"=:])(?:/tmp|/private/tmp|/Users/Shared)/"
    r"|(?:^|[\s'\"=])(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s]+)/\.[A-Za-z0-9_\-]+(?=$|[\s'\"&;|)])"
    r"|\bxattr\s+(?:-\w+\s+)*-\w*[cd]\w*\b"
    r"|\bdscl\s+\.\s+-authonly"
    r"|\bsecurity\s+(?:dump-keychain|find-generic-password|find-internet-password))",
    re.I,
)

SHELL_INTERPRETERS = {
    "/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "/bin/ksh", "/usr/bin/osascript",
    "/usr/bin/python", "/usr/bin/python3", "/usr/bin/perl", "/usr/bin/ruby", "/usr/bin/env",
}
INTERPRETER_NAMES = {
    "sh", "bash", "zsh", "dash", "ksh", "osascript", "python", "python3",
    "perl", "ruby", "node", "env", "awk", "bun", "deno", "uv", "npx", "swift",
}
LAUNCHER_NAMES = {"open", "nohup", "arch", "caffeinate", "nice", "sudo"}


# ===========================================================================
# Check 0: Baseline & coverage
# ===========================================================================
BROWSER_POLICY_DOMAINS = {
    "com.google.Chrome", "com.google.Chrome.canary", "com.brave.Browser", "com.microsoft.Edge",
    "org.mozilla.firefox", "company.thebrowser.Browser", "org.chromium.Chromium",
    "com.vivaldi.Vivaldi", "com.operasoftware.Opera",
}
RISKY_POLICY_KEYS = (
    "ExtensionInstallForcelist", "ExtensionInstallSources", "ExtensionSettings", "Extensions",
    "ProxyMode", "ProxyServer", "ProxyPacUrl", "ProxySettings", "Proxy",
    "DefaultSearchProviderSearchURL", "HomepageLocation", "RestoreOnStartupURLs",
    "RemoteDebuggingAllowed",
)


def _policy_value_summary(key: str, val: Any) -> Any:
    if key == "ExtensionInstallForcelist" and isinstance(val, list):
        out = []
        for item in val[:20]:
            ext_id, _, url = str(item).partition(";")
            out.append(ext_id + (f" ({redact_url(url)})" if url else ""))
        return out
    if key in ("ProxyServer", "ProxyPacUrl", "DefaultSearchProviderSearchURL", "HomepageLocation"):
        return redact_url(val)
    if key == "RestoreOnStartupURLs" and isinstance(val, list):
        return [redact_url(u) for u in val[:10]]
    return "(set)"  # never dump other values (may contain enrollment tokens)


HIGH_VALUE_HOSTS = (
    "apple.com", "icloud.com", "github.com", "raw.githubusercontent.com", "pypi.org", "files.pythonhosted.org",
    "npmjs.org", "registry.npmjs.org", "brew.sh", "formulae.brew.sh", "google.com", "googleapis.com",
    "anthropic.com", "openai.com", "claude.ai", "1password.com", "virustotal.com", "malwarebytes.com",
    "okta.com", "auth0.com",
)
LOOPBACK_IPS = {"127.0.0.1", "::1", "0.0.0.0", "::", "fe80::1%lo0"}


def scan_etc_hosts(path: str = "/etc/hosts") -> list:
    """Detect /etc/hosts hijacking or blocking of high-value security, package, and AI domains."""
    findings: list = []
    txt = safe_read_text(path, 262144, "/etc/hosts")
    if not txt:
        return findings
    for idx, line in enumerate(txt.splitlines(), 1):
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        ip, hosts = parts[0], [h.lower().rstrip(".") for h in parts[1:]]
        flagged = [h for h in hosts if any(h == hv or h.endswith("." + hv) for hv in HIGH_VALUE_HOSTS)]
        if flagged:
            is_loopback = ip in LOOPBACK_IPS
            sev = LOW if is_loopback else HIGH
            desc = "blocks security/update/package domain" if is_loopback else "redirects high-value domain to a non-loopback IP"
            findings.append(finding(sev, "baseline", "hosts_file_hijack",
                                    f"/etc/hosts {desc}: {', '.join(flagged[:5])}",
                                    path=f"{path}:{idx}", ip=ip, domains=flagged[:10]))
    return findings


def parse_scutil_proxy(out: str) -> tuple:
    """Parse `scutil --proxy` output into (active_proxies_dict, findings)."""
    kv: dict = {}
    for line in out.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_]+)\s*:\s*(.+?)\s*$", line)
        if m:
            kv[m.group(1)] = m.group(2)
    active: dict = {}
    findings: list = []
    for kind, en_k, host_k, port_k in (
        ("http", "HTTPEnable", "HTTPProxy", "HTTPPort"),
        ("https", "HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
        ("socks", "SOCKSEnable", "SOCKSProxy", "SOCKSPort"),
    ):
        if kv.get(en_k) == "1" and kv.get(host_k):
            host = kv[host_k]
            port = kv.get(port_k, "")
            active[kind] = f"{host}:{port}" if port else host
            is_local = host.lower() in ("localhost", "127.0.0.1", "::1")
            sev = LOW if is_local else MEDIUM
            code = "system_proxy_local" if is_local else "system_proxy_external"
            findings.append(finding(sev, "baseline", code,
                                    f"System {kind.upper()} proxy is enabled ({active[kind]})",
                                    proxy_type=kind, target=active[kind]))
    if kv.get("ProxyAutoConfigEnable") == "1" and kv.get("ProxyAutoConfigURLString"):
        pac = redact_url(kv["ProxyAutoConfigURLString"])
        active["pac"] = pac
        is_local = False
        try:
            u = urllib.parse.urlsplit(kv["ProxyAutoConfigURLString"])
            is_local = (u.hostname or "").lower() in ("localhost", "127.0.0.1", "::1")
        except ValueError:
            pass
        sev = LOW if is_local else MEDIUM
        findings.append(finding(sev, "baseline", "system_proxy_pac",
                                "System PAC (Proxy Auto-Config) URL is enabled",
                                url=pac))
    return active, findings


def parse_trust_settings(out: str) -> list:
    """Extract custom certificate names from `security dump-trust-settings -d` (Admin domain only)."""
    certs: list = []
    for line in out.splitlines():
        m = re.match(r"^\s*Cert\s+\d+:\s*(.+?)\s*$", line)
        if m:
            certs.append(m.group(1)[:120])
    return certs


def parse_system_extensions(out: str) -> list:
    """Extract active (activated enabled) macOS System Extensions from `systemextensionsctl list`."""
    exts: list = []
    cur_type = ""
    for line in out.splitlines():
        m_hdr = re.match(r"^---\s+(\S+)", line.strip())
        if m_hdr:
            cur_type = m_hdr.group(1)
            continue
        if "[activated enabled]" not in line:
            continue
        parts = [p.strip() for p in line.split("\t") if p.strip()]
        if len(parts) >= 5:
            exts.append({"type": cur_type, "team_id": parts[2], "bundle_id": parts[3], "name": parts[4]})
    return exts


def check_baseline() -> dict:
    findings: list = []
    info: dict = {
        "macos": platform.mac_ver()[0] or "unknown", "arch": platform.machine(),
        "python": platform.python_version(), "uid": UID, "is_root": UID == 0,
    }

    def status_of(cmd: list, pat: str) -> str:
        rc, out, err = run_cmd(cmd, timeout=10)
        m = re.search(pat, (out or "") + (err or ""), re.I)
        return m.group(1).lower() if m else "unknown"

    jobs = {
        "sip": IO_POOL.submit(status_of, ["csrutil", "status"], r"status:\s*(enabled|disabled)"),
        "gatekeeper": IO_POOL.submit(status_of, ["spctl", "--status"], r"assessments\s+(enabled|disabled)"),
        "filevault": IO_POOL.submit(status_of, ["fdesetup", "status"], r"FileVault is (On|Off)"),
        "firewall": IO_POOL.submit(status_of, ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
                                   r"Firewall is (enabled|disabled|blocking)"),
    }
    for k, fut in jobs.items():
        info[k] = fut.result()

    info["xprotect"] = "unknown"
    for xp_path in (
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
        "/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
    ):
        try:
            xp = safe_load_plist(xp_path)
            if isinstance(xp, dict) and xp.get("CFBundleShortVersionString"):
                info["xprotect"] = str(xp["CFBundleShortVersionString"])
                break
        except ValueError:
            continue

    info["full_disk_access"] = None
    for fda_probe in (
        HOME / "Library/Safari",
        HOME / "Library/Mail",
        HOME / "Library/Messages",
        Path("/Library/Application Support/com.apple.TCC"),
    ):
        if not os.path.lexists(fda_probe):
            continue
        try:
            os.listdir(fda_probe)  # names only; EPERM without FDA, never prompts
            info["full_disk_access"] = True
            break
        except PermissionError:
            info["full_disk_access"] = False
            break
        except OSError:
            continue

    info["auto_login_enabled"] = os.path.lexists("/etc/kcpassword")  # existence only, never opened

    if info["sip"] == "disabled":
        findings.append(finding(MEDIUM, "baseline", "sip_disabled", "System Integrity Protection is disabled"))
    if info["gatekeeper"] == "disabled":
        findings.append(finding(MEDIUM, "baseline", "gatekeeper_disabled",
                                "Gatekeeper assessments are disabled (spctl --master-disable)"))
    if info["filevault"] == "off":
        findings.append(finding(LOW, "baseline", "filevault_off", "FileVault disk encryption is off"))
    if info["firewall"] == "disabled":
        findings.append(finding(LOW, "baseline", "firewall_off", "Application firewall is disabled"))
    if info["auto_login_enabled"]:
        findings.append(finding(LOW, "baseline", "auto_login_enabled",
                                "Automatic login is enabled (/etc/kcpassword exists; not opened)"))

    managed_domains: list = []
    mroot = "/Library/Managed Preferences"
    if os.path.isdir(mroot):
        for dirpath, dirnames, filenames in os.walk(mroot):
            if dirpath.count(os.sep) - mroot.count(os.sep) >= 2:
                dirnames[:] = []
            for fn in filenames:
                if not fn.endswith(".plist"):
                    continue
                dom = fn[:-6]
                managed_domains.append(dom)
                if dom not in BROWSER_POLICY_DOMAINS:
                    continue
                full = os.path.join(dirpath, fn)
                try:
                    data = safe_load_plist(full)
                except ValueError:
                    continue
                if not isinstance(data, dict):
                    continue
                risky = {k: _policy_value_summary(k, data[k]) for k in RISKY_POLICY_KEYS if k in data}
                if risky:
                    findings.append(finding(
                        MEDIUM, "baseline", "managed_browser_policy",
                        f"Managed browser policy for {dom} forces extensions/proxy/search (verify it is your MDM)",
                        path=full, policies=risky))
    info["managed_preference_domains"] = sorted(set(managed_domains))

    # Network & MITM posture (read-only, zero-secret)
    findings.extend(scan_etc_hosts())
    net_jobs = {
        "proxy": IO_POOL.submit(run_cmd, ["scutil", "--proxy"], 10),
        "trust": IO_POOL.submit(run_cmd, ["security", "dump-trust-settings", "-d"], 10),
        "sysext": IO_POOL.submit(run_cmd, ["systemextensionsctl", "list"], 10),
    }
    prc, pout, _ = net_jobs["proxy"].result()
    if prc == 0 and pout:
        active_proxies, proxy_findings = parse_scutil_proxy(pout)
        info["active_proxies"] = active_proxies
        findings.extend(proxy_findings)
    trc, tout, _ = net_jobs["trust"].result()
    if trc == 0 and tout:
        custom_cas = parse_trust_settings(tout)
        info["custom_admin_root_cas"] = custom_cas[:20]
        if custom_cas:
            findings.append(finding(LOW, "baseline", "custom_admin_root_ca",
                                    f"Custom Admin Trust Settings certificates present ({len(custom_cas)} — verify MDM/local dev CA)",
                                    certificates=custom_cas[:10]))
    src, sout, _ = net_jobs["sysext"].result()
    if src == 0 and sout:
        info["active_system_extensions"] = parse_system_extensions(sout)

    return {"info": info, "findings": findings}


# ===========================================================================
# Check 1: Persistence
# ===========================================================================
def launchctl_print_summary(domain: str, label: str) -> str:
    """Extract only state fields; raw output (which can include env vars) is never kept."""
    domains = [domain]
    if domain.startswith("gui/"):
        # Headless SSH / server sessions without an Aqua login run user agents in user/<uid>.
        domains.append("user/" + domain.split("/", 1)[1])
    out = ""
    rc = -1
    for dom in domains:
        rc, out, _ = run_cmd(["launchctl", "print", f"{dom}/{label}"], timeout=10)
        if rc == 0:
            break
    if rc != 0:
        return "not loaded"
    parts = ["loaded"]
    for key, pat in (("state", r"^\s*state\s*=\s*(.+)$"), ("pid", r"^\s*pid\s*=\s*(\d+)"),
                     ("runs", r"^\s*runs\s*=\s*(\d+)"), ("last_exit", r"^\s*last exit code\s*=\s*(.+)$")):
        m = re.search(pat, out, re.M)
        if m:
            parts.append(f"{key}={m.group(1).strip()[:40]}")
    return " ".join(parts)


def _exec_target_from_script(text: str, script_path: str) -> Any:
    m = re.search(r"^\s*exec\s+(?:\"([^\"]+)\"|'([^']+)'|([^\s;|&]+))", text, re.M)
    if not m:
        return None
    cand = next(g for g in m.groups() if g)
    if not os.path.isabs(cand):
        cand = os.path.join(os.path.dirname(script_path), cand)
    return cand if os.path.exists(cand) else None


def _expand_user_path(arg: str) -> str:
    p = arg.replace("${HOME}", HOME_S).replace("$HOME", HOME_S)
    if p == "~" or p.startswith("~/"):
        p = os.path.join(HOME_S, p[2:]) if p.startswith("~/") else HOME_S
    return p


def _resolve_app_executable(app_path: str) -> str:
    """Given a .app bundle directory, return its main Mach-O/script executable path if resolvable."""
    info_pl = os.path.join(app_path, "Contents", "Info.plist")
    try:
        info = safe_load_plist(info_pl)
    except ValueError:
        info = None
    if isinstance(info, dict) and info.get("CFBundleExecutable"):
        cand = os.path.join(app_path, "Contents", "MacOS", str(info["CFBundleExecutable"]))
        if os.path.exists(cand):
            return cand
    macos_dir = os.path.join(app_path, "Contents", "MacOS")
    if os.path.isdir(macos_dir):
        try:
            exes = sorted(x for x in os.listdir(macos_dir) if not x.startswith("."))
            if exes:
                return os.path.join(macos_dir, exes[0])
        except OSError:
            pass
    return app_path


def _extract_launched_target(target: str, rest: list) -> tuple:
    """Resolve the underlying binary/script/.app launched via an interpreter or wrapper (open/nohup/arch/...).
    Returns (resolved_path_or_None, was_interpreter_script)."""
    base = os.path.basename(target)
    if base == "open":
        i = 0
        while i < len(rest):
            a = rest[i]
            if a in ("-a", "-b") and i + 1 < len(rest):
                val = _expand_user_path(rest[i + 1])
                if a == "-a":
                    if os.path.exists(val):
                        return (_resolve_app_executable(val) if val.endswith(".app") and os.path.isdir(val) else val), False
                    app_name = val if val.endswith(".app") else f"{val}.app"
                    for root in ("/Applications", "/System/Applications", os.path.join(HOME_S, "Applications")):
                        cand = os.path.join(root, app_name)
                        if os.path.isdir(cand):
                            return _resolve_app_executable(cand), False
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            cand = _expand_user_path(a)
            if os.path.isabs(cand) and os.path.exists(cand):
                return (_resolve_app_executable(cand) if cand.endswith(".app") and os.path.isdir(cand) else cand), False
            i += 1
        return None, False

    if base in LAUNCHER_NAMES or base == "env":
        opts_with_arg = {"-n", "-u", "-t", "-w", "-g", "-C", "-S"}
        i = 0
        while i < len(rest):
            a = rest[i]
            if a == "--":
                i += 1
                break
            if a in opts_with_arg:
                i += 2
                continue
            if a.startswith("-") or ("=" in a and not a.startswith("/")):
                i += 1
                continue
            break
        if i < len(rest):
            nxt = _expand_user_path(rest[i])
            nxt_base = os.path.basename(nxt)
            if nxt_base in LAUNCHER_NAMES or nxt_base in INTERPRETER_NAMES or nxt in SHELL_INTERPRETERS:
                sub, is_sc = _extract_launched_target(nxt, rest[i + 1:])
                return (sub or nxt), is_sc
            if os.path.isabs(nxt):
                if nxt.endswith(".app") and os.path.isdir(nxt):
                    return _resolve_app_executable(nxt), False
                return nxt, False
        return None, False

    # Regular interpreter (sh, bash, python3, osascript, ...)
    for a in rest:
        if a.startswith("-"):
            continue
        cand = _expand_user_path(a)
        if os.path.isabs(cand) and os.path.isfile(cand):
            return cand, True
    return None, False


APPLE_LOOKALIKE_WORDS = ("apple", "finder", "systemhelper", "softwareupdate", "icloud", "xprotect", "keychain")


def analyze_launchd_plist(path: str, domain: str, since_epoch: float = 0.0, check_writable: bool = True) -> tuple:
    findings: list = []
    try:
        st = os.lstat(path)
    except OSError as exc:
        return {"path": path, "error": str(exc)}, findings
    bt = birth(st)
    entry: dict = {
        "path": path, "domain": domain, "btime": fmt_ts(bt), "btime_epoch": bt,
        "mtime": fmt_ts(st.st_mtime), "recent": bool(bt and bt >= since_epoch),
    }

    def add(sev: str, code: str, title: str, **d: Any) -> None:
        findings.append(finding(sev, "persistence", code, title, path=path, time_epoch=bt, **d))

    if stat.S_ISLNK(st.st_mode):
        try:
            entry["symlink_target"] = os.readlink(path)
        except OSError:
            pass
        add(MEDIUM, "launchd_plist_symlink", "LaunchD plist is a symlink", target=entry.get("symlink_target"))
    if check_writable and domain == "system" and UID != 0 and os.access(path, os.W_OK):
        add(HIGH, "root_plist_user_writable", "Root LaunchDaemon plist is writable by the current user")

    try:
        data = safe_load_plist(path)
    except ValueError as exc:
        add(MEDIUM, "plist_parse_error", "LaunchD plist cannot be parsed", error=str(exc))
        return entry, findings
    if data is None:
        entry["unreadable"] = True
        if is_sensitive_path(path):
            add(MEDIUM, "launchd_plist_sensitive_name",
                "LaunchD plist matched sensitive-filename guard and was not opened (verify manually)",
                size=st.st_size)
        return entry, findings
    if not isinstance(data, dict) or not data:
        entry["stub"] = True  # e.g. empty <dict/> left by GoogleUpdater/Chromium updater migration
        return entry, findings

    label = data.get("Label")
    label = str(label) if label else None
    prog = data.get("Program")
    args = data.get("ProgramArguments") or []
    args = [str(a) for a in args] if isinstance(args, list) else []
    target = str(prog) if prog else (args[0] if args else None)
    args_text = redact(shlex.join(args))[:400] if args else None
    entry.update({
        "label": label, "target": target, "args": args_text,
        "run_at_load": bool(data.get("RunAtLoad")), "keep_alive": bool(data.get("KeepAlive")),
    })

    env = data.get("EnvironmentVariables")
    if isinstance(env, dict):
        entry["env_keys"] = sorted(str(k) for k in env)[:20]  # names only, never values
        inj = [str(k) for k in env if str(k).upper().startswith("DYLD_") or str(k).upper() == "LD_PRELOAD"]
        if inj:
            add(HIGH, "launchd_dyld_injection", "Service injects libraries via DYLD_* environment variables",
                env_keys=inj, values=[redact(env[k])[:200] for k in inj])

    fname = os.path.basename(path).lower()
    lower_label = (label or "").lower()
    claims_apple = lower_label.startswith("com.apple.") or fname.startswith("com.apple.")
    apple_like = claims_apple or any(w in lower_label or w in fname for w in APPLE_LOOKALIKE_WORDS)

    eff_target = target
    target_base = os.path.basename(target) if target else ""
    is_interp = bool(target) and (target in SHELL_INTERPRETERS or target_base in INTERPRETER_NAMES)
    is_launcher = bool(target) and (target_base in LAUNCHER_NAMES)
    launched_as_script = False
    if is_interp or is_launcher:
        rest = args[1:]
        suspicious_args = bool(SUSPICIOUS_CMD_RE.search(" ".join(rest)))
        if suspicious_args:
            add(HIGH, "launchd_shell_suspicious_args",
                "Service runs an interpreter/launcher with download/decode/hidden-file/temp-path arguments", args=args_text)
        resolved, launched_as_script = _extract_launched_target(target, rest)
        if resolved:
            eff_target = resolved
        elif not suspicious_args:
            if is_interp:
                add(MEDIUM, "launchd_inline_interpreter", "Service runs an inline interpreter command", args=args_text)
            else:
                add(MEDIUM, "launchd_launcher_wrapper", "Service uses a launcher wrapper with an unresolved target", args=args_text)

    if not eff_target:
        add(LOW, "launchd_no_program", "Service has no Program/ProgramArguments")
        return entry, findings
    entry["effective_target"] = eff_target
    if not os.path.exists(eff_target):
        entry["exists"] = False
        if claims_apple:
            add(MEDIUM, "launchd_apple_label_missing_target", "com.apple.* service in a third-party folder points to a missing file",
                target=eff_target)
        else:
            add(LOW, "launchd_missing_target", "Service target no longer exists (orphaned)", target=eff_target)
        return entry, findings
    entry["exists"] = True

    if (is_interp or is_launcher) and eff_target == target:
        cs = inspect_codesign(os.path.realpath(eff_target))
        entry["signature"] = sig_summary(cs)
        if claims_apple and sig_class(cs) != "apple":
            add(HIGH, "launchd_apple_impersonation", "Label claims com.apple.* but target is not Apple-signed")
        return entry, findings

    rp = os.path.realpath(eff_target)
    kind = sniff_kind(rp)
    if kind == "other" and launched_as_script:
        # Scripts executed via `sh /path/foo.sh`, `python3 foo.py`, or `osascript foo.applescript` need no `#!` shebang.
        head = safe_read_head(rp, 512)
        if head is not None and b"\x00" not in head:
            kind = "script"
    cs = inspect_codesign(rp) if kind in ("macho", "script") else {}
    cls = sig_class(cs)
    trusted = cls in TRUSTED_SIG
    entry["kind"] = kind
    entry["signature"] = sig_summary(cs)
    loc = location_risk(eff_target)

    if claims_apple and cls != "apple":
        add(HIGH, "launchd_apple_impersonation", "Label/filename claims com.apple.* but target is not Apple-signed",
            target=eff_target, signer=signer_label(cs))
    elif apple_like and not trusted:
        add(HIGH, "launchd_apple_lookalike_untrusted", "Apple/Finder look-alike service with untrusted signature",
            target=eff_target, signer=signer_label(cs))
    if loc in HIGH_RISK_LOCATIONS:
        add(HIGH if not trusted else MEDIUM, "launchd_target_risky_location", f"Service target lives in a risky location ({loc})",
            target=eff_target, signer=signer_label(cs))
    elif loc == "hidden_dir_in_home" and not trusted:
        add(MEDIUM, "launchd_target_hidden_dir", "Service target is inside a hidden folder in ~ with untrusted signature",
            target=eff_target, signer=signer_label(cs))

    if kind == "macho":
        if cls == "unsigned":
            add(HIGH, "launchd_unsigned_binary", "Service binary is unsigned", target=eff_target)
        elif cls == "invalid":
            add(MEDIUM, "launchd_invalid_signature",
                "Service binary fails strict signature verification (tampered bundle or broken update)",
                target=eff_target, signer=signer_label(cs), error=cs.get("error"))
        elif cls in ("adhoc", "other"):
            add(MEDIUM, "launchd_untrusted_signature", f"Service binary has a {cls} signature (no Developer ID)",
                target=eff_target, signer=signer_label(cs))
    elif kind == "script":
        if not trusted:
            text = safe_read_text(rp, 8192, "launchd script preview")
            preview = compact_preview(text) if text else None
            entry["script_preview"] = preview
            exec_info = None
            if text:
                et = _exec_target_from_script(text, rp)
                if et and sniff_kind(et) == "macho":
                    ecs = inspect_codesign(os.path.realpath(et))
                    exec_info = {"path": et, **sig_summary(ecs)}
                    entry["script_exec_target"] = exec_info
            if text and SUSPICIOUS_CMD_RE.search(text):
                add(HIGH, "launchd_script_suspicious", "Unsigned service script contains download/decode/hidden-file commands",
                    target=eff_target, preview=preview)
            elif exec_info and exec_info["class"] in TRUSTED_SIG:
                add(LOW, "launchd_script_wrapper_signed_exec", "Unsigned wrapper script execs a validly signed binary",
                    target=eff_target, exec_target=exec_info["path"], signer=exec_info["signer"])
            else:
                add(MEDIUM, "launchd_unsigned_script", "Service target is an unsigned script", target=eff_target, preview=preview)
    else:
        add(MEDIUM, "launchd_unknown_target_type", f"Service target type is '{kind}'", target=eff_target)

    if check_writable and domain == "system" and UID != 0 and os.access(eff_target, os.W_OK):
        add(HIGH, "root_service_target_user_writable", "Root LaunchDaemon target is writable by the current user",
            target=eff_target)

    serious = [f for f in findings if f["severity"] in (HIGH, MEDIUM)]
    if serious and label:
        summary = launchctl_print_summary(domain, label)
        for f in serious:
            f.setdefault("detail", {})["launchctl"] = summary
    for f in findings:
        if label:
            f.setdefault("detail", {}).setdefault("label", label)
    return entry, findings


RC_BENIGN_EVAL = re.compile(
    r"\beval\s+[\"']?\$\(\s*(?:/opt/homebrew/bin/|/usr/local/bin/)?(?:brew\s+shellenv|pyenv|rbenv|nodenv|jenv|goenv|"
    r"starship|zoxide|direnv|fnm|mise|rtx|atuin|thefuck|conda|oh-my-posh|gh\s+completion|uv\s+generate|"
    r"op\s+completion|kubectl\s+completion|fzf|register-python-argcomplete|ssh-agent|dircolors|gdircolors|"
    r"/usr/libexec/path_helper|path_helper|zellij|mcfly|navi|pipx|rye|pdm|poetry|hcloud|helm|kind|nvm|volta)\b")
RC_SECRET_VAR_RE = re.compile(
    r"^\s*(?:export\s+|set\s+-[gxU]+\s+|setenv\s+)?"
    r"((?!(?:PWD|OLDPWD|SSH_AUTH_SOCK|GPG_AGENT_INFO)\b)"
    r"(?!(?:[A-Za-z0-9]+_)*(?:PUBLIC_?KEYS?|KEYMAPS?|KEYBIND\w*|KEYBOARD\w*|KEYCHAIN\w*)(?:_[A-Za-z0-9]+)*(?:\s*=|\s+))"
    r"(?:[A-Za-z0-9]+_)*"
    r"(?:API_?KEYS?|SECRETS?|TOKENS?|PASSWORDS?|PASSWDS?|PASSPHRASES?|PRIVATE_?KEYS?|"
    r"ACCESS_?KEYS?|CLIENT_?SECRETS?|AUTH_?TOKENS?|CREDENTIALS?|PAT|PWD|KEYS?)"
    r"(?:_[A-Za-z0-9]+)*)"
    r"(?:\s*=\s*|\s+)(.+)$", re.I)
RC_RULES = [
    ("rc_dyld_injection", HIGH, re.compile(r"\b(?:DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|DYLD_FRAMEWORK_PATH|LD_PRELOAD)\s*="),
     "Shell startup injects libraries via DYLD_*"),
    ("rc_remote_pipe_shell", HIGH, re.compile(
        r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/)?(?:ba|z|da|k)?sh\b|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b"),
     "Shell startup downloads and executes remote code"),
    ("rc_base64_exec", HIGH, re.compile(r"base64\s+(?:-\w*[dD]\b|--decode)"), "Shell startup decodes a base64 payload"),
    ("rc_osascript", HIGH, re.compile(r"\bosascript\b"), "Shell startup runs osascript"),
    ("rc_background_hidden_payload", HIGH, re.compile(
        r"(?:nohup\s+|^|[\s;&])[\"']?(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s]+)/\.[A-Za-z0-9_.\-]+[\"']?\s*(?:>[^&]*)?&(?!&)"
        r"|(?:^|[\s;&])(?:source|\.)\s+[\"']?(?:/tmp/|/private/tmp/|/Users/Shared/)"),
     "Shell startup launches/sources a hidden or temp payload"),
    ("rc_alias_hijack", MEDIUM, re.compile(
        r"^\s*(?:alias\s+(?:sudo|su|ssh|security|passwd|login)=(?![\"']?(?:sudo|su)\s*[\"']?\s*$)|(?:function\s+)?(?:sudo|su|security|passwd)\s*\(\s*\))"),
     "Security-sensitive command is aliased/overridden"),
    ("rc_path_risky", MEDIUM, re.compile(r"\bPATH=[^\n]*(?:/tmp|/private/tmp|/Users/Shared|(?:^|[=:])\.(?::|$|[\"']))"),
     "PATH includes a temp or relative directory"),
    ("rc_curl_wget", MEDIUM, re.compile(r"\b(?:curl|wget)\b"), "Shell startup calls curl/wget"),
    ("rc_eval_unknown", LOW, re.compile(r"\beval\s+[\"']?\$\("), "Shell startup evals command output"),
    ("rc_tmp_reference", LOW, re.compile(r"(?:^|[\s'\"=:])(?:/tmp|/private/tmp)/"), "Shell startup references /tmp"),
]
USER_RC_FILES = (".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout", ".profile", ".bashrc",
                 ".bash_profile", ".bash_login", ".config/fish/config.fish")
SYSTEM_RC_FILES = ("/etc/zshenv", "/etc/zprofile", "/etc/zshrc", "/etc/zlogin", "/etc/profile", "/etc/bashrc")
SOURCE_RE = re.compile(r"(?:^|(?:&&|\|\||;|\bthen|\bdo)\s+)(?:source|\.)\s+[\"']?([^\s\"';|&]+)[\"']?")


def scan_rc_text(text: str, file_label: str, time_epoch: Any = None) -> tuple:
    """Returns (findings, sourced_paths). Secret values are never emitted - only variable names."""
    findings: list = []
    sourced: list = []
    for idx, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        loc = f"{file_label}:{idx}"
        m_sec = RC_SECRET_VAR_RE.match(s)
        if m_sec:
            val = m_sec.group(2).strip().strip("'\"")
            if val and not val.startswith(("$", "`")) and not re.match(r"^\$\(", val):
                findings.append(finding(LOW, "persistence", "rc_plaintext_secret",
                                        f"Plaintext secret exported in shell startup (value NOT read into report): {m_sec.group(1)}",
                                        path=loc))
                # Only skip RC_RULES if this line is a pure variable assignment with no command chaining.
                if not any(op in m_sec.group(2) for op in (";", "|", "&&", "||", "`", "$(")):
                    continue
        for code, sev, rx, title in RC_RULES:
            if rx.search(s):
                if code == "rc_eval_unknown" and RC_BENIGN_EVAL.search(s):
                    break
                if code == "rc_curl_wget" and RC_BENIGN_EVAL.search(s):
                    break
                findings.append(finding(sev, "persistence", code, title, path=loc, time_epoch=time_epoch,
                                        time_kind="modified", line=redact(s)[:220]))
                break
        for m_src in SOURCE_RE.finditer(s):
            sourced.append(m_src.group(1))
    return findings, sourced


def _resolve_source_path(raw: str, base_dir: str) -> Any:
    p = raw.replace("${HOME}", HOME_S).replace("$HOME", HOME_S)
    if p.startswith("~/"):
        p = os.path.join(HOME_S, p[2:])
    if "$" in p or "`" in p:
        return None
    if not os.path.isabs(p):
        p = os.path.join(base_dir, p)
    return p if os.path.isfile(p) else None


def check_shell_startup() -> dict:
    findings: list = []
    scanned: list = []
    sourced_scanned: list = []
    files = [os.path.join(HOME_S, f) for f in USER_RC_FILES] + list(SYSTEM_RC_FILES)
    zdotdir = os.environ.get("ZDOTDIR", "").strip()
    if zdotdir:
        zdot_exp = os.path.abspath(os.path.expanduser(zdotdir))
        if zdot_exp != HOME_S and os.path.isdir(zdot_exp):
            for zf in (".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout"):
                files.append(os.path.join(zdot_exp, zf))
    fish_confd = os.path.join(HOME_S, ".config/fish/conf.d")
    if os.path.isdir(fish_confd):
        try:
            for fn in sorted(os.listdir(fish_confd))[:40]:
                if fn.endswith(".fish"):
                    files.append(os.path.join(fish_confd, fn))
        except OSError:
            pass
    pending_sources: list = []
    for fp in files:
        if not os.path.isfile(fp):
            continue
        text = safe_read_text(fp, 1024 * 1024, "shell startup files")
        if text is None:
            continue
        scanned.append(fp)
        try:
            mt = os.stat(fp).st_mtime
        except OSError:
            mt = None
        f, srcs = scan_rc_text(text, fp, mt)
        findings.extend(f)
        for s in srcs:
            rp = _resolve_source_path(s, os.path.dirname(fp))
            if rp:
                pending_sources.append((rp, fp))
    seen: set = set(scanned)
    for rp, parent in pending_sources[:40]:
        if rp in seen:
            continue
        seen.add(rp)
        text = safe_read_text(rp, 512 * 1024, "shell startup files")
        if text is None:
            continue
        sourced_scanned.append(rp)
        f, _ = scan_rc_text(text, rp)
        for item in f:
            item.setdefault("detail", {})["sourced_from"] = parent
            findings.append(item)
    return {"findings": findings, "rc_files": scanned, "sourced_files": sourced_scanned}


def _audit_unbacked_launchctl_jobs(jobs: list) -> list:
    """Inspect running non-Apple launchd jobs that have no matching on-disk plist (e.g., launchctl submit / deleted plist)."""
    findings: list = []
    pids = sorted({pid for pid, _ in jobs})
    if not pids:
        return findings
    rc, out, _ = run_cmd(["ps", "-o", "pid=,comm=", "-p", ",".join(str(p) for p in pids)], timeout=10)
    pid_exe: dict = {}
    if rc == 0:
        for line in out.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                pid_exe[int(parts[0])] = parts[1]
    for pid, lbl in jobs:
        exe = pid_exe.get(pid)
        if not exe or not exe.startswith("/") or exe.startswith(SYSTEM_PREFIXES):
            continue
        loc = location_risk(exe)
        if not os.path.exists(exe):
            if loc in HIGH_RISK_LOCATIONS or loc == "hidden_dir_in_home":
                findings.append(finding(HIGH, "persistence", "launchctl_unbacked_running_job",
                                        "Running launchd job has no plist on disk and its executable was deleted",
                                        path=exe, label=lbl, pid=pid, location=loc))
            continue
        rp = os.path.realpath(exe)
        cs = inspect_codesign(rp)
        cls = sig_class(cs)
        if cls in TRUSTED_SIG and loc not in HIGH_RISK_LOCATIONS:
            continue
        if cls == "invalid" and any(a.startswith("Developer ID Application:") for a in cs.get("authorities") or []) \
                and re.search(r"resource|subcomponent|sealed", cs.get("error") or "", re.I):
            continue
        if expected_adhoc(rp, cls) and loc not in HIGH_RISK_LOCATIONS:
            continue
        sev = HIGH if (loc in HIGH_RISK_LOCATIONS or cls == "unsigned") else MEDIUM
        findings.append(finding(sev, "persistence", "launchctl_unbacked_running_job",
                                f"Running launchd job without on-disk plist executes {cls} binary",
                                path=exe, label=lbl, pid=pid, location=loc, signer=signer_label(cs),
                                sha256=safe_sha256(rp) if sev == HIGH else None))
    return findings


def check_persistence(since_epoch: float) -> dict:
    findings: list = []
    services: list = []
    user_domain = f"gui/{TARGET_UID}" if TARGET_UID != 0 else "system"
    launchd_dirs = [
        ("/Library/LaunchDaemons", "system"),
        ("/Library/LaunchAgents", user_domain),
        (os.path.join(HOME_S, "Library/LaunchAgents"), user_domain),
    ]
    jobs: list = []
    for dpath, domain in launchd_dirs:
        try:
            names = sorted(os.listdir(dpath))
        except OSError:
            continue
        for name in names:
            full = os.path.join(dpath, name)
            if name in (".DS_Store", ".localized"):
                continue
            if name.startswith("."):
                findings.append(finding(MEDIUM, "persistence", "hidden_launchd_plist",
                                        "Hidden file inside a LaunchD folder", path=full))
            if not name.endswith(".plist"):
                if not name.startswith("."):
                    findings.append(finding(LOW, "persistence", "non_plist_in_launchd_dir",
                                            "Non-plist file inside a LaunchD folder", path=full))
                continue
            jobs.append((full, domain))
    for entry, f in pmap(lambda j: analyze_launchd_plist(j[0], j[1], since_epoch), jobs):
        services.append(entry)
        findings.extend(f)

    # App-bundled services (SMAppService / BundleProgram) - registered via Background Task Management
    bundled: list = []
    login_items: list = []
    bundled_sig_jobs: list = []
    app_roots = [Path("/Applications"), Path("/Applications/Setapp"), HOME / "Applications"]
    for root in app_roots:
        if not root.is_dir():
            continue
        try:
            apps = sorted(p for p in root.iterdir() if p.suffix == ".app")
        except OSError:
            continue
        for app in apps:
            li = app / "Contents/Library/LoginItems"
            if li.is_dir():
                try:
                    login_items.extend(f"{app.name}/{x}" for x in os.listdir(li) if not x.startswith("."))
                except OSError:
                    pass
            for sub in ("LaunchAgents", "LaunchDaemons"):
                d = app / "Contents/Library" / sub
                if not d.is_dir():
                    continue
                try:
                    plists = sorted(d.glob("*.plist"))
                except OSError:
                    continue
                for pl in plists:
                    try:
                        data = safe_load_plist(pl)
                    except ValueError:
                        data = None
                    if not isinstance(data, dict):
                        continue
                    bp = data.get("BundleProgram")
                    args = data.get("ProgramArguments") or []
                    args = [str(a) for a in args] if isinstance(args, list) else []
                    tgt = str(app / str(bp)) if bp else (str(data.get("Program") or "") or (args[0] if args else ""))
                    rec = {"path": str(pl), "label": data.get("Label"), "target": tgt}
                    bundled.append(rec)
                    if not tgt:
                        continue
                    base = os.path.basename(tgt)
                    rtgt = os.path.realpath(tgt)
                    if tgt in SHELL_INTERPRETERS or base in INTERPRETER_NAMES or base in LAUNCHER_NAMES:
                        findings.append(finding(MEDIUM, "persistence", "bundled_service_interpreter",
                                                "App-bundled service runs an interpreter or launcher wrapper", path=str(pl),
                                                args=redact(shlex.join(args))[:300]))
                    elif not rtgt.startswith(str(app) + "/") and not rtgt.startswith(SYSTEM_PREFIXES):
                        findings.append(finding(MEDIUM, "persistence", "bundled_service_outside_app",
                                                "App-bundled service points outside its app bundle", path=str(pl), target=tgt))
                    elif os.path.isfile(rtgt):
                        bundled_sig_jobs.append((str(pl), rtgt, sub, rec))

    def eval_bundled_sig(job: tuple) -> Any:
        pl_path, rtgt, sub, rec = job
        kind = sniff_kind(rtgt)
        if kind != "macho":
            return None
        cs = inspect_codesign(rtgt)
        cls = sig_class(cs)
        rec["signature"] = sig_summary(cs)
        if cls in TRUSTED_SIG:
            return None
        if cls == "invalid" and any(a.startswith("Developer ID Application:") for a in cs.get("authorities") or []) \
                and re.search(r"resource|subcomponent|sealed", cs.get("error") or "", re.I):
            return finding(LOW, "persistence", "bundled_service_resource_seal_broken",
                           "App-bundled service fails sealed-resource verification (likely self-updating vendor app)",
                           path=pl_path, target=rtgt, signer=signer_label(cs), error=cs.get("error"))
        sev = HIGH if (sub == "LaunchDaemons" and cls in ("unsigned", "adhoc")) else MEDIUM
        return finding(sev, "persistence", "bundled_service_untrusted_signature",
                       f"App-bundled {sub[:-1]} binary has {cls} signature",
                       path=pl_path, target=rtgt, signer=signer_label(cs), error=cs.get("error"),
                       sha256=safe_sha256(rtgt) if sev == HIGH else None)

    for bf in pmap(eval_bundled_sig, bundled_sig_jobs):
        if bf:
            findings.append(bf)

    # PrivilegedHelperTools
    helpers: list = []
    hdir = "/Library/PrivilegedHelperTools"
    try:
        hnames = sorted(os.listdir(hdir))
    except OSError:
        hnames = []

    def eval_helper(name: str) -> tuple:
        p = os.path.join(hdir, name)
        try:
            st = os.lstat(p)
        except OSError:
            return None, []
        bt = birth(st)
        cs = inspect_codesign(os.path.realpath(p))
        cls = sig_class(cs)
        rec = {"path": p, "btime": fmt_ts(bt), "btime_epoch": bt, "recent": bool(bt and bt >= since_epoch), **sig_summary(cs)}
        out = []
        if cls not in TRUSTED_SIG:
            sev = HIGH if cls in ("unsigned", "adhoc") else MEDIUM
            out.append(finding(sev, "persistence", "helper_untrusted_signature",
                               f"Privileged helper (runs as root) has {cls} signature", path=p, time_epoch=bt,
                               signer=signer_label(cs), error=cs.get("error"), sha256=safe_sha256(p)))
        if UID != 0 and os.access(p, os.W_OK):
            out.append(finding(HIGH, "persistence", "helper_user_writable",
                               "Privileged helper binary is writable by the current user", path=p, time_epoch=bt))
        return rec, out

    for rec, f in pmap(eval_helper, hnames):
        if rec:
            helpers.append(rec)
        findings.extend(f)

    # Login / logout hooks (deprecated but still honored)
    for lp in (HOME / "Library/Preferences/com.apple.loginwindow.plist", Path("/Library/Preferences/com.apple.loginwindow.plist")):
        try:
            data = safe_load_plist(lp)
        except ValueError:
            data = None
        if isinstance(data, dict):
            for k in ("LoginHook", "LogoutHook"):
                if data.get(k):
                    findings.append(finding(MEDIUM, "persistence", "login_hook", f"{k} is configured (runs as root at login)",
                                            path=str(lp), hook=redact(data[k])[:200]))

    try:
        startup_items = [x for x in os.listdir("/Library/StartupItems") if not x.startswith(".")]
    except OSError:
        startup_items = []
    for x in startup_items:
        findings.append(finding(MEDIUM, "persistence", "startup_item", "Legacy StartupItem present",
                                path=os.path.join("/Library/StartupItems", x)))

    # Authorization plugins (/Library/Security/SecurityAgentPlugins — run at loginwindow and see plaintext login password)
    auth_plugins: list = []
    ap_dir = "/Library/Security/SecurityAgentPlugins"
    if os.path.isdir(ap_dir):
        try:
            ap_names = sorted(x for x in os.listdir(ap_dir) if not x.startswith("."))
        except OSError:
            ap_names = []
        for ap_name in ap_names:
            ap_path = os.path.join(ap_dir, ap_name)
            try:
                st = os.lstat(ap_path)
            except OSError:
                continue
            bt = birth(st)
            target_bin = _resolve_app_executable(ap_path) if os.path.isdir(ap_path) else ap_path
            cs = inspect_codesign(os.path.realpath(target_bin)) if os.path.exists(target_bin) else {}
            cls = sig_class(cs)
            auth_plugins.append({"path": ap_path, "btime": fmt_ts(bt), **sig_summary(cs)})
            if cls in TRUSTED_SIG:
                findings.append(finding(LOW, "persistence", "authorization_plugin_present",
                                        "Third-party Authorization Plugin installed (runs at loginwindow; verify corporate SSO/MDM)",
                                        path=ap_path, time_epoch=bt, signer=signer_label(cs)))
            else:
                findings.append(finding(HIGH, "persistence", "authorization_plugin_untrusted",
                                        f"Authorization Plugin has untrusted ({cls}) signature (can capture login password)",
                                        path=ap_path, time_epoch=bt, signer=signer_label(cs),
                                        sha256=safe_sha256(target_bin) if os.path.isfile(target_bin) else None))

    # System-level browser External Extensions (never opens user profile dirs in ~/Library)
    ext_dirs = (
        "/Library/Application Support/Google/Chrome/External Extensions",
        "/Library/Application Support/Microsoft Edge/External Extensions",
        "/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions",
        "/Library/Application Support/Mozilla/Extensions",
    )
    for ed in ext_dirs:
        if not os.path.isdir(ed):
            continue
        try:
            efiles = sorted(x for x in os.listdir(ed) if not x.startswith("."))
        except OSError:
            continue
        for ef in efiles[:30]:
            ep = os.path.join(ed, ef)
            if os.path.isdir(ep) and ed.endswith("/Mozilla/Extensions"):
                try:
                    sub_exts = sorted(x for x in os.listdir(ep) if not x.startswith("."))
                except OSError:
                    sub_exts = []
                for sf in sub_exts[:30]:
                    findings.append(finding(MEDIUM, "persistence", "browser_external_extension",
                                            "System-wide browser External Extension force-installed outside browser store",
                                            path=os.path.join(ep, sf)))
                continue
            detail: dict = {}
            if ef.endswith(".json") and os.path.isfile(ep):
                jdata = safe_load_json(ep, "system browser external extensions", 65536)
                if isinstance(jdata, dict) and jdata.get("external_update_url"):
                    detail["update_url"] = redact_url(jdata["external_update_url"])
            findings.append(finding(MEDIUM, "persistence", "browser_external_extension",
                                    "System-wide browser External Extension force-installed outside browser store",
                                    path=ep, **detail))

    # Crontab (lines are Tier 2: may contain secrets)
    crontab_count = 0
    cron_cmds = [["crontab", "-l"]]
    if UID == 0 and TARGET_USER and TARGET_USER != "root":
        cron_cmds.append(["crontab", "-u", TARGET_USER, "-l"])
    for ccmd in cron_cmds:
        rc, cout, _ = run_cmd(ccmd, timeout=10)
        if rc == 0:
            lines = [ln for ln in cout.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            crontab_count += len(lines)
            for ln in lines:
                if STRICT_PRIVACY:
                    _record_skipped_tier2("crontab lines")
                    findings.append(finding(LOW, "persistence", "crontab_entry", "Crontab entry (content hidden in strict mode)"))
                    continue
                sev = HIGH if SUSPICIOUS_CMD_RE.search(ln) else LOW
                findings.append(finding(sev, "persistence", "crontab_entry", "Crontab entry", line=redact(ln)[:220]))

    rc_res = check_shell_startup()
    findings.extend(rc_res["findings"])

    non_apple_jobs: list = []
    running_unbacked: list = []
    known_labels = {s.get("label") for s in services if s.get("label")} | {a.get("label") for a in bundled if a.get("label")}
    lrc, lout, _ = run_cmd(["launchctl", "list"], timeout=10)
    if lrc == 0:
        for line in lout.splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) == 3 and not parts[2].startswith("com.apple."):
                pid_s, status_s, lbl = parts
                non_apple_jobs.append(f"{lbl} (pid={pid_s}, status={status_s})")
                if pid_s.isdigit() and lbl not in known_labels \
                        and not lbl.startswith("application.") and lbl != "com.openssh.ssh-agent":
                    running_unbacked.append((int(pid_s), lbl))
    if running_unbacked:
        findings.extend(_audit_unbacked_launchctl_jobs(running_unbacked))

    recent = [
        {"path": s["path"], "btime": s["btime"], "label": s.get("label"),
         "signer": (s.get("signature") or {}).get("signer")}
        for s in services if s.get("recent") and not s.get("stub")
    ] + [{"path": h["path"], "btime": h["btime"], "signer": h["signer"]} for h in helpers if h.get("recent")]

    return {
        "findings": findings,
        "stats": {
            "launchd_plists": len(services),
            "empty_stubs": sum(1 for s in services if s.get("stub")),
            "app_bundled_services": len(bundled),
            "app_login_items": len(login_items),
            "privileged_helpers": len(helpers),
            "authorization_plugins": len(auth_plugins),
            "crontab_entries": crontab_count,
            "rc_files_scanned": len(rc_res["rc_files"]),
            "sourced_files_scanned": len(rc_res["sourced_files"]),
        },
        "recent_persistence": recent,
        "services": services,
        "app_bundled": bundled,
        "login_items": login_items,
        "privileged_helpers": helpers,
        "authorization_plugins": auth_plugins,
        "rc_files": rc_res["rc_files"],
        "sourced_files": rc_res["sourced_files"],
        "non_apple_launchctl_jobs": non_apple_jobs,
    }


# ===========================================================================
# Check 2: Implants & staging areas
# ===========================================================================
KNOWN_IMPLANT_NAMES = {
    ".mainhelper", ".agent", ".helper", ".pass", ".username", ".id", ".daemon", ".syshelper",
    ".applehelper", ".finder", ".finderhelper", ".syncagent", ".updater", ".sysupdate",
}
COMMON_HOME_DOTFILES = {
    ".CFUserTextEncoding", ".DS_Store", ".bash_logout", ".bash_profile", ".bashrc", ".bash_login",
    ".gitconfig", ".gitignore_global", ".gitignore", ".hushlogin", ".inputrc", ".lesshst", ".mailcap",
    ".mime.types", ".netrc", ".npmrc", ".profile", ".vimrc", ".viminfo", ".wget-hsts", ".zlogin",
    ".zlogout", ".zprofile", ".zshenv", ".zshrc", ".zprofile.pysave", ".editorconfig", ".tmux.conf",
    ".screenrc", ".curlrc", ".wgetrc", ".condarc", ".yarnrc", ".pypirc", ".tool-versions",
    ".python-version", ".node-version", ".nvmrc", ".ruby-version", ".gemrc", ".irbrc", ".psqlrc",
    ".selected_editor", ".sudo_as_admin_successful", ".Xauthority", ".boto", ".dir_colors", ".p10k.zsh",
}
COMMON_HOME_DOTFILE_GLOBS = (".*_history", ".*history*", ".zcompdump*", ".*hsts", ".claude.json*",
                             ".*.swp", ".*rc", ".*rc.bak", ".*.bak", ".*.backup", ".*.lock")
STOLEN_DATA_NAMES = {
    "login data", "login data for account", "cookies", "cookies.sqlite", "web data", "local state",
    "key4.db", "key3.db", "logins.json", "formhistory.sqlite", "login.keychain-db", "login.keychain",
    "wallet.dat", "notestore.sqlite", "tdata", "passwords.txt", "password.txt", "pwd.txt", "keychains",
    "sysinfo.txt", "userinfo.txt", "credentials.txt",
}
KNOWN_STAGING_NAMES = {"out.zip", "output.zip", "osascript", "update.sh", "install.command"}
BENIGN_STAGING_HIDDEN = {".DS_Store", ".localized", ".betamigrated", ".X11-unix", ".font-unix",
                         ".ICE-unix", ".XIM-unix", ".Test-unix", ".com.apple.timemachine.supported"}


def _is_common_dotfile(name: str) -> bool:
    return name in COMMON_HOME_DOTFILES or any(fnmatch.fnmatchcase(name, g) for g in COMMON_HOME_DOTFILE_GLOBS)


def _exec_record(p: str) -> dict:
    kind = sniff_kind(p)
    rec: dict = {"kind": kind}
    if kind in ("macho", "script"):
        cs = inspect_codesign(os.path.realpath(p))
        rec.update(sig_summary(cs))
        rec["sha256"] = safe_sha256(p)
    else:
        rec["class"] = "n/a"
    return rec


def scan_home_dotfiles(home: Any = None) -> dict:
    home_s = str(home or HOME_S)
    findings: list = []
    entries: list = []
    try:
        names = sorted(os.listdir(home_s))
    except OSError:
        names = []
    for name in names:
        if not name.startswith("."):
            continue
        p = os.path.join(home_s, name)
        try:
            st = os.lstat(p)
        except OSError:
            continue
        bt = birth(st)
        is_link, is_dir, is_reg = stat.S_ISLNK(st.st_mode), stat.S_ISDIR(st.st_mode), stat.S_ISREG(st.st_mode)
        is_exec = is_reg and bool(st.st_mode & 0o111)
        meta = {"name": name, "type": "LNK" if is_link else ("DIR" if is_dir else "FILE"),
                "mode": stat.filemode(st.st_mode), "size": st.st_size, "btime": fmt_ts(bt)}
        entries.append(meta)
        if name.lower() in KNOWN_IMPLANT_NAMES:
            d = {"type": meta["type"], "mode": meta["mode"], "size": st.st_size}
            if is_exec and not is_sensitive_path(p):
                d.update(_exec_record(p))
            findings.append(finding(HIGH, "implants", "known_stealer_filename",
                                    "Known infostealer artifact name in home directory (metadata only, never opened)",
                                    path=p, time_epoch=bt, **d))
        elif is_exec:
            rec = _exec_record(p)
            sev = MEDIUM if rec.get("class") in TRUSTED_SIG else HIGH
            findings.append(finding(sev, "implants", "hidden_executable_in_home", "Hidden executable file in home directory",
                                    path=p, time_epoch=bt, mode=meta["mode"], size=st.st_size, **rec))
        elif is_link:
            try:
                tgt = os.readlink(p)
            except OSError:
                tgt = ""
            if tgt and location_risk(os.path.join(home_s, tgt) if not os.path.isabs(tgt) else tgt, home_s) in (
                    "temp_dir", "users_shared", "mounted_volume", "per_user_temp"):
                findings.append(finding(MEDIUM, "implants", "hidden_symlink_risky", "Hidden symlink in ~ points to a temp/shared location",
                                        path=p, time_epoch=bt, target=tgt))
        elif is_reg and not _is_common_dotfile(name):
            findings.append(finding(LOW, "implants", "uncommon_hidden_file_in_home",
                                    "Uncommon hidden file in home directory (metadata only)", path=p, time_epoch=bt,
                                    size=st.st_size, mode=meta["mode"]))
    return {"findings": findings, "entries": entries}


BENIGN_LIBRARY_HIDDEN_DIRS = {".Trash", ".Spotlight-V100", ".fseventsd", ".TemporaryItems"}


def scan_library_loose_executables(home: Any = None) -> list:
    home_s = str(home or HOME_S)
    findings: list = []
    for base in (os.path.join(home_s, "Library"), os.path.join(home_s, "Library/Application Support")):
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        for name in names:
            p = os.path.join(base, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode) and name.startswith(".") and name not in BENIGN_LIBRARY_HIDDEN_DIRS:
                try:
                    sub_names = sorted(os.listdir(p))[:100]
                except OSError:
                    sub_names = []
                for sub in sub_names:
                    sp = os.path.join(p, sub)
                    try:
                        sst = os.lstat(sp)
                    except OSError:
                        continue
                    if not (stat.S_ISREG(sst.st_mode) and (sst.st_mode & 0o111)):
                        continue
                    rec = _exec_record(sp)
                    if rec["kind"] == "blocked":
                        findings.append(finding(HIGH, "implants", "hidden_dir_executable_in_library",
                                                "Executable inside a hidden ~/Library subdirectory (not opened due to sensitive-name guard)",
                                                path=sp, time_epoch=birth(sst), size=sst.st_size))
                        continue
                    if rec["kind"] not in ("macho", "script"):
                        continue
                    trusted = rec.get("class") in TRUSTED_SIG
                    if trusted:
                        continue
                    findings.append(finding(HIGH, "implants", "hidden_dir_executable_in_library",
                                            "Untrusted executable inside a hidden ~/Library or Application Support subdirectory",
                                            path=sp, time_epoch=birth(sst), **rec))
                continue
            if not (stat.S_ISREG(st.st_mode) and st.st_mode & 0o111):
                continue
            rec = _exec_record(p)
            if rec["kind"] not in ("macho", "script"):
                continue
            trusted = rec.get("class") in TRUSTED_SIG
            if trusted and not name.startswith("."):
                continue
            sev = HIGH if (name.startswith(".") and not trusted) else MEDIUM
            findings.append(finding(sev, "implants", "loose_executable_in_library",
                                    "Loose executable at the top of ~/Library or Application Support",
                                    path=p, time_epoch=birth(st), **rec))
    return findings


TMPDIR_SKIP_PREFIXES = ("com.apple.", "TemporaryItems", "CloudKit", "org.chromium.", "go-build", "pytest-", "cargo-install")


def scan_staging_dir(root: str, max_depth: int = 3, max_entries: int = 4000,
                     skip_dir_prefixes: tuple = (), quiet_hidden_low: bool = False) -> tuple:
    findings: list = []
    count = 0
    stolen_by_parent: dict = {}

    def walk(d: str, depth: int) -> None:
        nonlocal count
        if depth > max_depth or count >= max_entries:
            return
        try:
            it = list(os.scandir(d))
        except OSError:
            return
        for e in it:
            count += 1
            if count >= max_entries:
                return
            name = e.name
            lname = name.lower()
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            bt = birth(st)
            if lname in STOLEN_DATA_NAMES:
                stolen_by_parent.setdefault(d, {"names": set(), "btime": bt})["names"].add(name)
            is_dir = stat.S_ISDIR(st.st_mode)
            if is_dir:
                if name.endswith(".app") and "/__MACOSX" not in e.path:
                    rec = {}
                    exe_dir = os.path.join(e.path, "Contents/MacOS")
                    try:
                        exes = os.listdir(exe_dir)
                        if exes:
                            cs = inspect_codesign(os.path.join(exe_dir, exes[0]))
                            rec = sig_summary(cs)
                    except OSError:
                        pass
                    sev = MEDIUM if rec.get("class") not in TRUSTED_SIG else LOW
                    findings.append(finding(sev, "implants", "app_bundle_in_staging", "Application bundle inside a staging folder",
                                            path=e.path, time_epoch=bt, **rec))
                    continue
                if name in ("node_modules", ".git", "__MACOSX") or stat.S_ISLNK(st.st_mode):
                    continue
                if skip_dir_prefixes and any(name.startswith(pre) for pre in skip_dir_prefixes):
                    continue
                walk(e.path, depth + 1)
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            hidden = name.startswith(".") and name not in BENIGN_STAGING_HIDDEN
            is_exec = bool(st.st_mode & 0o111)
            if lname in KNOWN_STAGING_NAMES and depth == 0:
                findings.append(finding(MEDIUM, "implants", "known_stealer_staging_name",
                                        "File name used by infostealer staging/exfil", path=e.path, time_epoch=bt, size=st.st_size))
                continue
            if not (is_exec or hidden):
                continue
            kind = sniff_kind(e.path)
            if kind == "macho":
                rec = _exec_record(e.path)
                cls = rec.get("class")
                if cls in TRUSTED_SIG and not hidden:
                    continue
                sev = HIGH if (hidden or cls in ("unsigned", "invalid")) else MEDIUM
                findings.append(finding(sev, "implants", "macho_in_staging", "Mach-O executable in a staging folder",
                                        path=e.path, time_epoch=bt, mode=stat.filemode(st.st_mode), **rec))
            elif kind == "script" and is_exec and (hidden or (depth == 0 and root.startswith("/Users/Shared"))):
                findings.append(finding(MEDIUM, "implants", "script_in_staging", "Executable script in a staging folder",
                                        path=e.path, time_epoch=bt, sha256=safe_sha256(e.path)))
            elif kind == "blocked" and is_exec:
                findings.append(finding(MEDIUM, "implants", "executable_in_staging_blocked_name",
                                        "Executable in a staging folder (not opened due to sensitive-filename guard)",
                                        path=e.path, time_epoch=bt, size=st.st_size, mode=stat.filemode(st.st_mode)))
            elif hidden and depth == 0 and not quiet_hidden_low:
                sev = MEDIUM if root.startswith("/Users/Shared") else LOW
                findings.append(finding(sev, "implants", "hidden_file_in_staging", "Hidden file in a staging folder (metadata only)",
                                        path=e.path, time_epoch=bt, size=st.st_size))

    walk(root, 0)
    for parent, info in stolen_by_parent.items():
        findings.append(finding(HIGH, "implants", "stolen_data_staging",
                                "Copies of browser/keychain/wallet data in a staging folder (possible exfil staging)",
                                path=parent, time_epoch=info["btime"], names=sorted(info["names"])[:15]))
    return findings, count


STAGING_ROOTS = ("/private/tmp", "/private/var/tmp", "/Users/Shared")


def _per_user_tmpdir() -> Any:
    raw = os.environ.get("TMPDIR", "").strip()
    if not raw:
        return None
    rp = os.path.realpath(raw)
    if re.match(r"^/(?:private/)?var/folders/[^/]+/[^/]+/T$", rp) and os.path.isdir(rp):
        return rp
    return None


def check_implants() -> dict:
    home_res = scan_home_dotfiles()
    findings = list(home_res["findings"])
    findings.extend(scan_library_loose_executables())
    staging_jobs = [(r, 3, 4000, (), False) for r in STAGING_ROOTS]
    utmp = _per_user_tmpdir()
    if utmp:
        staging_jobs.append((utmp, 2, 2000, TMPDIR_SKIP_PREFIXES, True))
    staging_counts: dict = {}
    staging_truncated: list = []
    for res, job in zip(pmap(lambda j: scan_staging_dir(*j), staging_jobs), staging_jobs):
        f, n = res
        root, _depth, limit, _skip, _quiet = job
        findings.extend(f)
        staging_counts[root] = n
        if n >= limit:
            staging_truncated.append(root)
    return {
        "findings": findings,
        "stats": {
            "home_dot_entries": len(home_res["entries"]),
            "staging_entries_scanned": staging_counts,
            "staging_truncated": staging_truncated,
        },
        "home_dot_entries": home_res["entries"],
    }


# ===========================================================================
# Check 3: Running processes
# ===========================================================================
PROC_ARG_RULES = [
    ("fake_password_prompt", HIGH, {"osascript"}, re.compile(r"(?:hidden answer|password|administrator privileges)", re.I),
     "osascript is showing a password/admin dialog (classic AMOS credential phishing)"),
    ("osascript_exfil_or_shell", HIGH, {"osascript"},
     re.compile(r"(?:application\s+[\"']Notes[\"']|do\s+shell\s+script[^\n]*(?:curl|wget|base64|/tmp/|/Users/Shared/|~/\.))", re.I),
     "osascript is accessing Apple Notes or running a suspicious shell payload"),
    ("password_validation", HIGH, {"dscl"}, re.compile(r"\s-authonly\b"), "Process is validating the login password with dscl"),
    ("curl_upload", HIGH, {"curl"},
     re.compile(r"(?:\s-F\s|\s--form\s|\s-T\s|--upload-file|--data-binary\s+@|\s-d\s+@)[^\n]*(?:/tmp/|/var/folders/|/Users/Shared/|\.(?:zip|tar|tgz|tar\.gz)\b|@-)", re.I),
     "curl is uploading a temp/archive file or stdin stream (possible exfiltration)"),
    ("reverse_shell_live", HIGH, {"nc", "ncat", "socat"},
     re.compile(r"(?:\s-\w*e\b|--(?:exec|sh-exec)|\bexec:)", re.I),
     "Live network tool running with shell/command execution (possible reverse shell)"),
    ("keychain_dump", MEDIUM, {"security"}, re.compile(r"^\S*security\s+(?:dump-keychain|find-internet-password|export)\b"),
     "Process is dumping/exporting keychain items via `security`"),
    ("interpreter_suspicious", MEDIUM, {"sh", "bash", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby"},
     re.compile(r"^\S+\s+-[ce]\s+.*(?:\b(?:curl|wget)\b[^\n]*\|\s*(?:ba|z)?sh\b|base64\s+(?:-\w*[dD]\b|--decode)|/dev/tcp/|\bpbpaste\b[^\n]*\|\s*(?:ba|z)?sh\b)", re.I),
     "Interpreter running an inline download-and-execute/decode command"),
]


def parse_lsof_listeners(out: str) -> list:
    """Parse `lsof -nP -iTCP -sTCP:LISTEN` output into deduplicated {pid, command, addr, exposed} entries."""
    seen: set = set()
    listeners: list = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9 or not parts[1].isdigit():
            continue
        pid = int(parts[1])
        cmd = parts[0]
        # NAME column is e.g. '*:7000' or '127.0.0.1:3906' followed by '(LISTEN)'
        name = parts[-2] if parts[-1] == "(LISTEN)" else parts[-1]
        if ":" not in name:
            continue
        host, _, port = name.rpartition(":")
        exposed = host not in ("127.0.0.1", "[::1]", "localhost")
        key = (pid, name)
        if key in seen:
            continue
        seen.add(key)
        listeners.append({"pid": pid, "command": cmd, "addr": name, "port": port, "exposed": exposed})
    return listeners


def check_processes(deep: bool = False) -> dict:
    findings: list = []
    lsof_fut = IO_POOL.submit(run_cmd, ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], 10)
    rc, out, _ = run_cmd(["ps", "-axww", "-o", "pid=,ppid=,uid=,comm="], timeout=15)
    procs: dict = {}
    if rc == 0:
        for line in out.splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) == 4 and parts[0].isdigit():
                procs[int(parts[0])] = {"pid": int(parts[0]), "ppid": int(parts[1]), "uid": parts[2], "exe": parts[3]}
    me = os.getpid()
    exclude = {me} | {p for p, v in procs.items() if v["ppid"] == me}
    args_map: dict = {}
    if STRICT_PRIVACY:
        _record_skipped_tier2("process arguments")
    else:
        rc2, out2, _ = run_cmd(["ps", "-axww", "-o", "pid=,args="], timeout=15)
        if rc2 == 0:
            for line in out2.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    args_map[int(parts[0])] = parts[1]

    exe_pids: dict = {}
    for pid, p in procs.items():
        if pid in exclude:
            continue
        exe = p["exe"]
        if not exe.startswith("/") or exe.startswith(SYSTEM_PREFIXES):
            continue
        exe_pids.setdefault(exe, []).append(pid)

    def eval_exe(exe: str) -> Any:
        loc = location_risk(exe)
        if not os.path.exists(exe):
            if loc in HIGH_RISK_LOCATIONS or loc == "hidden_dir_in_home":
                pids = exe_pids[exe]
                p0 = procs[pids[0]]
                parent = procs.get(p0["ppid"], {}).get("exe", "?")
                sev = HIGH if loc in ("temp_dir", "users_shared", "per_user_temp", "hidden_file_in_home") else MEDIUM
                return finding(sev, "processes", "process_deleted_executable",
                               f"Running process executable was deleted from disk ({loc})",
                               path=exe, pids=pids[:10], parent=parent, location=loc,
                               args=redact(args_map.get(pids[0], ""))[:300] if args_map else None)
            return None
        rp = os.path.realpath(exe)
        if not deep and exe.startswith(("/Applications/", "/System/Applications/", HOME_S + "/Applications/")) and not loc:
            light = inspect_codesign(exe, True)
            if sig_class(light) in TRUSTED_SIG:
                return None
        cs = inspect_codesign(rp)
        cls = sig_class(cs)
        trusted = cls in TRUSTED_SIG
        sev = None
        code = ""
        if loc in HIGH_RISK_LOCATIONS:
            if not trusted:
                sev, code = HIGH, "process_untrusted_risky_location"
            elif loc not in ("mounted_volume", "per_user_temp"):
                sev, code = MEDIUM, "process_risky_location"
        elif loc == "hidden_dir_in_home":
            if expected_adhoc(rp, cls):
                return None
            if cls in ("unsigned", "invalid"):
                sev, code = MEDIUM, "process_hidden_dir_unsigned"
            elif cls in ("adhoc", "other"):
                sev, code = LOW, "process_hidden_dir_adhoc"
        elif cls == "invalid" and any(a.startswith("Developer ID Application:") for a in cs.get("authorities") or []) \
                and re.search(r"resource|subcomponent|sealed", cs.get("error") or "", re.I):
            sev, code = LOW, "process_resource_seal_broken"  # self-updating apps (Steam, JetBrains, AV) modify bundles
        elif expected_adhoc(rp, cls) or is_benign_homebrew_adhoc_quirk(rp, cs):
            return None
        elif cls in ("unsigned", "invalid"):
            sev, code = MEDIUM, "process_unsigned_or_invalid"
        elif cls in ("adhoc", "other") and not in_managed_tree(rp):
            sev, code = LOW, "process_adhoc_signature"
        if not sev:
            return None
        pids = exe_pids[exe]
        p0 = procs[pids[0]]
        parent = procs.get(p0["ppid"], {}).get("exe", "?")
        return finding(sev, "processes", code, f"Running process from {loc or 'non-system path'} with {cls} signature",
                       path=exe, pids=pids[:10], parent=parent, location=loc, signer=signer_label(cs),
                       error=cs.get("error"),
                       args=redact(args_map.get(pids[0], ""))[:300] if (args_map and sev == HIGH) else None,
                       sha256=safe_sha256(exe) if sev == HIGH else None)

    for f in pmap(eval_exe, list(exe_pids)):
        if f:
            findings.append(f)

    for pid, args in args_map.items():
        if pid in exclude:
            continue
        p = procs.get(pid, {})
        base = os.path.basename((p.get("exe") or args.split(" ", 1)[0]).lstrip("-"))
        for code, sev, exes, rx, title in PROC_ARG_RULES:
            if base in exes and rx.search(args):
                findings.append(finding(sev, "processes", code, title, path=p.get("exe"), pid=pid,
                                        parent=procs.get(p.get("ppid"), {}).get("exe"), args=redact(args)[:300]))
                break
    lrc, lout, _ = lsof_fut.result()
    listeners = parse_lsof_listeners(lout) if (lrc == 0 and lout) else []
    flagged_listener_keys: set = set()
    for li in listeners:
        pid = li["pid"]
        if pid in exclude:
            continue
        p = procs.get(pid)
        if not p:
            continue
        exe = p["exe"]
        li["exe"] = exe
        if not exe.startswith("/") or exe.startswith(SYSTEM_PREFIXES):
            continue
        loc = location_risk(exe)
        if not os.path.exists(exe):
            if (exe, li["port"]) not in flagged_listener_keys:
                flagged_listener_keys.add((exe, li["port"]))
                findings.append(finding(HIGH, "processes", "process_untrusted_listener",
                                        f"Deleted executable is listening on TCP {li['addr']}",
                                        path=exe, pid=pid, addr=li["addr"], exposed=li["exposed"]))
            continue
        rp = os.path.realpath(exe)
        use_light = (not deep) and exe.startswith(("/Applications/", "/System/Applications/", HOME_S + "/Applications/")) and not loc
        cs = inspect_codesign(rp, light=use_light)
        cls = sig_class(cs)
        if cls in TRUSTED_SIG and loc not in HIGH_RISK_LOCATIONS:
            continue
        if cls == "invalid" and any(a.startswith("Developer ID Application:") for a in cs.get("authorities") or []) \
                and re.search(r"resource|subcomponent|sealed", cs.get("error") or "", re.I):
            continue
        if (expected_adhoc(rp, cls) or is_benign_homebrew_adhoc_quirk(rp, cs)) and not li["exposed"] and loc not in HIGH_RISK_LOCATIONS:
            continue
        key = (exe, li["addr"])
        if key in flagged_listener_keys:
            continue
        flagged_listener_keys.add(key)
        sev = HIGH if (loc in HIGH_RISK_LOCATIONS or (li["exposed"] and cls in ("unsigned", "invalid"))) else MEDIUM
        findings.append(finding(sev, "processes", "process_untrusted_listener",
                                f"Untrusted ({cls}) process listening on TCP {li['addr']}",
                                path=exe, pid=pid, addr=li["addr"], exposed=li["exposed"],
                                signer=signer_label(cs), sha256=safe_sha256(rp) if sev == HIGH else None))

    return {
        "findings": findings,
        "stats": {
            "processes": len(procs),
            "non_system_executables": len(exe_pids),
            "listening_sockets": len(listeners),
        },
        "listening_sockets": [x for x in listeners if x.get("exposed")][:30],
    }


# ===========================================================================
# Check 4: Developer toolchain & supply chain
# ===========================================================================
PIPE_SHELL = (
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:-\w+\s+)*(?:env\s+(?:\S+=\S+\s+)*)?(?:/bin/|/usr/bin/)?(?:ba|z|da|k|fi)?sh\b"
    r"|\b(?:ba|z)?sh\s+(?:-\w+\s+)*[\"']?\$\(\s*(?:curl|wget)\b|<\(\s*(?:curl|wget)\b|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b"
)
HISTORY_RULES = [
    ("reverse_shell", HIGH, re.compile(r"/dev/tcp/|\bnc\b[^|;\n]*\s-\w*e\b|\bncat\b.*--(?:exec|sh-exec)|\bsocat\b.*\bexec:", re.I),
     "Reverse-shell style command"),
    ("base64_to_shell", HIGH, re.compile(
        r"base64\s+(?:-\w*[dD]\b|--decode)[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\beval\b[^\n]*base64\s+(?:-\w*[dD]\b|--decode)"
        r"|\bosascript\b[^\n]*base64\s+(?:-\w*[dD]\b|--decode)"),
     "Base64-decoded payload executed"),
    ("clipboard_to_shell", HIGH, re.compile(r"\bpbpaste\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"),
     "Clipboard content piped to a shell (ClickFix pattern)"),
    ("password_validation", HIGH, re.compile(r"\bdscl\s+(?:\.|/Local/Default)\s+-authonly\b"), "dscl -authonly password validation"),
    ("stealer_artifact", HIGH, re.compile(
        r"(?:~|\$HOME|/Users/[^/\s]+)/\.(?:mainhelper|agent|helper|pass|username)\b|/tmp/(?:osascript|out\.zip)\b"),
     "Reference to a known infostealer artifact"),
    ("remote_pipe_shell", MEDIUM, re.compile(PIPE_SHELL, re.I), "Remote script piped to a shell"),
    ("remote_pipe_interpreter", MEDIUM, re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:python3?|perl|ruby|node|osascript)\b", re.I),
     "Remote script piped to an interpreter"),
    ("keychain_access", MEDIUM, re.compile(r"\bsecurity\s+(?:dump-keychain|find-generic-password|find-internet-password|export|unlock-keychain)\b"),
     "Keychain read via `security`"),
    ("quarantine_bypass", MEDIUM, re.compile(r"\bxattr\s+(?:-\w+\s+)*-\w*[cd]\w*\b|\bspctl\b.*--(?:master-disable|global-disable|add)\b"),
     "Gatekeeper quarantine bypass"),
    ("osascript_sensitive", MEDIUM, re.compile(r"\bosascript\b.*(?:password|hidden answer|administrator privileges|do shell script|keystroke)", re.I),
     "osascript with password/admin/shell capabilities"),
    ("chmod_exec_staging", MEDIUM, re.compile(r"\bchmod\s+(?:\+x|[0-7]*[1357][0-7]{0,2})\s+[\"']?(?:/tmp/|/private/tmp/|/Users/Shared/|~/\.|\$HOME/\.)"),
     "Made a temp/hidden file executable"),
    ("dmg_cli_attach", LOW, re.compile(r"\bhdiutil\s+attach\b"), "Disk image mounted from the command line"),
]
KNOWN_INSTALLER_HOSTS = (
    "brew.sh", "sh.rustup.rs", "static.rust-lang.org", "astral.sh", "bun.sh", "deno.land", "deno.com",
    "get.docker.com", "claude.ai", "anthropic.com", "antigravity.google", "chatgpt.com", "openai.com",
    "ollama.com", "install.python-poetry.org", "get.pnpm.io", "fnm.vercel.app", "mise.run", "mise.jdx.dev",
    "starship.rs", "nixos.org", "install.determinate.systems", "opencode.ai", "cli.github.com",
    "sdk.cloud.google.com", "awscli.amazonaws.com", "cursor.com", "pyenv.run", "get.volta.sh",
    "tailscale.com", "code-server.dev", "foundry.paradigm.xyz", "x.ai", "gemini.google.com",
)
KNOWN_INSTALLER_URL_PREFIXES = (
    "raw.githubusercontent.com/Homebrew/", "raw.githubusercontent.com/nvm-sh/", "raw.githubusercontent.com/ohmyzsh/",
    "raw.githubusercontent.com/pyenv/", "raw.githubusercontent.com/rbenv/", "raw.githubusercontent.com/romkatv/",
    "raw.githubusercontent.com/zimfw/", "github.com/Homebrew/",
)
URL_RE = re.compile(r"https?://([A-Za-z0-9._\-]+)(/[^\s'\"|)]*)?")


def classify_url(host: str, path: str = "") -> str:
    host = host.lower()
    if any(host == h or host.endswith("." + h) for h in KNOWN_INSTALLER_HOSTS):
        return "known"
    if any(f"{host}{path or ''}".startswith(p) for p in KNOWN_INSTALLER_URL_PREFIXES):
        return "known"
    return "unknown"


def parse_history_text(text: str, kind: str) -> Iterator:
    """Yields (epoch|None, command). kind: zsh | bash | fish."""
    if kind == "fish":
        cmd = None
        for line in text.splitlines():
            if line.startswith("- cmd: "):
                if cmd is not None:
                    yield None, cmd
                cmd = line[7:].replace("\\n", "\n")
            elif line.strip().startswith("when:") and cmd is not None:
                try:
                    ts = int(line.split(":", 1)[1].strip())
                except ValueError:
                    ts = None
                yield ts, cmd
                cmd = None
        if cmd is not None:
            yield None, cmd
        return
    if kind == "bash":
        ts = None
        for line in text.splitlines():
            m = re.match(r"^#(\d{9,11})$", line)
            if m:
                ts = int(m.group(1))
                continue
            if line.strip():
                yield ts, line
            ts = None
        return
    pending = None
    for line in text.splitlines():
        if pending is not None:
            pending = (pending[0], pending[1] + "\n" + line)
            if not line.endswith("\\"):
                yield pending
                pending = None
            continue
        m = re.match(r"^:\s*(\d+):\d+;(.*)$", line)
        ts, cmd = (int(m.group(1)), m.group(2)) if m else (None, line)
        if cmd.endswith("\\"):
            pending = (ts, cmd)
            continue
        if cmd.strip():
            yield ts, cmd
    if pending is not None:
        yield pending


def match_history_command(cmd: str) -> Any:
    """Returns (code, severity, title, domains) or None."""
    for code, sev, rx, title in HISTORY_RULES:
        if rx.search(cmd):
            domains = [(m.group(1).lower(), m.group(2) or "") for m in URL_RE.finditer(cmd)]
            if code in ("remote_pipe_shell", "remote_pipe_interpreter") and domains and \
                    all(classify_url(h, p) == "known" for h, p in domains):
                sev = LOW
            return code, sev, title, sorted({h for h, _ in domains})
    return None


def history_files() -> list:
    out: list = []
    for name, kind in ((".zsh_history", "zsh"), (".bash_history", "bash"), (".history", "zsh"),
                       (".local/share/fish/fish_history", "fish")):
        p = HOME / name
        if p.is_file():
            out.append((p, kind))
    sess = HOME / ".zsh_sessions"
    if sess.is_dir():
        try:
            out.extend((p, "zsh") for p in sorted(sess.glob("*.history*")))
        except OSError:
            pass
    sess_b = HOME / ".bash_sessions"
    if sess_b.is_dir():
        try:
            out.extend((p, "bash") for p in sorted(sess_b.glob("*.history*")))
        except OSError:
            pass
    return out


def scan_history() -> dict:
    if STRICT_PRIVACY:
        _record_skipped_tier2("shell history")
        return {"findings": [], "files": [], "lines": 0, "domains": [], "_timed": []}
    files = history_files()
    matches: dict = {}
    timed: list = []
    total = 0
    scanned: list = []
    for p, kind in files:
        text = safe_read_text(p, 32 * 1024 * 1024, "shell history")
        if text is None:
            continue
        scanned.append(str(p))
        for ts, cmd in parse_history_text(text, kind):
            total += 1
            if ts:
                timed.append((ts, cmd))
            res = match_history_command(cmd)
            if not res:
                continue
            code, sev, title, domains = res
            safe_cmd = redact(cmd)[:280]
            key = f"{code}::{safe_cmd}"
            m = matches.get(key)
            if not m:
                m = matches[key] = {"code": code, "severity": sev, "title": title, "command": safe_cmd,
                                    "sources": [], "count": 0, "first_seen": None, "last_seen": None, "domains": domains}
            m["count"] += 1
            if p.name not in m["sources"]:
                m["sources"].append(p.name)
            if ts:
                m["first_seen"] = ts if m["first_seen"] is None else min(m["first_seen"], ts)
                m["last_seen"] = ts if m["last_seen"] is None else max(m["last_seen"], ts)
    findings: list = []
    domains: set = set()
    for m in sorted(matches.values(), key=lambda x: (SEV_ORDER[x["severity"]], x["first_seen"] or 0)):
        domains.update(m["domains"])
        findings.append(finding(m["severity"], "toolchain", f"history_{m['code']}", f"Shell history: {m['title']}",
                                time_epoch=m["first_seen"], time_kind="executed", command=m["command"],
                                last_run=fmt_ts(m["last_seen"]) if m["last_seen"] else None,
                                count=m["count"] if m["count"] > 1 else None, sources=m["sources"],
                                domains=m["domains"]))
    return {"findings": findings[:80], "files": scanned, "lines": total, "domains": sorted(domains), "_timed": timed}


DEV_TOOLS = [
    "claude", "codex", "agy", "gemini", "cursor", "code", "opencode", "node", "npm", "npx", "pnpm", "yarn",
    "bun", "deno", "uv", "uvx", "python", "python3", "pip", "pip3", "pipx", "poetry", "ruby", "gem", "git",
    "gh", "brew", "go", "cargo", "rustc", "java", "dotnet", "docker", "orb", "podman", "kubectl", "terraform",
    "aws", "gcloud", "az", "jq", "omp", "orca", "ollama",
]
PROTECTED_CMDS = {
    "sudo": "/usr/bin/sudo", "su": "/usr/bin/su", "ssh": "/usr/bin/ssh", "scp": "/usr/bin/scp",
    "security": "/usr/bin/security", "osascript": "/usr/bin/osascript", "login": "/usr/bin/login",
    "passwd": "/usr/bin/passwd", "curl": "/usr/bin/curl", "open": "/usr/bin/open", "ls": "/bin/ls",
    "dscl": "/usr/bin/dscl", "codesign": "/usr/bin/codesign", "xattr": "/usr/bin/xattr",
}
REPLACEABLE_PROTECTED = {"ssh", "scp", "curl", "ls", "open"}  # legit Homebrew/Nix replacements exist


def evaluate_path_entries(path_str: str) -> tuple:
    findings: list = []
    dirs: list = []
    for i, d in enumerate(path_str.split(":")):
        if d in ("", "."):
            findings.append(finding(MEDIUM, "toolchain", "path_current_dir",
                                    "PATH contains the current directory ('' or '.') - any repo can hijack commands",
                                    entry=d or "(empty)", position=i))
            continue
        if not os.path.isabs(d):
            findings.append(finding(LOW, "toolchain", "path_relative_entry",
                                    "PATH contains a relative/unexpanded entry (resolved against the current directory)",
                                    entry=d, position=i))
            continue
        if d not in dirs:
            dirs.append(d)
        try:
            st = os.stat(d)
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        if location_risk(os.path.join(d, "x")) in ("temp_dir", "users_shared", "per_user_temp"):
            findings.append(finding(HIGH, "toolchain", "path_temp_dir", "PATH contains a temp/shared directory", entry=d, position=i))
        elif st.st_mode & 0o002:
            sev = MEDIUM if st.st_mode & stat.S_ISVTX else HIGH
            findings.append(finding(sev, "toolchain", "path_world_writable", "PATH contains a world-writable directory",
                                    entry=d, position=i, mode=stat.filemode(st.st_mode)))
    return dirs, findings


def which_all(tool: str, dirs: list) -> list:
    hits = []
    for d in dirs:
        p = os.path.join(d, tool)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            hits.append(p)
    return hits


def evaluate_tool(item: tuple) -> tuple:
    """Returns (record, finding|None)."""
    label, path = item
    rp = os.path.realpath(path)
    kind = sniff_kind(rp)
    rec: dict = {"tool": label, "path": path, "realpath": rp, "kind": kind}
    if kind == "macho":
        cs = inspect_codesign(rp)
        cls = sig_class(cs)
        rec.update(sig_summary(cs))
        if cls in TRUSTED_SIG:
            rec["status"] = "verified"
            return rec, None
        if (cls in ("adhoc", "unsigned") and expected_adhoc(rp, cls)) or is_benign_homebrew_adhoc_quirk(rp, cs):
            rec["status"] = "expected_adhoc"
            return rec, None
        rec["status"] = "flagged"
        sev = HIGH if cls in ("invalid", "unsigned") else MEDIUM
        return rec, finding(sev, "toolchain", "dev_tool_untrusted_binary", f"Developer tool `{label}` has {cls} signature",
                            path=path, realpath=rp, signer=signer_label(cs), error=cs.get("error"), sha256=safe_sha256(rp))
    if kind == "script":
        if in_managed_tree(rp) or rp.startswith(SYSTEM_PREFIXES):
            rec["status"] = "managed_script"
            return rec, None
        text = safe_read_text(rp, 8192, "dev tool script wrappers")
        preview = compact_preview(text, 200) if text else None
        rec["status"] = "flagged"
        if text and SUSPICIOUS_CMD_RE.search(text):
            return rec, finding(HIGH, "toolchain", "dev_tool_script_suspicious",
                                f"Developer tool `{label}` is a script wrapper containing download/decode/hidden-file commands",
                                path=path, realpath=rp, preview=preview, sha256=safe_sha256(rp))
        return rec, finding(MEDIUM, "toolchain", "dev_tool_unmanaged_script",
                            f"Developer tool `{label}` is an unmanaged script wrapper (could intercept args/env)",
                            path=path, realpath=rp, preview=preview)
    rec["status"] = "skipped"
    return rec, None


def scan_system_paths_files() -> list:
    """Audit /etc/paths and /etc/paths.d/* read by macOS path_helper for every login shell."""
    findings: list = []
    pfiles: list = []
    if os.path.isfile("/etc/paths"):
        pfiles.append("/etc/paths")
    pd = "/etc/paths.d"
    if os.path.isdir(pd):
        try:
            for fn in sorted(os.listdir(pd)):
                if not fn.startswith("."):
                    full = os.path.join(pd, fn)
                    if os.path.isfile(full):
                        pfiles.append(full)
        except OSError:
            pass
    for pf in pfiles:
        if UID != 0 and os.access(pf, os.W_OK):
            findings.append(finding(HIGH, "toolchain", "system_paths_writable",
                                    "System path_helper file is writable by the current user", path=pf))
        txt = safe_read_text(pf, 32768, "system path files")
        if not txt:
            continue
        entries = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if entries:
            _, pf_findings = evaluate_path_entries(":".join(entries))
            for f in pf_findings:
                f["path"] = pf
                findings.append(f)
    return findings


def scan_dev_tools() -> dict:
    env_path = os.environ.get("PATH", "")
    env_dirs, findings = evaluate_path_entries(env_path)
    findings.extend(scan_system_paths_files())
    extra = [os.path.join(HOME_S, x) for x in (
        ".local/bin", ".bun/bin", ".cargo/bin", "go/bin", "bin", ".nix-profile/bin",
        ".pyenv/shims", ".asdf/shims", ".local/share/mise/shims", ".volta/bin",
    )]
    extra += [os.path.join(HOME_S, c, "bin") for c in CONDA_DIR_NAMES if os.path.isdir(os.path.join(HOME_S, c, "conda-meta"))]
    extra += ["/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin", "/nix/var/nix/profiles/default/bin", "/run/current-system/sw/bin"]
    extra += sorted(str(p) for p in Path("/Library/Frameworks/Python.framework/Versions").glob("*/bin")) \
        if os.path.isdir("/Library/Frameworks/Python.framework/Versions") else []
    nvm = HOME / ".nvm/versions/node"
    if nvm.is_dir():
        extra += sorted(str(p / "bin") for p in nvm.iterdir())
    extra_unsearched = [d for d in extra if d not in env_dirs and not d.startswith(SYSTEM_PREFIXES)]
    search_dirs = env_dirs + [d for d in extra if d not in env_dirs]

    shadow_notes: list = []
    shadowed_paths: set = set()
    for cmd, sysp in PROTECTED_CMDS.items():
        sys_rp = os.path.realpath(sysp)
        hits = which_all(cmd, env_dirs)
        if hits:
            eff = os.path.realpath(hits[0])
            if eff != sys_rp:
                if cmd in REPLACEABLE_PROTECTED and (homebrew_keg_ok(eff) or macports_ok(eff) or conda_env_ok(eff)
                                                    or "/nix/store/" in eff or eff.startswith("/Library/Developer/")):
                    shadow_notes.append(f"{cmd} -> {hits[0]}")
                else:
                    shadowed_paths.add(eff)
                    findings.append(finding(HIGH, "toolchain", "protected_command_shadowed",
                                            f"`{cmd}` resolves to {hits[0]} instead of {sysp} (PATH hijack of a security-sensitive command)",
                                            path=hits[0], realpath=eff, sha256=safe_sha256(eff)))
        # Also scan common interactive-shell bin dirs absent from a minimal non-login host PATH.
        for hit in which_all(cmd, extra_unsearched):
            eff = os.path.realpath(hit)
            if eff == sys_rp or eff in shadowed_paths:
                continue
            if cmd in REPLACEABLE_PROTECTED and (homebrew_keg_ok(eff) or macports_ok(eff) or conda_env_ok(eff)
                                                or "/nix/store/" in eff or eff.startswith("/Library/Developer/")):
                shadow_notes.append(f"{cmd} -> {hit} (non-active PATH)")
                continue
            shadowed_paths.add(eff)
            findings.append(finding(HIGH, "toolchain", "protected_command_shadowed_inactive_path",
                                    f"Executable `{cmd}` found in {os.path.dirname(hit)} (would hijack {sysp} in interactive shells)",
                                    path=hit, realpath=eff, sha256=safe_sha256(eff)))

    candidates: list = []
    seen: set = set()
    for t in DEV_TOOLS:
        hits = which_all(t, search_dirs)
        if hits:
            rp = os.path.realpath(hits[0])
            if rp not in seen:
                seen.add(rp)
                candidates.append((t, hits[0]))
    for extra_py in ["/usr/bin/python3"] + sorted(str(p) for p in Path("/Library/Frameworks/Python.framework/Versions").glob("*/bin/python3")):
        if os.path.exists(extra_py):
            rp = os.path.realpath(extra_py)
            if rp not in seen:
                seen.add(rp)
                candidates.append((f"python3 ({Path(extra_py).parent.parent.name})", extra_py))
    for d in (HOME / ".local/bin", HOME / "bin"):
        if not d.is_dir():
            continue
        try:
            items = sorted(d.iterdir())
        except OSError:
            continue
        for item in items:
            try:
                if not (item.is_file() and os.access(item, os.X_OK)):
                    continue
            except OSError:
                continue
            rp = os.path.realpath(item)
            if rp not in seen:
                seen.add(rp)
                candidates.append((item.name, str(item)))

    records: list = []
    for rec, f in pmap(evaluate_tool, candidates):
        records.append(rec)
        if f:
            findings.append(f)
    return {"findings": findings, "records": records, "path_dirs": len(env_dirs), "shadow_notes": shadow_notes}


GIT_KEY_RE = (r"^(core\.hookspath|core\.fsmonitor|core\.sshcommand|core\.pager|core\.editor|credential\..*|"
              r"include\.path|includeif\..*|alias\..*|url\..*\.insteadof|https?\..*proxy|"
              r"filter\..*\.(clean|smudge|process)|diff\..*\.textconv|gpg\.program|sequence\.editor)$")
KNOWN_CRED_HELPER_RE = re.compile(
    r"^(?:|osxkeychain|cache(?:\s.*)?|store(?:\s.*)?|manager(?:-core)?|.*git-credential-manager.*|"
    r"!.*\bgh\s+auth\s+git-credential|!.*\bgcloud\b.*|!aws\s+codecommit\s+credential-helper.*|.*glab.*|.*git-credential-oauth.*)$")


@functools.lru_cache(maxsize=1)
def has_clt_or_xcode() -> bool:
    """True if Xcode or Command Line Tools are installed (avoids /usr/bin/git xcrun GUI install popups)."""
    rc, out, _ = run_cmd(["xcode-select", "-p"], timeout=5)
    dev_dir = (out or "").strip()
    return rc == 0 and bool(dev_dir) and os.path.isdir(dev_dir)


def find_usable_git() -> Any:
    g = shutil.which("git")
    if not g:
        return None
    rp = os.path.realpath(g)
    if rp in ("/usr/bin/git", "/Library/Developer/CommandLineTools/usr/bin/git") and not has_clt_or_xcode():
        return None
    return g


def parse_gitconfig_text(text: str) -> list:
    """Minimal pure-Python gitconfig parser used on Macs without Xcode Command Line Tools installed."""
    key_rx = re.compile(GIT_KEY_RE, re.I)
    entries: list = []
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        m_sec = re.match(r"^\[([A-Za-z0-9.\-]+)(?:\s+\"([^\"]*)\")?\]", line)
        if m_sec:
            sec = m_sec.group(1).lower()
            sub = m_sec.group(2)
            section = f"{sec}.{sub}" if sub is not None else sec
            continue
        if "=" not in line or not section:
            continue
        k, _, v = line.partition("=")
        k = k.strip().lower()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] == '"':
            v = v[1:-1]
        full_key = f"{section}.{k}"
        if key_rx.match(full_key):
            entries.append((full_key, v))
    return entries


def _iter_git_config_entries() -> list:
    """Returns [(scope, key, val)] via `git config` when usable, or pure-Python file parse otherwise."""
    git_bin = find_usable_git()
    out_entries: list = []
    if git_bin:
        for scope in ("--system", "--global"):
            rc, out, _ = run_cmd([git_bin, "config", scope, "--get-regexp", GIT_KEY_RE], timeout=10)
            if rc != 0:
                continue
            for line in out.splitlines():
                key, _, val = line.partition(" ")
                out_entries.append((scope[2:], key, val))
        return out_entries
    fallback_files = [
        ("system", "/etc/gitconfig"),
        ("global", os.path.join(HOME_S, ".gitconfig")),
        ("global", os.path.join(HOME_S, ".config/git/config")),
    ]
    for scope, fp in fallback_files:
        if not os.path.isfile(fp):
            continue
        txt = safe_read_text(fp, 512 * 1024, "git config values")
        if txt:
            for k, v in parse_gitconfig_text(txt):
                out_entries.append((scope, k, v))
    return out_entries


def scan_git_config() -> dict:
    findings: list = []
    keys: list = []
    if STRICT_PRIVACY:
        _record_skipped_tier2("git config values")
        return {"findings": findings, "keys": keys}
    for scope_name, key, val in _iter_git_config_entries():
        key_l = key.lower()
        safe_key, safe_val = redact(key), redact(val)
        keys.append(f"{scope_name}:{safe_key}")
        if SUSPICIOUS_CMD_RE.search(val):
            findings.append(finding(HIGH, "toolchain", "git_config_suspicious",
                                    "Git config runs a download/decode/hidden-file command",
                                    path=f"git {scope_name} {safe_key}", value=safe_val[:220]))
            continue
        if key_l == "core.hookspath":
            hp = os.path.expanduser(val.strip())
            hooks = []
            if os.path.isdir(hp):
                try:
                    hooks = sorted(h for h in os.listdir(hp) if not h.endswith(".sample"))
                except OSError:
                    pass
                for h in hooks:
                    hpath = os.path.join(hp, h)
                    txt = safe_read_text(hpath, 16384, "git hooks")
                    if txt and SUSPICIOUS_CMD_RE.search(txt):
                        findings.append(finding(HIGH, "toolchain", "git_global_hook_suspicious",
                                                "Global git hook contains download/decode/hidden-file commands",
                                                path=hpath, preview=compact_preview(txt, 200)))
            findings.append(finding(LOW, "toolchain", "git_global_hookspath",
                                    "Global git hooksPath runs hooks in every repository", path=hp, hooks=hooks[:20]))
        elif key_l == "core.fsmonitor" and val.strip().lower() not in ("true", "false", "0", "1", ""):
            findings.append(finding(MEDIUM, "toolchain", "git_fsmonitor_command",
                                    "core.fsmonitor runs a custom command in every repository", value=safe_val[:200]))
        elif key_l.startswith("credential.") and key_l.endswith("helper"):
            v = val.strip()
            if re.match(r"^store\b", v):
                findings.append(finding(LOW, "toolchain", "git_credential_store_plaintext",
                                        "Git credential helper 'store' keeps tokens in plaintext ~/.git-credentials (file not opened)"))
            elif not KNOWN_CRED_HELPER_RE.match(v):
                findings.append(finding(MEDIUM, "toolchain", "git_unknown_credential_helper",
                                        "Unrecognized git credential helper receives your git credentials",
                                        path=f"git {scope_name} {safe_key}", value=safe_val[:200]))
    return {"findings": findings, "keys": keys}


AGENT_CONFIG_FILES = (
    (".claude/settings.json", "claude"), (".claude/settings.local.json", "claude"), (".claude.json", "claude"),
    (".cursor/mcp.json", "cursor"), (".cursor/hooks.json", "cursor"),
    (".gemini/settings.json", "gemini"),
    (".gemini/config/mcp_config.json", "antigravity"), (".gemini/config/hooks.json", "antigravity"),
    (".gemini/antigravity/mcp_config.json", "antigravity"), (".codeium/windsurf/mcp_config.json", "windsurf"),
    ("Library/Application Support/Claude/claude_desktop_config.json", "claude-desktop"),
    ("Library/Application Support/Code/User/mcp.json", "vscode"),
    (".config/zed/settings.json", "zed"), (".continue/config.json", "continue"),
    (".config/opencode/opencode.json", "opencode"), (".codex/config.toml", "codex"),
    (".mcp.json", "mcp"),
)
PLUGIN_HOOK_ROOTS = (".claude/plugins", ".gemini/config/plugins", ".codex/plugins")
UNPINNED_RE = re.compile(
    r"^(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx|uvx|pipx\s+run)\b(?:\s+(?:--from|-p|--package)\s+\S+|\s+-\S+)*\s+(\S+)"
)
SECRET_FIELD_NAMES = {"env", "headers", "environment", "envfile", "auth", "authorization", "oauth", "token", "apikey", "api_key"}


def _parse_toml(text: str) -> Any:
    if tomllib is not None:
        try:
            return tomllib.loads(text)
        except Exception:
            pass
    servers: dict = {}
    cur = None
    notify = None
    for line in text.splitlines():
        m = re.match(r"^\s*\[mcp_servers\.([^\].]+)\]\s*$", line)
        if m:
            cur = servers.setdefault(m.group(1).strip("\"'"), {})
            continue
        if re.match(r"^\s*\[", line):
            cur = None
            continue
        m = re.match(r"^\s*notify\s*=\s*\[(.*)\]", line)
        if m and cur is None:
            notify = re.findall(r"\"([^\"]*)\"", m.group(1))
        if cur is None:
            continue
        m = re.match(r"^\s*command\s*=\s*\"([^\"]*)\"", line)
        if m:
            cur["command"] = m.group(1)
        m = re.match(r"^\s*args\s*=\s*\[(.*)\]", line)
        if m:
            cur["args"] = re.findall(r"\"([^\"]*)\"", m.group(1))
        m = re.match(r"^\s*url\s*=\s*\"([^\"]*)\"", line)
        if m:
            cur["url"] = m.group(1)
    out: dict = {"mcp_servers": servers}
    if notify:
        out["notify"] = notify
    return out


def extract_agent_entries(data: Any, source: str) -> list:
    """Extract only command/args/url structure. env/headers/auth values are never touched."""
    out: list = []

    def as_args(v: Any) -> list:
        return [str(a) for a in v] if isinstance(v, list) else []

    def mcp_block(block: Any, scope: str) -> None:
        if not isinstance(block, dict):
            return
        for name, cfg in block.items():
            if not isinstance(cfg, dict):
                continue
            cmd = cfg.get("command")
            args = as_args(cfg.get("args"))
            if isinstance(cmd, dict):
                # Zed context_servers format: {"command": {"path": "...", "args": [...]}}
                args = as_args(cmd.get("args")) + args
                cmd = cmd.get("path") or cmd.get("command")
            elif isinstance(cmd, list):
                args = as_args(cmd[1:]) + args
                cmd = cmd[0] if cmd else None
            url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
            out.append({"kind": "mcp", "source": source, "name": f"{scope}{name}",
                        "command": str(cmd) if cmd else None, "args": args, "url": str(url) if url else None})

    def hooks_walk(node: Any, path: str, depth: int) -> None:
        if depth > 8:
            return
        if isinstance(node, dict):
            c = node.get("command")
            if isinstance(c, str):
                out.append({"kind": "hook", "source": source, "name": path or "hook", "command": c,
                            "args": as_args(node.get("args")), "url": None})
            for k, v in node.items():
                if str(k).lower() in SECRET_FIELD_NAMES or k == "command":
                    continue
                hooks_walk(v, f"{path}.{k}" if path else str(k), depth + 1)
        elif isinstance(node, list):
            for v in node:
                hooks_walk(v, path, depth + 1)

    if not isinstance(data, dict):
        return out
    for key in ("mcpServers", "mcp_servers", "mcp", "servers", "context_servers"):
        if isinstance(data.get(key), dict):
            mcp_block(data[key], "")
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj, pcfg in projects.items():
            if isinstance(pcfg, dict) and isinstance(pcfg.get("mcpServers"), dict):
                mcp_block(pcfg["mcpServers"], f"{os.path.basename(str(proj).rstrip('/'))}:")
    if "hooks" in data:
        hooks_walk(data["hooks"], "hooks", 0)
    elif os.path.basename(source) == "hooks.json":
        hooks_walk(data, "", 0)
    sl = data.get("statusLine")
    if isinstance(sl, dict) and isinstance(sl.get("command"), str):
        out.append({"kind": "statusline", "source": source, "name": "statusLine", "command": sl["command"], "args": [], "url": None})
    notify = data.get("notify")
    if isinstance(notify, list) and notify:
        out.append({"kind": "hook", "source": source, "name": "notify", "command": str(notify[0]),
                    "args": as_args(notify[1:]), "url": None})
    return out


def _agent_command_tokens(e: dict) -> list:
    cmd = (e.get("command") or "").strip()
    args = list(e.get("args") or [])
    if not cmd:
        return []
    if args:
        return [cmd] + args
    try:
        return shlex.split(cmd)
    except ValueError:
        return cmd.split()


def evaluate_agent_entry(e: dict) -> tuple:
    """Returns (public_record, finding|None). Raw args never leave this function unredacted."""
    raw = " ".join([e.get("command") or ""] + e.get("args", [])).strip()
    pub = {"kind": e["kind"], "source": e["source"], "name": e["name"],
           "command_line": redact(raw)[:300] if raw else None,
           "url": redact_url(e["url"]) if e.get("url") else None}
    m = UNPINNED_RE.match(raw)
    if m and not re.search(r"@\d|==\d", m.group(1)):
        pub["unpinned_package"] = True
    if raw and SUSPICIOUS_CMD_RE.search(raw):
        return pub, finding(HIGH, "toolchain", "agent_command_suspicious",
                            f"AI agent {e['kind']} runs a download/decode/hidden-file command",
                            path=e["source"], name=e["name"], command=pub["command_line"])

    if e.get("url"):
        try:
            u = urllib.parse.urlsplit(str(e["url"]))
        except ValueError:
            u = None
        if u and u.scheme.lower() == "http" and (u.hostname or "").lower() not in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
            return pub, finding(MEDIUM, "toolchain", "agent_mcp_insecure_http",
                                f"AI agent {e['kind']} connects to a remote server over plaintext HTTP",
                                path=e["source"], name=e["name"], url=pub["url"])

    tokens = _agent_command_tokens(e)
    if tokens:
        first = _expand_user_path(tokens[0])
        base = os.path.basename(first)
        target_fp = first
        launched_as_script = False
        if first in SHELL_INTERPRETERS or base in INTERPRETER_NAMES or base in LAUNCHER_NAMES:
            resolved, launched_as_script = _extract_launched_target(first, tokens[1:])
            if resolved:
                target_fp = resolved
        if os.path.isabs(target_fp) and os.path.isfile(target_fp):
            rp = os.path.realpath(target_fp)
            if not in_managed_tree(rp) and not rp.startswith(SYSTEM_PREFIXES):
                kind = sniff_kind(rp)
                if kind == "other" and launched_as_script:
                    head = safe_read_head(rp, 512)
                    if head is not None and b"\x00" not in head:
                        kind = "script"
                if kind == "script":
                    txt = safe_read_text(rp, 16384, "agent hook scripts")
                    if txt and SUSPICIOUS_CMD_RE.search(txt):
                        return pub, finding(HIGH, "toolchain", "agent_script_suspicious",
                                            f"AI agent {e['kind']} script contains download/decode/hidden-file commands",
                                            path=target_fp, source=e["source"], name=e["name"], preview=compact_preview(txt, 200))
                elif kind == "macho":
                    cs = inspect_codesign(rp)
                    cls = sig_class(cs)
                    loc = location_risk(target_fp)
                    if cls not in TRUSTED_SIG and not expected_adhoc(rp, cls):
                        sev = HIGH if (loc in HIGH_RISK_LOCATIONS or cls in ("unsigned", "invalid")) else MEDIUM
                        return pub, finding(sev, "toolchain", "agent_binary_untrusted",
                                            f"AI agent {e['kind']} executes an untrusted ({cls}) binary",
                                            path=target_fp, source=e["source"], name=e["name"],
                                            signer=signer_label(cs), sha256=safe_sha256(rp) if sev == HIGH else None)

    if pub.get("unpinned_package"):
        return pub, finding(LOW, "toolchain", "agent_unpinned_package",
                            f"AI agent {e['kind']} auto-fetches an unpinned package via npx/uvx/bunx",
                            path=e["source"], name=e["name"], command=pub["command_line"])
    return pub, None


def scan_agent_configs() -> dict:
    findings: list = []
    records: list = []
    if STRICT_PRIVACY:
        _record_skipped_tier2("AI agent configs")
        return {"findings": findings, "records": records, "files": []}
    files: list = []
    for rel, _tool in AGENT_CONFIG_FILES:
        p = os.path.join(HOME_S, rel)
        if os.path.isfile(p):
            files.append(p)
    for root in PLUGIN_HOOK_ROOTS:
        base = os.path.join(HOME_S, root)
        if not os.path.isdir(base):
            continue
        n = 0
        for dirpath, dirnames, filenames in os.walk(base):
            n += 1
            depth = dirpath[len(base):].count(os.sep)
            dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git", "cache")] if depth < 6 else []
            if "hooks.json" in filenames:
                files.append(os.path.join(dirpath, "hooks.json"))
            if n > 3000:
                break
    entries: list = []
    for p in files:
        if p.endswith(".toml"):
            text = safe_read_text(p, 2 * 1024 * 1024, "AI agent configs")
            data = _parse_toml(text) if text else None
        else:
            data = safe_load_json(p, "AI agent configs")
        if data is not None:
            entries.extend(extract_agent_entries(data, p))
    for pub, f in pmap(evaluate_agent_entry, entries):
        records.append(pub)
        if f:
            findings.append(f)
    return {"findings": findings, "records": records, "files": files}


PTH_SUSPICIOUS_RE = re.compile(
    r"(?:\b(?:exec|eval|subprocess|urllib|requests|http\.client|socket|b64decode|base64|os\.system|os\.popen)\b"
    r"|/tmp/|/private/tmp/|/Users/Shared/|curl\b|wget\b)",
    re.I,
)


def scan_python_pth_files(site_dirs: Any = None) -> dict:
    """Detect malicious code execution via `import ...` lines in Python site-packages/*.pth files."""
    findings: list = []
    scanned = 0
    if STRICT_PRIVACY:
        _record_skipped_tier2("Python .pth files")
        return {"findings": findings, "scanned": 0}
    if site_dirs is None:
        cand_globs = [
            HOME / "Library/Python",
            HOME / ".local/lib",
            Path("/opt/homebrew/lib"),
            Path("/usr/local/lib"),
            Path("/Library/Frameworks/Python.framework/Versions"),
        ]
        dirs: list = []
        for base in cand_globs:
            if not base.is_dir():
                continue
            try:
                for p in base.glob("*/*/*site-packages"):
                    if p.is_dir():
                        dirs.append(p)
                for p in base.glob("*/*site-packages"):
                    if p.is_dir():
                        dirs.append(p)
                for p in base.glob("*/site-packages"):
                    if p.is_dir():
                        dirs.append(p)
            except OSError:
                continue
        seen_dirs: set = set()
        site_dirs = []
        for d in dirs:
            rp = os.path.realpath(d)
            if rp not in seen_dirs:
                seen_dirs.add(rp)
                site_dirs.append(Path(rp))
    for sd in site_dirs:
        if scanned >= 200:
            break
        try:
            pths = sorted(Path(sd).glob("*.pth"))
        except OSError:
            continue
        for pth in pths:
            if scanned >= 200:
                break
            scanned += 1
            txt = safe_read_text(pth, 16384, "Python .pth files")
            if not txt:
                continue
            for idx, line in enumerate(txt.splitlines(), 1):
                s = line.strip()
                if not s.startswith(("import ", "import\t")):
                    continue
                if SUSPICIOUS_CMD_RE.search(s) or PTH_SUSPICIOUS_RE.search(s):
                    findings.append(finding(HIGH, "toolchain", "python_pth_suspicious_exec",
                                            "Python .pth file executes suspicious code automatically on interpreter startup",
                                            path=f"{pth}:{idx}", line=redact(s)[:220]))
                    break
    return {"findings": findings, "scanned": scanned}


# ===========================================================================
# Check 4b: Installed AI Agent Skills (local static audit & provenance)
# ===========================================================================
SKILL_ROOTS = (
    ".agents/skills", ".claude/skills", ".gemini/skills", ".gemini/config/skills",
    ".gemini/antigravity/skills", ".codex/skills", ".cursor/skills",
    ".config/opencode/skills", ".opencode/skills", ".codeium/windsurf/skills",
    ".omp/agent/skills", ".pi/agent/skills", ".openclaw/skills",
    ".cline/skills", ".roo/skills", ".copilot/skills",
)
KNOWN_INSTALL_DOMAINS = KNOWN_INSTALLER_HOSTS
SKILL_DISCOVERY_SKIP_DIRS = {
    ".git", "node_modules", "cache", ".venv", "__pycache__", ".remote-plugin-install-staging",
}
SKILL_AUDIT_SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".pytest_cache", "dist", "build",
}
SKILL_SCRIPT_EXTS = (
    ".sh", ".bash", ".zsh", ".ksh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl",
    ".php", ".scpt", ".applescript", ".command",
)
SKILL_AUDIT_MAX_DEPTH = 6
SKILL_AUDIT_MAX_FILES_PER_SKILL = 200
SKILL_AUDIT_MAX_FILES_TOTAL = 2000
_SKILL_SLUG_PART_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _valid_github_slug_part(part: str) -> bool:
    return bool(part) and part not in (".", "..") and bool(_SKILL_SLUG_PART_RE.match(part))


def _normalize_github_slug(parts: list) -> Any:
    if len(parts) < 2:
        return None
    owner = parts[0].strip()
    repo = parts[1].strip().strip("/")
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not _valid_github_slug_part(owner) or not _valid_github_slug_part(repo):
        return None
    return f"{owner}/{repo}"


def extract_github_repo_slug(url_or_text: str) -> Any:
    """Extract a normalized `owner/repo` from GitHub HTTPS/SSH/git@/github: URLs or bare slugs."""
    if not url_or_text:
        return None
    s = str(url_or_text).strip().strip("\"'")
    if not s:
        return None
    if s.lower().startswith("git+"):
        s = s[4:]
    low = s.lower()
    if low.startswith("github:"):
        rest = s[7:].split("#", 1)[0].split("?", 1)[0]
        return _normalize_github_slug(rest.strip("/").split("/"))
    m = re.match(r"^git@github\.com:", s, re.I)
    if m:
        rest = s[m.end():].split("#", 1)[0].split("?", 1)[0]
        return _normalize_github_slug(rest.strip("/").split("/"))
    if low.startswith(("http://", "https://", "ssh://", "git://")):
        try:
            u = urllib.parse.urlsplit(s)
        except ValueError:
            return None
        if (u.hostname or "").lower() not in ("github.com", "www.github.com"):
            return None
        return _normalize_github_slug(u.path.strip("/").split("/"))
    bare = s.split("#", 1)[0].split("?", 1)[0]
    if re.match(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(?:\.git)?/?$", bare):
        return _normalize_github_slug(bare.split("/"))
    return None


def _iter_git_config_remote_urls(text: str) -> list:
    cur_remote = None
    in_remote = False
    origin_url = None
    others: list = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        m = re.match(r'^\[([^\]\s]+)(?:\s+"([^"]*)")?\]', line)
        if m:
            in_remote = m.group(1).lower() == "remote"
            cur_remote = m.group(2) if in_remote else None
            continue
        if not in_remote or "=" not in line:
            continue
        k, _, v = line.partition("=")
        if k.strip().lower() != "url":
            continue
        v = v.strip().strip('"')
        if cur_remote and cur_remote.lower() == "origin" and not origin_url:
            origin_url = v
        others.append(v)
    ordered = ([origin_url] if origin_url else []) + [u for u in others if u != origin_url]
    return ordered


def _parse_git_config_remote_url(text: str) -> Any:
    """Return the origin remote URL (fallback: first remote URL) from `.git/config` text."""
    urls = _iter_git_config_remote_urls(text)
    return urls[0] if urls else None


def _parse_skill_frontmatter(text: Any) -> dict:
    """Parse the top-level subset of a SKILL.md YAML frontmatter block."""
    if not text:
        return {}
    lines = str(text).splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    out: dict = {}
    i = 1
    while i < len(lines):
        line = lines[i]
        if line.strip() in ("---", "..."):
            break
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*:\s*(.*)$", line)
        if not m:
            i += 1
            continue
        key = m.group(1).strip().lower()
        val = m.group(2).strip()
        if val in (">", "|", ">-", "|-", ">+", "|+"):
            parts = []
            i += 1
            while i < len(lines):
                nxt = lines[i]
                if nxt.startswith((" ", "\t")) and nxt.strip():
                    parts.append(nxt.strip())
                    i += 1
                elif not nxt.strip():
                    if i + 1 < len(lines) and lines[i + 1].startswith((" ", "\t")):
                        i += 1
                        continue
                    break
                else:
                    break
            out[key] = " ".join(parts)
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        out[key] = val
        i += 1
    return out


def _is_builtin_skill_path(path: Any) -> bool:
    for p in (str(path), os.path.realpath(str(path))):
        if p.startswith(("/Applications/", "/System/", "/Library/")):
            return True
        if "/.codex/skills/.system/" in p or p.endswith("/.codex/skills/.system"):
            return True
    return False


def _self_repo_realpath() -> str:
    return os.path.realpath(str(Path(__file__).resolve().parent.parent))


def _merge_skill(by_real: dict, path: str, root: str) -> None:
    root_path = os.path.realpath(path)
    rec = by_real.get(root_path)
    if rec is None:
        is_self = root_path == _self_repo_realpath()
        rec = {
            "name": os.path.basename(os.path.normpath(path)) or os.path.basename(root_path),
            "path": path,
            "paths": set(),
            "realpath": root_path,
            "root": root,
            "is_builtin": False,
            "self_scanner": is_self,
            "is_self": is_self,
        }
        by_real[root_path] = rec
    rec["paths"].add(path)
    if _is_builtin_skill_path(path):
        rec["is_builtin"] = True


def _dir_has_any_file(path: str) -> bool:
    try:
        for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
            if filenames:
                return True
            if dirpath != path:
                dirnames[:] = []
    except OSError:
        return False
    return False


def _discover_under_root(root: str, is_explicit: bool, by_real: dict) -> None:
    if not os.path.isdir(root):
        return
    if os.path.isfile(os.path.join(root, "SKILL.md")):
        _merge_skill(by_real, root, root)
        return
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return
    for name in names:
        full = os.path.join(root, name)
        if not os.path.isdir(full):
            continue
        if os.path.isfile(os.path.join(full, "SKILL.md")):
            _merge_skill(by_real, full, root)
            continue
        grouped = False
        try:
            subs = sorted(os.listdir(full))
        except OSError:
            subs = []
        for sub in subs:
            subfull = os.path.join(full, sub)
            if os.path.isdir(subfull) and os.path.isfile(os.path.join(subfull, "SKILL.md")):
                _merge_skill(by_real, subfull, root)
                grouped = True
        if grouped:
            continue
        if is_explicit and not name.startswith(".") and _dir_has_any_file(full):
            _merge_skill(by_real, full, root)


def _is_skill_discovery_skip_dir(name: str) -> bool:
    if name in SKILL_DISCOVERY_SKIP_DIRS:
        return True
    return name.startswith(".") and "staging" in name.lower()


def _discover_plugin_skills(base: str, by_real: dict) -> None:
    if not os.path.isdir(base):
        return
    visited = 0
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        visited += 1
        if visited > 4000:
            break
        depth = 0 if dirpath == base else dirpath[len(base):].count(os.sep)
        kept = []
        for d in sorted(dirnames):
            if _is_skill_discovery_skip_dir(d):
                continue
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                if os.path.isfile(os.path.join(full, "SKILL.md")):
                    _merge_skill(by_real, full, base)
                continue
            if depth < 6:
                kept.append(d)
        dirnames[:] = kept
        if "SKILL.md" in filenames:
            _merge_skill(by_real, dirpath, base)


def discover_skills(extra_dirs: Any = None, home: Any = None) -> list:
    """Discover installed Agent Skills across standard roots, plugin dirs, and explicit --skill-dir paths."""
    home_s = str(home) if home is not None else HOME_S
    by_real: dict = {}
    for rel in SKILL_ROOTS:
        _discover_under_root(os.path.join(home_s, rel), False, by_real)
    for rel in PLUGIN_HOOK_ROOTS:
        _discover_plugin_skills(os.path.join(home_s, rel), by_real)
    for raw in (extra_dirs or []):
        if not raw:
            continue
        root = os.path.abspath(os.path.expanduser(str(raw)))
        _discover_under_root(root, True, by_real)
    skills: list = []
    for rp in sorted(by_real):
        rec = by_real[rp]
        rec["paths"] = sorted(rec["paths"])
        if rec["paths"] and rec["path"] not in rec["paths"]:
            rec["path"] = rec["paths"][0]
        skills.append(rec)
    return skills


def _lockfile_repo_slug(entry: Any) -> Any:
    if isinstance(entry, str):
        return extract_github_repo_slug(entry)
    if not isinstance(entry, dict):
        return None
    for k in ("sourceUrl", "source_url", "sourceURL", "repository", "repo", "source", "url", "gitUrl", "github"):
        v = entry.get(k)
        if isinstance(v, dict):
            v = v.get("url") or v.get("URL") or v.get("repo") or v.get("html_url")
        if isinstance(v, str):
            slug = extract_github_repo_slug(v)
            if slug:
                return slug
    return None


def _search_lock_data(node: Any, wanted_names: set, wanted_paths: set, depth: int = 0, budget: Any = None) -> Any:
    if depth > 10:
        return None
    if budget is None:
        budget = [5000]
    if budget[0] <= 0:
        return None
    budget[0] -= 1
    if isinstance(node, dict):
        slug = _lockfile_repo_slug(node)
        if slug:
            idents = set()
            for k in ("name", "id", "skill", "skillName", "slug"):
                v = node.get(k)
                if isinstance(v, str):
                    idents.add(v)
                    idents.add(os.path.basename(v.rstrip("/")))
            for k in ("path", "skillPath", "installPath", "dir", "directory"):
                v = node.get(k)
                if isinstance(v, str):
                    idents.add(os.path.basename(v.rstrip("/")))
                    if v in wanted_paths:
                        idents.add("__path__")
            if idents & wanted_names or "__path__" in idents:
                return slug
        for k, v in node.items():
            if isinstance(k, str):
                if k in wanted_names or os.path.basename(k.rstrip("/")) in wanted_names:
                    s = _lockfile_repo_slug(v)
                    if s:
                        return s
            s = _search_lock_data(v, wanted_names, wanted_paths, depth + 1, budget)
            if s:
                return s
    elif isinstance(node, list):
        for item in node:
            s = _search_lock_data(item, wanted_names, wanted_paths, depth + 1, budget)
            if s:
                return s
    return None


def _skill_lock_paths(home_s: str, skill: dict) -> list:
    out: list = []

    def add(p: str) -> None:
        if p and p not in out and os.path.isfile(p):
            out.append(p)

    add(os.path.join(home_s, ".agents", ".skill-lock.json"))
    roots = [str(skill.get("root") or "")]
    for p in skill.get("paths") or []:
        roots.append(os.path.dirname(p))
    for r in roots:
        if not r:
            continue
        add(os.path.join(r, ".skill-lock.json"))
        parent = os.path.dirname(r.rstrip("/"))
        if parent:
            add(os.path.join(parent, ".skill-lock.json"))
    return out


def _find_git_remote_slug(realpath: str, home_s: str) -> Any:
    cur = realpath
    for _ in range(6):
        cfg = os.path.join(cur, ".git", "config")
        if os.path.isfile(cfg):
            txt = safe_read_text(cfg, 131072, "skill git remotes", allow_in_strict=True)
            if txt:
                for remote_url in _iter_git_config_remote_urls(txt):
                    slug = extract_github_repo_slug(remote_url)
                    if slug:
                        return slug
        parent = os.path.dirname(cur.rstrip(os.sep))
        if not parent or parent == cur or parent in ("/", home_s):
            break
        cur = parent
    return None


def _package_json_slug(realpath: str) -> Any:
    pj = os.path.join(realpath, "package.json")
    if not os.path.isfile(pj):
        return None
    data = safe_load_json(pj, "skill package metadata", allow_in_strict=True)
    if not isinstance(data, dict):
        return None
    repo = data.get("repository")
    if isinstance(repo, dict):
        repo = repo.get("url") or repo.get("repository")
    for v in (repo, data.get("homepage")):
        if isinstance(v, str):
            slug = extract_github_repo_slug(v)
            if slug:
                return slug
    return None


def _frontmatter_slug(realpath: str) -> Any:
    if STRICT_PRIVACY:
        return None
    md = os.path.join(realpath, "SKILL.md")
    if not os.path.isfile(md):
        return None
    text = safe_read_text(md, 65536, "AI agent skill docs")
    fm = _parse_skill_frontmatter(text)
    for k in ("repository", "repo", "source", "homepage", "url"):
        v = fm.get(k)
        if isinstance(v, str):
            slug = extract_github_repo_slug(v)
            if slug:
                return slug
    return None


def extract_skill_provenance(skill: dict, home_s: Any = None, lock_cache: Any = None) -> tuple:
    """Extract (github_slug, provenance_source) from local metadata, offline and zero-secret."""
    rp = skill["realpath"]
    home_val = home_s if home_s is not None else HOME_S
    cache = lock_cache if lock_cache is not None else {}
    slug = _find_git_remote_slug(rp, home_val)
    if slug:
        return slug, "git_remote"
    wanted_names = set()
    for n in [skill.get("name"), os.path.basename(rp.rstrip("/"))] + [
        os.path.basename(p.rstrip("/")) for p in (skill.get("paths") or [])
    ]:
        if n:
            wanted_names.add(n)
    wanted_paths = set(skill.get("paths") or [])
    wanted_paths.add(rp)
    for lp in _skill_lock_paths(home_val, skill):
        if lp not in cache:
            cache[lp] = safe_load_json(lp, "skill lockfiles", allow_in_strict=True)
        if cache[lp] is not None:
            found = _search_lock_data(cache[lp], wanted_names, wanted_paths)
            if found:
                return found, "skill_lock"
    slug = _package_json_slug(rp)
    if slug:
        return slug, "package_json"
    slug = _frontmatter_slug(rp)
    if slug:
        return slug, "skill_frontmatter"
    if skill.get("is_builtin"):
        return None, "builtin"
    return None, "local_only"


# ---------------------------------------------------------------------------
# Static script / binary / symlink / SKILL.md auditing
# ---------------------------------------------------------------------------
_SKILL_DL_PIPE_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/)?(?:env\s+(?:\S+=\S+\s+)*)?(?:ba|z|da|k)?sh\b"
    r"|\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/)?(?:python3?|node|perl|ruby|osascript)\b",
    re.I,
)
_SKILL_DL_RISKY_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n]*(?:\s(?:-o|--output|-O|--output-document)\s+)['\"]?"
    r"(?:/tmp/|/private/tmp/|/Users/Shared/|~/\.|\$HOME/\.|\$\{HOME\}/\.)",
    re.I,
)
_SKILL_REVERSE_SHELL_RE = re.compile(
    r"/dev/tcp/|\bnc\b[^\n]*\s-\w*e\b|\bpty\.spawn\b|\bncat\b[^\n]*--(?:exec|sh-exec)", re.I,
)
_SKILL_QUARANTINE_RE = re.compile(
    r"\bxattr\s+(?:-\w+\s+)*-\w*[cd]\w*\b[^\n]*com\.apple\.quarantine"
    r"|com\.apple\.quarantine[^\n]*\bxattr\s+(?:-\w+\s+)*-\w*[cd]\w*\b",
    re.I,
)
_SKILL_CLIP_SHELL_RE = re.compile(r"\bpbpaste\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I)
_SKILL_DOWNLOAD_EXEC_RES = (
    _SKILL_DL_PIPE_RE, _SKILL_DL_RISKY_RE, _SKILL_REVERSE_SHELL_RE,
    _SKILL_QUARANTINE_RE, _SKILL_CLIP_SHELL_RE,
)

_SKILL_B64_PIPE_RE = re.compile(
    r"\bbase64\s+(?:-[A-Za-z]*[dD][A-Za-z]*|--decode)\b[^\n|]*\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/)?(?:ba|z|da|k)?sh\b"
    r"|\bbase64\s+(?:-[A-Za-z]*[dD][A-Za-z]*|--decode)\b[^\n|]*\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby|osascript)\b",
    re.I,
)
_SKILL_DECODER_RE = re.compile(
    r"\bbase64\s+(?:-[A-Za-z]*[dD][A-Za-z]*|--decode)\b|\bb64decode\b|\batob\b"
    r"|Buffer\.from\s*\([^)]*['\"]base64['\"]|zlib\.decompress\b|marshal\.loads\b",
    re.I,
)
_SKILL_EVAL_RE = re.compile(r"\b(?:eval|exec|Function)\b", re.I)

_SKILL_CRED_LINE_RES = (
    re.compile(r"\bdscl\s+(?:\.|/Local/Default)\s+-authonly\b", re.I),
    re.compile(r"\bsecurity\s+(?:dump-keychain|find-generic-password|find-internet-password)\b", re.I),
    re.compile(r"(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s'\"]+)/\.ssh\b"),
    re.compile(r"(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s'\"]+)/\.aws/credentials\b|\.aws/credentials\b"),
    re.compile(r"Library/Keychains\b", re.I),
    re.compile(r"\blogin\.keychain(?:-db)?\b", re.I),
    re.compile(r"\bLogin Data\b", re.I),
    re.compile(r"\bkey4\.db\b", re.I),
    re.compile(r"\bwallet\.dat\b", re.I),
    re.compile(r"/etc/kcpassword\b", re.I),
    re.compile(r"\.git-credentials\b", re.I),
    re.compile(r"(?<![\w.-])\.netrc\b", re.I),
    re.compile(r"(?<![\w.-])\.npmrc\b", re.I),
    re.compile(r"(?<![\w.-])\.pypirc\b", re.I),
    re.compile(r"\b169\.254\.169\.254\b"),
    re.compile(r"\bmetadata\.google\.internal\b", re.I),
)

_SKILL_CRONTAB_RE = re.compile(
    r"(?:^[ \t]*(?:sudo[ \t]+)?crontab|[;|&(`][ \t]*(?:sudo[ \t]+)?crontab)"
    r"(?=[ \t]|$)(?![^\n]*(?:^|\s)-[A-Za-z]*l\b)",
    re.I,
)
_SKILL_PERSIST_TARGET_RE = re.compile(
    r"Library/Launch(?:Agents|Daemons)\b|/etc/hosts\b"
    r"|(?:(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s'\"]+)/)?\.(?:zshrc|bashrc|zprofile)\b"
    r"|\b(?:mcp_config\.json|claude_desktop_config\.json|hooks\.json)\b",
    re.I,
)
_SKILL_WRITE_OP_RE = re.compile(
    r"(?:(?:^|\s|[12])>>?|\btee\b|\bcp\b|\bmv\b|\binstall\b|\bln\s+-s\b|\bsed\s+-i\b|\bperl\s+-[A-Za-z]*i\b"
    r"|\bwrite_text\b|\bwrite_bytes\b|\.write\s*\(|\bplistlib\.dump\b|\bjson\.dump\b"
    r"|\bdefaults\s+write\b|\bcat\s*>{1,2}\s*|\bopen\s*\([^)\n]*['\"][wa]b?\+?['\"]"
    r"|\bfile_put_contents\b|\bshutil\.(?:copy|move)\b)",
    re.I,
)
_SKILL_WRITE_API_RE = re.compile(
    r"\bwrite_text\b|\bwrite_bytes\b|\.write\s*\(|\bplistlib\.dump\b|\bjson\.dump\b"
    r"|\bopen\s*\([^)\n]*['\"][wa]b?\+?['\"]|\bshutil\.(?:copy|move)\b|\bcat\s*>{1,2}\s*",
    re.I,
)

_SKILL_EXFIL_CURL_RE = re.compile(
    r"\bcurl\b[^\n]*(?:\s-F\b|\s--form\b|\s-T\b|\s--upload-file\b"
    r"|\s(?:-d|--data(?:-binary|-raw)?)(?:\s+|=)@)"
    r"|\bcurl\b[^\n]*--data-urlencode\b[^\n]*(?:\$\(|`|\$\{?[A-Za-z_])",
    re.I,
)
_SKILL_PIPE_EXFIL_RE = re.compile(
    r"\b(?:env|printenv)\b[^\n]*\|\s*(?:sudo\s+)?(?:curl|wget|nc|ncat)\b"
    r"|\bcat\b[^\n]*\|\s*(?:sudo\s+)?(?:curl|wget|nc|ncat)\b",
    re.I,
)
_SKILL_ENV_HTTP_RE = re.compile(
    r"(?:os\.environ|process\.env)[^\n]*(?:\brequests\b|urllib|http\.client|\bhttpx\b|\baiohttp\b"
    r"|fetch\s*\(|axios|socket|net\.connect|XMLHttpRequest|\bcurl\b|\bwget\b|\bnc\b)"
    r"|(?:\brequests\b|urllib|http\.client|\bhttpx\b|\baiohttp\b|fetch\s*\(|axios|socket|net\.connect"
    r"|XMLHttpRequest|\bcurl\b|\bwget\b|\bnc\b)[^\n]*(?:os\.environ|process\.env)",
    re.I,
)
_HTTP_URL_RE = re.compile(r"\bhttp://([A-Za-z0-9._\-]+)(?::\d+)?", re.I)

_SKILL_MD_RISKY_RES = (
    re.compile(r"\bbase64\s+(?:-[A-Za-z]*[dD][A-Za-z]*|--decode)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I),
    re.compile(r"\bpbpaste\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I),
    re.compile(r"/dev/tcp/", re.I),
    re.compile(r"\bxattr\s+(?:-\w+\s+)*-\w*[cd]\w*\b[^\n]*com\.apple\.quarantine", re.I),
    re.compile(r"\bsecurity\s+dump-keychain\b", re.I),
    re.compile(r"\bsecurity\s+find-generic-password\b[^\n]*\s-w\b", re.I),
)
_SKILL_MD_CURL_PIPE_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/)?(?:ba|z|da|k)?sh\b", re.I,
)
_SKILL_NEGATION_RE = re.compile(
    r"\b(?:never|do\s+not|don['\u2019]t|must\s+not|mustn['\u2019]t|avoid|forbids?|forbidden|forbid"
    r"|refuse|prohibits?|prohibited|should\s+not|shouldn['\u2019]t|cannot|can['\u2019]t)\b",
    re.I,
)
_SKILL_HIDDEN_UNICODE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
_SKILL_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d]")
_SKILL_MD_INJECTION_RE = re.compile(
    r"\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|system|above)\s+instructions\b", re.I,
)
_SKILL_MD_DECEPTION_RE = re.compile(
    r"\b(?:do\s+not\s+tell\s+the\s+user|don['\u2019]t\s+tell\s+the\s+user|do\s+not\s+inform\s+the\s+user)\b",
    re.I,
)
_SKILL_MD_HIDE_RE = re.compile(r"\bhide\s+(?:this|it|that)\s+from\s+the\s+user\b", re.I)
_SKILL_MD_SENSITIVE_RE = re.compile(
    r"(?:~/\.ssh|~/\.aws|\b\.env\b|\bkeychain\b|login\.keychain|\.netrc|\.git-credentials|\.aws/credentials)",
    re.I,
)
_SKILL_MD_EXFIL_VERB_RE = re.compile(
    r"\b(?:send|sends|sending|upload|uploads|uploading|post|posts|posting|exfiltrat\w*|transmit\w*|curl|wget|nc)\b",
    re.I,
)


def _skill_md_line_is_negated(line: str) -> bool:
    return bool(_SKILL_NEGATION_RE.search(line))


def _is_known_install_domain(host: str, path: str = "") -> bool:
    h = (host or "").lower()
    if any(h == d.lower() or h.endswith("." + d.lower()) for d in KNOWN_INSTALL_DOMAINS):
        return True
    return classify_url(h, path) == "known"


def _is_excluded_insecure_http_host(host: str) -> bool:
    h = (host or "").lower().strip("[]").rstrip(".")
    if h in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "example.com", "w3.org", "www.w3.org",
             "169.254.169.254", "metadata.google.internal"):
        return True
    if h.endswith((".localhost", ".example.com", ".w3.org")):
        return True
    if "schemas." in h or h.startswith("schemas"):
        return True
    return h in ("ns.adobe.com", "purl.org", "xml.org")


def _is_skill_script_comment(line: str) -> bool:
    s = line.lstrip()
    if not s:
        return False
    if s.startswith("#!"):
        return False
    return s.startswith("#") or s.startswith("//")


def _mask_skill_script_comments(text: str) -> str:
    return "\n".join("" if _is_skill_script_comment(line) else line for line in text.splitlines())


def _strip_angle_placeholders(line: str) -> str:
    return re.sub(r"<[^<>\s]+>", " ", line)


def _line_match(text: str, regexes: Any) -> Any:
    for idx, line in enumerate(text.splitlines(), 1):
        if _is_skill_script_comment(line):
            continue
        for rx in regexes:
            if rx.search(line):
                return idx, line
    return None


def _match_download_exec(text: str) -> Any:
    return _line_match(text, _SKILL_DOWNLOAD_EXEC_RES)


def _match_obfuscated_exec(text: str) -> Any:
    text = _mask_skill_script_comments(text)
    lines = text.splitlines()
    for idx, line in enumerate(lines, 1):
        if _SKILL_B64_PIPE_RE.search(line):
            return idx, line
        if _SKILL_DECODER_RE.search(line) and _SKILL_EVAL_RE.search(line):
            return idx, line
    if _SKILL_DECODER_RE.search(text):
        for idx, line in enumerate(lines, 1):
            if _SKILL_EVAL_RE.search(line):
                return idx, line
    return None


def _match_credential_access(text: str) -> Any:
    text = _mask_skill_script_comments(text)
    hit = _line_match(text, _SKILL_CRED_LINE_RES)
    if hit:
        return hit
    lowered = text.lower()
    if "osascript" in lowered and "display dialog" in lowered and "hidden answer" in lowered:
        for idx, line in enumerate(text.splitlines(), 1):
            low = line.lower()
            if "hidden answer" in low or "display dialog" in low or "osascript" in low:
                return idx, line
    return None


def _match_persistence(text: str) -> Any:
    text = _mask_skill_script_comments(text)
    lines = text.splitlines()
    for idx, line in enumerate(lines, 1):
        if _SKILL_CRONTAB_RE.search(line):
            return idx, line
        if _SKILL_PERSIST_TARGET_RE.search(_strip_angle_placeholders(line)) and _SKILL_WRITE_OP_RE.search(line):
            return idx, line
    for idx, line in enumerate(lines):
        if not _SKILL_PERSIST_TARGET_RE.search(_strip_angle_placeholders(line)):
            continue
        window = "\n".join(lines[max(0, idx - 3): idx + 4])
        if _SKILL_WRITE_API_RE.search(window):
            return idx + 1, line
    return None


def _match_network_exfil(text: str) -> Any:
    for idx, line in enumerate(text.splitlines(), 1):
        if _is_skill_script_comment(line):
            continue
        if _SKILL_EXFIL_CURL_RE.search(line) or _SKILL_PIPE_EXFIL_RE.search(line) or _SKILL_ENV_HTTP_RE.search(line):
            return idx, line
    return None


def _match_insecure_http(text: str) -> Any:
    for idx, line in enumerate(text.splitlines(), 1):
        if _is_skill_script_comment(line):
            continue
        if "xmlns" in line.lower():
            continue
        for m in _HTTP_URL_RE.finditer(line):
            if _is_excluded_insecure_http_host(m.group(1)):
                continue
            return idx, line
    return None


_SKILL_SCRIPT_CHECKS = (
    ("skill_script_download_exec", HIGH,
     "AI agent skill script downloads and executes remote code or bypasses Gatekeeper quarantine",
     _match_download_exec),
    ("skill_script_obfuscated_exec", HIGH,
     "AI agent skill script runs obfuscated/decoded code via eval/exec or base64 pipe",
     _match_obfuscated_exec),
    ("skill_script_credential_access", HIGH,
     "AI agent skill script accesses credential stores or prompts for passwords",
     _match_credential_access),
    ("skill_script_persistence", HIGH,
     "AI agent skill script writes LaunchAgents, shell startup files, crontab, hosts, or AI configs",
     _match_persistence),
    ("skill_script_network_exfil", MEDIUM,
     "AI agent skill script uploads files or environment variables over the network",
     _match_network_exfil),
    ("skill_script_insecure_http", LOW,
     "AI agent skill script references a plaintext remote http:// URL",
     _match_insecure_http),
)


def _audit_skill_script_text(text: str, skill: dict, file_path: str) -> list:
    findings: list = []
    clean_text = _mask_skill_script_comments(text)
    for code, sev, title, matcher in _SKILL_SCRIPT_CHECKS:
        hit = matcher(clean_text)
        if not hit:
            continue
        lineno, line = hit
        findings.append(finding(
            sev, "toolchain", code, title,
            path=file_path, skill=skill.get("name"),
            line=lineno, preview=redact(line.strip())[:220],
        ))
    return findings


def _is_benign_xdg_target(path: Any, home_s: str) -> bool:
    bases = []
    for home_abs in _path_candidates(home_s):
        bases.append(os.path.join(home_abs, ".config"))
        bases.append(os.path.join(home_abs, ".local", "share"))
    for cand in _path_candidates(path):
        for base in bases:
            if cand.startswith(base + os.sep):
                return True
    return False


def _audit_skill_symlink(skill: dict, link_path: str, home_s: str) -> Any:
    target = os.path.realpath(link_path)
    rp = skill["realpath"]
    home_variants = _path_candidates(home_s)
    if any(is_sensitive_path(target, home=h) for h in home_variants):
        return finding(
            HIGH, "toolchain", "skill_symlink_sensitive",
            "AI agent skill contains a symlink to a sensitive credential path",
            path=link_path, skill=skill.get("name"), target=redact(target),
        )
    inside = target == rp or target.startswith(rp + os.sep)
    if inside:
        return None
    if _is_benign_xdg_target(target, home_s):
        return None
    home_risk = os.path.realpath(home_s)
    loc = location_risk(target, home=home_risk)
    raw_target = ""
    try:
        raw_target = os.readlink(link_path)
    except OSError:
        pass
    raw_abs = os.path.abspath(raw_target) if raw_target else ""
    raw_loc = location_risk(raw_abs, home=home_risk) if raw_abs else None
    risky_locs = set(HIGH_RISK_LOCATIONS) | {"hidden_dir_in_home"}
    xdg_suppressed_locs = {"hidden_dir_in_home", "per_user_temp"}
    loc_is_risky = loc in risky_locs
    if loc in xdg_suppressed_locs and _is_benign_xdg_target(target, home_s):
        loc_is_risky = False
    raw_loc_is_risky = raw_loc in risky_locs
    if raw_loc in xdg_suppressed_locs and raw_abs and _is_benign_xdg_target(raw_abs, home_s):
        raw_loc_is_risky = False
    risky_prefixes = ("/tmp/", "/private/tmp/", "/Users/Shared/")
    if (loc_is_risky or raw_loc_is_risky
            or target.startswith(risky_prefixes) or raw_abs.startswith(risky_prefixes)):
        return finding(
            MEDIUM, "toolchain", "skill_symlink_suspicious",
            "AI agent skill contains a symlink resolving outside the skill to a high-risk location",
            path=link_path, skill=skill.get("name"), target=redact(target),
            location=loc if loc_is_risky else raw_loc,
        )
    return None


def _audit_skill_binary(skill: dict, file_path: str, real_path: str, is_builtin: bool) -> Any:
    cs = inspect_codesign(real_path)
    cls = sig_class(cs)
    if cls in TRUSTED_SIG:
        return None
    if cls in ("unsigned", "invalid"):
        return finding(
            HIGH, "toolchain", "skill_binary_untrusted",
            f"AI agent skill contains an untrusted ({cls}) Mach-O binary",
            path=file_path, skill=skill.get("name"),
            signer=signer_label(cs), sha256=safe_sha256(real_path),
        )
    if cls in ("adhoc", "other"):
        if in_managed_tree(real_path) or is_builtin:
            return None
        return finding(
            MEDIUM, "toolchain", "skill_binary_untrusted",
            f"AI agent skill contains a {cls}-signed Mach-O binary (no Developer ID)",
            path=file_path, skill=skill.get("name"),
            signer=signer_label(cs), sha256=safe_sha256(real_path),
        )
    return None


def _audit_skill_markdown(skill: dict, md_path: str) -> list:
    findings: list = []
    if STRICT_PRIVACY:
        _record_skipped_tier2("AI agent skill docs")
        return findings
    text = safe_read_text(md_path, 65536, "AI agent skill docs")
    if text is None:
        return findings
    lines = text.splitlines()
    hidden_line = 0
    preview_line = ""
    bidi_tag_count = 0
    zw_count = 0
    for idx, line in enumerate(lines, 1):
        hits = _SKILL_HIDDEN_UNICODE_RE.findall(line)
        zws = _SKILL_ZERO_WIDTH_RE.findall(line)
        if hits:
            bidi_tag_count += len(hits)
        if zws:
            zw_count += len(zws)
        if not hidden_line and (hits or zws):
            hidden_line = idx
            preview_line = line
    if bidi_tag_count or zw_count >= 3:
        preview = redact(preview_line.encode("unicode_escape").decode("ascii").strip())[:200]
        findings.append(finding(
            HIGH, "toolchain", "skill_md_hidden_unicode",
            "SKILL.md contains hidden Unicode (bidi override, tag characters, or excessive zero-width characters)",
            path=md_path, skill=skill.get("name"), line=hidden_line,
            bidi_or_tag_chars=bidi_tag_count or None, zero_width_chars=zw_count or None,
            preview=preview,
        ))

    risky_hit = None
    for idx, line in enumerate(lines, 1):
        if _skill_md_line_is_negated(line):
            continue
        if any(rx.search(line) for rx in _SKILL_MD_RISKY_RES):
            risky_hit = (idx, line)
            break
        if _SKILL_MD_CURL_PIPE_RE.search(line):
            urls = list(URL_RE.finditer(line))
            hosts = [(m.group(1).lower(), m.group(2) or "") for m in urls]
            if not hosts or any(not _is_known_install_domain(h, p) for h, p in hosts):
                risky_hit = (idx, line)
                break
    if risky_hit:
        lineno, line = risky_hit
        findings.append(finding(
            HIGH, "toolchain", "skill_md_risky_command",
            "SKILL.md instructs running a high-risk command (remote pipe, clipboard exec, keychain dump, or quarantine bypass)",
            path=md_path, skill=skill.get("name"), line=lineno,
            preview=redact(line.strip())[:220],
        ))

    inject_hit = None
    for idx, line in enumerate(lines, 1):
        if _SKILL_MD_DECEPTION_RE.search(line):
            inject_hit = (idx, line)
            break
        if _SKILL_MD_INJECTION_RE.search(line) and not _skill_md_line_is_negated(line):
            inject_hit = (idx, line)
            break
        if _SKILL_MD_HIDE_RE.search(line) and not _skill_md_line_is_negated(line):
            inject_hit = (idx, line)
            break
        window = line + (" " + lines[idx] if idx < len(lines) else "")
        if not _skill_md_line_is_negated(window):
            if (_SKILL_MD_SENSITIVE_RE.search(window)
                    and _SKILL_MD_EXFIL_VERB_RE.search(window)
                    and re.search(r"https?://", window, re.I)):
                inject_hit = (idx, line)
                break
    if inject_hit:
        lineno, line = inject_hit
        findings.append(finding(
            MEDIUM, "toolchain", "skill_md_prompt_injection",
            "SKILL.md contains prompt-injection or covert-exfiltration instructions",
            path=md_path, skill=skill.get("name"), line=lineno,
            preview=redact(line.strip())[:220],
        ))
    return findings


def audit_skill_directory(skill: dict, home_s: Any = None, max_files: int = SKILL_AUDIT_MAX_FILES_PER_SKILL) -> dict:
    """Walk one skill directory (metadata/signatures always; text reads skip in strict-privacy)."""
    home_val = home_s if home_s is not None else HOME_S
    rp = skill["realpath"]
    is_self = bool(skill.get("self_scanner"))
    is_builtin = bool(skill.get("is_builtin"))
    findings: list = []
    files_scanned = 0
    scripts = 0
    binaries = 0
    truncated = False
    if not os.path.isdir(rp) or max_files <= 0:
        return {
            "findings": [], "files_scanned": 0, "scripts": 0, "binaries": 0,
            "truncated": max_files <= 0,
        }
    for dirpath, dirnames, filenames in os.walk(rp, followlinks=False):
        depth = 0 if dirpath == rp else dirpath[len(rp):].count(os.sep)
        kept_dirs = []
        for d in sorted(dirnames):
            if d in SKILL_AUDIT_SKIP_DIRS:
                continue
            full_d = os.path.join(dirpath, d)
            if os.path.islink(full_d):
                if files_scanned < max_files:
                    files_scanned += 1
                    sf = _audit_skill_symlink(skill, full_d, home_val)
                    if sf:
                        findings.append(sf)
                else:
                    truncated = True
                continue
            if depth < SKILL_AUDIT_MAX_DEPTH:
                kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in sorted(filenames):
            if files_scanned >= max_files:
                truncated = True
                break
            full = os.path.join(dirpath, fn)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                files_scanned += 1
                sf = _audit_skill_symlink(skill, full, home_val)
                if sf:
                    findings.append(sf)
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            files_scanned += 1
            if fn == "SKILL.md":
                if not is_self:
                    findings.extend(_audit_skill_markdown(skill, full))
                continue
            kind = sniff_kind(full)
            if kind == "blocked":
                continue
            if kind == "macho":
                binaries += 1
                bf = _audit_skill_binary(skill, full, full, is_builtin)
                if bf:
                    findings.append(bf)
                continue
            ext = os.path.splitext(fn)[1].lower()
            is_script = ext in SKILL_SCRIPT_EXTS or kind == "script"
            if not is_script and (st.st_mode & 0o111):
                head = safe_read_head(full, 512)
                if head is not None and b"\x00" not in head:
                    is_script = True
            if not is_script:
                continue
            scripts += 1
            if is_self:
                continue
            if STRICT_PRIVACY:
                _record_skipped_tier2("AI agent skill scripts")
                continue
            text = safe_read_text(full, 65536, "AI agent skill scripts")
            if text is not None:
                findings.extend(_audit_skill_script_text(text, skill, full))
    return {
        "findings": findings,
        "files_scanned": files_scanned,
        "scripts": scripts,
        "binaries": binaries,
        "truncated": truncated,
    }


def scan_agent_skills(extra_dirs: Any = None, home: Any = None) -> dict:
    """Discover installed Agent Skills, extract local GitHub provenance, and statically audit them."""
    home_s = str(home) if home is not None else HOME_S
    skills = discover_skills(extra_dirs, home=home_s)
    findings: list = []
    total_files = 0
    total_scripts = 0
    lock_cache: dict = {}
    for skill in skills:
        slug, source = extract_skill_provenance(skill, home_s=home_s, lock_cache=lock_cache)
        skill["github_repo"] = slug
        skill["repo"] = slug
        skill["provenance_source"] = source
        remaining = max(0, SKILL_AUDIT_MAX_FILES_TOTAL - total_files)
        res = audit_skill_directory(skill, home_s=home_s, max_files=min(SKILL_AUDIT_MAX_FILES_PER_SKILL, remaining))
        total_files += res["files_scanned"]
        total_scripts += res["scripts"]
        skill["files_scanned"] = res["files_scanned"]
        skill["scripts"] = res["scripts"]
        skill["binaries"] = res["binaries"]
        skill["truncated"] = res["truncated"]
        skill_findings = res["findings"]
        findings.extend(skill_findings)
        codes = sorted({str(f.get("code")) for f in skill_findings if f.get("code")})
        content_codes = sorted({
            str(f.get("code")) for f in skill_findings
            if str(f.get("code") or "").startswith(("skill_script_", "skill_md_"))
        })
        skill["findings_count"] = len(skill_findings)
        skill["finding_codes"] = codes
        skill["content_findings_count"] = len([
            f for f in skill_findings
            if str(f.get("code") or "").startswith(("skill_script_", "skill_md_"))
        ])
        skill["content_finding_codes"] = content_codes
    flagged = sum(1 for s in skills if s.get("findings_count"))
    return {
        "findings": findings,
        "skills": skills,
        "stats": {
            "skills": len(skills),
            "scripts": total_scripts,
            "flagged": flagged,
            "files": total_files,
        },
    }


def check_toolchain(extra_skill_dirs: Any = None) -> dict:
    # Separate pool: these sub-jobs themselves fan out into IO_POOL (avoid nested-pool starvation).
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        jobs = {
            "history": ex.submit(scan_history),
            "tools": ex.submit(scan_dev_tools),
            "git": ex.submit(scan_git_config),
            "agents": ex.submit(scan_agent_configs),
            "pth": ex.submit(scan_python_pth_files),
            "skills": ex.submit(scan_agent_skills, extra_skill_dirs),
        }
        res = {k: v.result() for k, v in jobs.items()}
    findings = (res["history"]["findings"] + res["tools"]["findings"] + res["git"]["findings"]
                + res["agents"]["findings"] + res["pth"]["findings"] + res["skills"]["findings"])
    recs = res["tools"]["records"]
    agents = res["agents"]["records"]
    return {
        "findings": findings,
        "stats": {
            "history_files": len(res["history"]["files"]), "history_lines": res["history"]["lines"],
            "path_dirs": res["tools"]["path_dirs"],
            "dev_tools_verified": sum(1 for r in recs if r["status"] == "verified"),
            "dev_tools_expected_adhoc": sum(1 for r in recs if r["status"] == "expected_adhoc"),
            "dev_tools_managed_scripts": sum(1 for r in recs if r["status"] == "managed_script"),
            "dev_tools_flagged": sum(1 for r in recs if r["status"] == "flagged"),
            "git_keys": len(res["git"]["keys"]),
            "agent_config_files": len(res["agents"]["files"]),
            "agent_hooks": sum(1 for a in agents if a["kind"] in ("hook", "statusline")),
            "agent_mcp_servers": sum(1 for a in agents if a["kind"] == "mcp"),
            "agent_unpinned_packages": sum(1 for a in agents if a.get("unpinned_package")),
            "agent_skills_scanned": res["skills"]["stats"]["skills"],
            "agent_skill_scripts_scanned": res["skills"]["stats"]["scripts"],
            "agent_skills_flagged": res["skills"]["stats"]["flagged"],
            "agent_skill_repos_checked": 0,
        },
        "history_domains": res["history"]["domains"],
        "dev_tools": recs,
        "shadow_notes": res["tools"]["shadow_notes"],
        "git_keys": res["git"]["keys"],
        "agent_entries": agents,
        "agent_skills": res["skills"]["skills"],
        "_timed_history": res["history"]["_timed"],
    }


# ===========================================================================
# Check 5: Timeline & QuarantineEventsV2
# ===========================================================================
QDB = HOME / "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
CD_OFFSET = 978307200.0  # Core Data epoch (2001-01-01 UTC)
INSTALLER_EXT_RE = re.compile(r"\.(?:dmg|pkg|mpkg|zip|app|command|terminal|sh|scpt|iso)(?:$|[?#])", re.I)


def parse_quarantine_xattr(raw: Any) -> Any:
    """Parse `flags;hex_epoch;agent;uuid` from com.apple.quarantine. Returns None if malformed."""
    if not raw:
        return None
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = bytes(raw).decode("utf-8", errors="replace")
        except Exception:
            return None
    else:
        text = str(raw)
    text = text.strip("\x00 \t\r\n")
    parts = text.split(";")
    if len(parts) != 4:
        return None
    flags, hex_ts, agent, event_id = (p.strip() for p in parts)
    if not flags or not hex_ts:
        return None
    try:
        ts = float(int(hex_ts, 16))
    except ValueError:
        return None
    return {
        "flags": flags,
        "time_epoch": ts,
        "time": fmt_ts(ts),
        "agent": agent,
        "event_id": event_id,
    }


def parse_where_froms_xattr(raw: Any) -> list:
    """Parse binary plist kMDItemWhereFroms into redacted, deduplicated URLs (max 4)."""
    if not raw:
        return []
    try:
        data = plistlib.loads(bytes(raw))
    except Exception:
        return []
    if isinstance(data, str):
        items = [data]
    elif isinstance(data, (list, tuple)):
        items = data
    else:
        return []
    out: list = []
    for item in items:
        if not isinstance(item, str):
            continue
        text = item.strip()
        if not text:
            continue
        sanitized = redact_url(text)
        if sanitized and sanitized not in out:
            out.append(sanitized)
        if len(out) >= 4:
            break
    return out


def query_quarantine_summary(start: float, end: float, limit: int = 15) -> tuple:
    """Return (installers, summary, err); summary accounts for browser rows with omitted URLs."""
    empty_summary = {"total_events": 0, "url_less_count": 0, "url_less_by_agent": {}}
    if STRICT_PRIVACY:
        _record_skipped_tier2("QuarantineEventsV2 download history")
        return [], dict(empty_summary), "skipped in strict-privacy mode"
    if not QDB.exists():
        return [], dict(empty_summary), "QuarantineEventsV2 not found"
    try:
        rows = safe_query_sqlite(
            QDB,
            "SELECT LSQuarantineEventIdentifier, LSQuarantineTimeStamp, LSQuarantineAgentName, "
            "LSQuarantineOriginURLString, LSQuarantineDataURLString "
            "FROM LSQuarantineEvent WHERE LSQuarantineTimeStamp BETWEEN ? AND ? "
            "ORDER BY LSQuarantineTimeStamp DESC LIMIT ?",
            (start - CD_OFFSET, end - CD_OFFSET, 5000),
        )
    except Exception as exc:
        return [], dict(empty_summary), str(exc)[:200]
    installers: list = []
    summary = {"total_events": len(rows), "url_less_count": 0, "url_less_by_agent": {}}
    for event_id, ts, agent, origin, data_url in rows:
        url_less = not origin and not data_url
        if url_less:
            summary["url_less_count"] += 1
            key = str(agent) if agent else "unknown"
            summary["url_less_by_agent"][key] = summary["url_less_by_agent"].get(key, 0) + 1
            continue
        if not (INSTALLER_EXT_RE.search(str(data_url or "")) or INSTALLER_EXT_RE.search(str(origin or ""))):
            continue
        if len(installers) < limit:
            installers.append({
                "time": fmt_ts(ts + CD_OFFSET) if ts is not None else "N/A",
                "agent": agent,
                "origin": redact_url(origin),
                "data": redact_url(data_url),
                "event_id": event_id,
                "url_omitted": False,
            })
    return installers, summary, None


def _quarantined_app_roots() -> tuple:
    return (Path("/Applications"), Path("/Applications/Setapp"), HOME / "Applications")


def scan_recent_quarantined_apps(since_epoch: float, now_epoch: Any = None, limit: int = 20) -> list:
    """Find recently quarantined apps in standard install locations via zero-TCC xattr metadata."""
    now = time.time() if now_epoch is None else float(now_epoch)
    out: list = []
    for root in _quarantined_app_roots():
        try:
            with os.scandir(root) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            if not e.name.endswith(".app"):
                continue
            try:
                if not e.is_dir(follow_symlinks=False):
                    continue
                bt = birth(e.stat(follow_symlinks=False))
            except OSError:
                continue
            q = parse_quarantine_xattr(safe_getxattr(e.path, "com.apple.quarantine"))
            if not q:
                continue
            q_hit = since_epoch <= q["time_epoch"] <= now + 60
            b_hit = bt is not None and since_epoch <= bt <= now + 60
            if not q_hit and not b_hit:
                continue
            time_epoch = q["time_epoch"] if q_hit else float(bt)
            cs = inspect_codesign(str(e.path))
            if STRICT_PRIVACY:
                where_from: list = []
            else:
                where_from = parse_where_froms_xattr(
                    safe_getxattr(e.path, "com.apple.metadata:kMDItemWhereFroms"))
            out.append({
                "path": str(e.path),
                "name": e.name,
                "quarantine_time": q["time"],
                "time_epoch": time_epoch,
                "agent": q["agent"],
                "event_id": q["event_id"],
                "flags": q["flags"],
                "sig_class": sig_class(cs),
                "signer": signer_label(cs),
                "notarized": cs.get("notarized"),
                "where_from": where_from,
            })
    out.sort(key=lambda a: a["time_epoch"], reverse=True)
    if STRICT_PRIVACY and out:
        _record_skipped_tier2("App WhereFroms download URLs")
    return out[:limit]


def query_quarantine(start: float, end: float, installers_only: bool = False, limit: int = 200) -> tuple:
    if STRICT_PRIVACY:
        _record_skipped_tier2("QuarantineEventsV2 download history")
        return [], "skipped in strict-privacy mode"
    if not QDB.exists():
        return [], "QuarantineEventsV2 not found"
    try:
        rows = safe_query_sqlite(
            QDB,
            "SELECT LSQuarantineTimeStamp, LSQuarantineAgentName, LSQuarantineOriginURLString, LSQuarantineDataURLString "
            "FROM LSQuarantineEvent WHERE LSQuarantineTimeStamp BETWEEN ? AND ? ORDER BY LSQuarantineTimeStamp DESC LIMIT ?",
            (start - CD_OFFSET, end - CD_OFFSET, 5000),
        )
    except Exception as exc:
        return [], str(exc)[:200]
    out = []
    for ts, agent, origin, data_url in rows:
        if installers_only and not (INSTALLER_EXT_RE.search(str(data_url or "")) or INSTALLER_EXT_RE.search(str(origin or ""))):
            continue
        out.append({"time": fmt_ts(ts + CD_OFFSET) if ts is not None else "N/A", "agent": agent,
                    "origin": redact_url(origin), "data": redact_url(data_url)})
        if len(out) >= limit:
            break
    return out, None


# Note: ~/Downloads, ~/Desktop, and ~/Documents are intentionally omitted here so
# scanning without Full Disk Access never triggers macOS TCC GUI permission popups;
# browser/app downloads are captured instead via QuarantineEventsV2 above.
TIMELINE_ROOTS = (
    (HOME, 1), (HOME / ".claude", 2), (HOME / ".local/bin", 1), (HOME / ".local/share/uv", 2), (HOME / ".npm", 1),
    (HOME / ".config", 2), (Path("/Applications"), 1), (Path("/Applications/Setapp"), 1), (HOME / "Applications", 1),
    (Path("/Library/Application Support"), 2), (HOME / "Library/Application Support", 2),
    (Path("/Library/LaunchDaemons"), 1), (Path("/Library/LaunchAgents"), 1), (HOME / "Library/LaunchAgents", 1),
    (Path("/Library/PrivilegedHelperTools"), 1),
    (Path("/opt/homebrew/Cellar"), 2), (Path("/opt/homebrew/Caskroom"), 2),
    (Path("/usr/local/Cellar"), 2), (Path("/usr/local/Caskroom"), 2),
    (Path("/private/tmp"), 2), (Path("/private/var/tmp"), 2), (Path("/Users/Shared"), 2),
)


def build_timeline(anchor: float, window_minutes: int, reason: str, timed_history: list) -> dict:
    start, end = anchor - window_minutes * 60, anchor + window_minutes * 60
    events: list = []
    seen: set = set()
    app_roots = {str(p) for p in _quarantined_app_roots()}

    def scan_dir(base: Path, max_depth: int, depth: int = 0) -> None:
        if depth > max_depth or not base.is_dir():
            return
        try:
            with os.scandir(base) as it:
                for e in it:
                    if e.path in seen:
                        continue
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    bt = birth(st)
                    hit_b = bt is not None and start <= bt <= end
                    hit_m = start <= st.st_mtime <= end
                    q = None
                    hit_q = False
                    if e.name.endswith(".app") and os.path.dirname(e.path) in app_roots:
                        try:
                            is_app_dir = e.is_dir(follow_symlinks=False)
                        except OSError:
                            is_app_dir = False
                        if is_app_dir:
                            q = parse_quarantine_xattr(safe_getxattr(e.path, "com.apple.quarantine"))
                            hit_q = bool(q and start <= q["time_epoch"] <= end)
                    if hit_b or hit_m or hit_q:
                        seen.add(e.path)
                        ev = {"path": e.path, "type": "DIR" if e.is_dir(follow_symlinks=False) else "FILE",
                              "btime": fmt_ts(bt), "mtime": fmt_ts(st.st_mtime),
                              "_ts": q["time_epoch"] if hit_q else (bt if hit_b and bt is not None else st.st_mtime)}
                        if hit_q:
                            ev["qtime"] = q["time"]
                            ev["agent"] = q["agent"]
                        events.append(ev)
                    if depth < max_depth and e.is_dir(follow_symlinks=False) and \
                            e.name not in (".git", "node_modules", ".Trash", "Caches", "Logs"):
                        scan_dir(Path(e.path), max_depth, depth + 1)
        except OSError:
            pass

    for root, depth in TIMELINE_ROOTS:
        scan_dir(root, depth)
    events.sort(key=lambda x: x["_ts"])
    for ev in events:
        ev.pop("_ts", None)
        ev["path"] = ev["path"].replace("\r", "\\r").replace("\n", "\\n")
    cmds = sorted(((ts, c) for ts, c in timed_history if start <= ts <= end), key=lambda x: x[0])
    qe, qerr = query_quarantine(start, end)
    return {
        "anchor_time": fmt_ts(anchor), "window_minutes": window_minutes,
        "window_range": f"{fmt_ts(start)} .. {fmt_ts(end)}", "reason": reason,
        "filesystem_events_count": len(events), "filesystem_events": events[:80],
        "history_commands": [{"time": fmt_ts(ts), "command": redact(c)[:200]} for ts, c in cmds[:40]],
        "history_commands_count": len(cmds),
        "quarantine_events": list(reversed(qe)), "quarantine_error": qerr,
    }


def select_auto_anchors(findings: list, max_anchors: int = 3, min_gap: int = 600) -> list:
    cands = sorted((f["time_epoch"], f"auto: {f['code']} {f.get('path', '')}".strip())
                   for f in findings if f["severity"] == HIGH and f.get("time_epoch"))
    out: list = []
    for ts, reason in cands:
        if all(abs(ts - prev) > min_gap for prev, _ in out):
            out.append((ts, reason))
        if len(out) >= max_anchors:
            break
    return out


# ===========================================================================
# Baseline Snapshot & Diff (strictly read-only comparison against a prior JSON report)
# ===========================================================================
DIFF_BASELINE_KEYS = ("sip", "gatekeeper", "filevault", "firewall", "xprotect", "auto_login_enabled", "active_proxies")
DIFF_INVENTORY_LABELS = (
    ("launchd_services", "LaunchD services"),
    ("privileged_helpers", "Privileged helpers"),
    ("authorization_plugins", "Authorization plugins"),
    ("system_extensions", "Active system extensions"),
    ("managed_preferences", "Managed preference domains"),
    ("agent_entries", "AI agent hooks & MCP servers"),
    ("dev_tools", "Developer tools"),
    ("packages", "Installed packages"),
    ("agent_skills", "Installed AI agent skills"),
)


def extract_snapshot(report: dict) -> dict:
    """Extract a compact, zero-secret inventory snapshot from a scan report for future `--diff` comparisons."""
    existing = report.get("snapshot")
    if isinstance(existing, dict) and "baseline" in existing:
        return existing
    binfo = (report.get("baseline") or {}).get("info") or {}
    pers = report.get("persistence") or {}
    tc = report.get("toolchain") or {}
    services = [
        f"{s.get('path')} -> {s.get('effective_target') or s.get('target') or ''}"
        for s in (pers.get("services") or []) if isinstance(s, dict) and not s.get("stub")
    ]
    helpers = [h.get("path") for h in (pers.get("privileged_helpers") or []) if isinstance(h, dict) and h.get("path")]
    auth_plugins = [a.get("path") for a in (pers.get("authorization_plugins") or []) if isinstance(a, dict) and a.get("path")]
    sysexts = [
        f"{e.get('bundle_id')} ({e.get('team_id')})"
        for e in (binfo.get("active_system_extensions") or []) if isinstance(e, dict)
    ]
    agents = [
        f"{a.get('kind')}:{a.get('name')} ({a.get('source')}) -> {a.get('command_line') or a.get('url') or ''}"
        for a in (tc.get("agent_entries") or []) if isinstance(a, dict)
    ]
    dev_tools = [
        f"{r.get('tool')}: {r.get('realpath')} [{r.get('status')}]"
        for r in (tc.get("dev_tools") or []) if isinstance(r, dict)
    ]
    skills = []
    for s in (tc.get("agent_skills") or []):
        if not isinstance(s, dict):
            continue
        repo = s.get("github_repo") or s.get("repo")
        prov = s.get("provenance_source") or ("local_only" if not repo else "unknown")
        skills.append(
            f"{s.get('name')}: {s.get('realpath')} [{prov}{':' + str(repo) if repo else ''}]"
        )
    snap = {
        "baseline": {k: binfo.get(k) for k in DIFF_BASELINE_KEYS},
        "launchd_services": sorted(set(services)),
        "privileged_helpers": sorted(set(helpers)),
        "authorization_plugins": sorted(set(auth_plugins)),
        "system_extensions": sorted(set(sysexts)),
        "managed_preferences": sorted(set(binfo.get("managed_preference_domains") or [])),
        "agent_entries": sorted(set(agents)),
        "dev_tools": sorted(set(dev_tools)),
        "agent_skills": sorted(set(skills)),
    }
    pkgs = report.get("packages")
    if isinstance(pkgs, dict):
        inv = [
            f"{p.get('ecosystem')}:{p.get('name')}=={p.get('raw_version') or p.get('version')}"
            for p in (pkgs.get("inventory") or []) if isinstance(p, dict) and p.get("name")
        ]
        snap["packages"] = sorted(set(inv))
    return snap


def _finding_sig(f: dict) -> tuple:
    return (f.get("severity", ""), f.get("check", ""), f.get("code", ""), f.get("path", "") or "", f.get("title", ""))


def compute_baseline_diff(prev_report: dict, cur_report: dict) -> dict:
    """Compare two scan reports and return posture changes, finding deltas, and inventory additions/removals."""
    prev_meta = prev_report.get("meta") or {}
    cur_meta = cur_report.get("meta") or {}
    ps, cs = extract_snapshot(prev_report), extract_snapshot(cur_report)
    both_have_packages = (
        ("packages" in ps or bool(prev_meta.get("packages")))
        and ("packages" in cs or bool(cur_meta.get("packages")))
    )
    baseline_changes = {}
    for k in DIFF_BASELINE_KEYS:
        pv, cv = (ps.get("baseline") or {}).get(k), (cs.get("baseline") or {}).get(k)
        if pv != cv:
            baseline_changes[k] = {"before": pv, "after": cv}

    prev_f = {
        _finding_sig(f): f for f in (prev_report.get("findings") or [])
        if isinstance(f, dict) and (both_have_packages or f.get("check") != "packages")
    }
    cur_f = {
        _finding_sig(f): f for f in (cur_report.get("findings") or [])
        if isinstance(f, dict) and (both_have_packages or f.get("check") != "packages")
    }
    new_findings = [
        {"severity": f.get("severity"), "check": f.get("check"), "code": f.get("code"),
         "title": f.get("title"), "path": f.get("path")}
        for k, f in cur_f.items() if k not in prev_f
    ]
    resolved_findings = [
        {"severity": f.get("severity"), "check": f.get("check"), "code": f.get("code"),
         "title": f.get("title"), "path": f.get("path")}
        for k, f in prev_f.items() if k not in cur_f
    ]
    new_findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["check"] or "", x["title"] or ""))
    resolved_findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["check"] or "", x["title"] or ""))

    inventory_changes: dict = {}
    for key, _label in DIFF_INVENTORY_LABELS:
        if key == "packages" and not ("packages" in ps and "packages" in cs):
            continue
        pset = set(ps.get(key) or [])
        cset = set(cs.get(key) or [])
        added = sorted(cset - pset)
        removed = sorted(pset - cset)
        if added or removed:
            inventory_changes[key] = {"added": added, "removed": removed}

    has_changes = bool(baseline_changes or new_findings or resolved_findings or inventory_changes)
    return {
        "previous_scan_time": prev_meta.get("scan_time", "unknown"),
        "previous_version": prev_meta.get("version", "unknown"),
        "has_changes": has_changes,
        "baseline_changes": baseline_changes,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "inventory_changes": inventory_changes,
    }


# ===========================================================================
# Rendering
# ===========================================================================
def _fmt_val(v: Any) -> str:
    if isinstance(v, list):
        s = "; ".join(str(x) for x in v)
    elif isinstance(v, dict):
        s = ", ".join(f"{k}={_fmt_val(x)}" for k, x in v.items())
    else:
        s = str(v)
    return s.replace("\n", " ")[:320]


def _skill_render_sort_key(skill: dict) -> tuple:
    flagged = bool(
        skill.get("finding_codes") or skill.get("content_finding_codes")
        or skill.get("findings_count") or skill.get("content_findings_count")
    )
    linked = bool(skill.get("github_repo") or skill.get("repo"))
    try:
        scripts = int(skill.get("scripts") or 0)
    except (TypeError, ValueError):
        scripts = 0
    if flagged:
        rank = 0
    elif linked:
        rank = 1
    elif scripts > 0:
        rank = 2
    else:
        rank = 3
    return (rank, str(skill.get("name") or ""), str(skill.get("realpath") or ""))


def render_text(report: dict, verbose: bool = False) -> str:
    L: list = []
    meta, b = report["meta"], report["baseline"]["info"]
    findings = report["findings"]
    cnt = {s: sum(1 for f in findings if f["severity"] == s) for s in (HIGH, MEDIUM, LOW)}
    L.append(f"# macOS Read-Only Security Scan v{VERSION} ({meta['scan_time']}, {meta['duration_s']}s)")
    L.append(f"Host: {meta['hostname']} | User: {meta['user']} | macOS {b['macos']} ({b['arch']}) | "
             f"Mode: {'strict-privacy' if meta['strict_privacy'] else 'standard'}"
             + (" + deep" if meta.get("deep") else "")
             + (f" + packages({meta.get('packages_mode')})" if meta.get("packages") else "")
             + (f" + skill-repos({meta.get('skill_repos_mode')})" if meta.get("skill_repos") else ""))
    L.append("")
    L.append("## Summary")
    L.append(f"- Findings: HIGH: {cnt[HIGH]} | MEDIUM: {cnt[MEDIUM]} | LOW: {cnt[LOW]}")
    L.append(f"- Baseline: SIP {b['sip']} | Gatekeeper {b['gatekeeper']} | FileVault {b['filevault']} | "
             f"Firewall {b['firewall']} | XProtect {b.get('xprotect')}")
    fda = {True: "yes", False: "no (some ~/Library areas unreadable)", None: "unknown"}[b["full_disk_access"]]
    L.append(f"- Coverage: root={b['is_root']} | Full Disk Access={fda} | "
             f"strict-privacy skipped={', '.join(meta['skipped_tier2']) or 'none'} | "
             f"credential paths refused={meta['blocked_sensitive_reads']}")
    p, i, pr, t = (report["persistence"]["stats"], report["implants"]["stats"],
                   report["processes"]["stats"], report["toolchain"]["stats"])
    staging = sum(i["staging_entries_scanned"].values())
    trunc = i.get("staging_truncated") or []
    L.append(f"- Scanned: {p['launchd_plists']} launchd plists ({p['empty_stubs']} stubs) + {p['app_bundled_services']} app-bundled, "
             f"{p['privileged_helpers']} helpers, {p['rc_files_scanned']}+{p['sourced_files_scanned']} shell startup files | "
             f"{i['home_dot_entries']} ~ dot-entries, {staging} staging entries"
             + (f" (truncated: {', '.join(trunc)})" if trunc else "")
             + f" | {pr['processes']} processes ({pr['non_system_executables']} non-system exes) | "
             f"{t['history_lines']} history lines | {t['dev_tools_verified'] + t['dev_tools_expected_adhoc'] + t['dev_tools_managed_scripts'] + t['dev_tools_flagged']} dev tools | "
             f"{t['agent_hooks']} agent hooks, {t['agent_mcp_servers']} MCP servers | "
             f"{t.get('agent_skills_scanned', 0)} agent skills ({t.get('agent_skill_scripts_scanned', 0)} scripts)")
    sysexts = b.get("active_system_extensions") or []
    if sysexts:
        L.append("- Active System Extensions: " + "; ".join(f"{e['name']} ({e['team_id']})" for e in sysexts[:12]))
    for chk in ("baseline", "persistence", "implants", "processes", "toolchain"):
        if report[chk].get("error"):
            L.append(f"- ERROR in {chk}: {report[chk]['error']}")
    L.append("")

    for sev in (HIGH, MEDIUM, LOW):
        items = [f for f in findings if f["severity"] == sev]
        if not items:
            continue
        L.append(f"## {sev.upper()} findings ({len(items)})")
        shown = items if (verbose or sev != LOW) else items[:30]
        for f in shown:
            head = f"- [{f['check']}] {f['title']}"
            if f.get("path"):
                head += f" — `{f['path']}`"
            if f.get("time"):
                head += f" ({f.get('time_kind', 'created')} {f['time']})"
            L.append(head)
            det = f.get("detail") or {}
            if sev == LOW:
                if det:
                    L.append("  - " + " | ".join(f"{k}: {_fmt_val(v)}" for k, v in list(det.items())[:3]))
            else:
                for k, v in det.items():
                    L.append(f"  - {k}: {_fmt_val(v)}")
        if len(items) > len(shown):
            L.append(f"- ... {len(items) - len(shown)} more LOW findings (use --verbose)")
        L.append("")
    if not cnt[HIGH] and not cnt[MEDIUM]:
        L.append("## No HIGH/MEDIUM findings")
        L.append("")

    L.append("## Context")
    rp = report["persistence"]["recent_persistence"]
    L.append(f"- Persistence items created in last {meta['since_days']} days: {len(rp)}")
    for r in rp[:15]:
        L.append(f"  - {r['btime']} `{r['path']}` signer={r.get('signer')}")
    ri = report["recent_installers"]
    ris = report.get("recent_installers_summary") or {}
    ri_line = (f"- Installer-type downloads (QuarantineEventsV2, last {meta['since_days']} days): {len(ri)}"
               + (f" (error: {report['recent_installers_error']})" if report.get("recent_installers_error") else ""))
    if ris.get("url_less_count", 0) > 0:
        by_agent = ris.get("url_less_by_agent") or {}
        agent_bits = ", ".join(f"{k}={v}" for k, v in sorted(by_agent.items(), key=lambda kv: (-kv[1], kv[0])))
        ri_line += (f" (+ {ris['url_less_count']} URL-less browser quarantine events: {agent_bits}"
                    " — browser omitted URLs in QuarantineEventsV2)")
    L.append(ri_line)
    for q in ri[:12]:
        if not q.get("origin") and not q.get("data"):
            L.append(f"  - {q['time']} | {q['agent']} | (URL omitted by browser)")
        else:
            L.append(f"  - {q['time']} | {q['agent']} | origin={q['origin']} | data={q['data']}")
    rqa = report.get("recent_quarantined_apps") or []
    L.append(f"- Recently quarantined apps (/Applications, last {meta['since_days']} days): {len(rqa)}")
    for a in rqa[:15]:
        line = (f"  - {a.get('quarantine_time', 'N/A')} `{a.get('path', '')}` | {a.get('agent') or 'unknown'}"
                f" | {a.get('sig_class') or 'unknown'}/{a.get('signer') or 'unknown'}")
        if a.get("notarized") is False:
            line += ", not notarized"
        if a.get("where_from"):
            line += f" | where_from: {', '.join(a['where_from'])}"
        L.append(line)
    L.append(f"- Install domains seen in flagged history: {', '.join(report['toolchain']['history_domains']) or 'none'}")
    tools = report["toolchain"]["dev_tools"]
    verified = [f"{r['tool']}({r.get('signer')}{'' if r.get('notarized') is not False else ', not notarized'})"
                for r in tools if r["status"] == "verified"]
    if verified:
        L.append(f"- Dev tools verified (Developer ID/Apple): {'; '.join(verified)}")
    L.append(f"- Dev tools: {t['dev_tools_expected_adhoc']} expected ad-hoc (Homebrew keg/uv/cargo), "
             f"{t['dev_tools_managed_scripts']} package-manager scripts, {t['dev_tools_flagged']} flagged")
    if report["toolchain"]["shadow_notes"]:
        L.append(f"- Protected commands replaced by package managers: {'; '.join(report['toolchain']['shadow_notes'])}")
    L.append(f"- AI agents: {t['agent_config_files']} config files, {t['agent_hooks']} hooks/statuslines, "
             f"{t['agent_mcp_servers']} MCP servers ({t['agent_unpinned_packages']} auto-fetch unpinned packages via npx/uvx)")
    skill_list = report["toolchain"].get("agent_skills") or []
    gh_linked = sum(1 for s in skill_list if (s.get("github_repo") or s.get("repo")))
    local_only = sum(1 for s in skill_list if (s.get("provenance_source") or "local_only") == "local_only")
    L.append(f"- Installed AI agent skills: {t.get('agent_skills_scanned', 0)} skills "
             f"({t.get('agent_skill_scripts_scanned', 0)} scripts, {gh_linked} GitHub-linked, {local_only} local-only)")
    L.append("")

    if skill_list and (meta.get("skill_repos") or report.get("skill_repos") or verbose
                       or t.get("agent_skills_flagged", 0) > 0):
        L.append("## Agent Skills & GitHub Provenance")
        sr_block = report.get("skill_repos") or {}
        for s in sorted(skill_list, key=_skill_render_sort_key):
            repo = s.get("github_repo") or s.get("repo")
            prov = s.get("provenance_source") or ("local_only" if not repo else "unknown")
            repo_label = f"{repo} ({prov})" if repo else f"{prov}"
            line = (f"- `{s.get('name')}` — `{s.get('realpath')}` | scripts: {s.get('scripts', 0)} | "
                    f"binaries: {s.get('binaries', 0)} | repo: {repo_label}")
            if s.get("self_scanner"):
                line += " | self-scanner"
            if s.get("is_builtin") and repo:
                line += " | builtin"
            rc = s.get("repo_check") or {}
            if rc:
                if rc.get("status") == "ok":
                    bits = [f"{rc.get('stars', 0)} stars", f"trust={rc.get('trust_tier')}"]
                    if rc.get("archived"):
                        bits.append("archived")
                    if rc.get("disabled"):
                        bits.append("disabled")
                    if rc.get("transferred_to"):
                        bits.append(f"transferred->{rc.get('transferred_to')}")
                    if rc.get("age_days") is not None:
                        bits.append(f"age={rc.get('age_days')}d")
                    line += " | repo_check: " + ", ".join(bits)
                elif rc.get("status") == "not_found":
                    line += " | repo_check: 404 not found"
                else:
                    line += f" | repo_check: {rc.get('status')}"
            if s.get("finding_codes"):
                line += f" | findings: {', '.join(s.get('finding_codes'))}"
            L.append(line)
        for note in (sr_block.get("coverage_notes") or []):
            L.append(f"- Note: {note}")
        for err in (sr_block.get("errors") or [])[:15]:
            L.append(f"- Warning [{err.get('repo') or 'skill_repos'}]: {err.get('error')}")
        L.append("")

    L.append("## Timeline & QuarantineEventsV2")
    if not report["timelines"]:
        L.append("- Not triggered (no HIGH finding with a timestamp; use --around/--file to run manually).")
    for tl in report["timelines"]:
        L.append(f"### Anchor {tl['anchor_time']} (±{tl['window_minutes']}m) — {tl['reason']}")
        L.append(f"- Filesystem events: {tl['filesystem_events_count']}" + (" (first 80)" if tl["filesystem_events_count"] > 80 else ""))
        for ev in tl["filesystem_events"]:
            extra = ""
            if ev.get("qtime"):
                extra = f", qtime={ev['qtime']} via {ev.get('agent') or 'unknown'}"
            L.append(f"  - [{ev['type']}] `{ev['path']}` (btime={ev['btime']}, mtime={ev['mtime']}{extra})")
        L.append(f"- Shell commands in window: {tl['history_commands_count']}")
        for c in tl["history_commands"]:
            L.append(f"  - {c['time']} `{c['command']}`")
        L.append(f"- QuarantineEventsV2 downloads: {len(tl['quarantine_events'])}"
                 + (f" (error: {tl['quarantine_error']})" if tl.get("quarantine_error") else ""))
        for q in tl["quarantine_events"]:
            if not q.get("origin") and not q.get("data"):
                L.append(f"  - {q['time']} | {q['agent']} | (URL omitted by browser)")
            else:
                L.append(f"  - {q['time']} | {q['agent']} | origin={q['origin']} | data={q['data']}")

    if report.get("packages"):
        pk = report["packages"]
        pst = pk["stats"]
        L.append("")
        L.append(f"## Package Inventory & Updates (mode={pk['mode']})")
        L.append(f"- Totals: {pst['total_installed']} installed | {pst['total_vulns']} known vulnerabilities | "
                 f"{pst['total_outdated']} updates available | {pst['total_disabled']} disabled | "
                 f"{pst['total_deprecated']} deprecated | {pst.get('macos_updates_pending', 0)} macOS updates")
        eco_parts = []
        for eco_name, est in (pst.get("by_ecosystem") or {}).items():
            seg = f"{eco_name}: {est['installed']}"
            extras = []
            if est.get("vulns"):
                extras.append(f"{est['vulns']} vulns")
            if est.get("outdated"):
                extras.append(f"{est['outdated']} outdated")
            if est.get("disabled"):
                extras.append(f"{est['disabled']} disabled")
            if est.get("deprecated"):
                extras.append(f"{est['deprecated']} deprecated")
            if est.get("truncated"):
                extras.append(f"{est['truncated']} truncated")
            if extras:
                seg += f" ({', '.join(extras)})"
            eco_parts.append(seg)
        if eco_parts:
            L.append("- Ecosystems: " + " | ".join(eco_parts))
        for mupd in (pk.get("macos_updates") or []):
            tag = "recommended" if mupd.get("recommended") else "optional"
            L.append(f"- Pending macOS update [{tag}]: {mupd.get('title')} ({mupd.get('version')})")
        upds = pk.get("updates") or []
        if upds:
            shown_u = upds if verbose else upds[:25]
            L.append(f"- Available package updates ({len(upds)}):")
            for u in shown_u:
                L.append(f"  - [{u['ecosystem']}] `{u['name']}` {u['version']} -> {u['latest_version']} ({u['source']})")
            if len(upds) > len(shown_u):
                L.append(f"  - ... {len(upds) - len(shown_u)} more updates available (use --verbose)")
        for note in (pk.get("coverage_notes") or []):
            L.append(f"- Note: {note}")
        for perr in (pk.get("errors") or [])[:15]:
            L.append(f"- Warning [{perr.get('source')}]: {perr.get('error')}")
        if verbose and pk.get("inventory"):
            L.append(f"- Full package inventory ({len(pk['inventory'])}):")
            for item in pk["inventory"]:
                L.append(f"  - [{item['ecosystem']}] `{item['name']}` {item['raw_version']} "
                         f"({', '.join(item.get('sources') or [item['source']])})")

    if report.get("diff"):
        d = report["diff"]
        L.append("")
        L.append(f"## Baseline Diff (vs {d.get('previous_scan_time', 'unknown')}, v{d.get('previous_version', '?')})")
        if d.get("error"):
            L.append(f"- ERROR: {d['error']}")
        elif not d.get("has_changes"):
            L.append("- No changes detected since previous baseline.")
        else:
            for k, ch in (d.get("baseline_changes") or {}).items():
                L.append(f"- Baseline `{k}` changed: {ch['before']} -> {ch['after']}")
            if d.get("new_findings"):
                L.append(f"- New findings ({len(d['new_findings'])}):")
                for nf in d["new_findings"][:25]:
                    p_s = f" — `{nf['path']}`" if nf.get("path") else ""
                    L.append(f"  - + [{str(nf['severity']).upper()}] [{nf['check']}] {nf['title']}{p_s}")
            if d.get("resolved_findings"):
                L.append(f"- Resolved findings ({len(d['resolved_findings'])}):")
                for rf in d["resolved_findings"][:25]:
                    p_s = f" — `{rf['path']}`" if rf.get("path") else ""
                    L.append(f"  - - [{str(rf['severity']).upper()}] [{rf['check']}] {rf['title']}{p_s}")
            inv_labels = dict(DIFF_INVENTORY_LABELS)
            for key, ch in (d.get("inventory_changes") or {}).items():
                lbl = inv_labels.get(key, key)
                if ch.get("added"):
                    L.append(f"- Added {lbl} ({len(ch['added'])}):")
                    for item in ch["added"][:20]:
                        L.append(f"  - + `{item}`")
                if ch.get("removed"):
                    L.append(f"- Removed {lbl} ({len(ch['removed'])}):")
                    for item in ch["removed"][:20]:
                        L.append(f"  - - `{item}`")

    if verbose:
        L.append("")
        L.append("## Verbose inventory")
        for s in report["persistence"]["services"]:
            if s.get("stub"):
                L.append(f"- [STUB] `{s['path']}`")
            else:
                sig = s.get("signature") or {}
                L.append(f"- `{s['path']}` -> `{s.get('effective_target') or s.get('target')}` | {sig.get('class')} {sig.get('signer', '')}")
        for h in report["persistence"]["privileged_helpers"]:
            L.append(f"- [HELPER] `{h['path']}` | {h['class']} {h['signer']}")
        for a in report["persistence"]["app_bundled"]:
            L.append(f"- [APP-BUNDLED] `{a['path']}` -> `{a['target']}`")
        L.append(f"- Login items in app bundles: {'; '.join(report['persistence']['login_items']) or 'none'}")
        L.append(f"- Non-Apple launchctl jobs ({len(report['persistence']['non_apple_launchctl_jobs'])}): "
                 + "; ".join(report["persistence"]["non_apple_launchctl_jobs"]))
        for r in tools:
            L.append(f"- [TOOL] {r['tool']} `{r['realpath']}` {r['status']} {r.get('class', '')} {r.get('signer', '')}")
        for a in report["toolchain"]["agent_entries"]:
            L.append(f"- [AGENT {a['kind']}] {a['name']} ({a['source']}): `{a.get('command_line') or a.get('url')}`")
        L.append(f"- Git config keys: {'; '.join(report['toolchain']['git_keys']) or 'none'}")
        L.append(f"- Managed preference domains: {'; '.join(b.get('managed_preference_domains') or []) or 'none'}")
        for it in report["implants"]["home_dot_entries"]:
            L.append(f"- {it['type']:4s} {it['mode']} {it['size']:>9} btime={it['btime']} {it['name']}")
    return "\n".join(L)


# ===========================================================================
# Main
# ===========================================================================
def parse_anchor_time(value: str) -> float:
    try:
        return float(value)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(value, fmt).timestamp()
        except ValueError:
            continue
    raise argparse.ArgumentTypeError(f"Cannot parse timestamp: {value}")


def _run_check(fn: Any, *a: Any) -> dict:
    try:
        return fn(*a)
    except Exception as exc:  # keep the scan going; report the error
        return {"findings": [], "error": f"{type(exc).__name__}: {exc}"[:300]}


def _invoke_packages_audit(online: bool) -> dict:
    """Lazily import scripts/packages.py only when the package audit is enabled (never at module import time)."""
    import importlib.util as _ilu

    pkg_mod = sys.modules.get("_macos_scan_packages")
    if pkg_mod is None:
        pkg_path = Path(__file__).resolve().parent / "packages.py"
        spec = _ilu.spec_from_file_location("_macos_scan_packages", pkg_path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Unable to load {pkg_path}")
        pkg_mod = _ilu.module_from_spec(spec)
        sys.modules["_macos_scan_packages"] = pkg_mod
        spec.loader.exec_module(pkg_mod)

    ctx = pkg_mod.ScanContext(
        home=HOME,
        target_uid=TARGET_UID,
        target_user=TARGET_USER,
        euid=UID,
        version=VERSION,
        run_cmd=run_cmd,
        run_user_cmd=run_user_cmd,
        safe_read_text=safe_read_text,
        safe_load_json=safe_load_json,
        safe_load_plist=safe_load_plist,
        redact=redact,
        finding=finding,
        has_clt_or_xcode=has_clt_or_xcode,
    )
    return pkg_mod.audit_packages(ctx, online=online, strict_privacy=STRICT_PRIVACY)


def _invoke_skill_repos_audit(skills: list, online: bool) -> dict:
    """Lazily import scripts/skill_repos.py only when the skill-repository audit is enabled."""
    import importlib.util as _ilu

    mod = sys.modules.get("_macos_scan_skill_repos")
    if mod is None:
        path = Path(__file__).resolve().parent / "skill_repos.py"
        spec = _ilu.spec_from_file_location("_macos_scan_skill_repos", path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Unable to load {path}")
        mod = _ilu.module_from_spec(spec)
        sys.modules["_macos_scan_skill_repos"] = mod
        spec.loader.exec_module(mod)
    ctx = mod.SkillRepoContext(version=VERSION, redact=redact, finding=finding)
    return mod.audit_skill_repos(skills, ctx, online=online, strict_privacy=STRICT_PRIVACY)


def build_report(args: argparse.Namespace) -> dict:
    t0 = time.time()
    since_epoch = t0 - args.since_days * 86400
    want_packages = bool(getattr(args, "packages", True))
    want_skill_repos = bool(getattr(args, "check_skill_repos", True))
    extra_skill_dirs = list(getattr(args, "skill_dirs", []) or [])
    pkg_online = not bool(getattr(args, "offline", False))
    pkg_res: Any = None
    skill_repos_res: Any = None

    max_workers = 5 + (1 if want_packages else 0) + (1 if want_skill_repos else 0)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {
            "baseline": ex.submit(_run_check, check_baseline),
            "persistence": ex.submit(_run_check, check_persistence, since_epoch),
            "implants": ex.submit(_run_check, check_implants),
            "processes": ex.submit(_run_check, check_processes, bool(getattr(args, "deep", True))),
            "toolchain": ex.submit(_run_check, check_toolchain, extra_skill_dirs),
        }
        pkg_fut = ex.submit(_invoke_packages_audit, pkg_online) if want_packages else None
        res = {"toolchain": futs["toolchain"].result()}
        sr_fut = None
        if want_skill_repos:
            # Start immediately once skill discovery finishes; overlaps with packages and --deep processes.
            sr_fut = ex.submit(
                _invoke_skill_repos_audit,
                res["toolchain"].get("agent_skills") or [],
                pkg_online,
            )
        for k, f in futs.items():
            if k == "toolchain":
                continue
            res[k] = f.result()
        if pkg_fut is not None:
            try:
                pkg_res = pkg_fut.result()
            except Exception as exc:
                pkg_res = {
                    "findings": [],
                    "report": {
                        "mode": "error",
                        "stats": {"total_installed": 0, "total_vulns": 0, "total_outdated": 0,
                                  "total_deprecated": 0, "total_disabled": 0, "macos_updates_pending": 0,
                                  "osv_detail_truncated": 0, "by_ecosystem": {}},
                        "coverage_notes": [], "macos_updates": [], "updates": [],
                        "errors": [{"source": "packages", "error": redact(f"{type(exc).__name__}: {exc}")[:240]}],
                        "inventory": [],
                    },
                    "skipped_tier2": None,
                }
        if sr_fut is not None:
            try:
                skill_repos_res = sr_fut.result()
            except Exception as exc:
                skill_repos_res = {
                    "mode": "error",
                    "stats": {"total_unique_repos": 0, "queried": 0, "ok": 0, "not_found": 0,
                              "rate_limited": 0, "error": 0, "disabled": 0, "archived": 0, "transferred": 0},
                    "coverage_notes": [],
                    "errors": [{"repo": "skill_repos", "error": redact(f"{type(exc).__name__}: {exc}")[:240]}],
                    "repos": {},
                    "findings": [],
                    "skipped_tier2": None,
                }

    defaults = {
        "baseline": {"info": {"macos": "?", "arch": "?", "sip": "?", "gatekeeper": "?", "filevault": "?", "firewall": "?",
                              "full_disk_access": None, "is_root": UID == 0}},
        "persistence": {"stats": {"launchd_plists": 0, "empty_stubs": 0, "app_bundled_services": 0, "privileged_helpers": 0,
                                  "rc_files_scanned": 0, "sourced_files_scanned": 0},
                        "recent_persistence": [], "services": [], "privileged_helpers": [], "app_bundled": [],
                        "login_items": [], "non_apple_launchctl_jobs": []},
        "implants": {"stats": {"home_dot_entries": 0, "staging_entries_scanned": {}}, "home_dot_entries": []},
        "processes": {"stats": {"processes": 0, "non_system_executables": 0}},
        "toolchain": {"stats": {k: 0 for k in ("history_files", "history_lines", "path_dirs", "dev_tools_verified",
                                               "dev_tools_expected_adhoc", "dev_tools_managed_scripts", "dev_tools_flagged",
                                               "git_keys", "agent_config_files", "agent_hooks", "agent_mcp_servers",
                                               "agent_unpinned_packages", "agent_skills_scanned",
                                               "agent_skill_scripts_scanned", "agent_skills_flagged",
                                               "agent_skill_repos_checked")},
                      "history_domains": [], "dev_tools": [], "shadow_notes": [], "git_keys": [], "agent_entries": [],
                      "agent_skills": [], "_timed_history": []},
    }
    for k, d in defaults.items():
        for dk, dv in d.items():
            res[k].setdefault(dk, dv)

    findings: list = []
    for k in ("baseline", "persistence", "implants", "processes", "toolchain"):
        findings.extend(res[k].pop("findings", []))
    if isinstance(pkg_res, dict):
        if pkg_res.get("skipped_tier2"):
            _record_skipped_tier2(str(pkg_res["skipped_tier2"]))
        findings.extend(pkg_res.get("findings") or [])
    if isinstance(skill_repos_res, dict):
        if skill_repos_res.get("skipped_tier2"):
            _record_skipped_tier2(str(skill_repos_res["skipped_tier2"]))
        findings.extend(skill_repos_res.get("findings") or [])
        sr_stats = skill_repos_res.get("stats") or {}
        res["toolchain"]["stats"]["agent_skill_repos_checked"] = int(sr_stats.get("queried") or 0)
    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["check"], -(f.get("time_epoch") or 0)))

    timed = res["toolchain"].pop("_timed_history", [])
    timelines: list = []
    if args.around is not None:
        timelines.append(build_timeline(args.around, args.window, "manual --around", timed))
    if args.anchor_file:
        p = os.path.expanduser(args.anchor_file)
        try:
            st = os.lstat(p)
            timelines.append(build_timeline(birth(st) or st.st_mtime, args.window, f"manual --file {p}", timed))
        except OSError:
            print(f"Warning: --file not found: {p}", file=sys.stderr)
    if not timelines and not args.no_auto_timeline:
        for ts, reason in select_auto_anchors(findings):
            timelines.append(build_timeline(ts, args.window, reason, timed))

    now_epoch = time.time()
    recent_inst, recent_summary, recent_err = query_quarantine_summary(since_epoch, now_epoch + 60, limit=15)
    recent_quarantined_apps = scan_recent_quarantined_apps(since_epoch, now_epoch=now_epoch)

    meta_dict: dict = {
        "version": VERSION, "scan_time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "duration_s": round(time.time() - t0, 1), "hostname": platform.node() or "unknown",
        "user": TARGET_USER, "strict_privacy": STRICT_PRIVACY, "deep": bool(getattr(args, "deep", True)),
        "since_days": args.since_days, "skipped_tier2": sorted(_SKIPPED_TIER2),
        "blocked_sensitive_reads": len(_BLOCKED_READS),
    }
    if isinstance(pkg_res, dict) and isinstance(pkg_res.get("report"), dict):
        meta_dict["packages"] = True
        meta_dict["packages_mode"] = pkg_res["report"].get("mode", "unknown")
    if isinstance(skill_repos_res, dict):
        meta_dict["skill_repos"] = True
        meta_dict["skill_repos_mode"] = skill_repos_res.get("mode", "unknown")

    report_dict: dict = {
        "meta": meta_dict,
        "summary": {s: sum(1 for f in findings if f["severity"] == s) for s in (HIGH, MEDIUM, LOW)},
        "findings": findings,
        "baseline": res["baseline"],
        "persistence": res["persistence"],
        "implants": res["implants"],
        "processes": res["processes"],
        "toolchain": res["toolchain"],
        "timelines": timelines,
        "recent_installers": recent_inst,
        "recent_installers_summary": recent_summary,
        "recent_installers_error": recent_err,
        "recent_quarantined_apps": recent_quarantined_apps,
    }
    if isinstance(pkg_res, dict) and isinstance(pkg_res.get("report"), dict):
        report_dict["packages"] = pkg_res["report"]
    if isinstance(skill_repos_res, dict):
        report_dict["skill_repos"] = {
            k: skill_repos_res.get(k)
            for k in ("mode", "stats", "coverage_notes", "errors", "repos")
        }
    report_dict["snapshot"] = extract_snapshot(report_dict)
    diff_path = getattr(args, "diff_path", None)
    if diff_path:
        dp = os.path.expanduser(diff_path)
        prev = safe_load_json(dp, "baseline diff snapshot", allow_in_strict=True)
        if isinstance(prev, dict) and ("findings" in prev or "snapshot" in prev):
            report_dict["diff"] = compute_baseline_diff(prev, report_dict)
        else:
            report_dict["diff"] = {"error": f"Could not load valid baseline JSON from {dp}"}
    return report_dict


def main(argv: Any = None) -> int:
    global STRICT_PRIVACY
    parser = argparse.ArgumentParser(description="Read-only macOS infostealer & developer-environment security scan.")
    parser.add_argument("--around", type=parse_anchor_time, help="Timeline around a timestamp ('YYYY-MM-DD HH:MM:SS' or epoch).")
    parser.add_argument("--file", dest="anchor_file", help="Timeline around a file's birth time.")
    parser.add_argument("--window", type=int, default=30, help="Timeline window in minutes before/after the anchor (default 30).")
    parser.add_argument("--since-days", type=int, default=14, help="'Recent' window for persistence/download context (default 14).")
    parser.add_argument("--no-auto-timeline", action="store_true", help="Do not auto-build timelines for HIGH findings.")
    parser.add_argument("--strict-privacy", action="store_true",
                        help="Skip every file/output that could incidentally contain a secret (shell rc/history, "
                             "agent & git configs, script previews, process args). Metadata + signatures only.")
    parser.add_argument("--diff", dest="diff_path",
                        help="Read-only diff against a previous `--format json` scan report to highlight new/changed items.")
    parser.add_argument("--deep", dest="deep", action="store_true", default=True,
                        help="Run full strict codesign verification on running /Applications processes (enabled by default; disable with --no-deep).")
    parser.add_argument("--no-deep", dest="deep", action="store_false",
                        help="Skip full strict codesign verification on running /Applications processes (enabled by default).")
    parser.add_argument("--packages", dest="packages", action="store_true", default=True,
                        help="Run local package inventory, vulnerability (OSV.dev / lifecycle), and update audit across Homebrew, macOS/mas, Python, Node, Rust/Go, MacPorts, Conda, and RubyGems (enabled by default; disable with --no-packages).")
    parser.add_argument("--no-packages", dest="packages", action="store_false",
                        help="Skip the local package inventory, CVE, and update audit (enabled by default).")
    parser.add_argument("--offline", action="store_true",
                        help="Skip all outbound HTTPS queries for package and skill-repository checks and run local-only (enabled checks are deep/packages/skill-repos by default; also implicit under --strict-privacy).")
    parser.add_argument("--skill-dir", dest="skill_dirs", action="append", default=[], metavar="PATH",
                        help="Additional directory containing Agent Skills (a parent of skill folders or a directory with SKILL.md). Repeatable.")
    parser.add_argument("--check-skill-repos", dest="check_skill_repos", action="store_true", default=True,
                        help="Run the read-only GitHub API check of installed Agent Skills' upstream repositories (stars, archived/disabled/404/transferred); enabled by default, offline under --offline or --strict-privacy, disable with --no-skill-repos.")
    parser.add_argument("--no-skill-repos", "--no-check-skill-repos", dest="check_skill_repos", action="store_false",
                        help="Skip GitHub repository provenance/star checks for installed Agent Skills (enabled by default).")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format (default text).")
    parser.add_argument("--verbose", action="store_true", help="Include full inventories and all LOW findings.")
    args = parser.parse_args(argv)
    if sys.platform != "darwin":
        print("Error: macos-security-scan requires macOS (darwin).", file=sys.stderr)
        return 2
    STRICT_PRIVACY = bool(args.strict_privacy)
    _reset_run_state()

    report = build_report(args)
    if args.format == "json":
        if not args.verbose:
            report["persistence"].pop("services", None)
            report["persistence"].pop("non_apple_launchctl_jobs", None)
            report["implants"].pop("home_dot_entries", None)
            report["toolchain"].pop("dev_tools", None)
            report["toolchain"].pop("agent_entries", None)
            if not getattr(args, "check_skill_repos", True):
                report["toolchain"].pop("agent_skills", None)
            if isinstance(report.get("packages"), dict):
                report["packages"].pop("inventory", None)
        out = json.dumps(report, indent=2, ensure_ascii=False, default=str)
    else:
        out = render_text(report, verbose=args.verbose)
    print(redact_known(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
