#!/usr/bin/env python3
"""
macOS Execution Environment Security Scan (Read-Only)

Deterministic, read-only triage script for detecting macOS infostealer
indicators (e.g., AMOS / Atomic Stealer):
  1. Auto-start background services & PrivilegedHelperTools
  2. Hidden implant files in ~ and staging areas (/private/tmp, /Users/Shared)
  3. Timeline & QuarantineEventsV2 lookup (auto-triggered on findings or manual)
  4. Shell history & developer tool code signatures

Design guarantees:
  - Strictly read-only: never modifies/deletes files or stops services.
  - Never opens or reads password/credential files (e.g., .pass, .ssh, .aws).
  - Redacts secret-like values before printing shell history or rc findings.
  - Token-efficient: prints compact summary + detailed anomalies by default.
"""

from __future__ import annotations

import argparse
import datetime
import glob
import json
import os
import plistlib
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

HOME = Path.home()
UID = os.getuid()

# Known infostealer / AMOS hidden file names in ~ (metadata checked only; NEVER read)
KNOWN_IMPLANT_NAMES = {
    ".mainhelper",
    ".agent",
    ".helper",
    ".pass",
    ".username",
    ".id",
    ".daemon",
    ".syshelper",
    ".applehelper",
    ".finder",
    ".finderhelper",
    ".syncagent",
}

# Standard, benign regular hidden files commonly found at top-level ~
COMMON_HOME_DOTFILES = {
    ".CFUserTextEncoding",
    ".DS_Store",
    ".bash_history",
    ".bash_logout",
    ".bash_profile",
    ".bashrc",
    ".claude.json",
    ".claude.json.backup",
    ".gitconfig",
    ".gitignore_global",
    ".hushlogin",
    ".inputrc",
    ".lesshst",
    ".mailcap",
    ".mime.types",
    ".netrc",  # NEVER read content
    ".node_repl_history",
    ".npmrc",  # NEVER read content
    ".profile",
    ".python_history",
    ".sqlite_history",
    ".vimrc",
    ".viminfo",
    ".wget-hsts",
    ".zcompdump",
    ".zlogin",
    ".zlogout",
    ".zprofile",
    ".zprofile.pysave",
    ".zshenv",
    ".zsh_history",
    ".zshrc",
}

SHELL_INTERPRETERS = {
    "/bin/sh",
    "/bin/bash",
    "/bin/zsh",
    "/usr/bin/osascript",
    "/usr/bin/python",
    "/usr/bin/python3",
    "/usr/bin/perl",
    "/usr/bin/ruby",
    "sh",
    "bash",
    "zsh",
    "osascript",
}

DEV_TOOLS = [
    "claude",
    "codex",
    "agy",
    "node",
    "npm",
    "npx",
    "bun",
    "uv",
    "uvx",
    "python",
    "python3",
    "pip3",
    "git",
    "brew",
    "go",
    "cargo",
    "rustc",
    "dotnet",
    "docker",
    "orb",
    "gh",
    "jq",
    "omp",
    "orca",
]

SECRET_REDACT_RE = re.compile(
    r"("
    r"(?:Bearer|Basic|Token)\s+"
    r"|(?:Authorization\s*:\s*\S+\s+)"
    r"|(?:[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*['\"]?)"
    r"|(?:sk-[A-Za-z0-9_-]{8,})"
    r"|(?:gh[pousr]_[A-Za-z0-9]{16,})"
    r"|(?:AKIA[0-9A-Z]{16})"
    r")([A-Za-z0-9._/+=-]*)",
    re.I,
)

RC_SECRET_VAR_RE = re.compile(
    r"^\s*(?:export\s+)?([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD)[A-Z0-9_]*)\s*=\s*(.+)$"
)


def fmt_ts(ts: float | None) -> str:
    if ts is None:
        return "N/A"
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def redact(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        prefix = m.group(1)
        if re.match(r"^(?:sk-|gh[pousr]_|AKIA)", prefix, re.I):
            return "[REDACTED]"
        return prefix + "[REDACTED]"

    return SECRET_REDACT_RE.sub(_repl, text)


def run_cmd(cmd: list[str], timeout: int = 10) -> tuple[int, str, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout, res.stderr
    except Exception as exc:
        return -1, "", str(exc)


def file_type(path: str) -> str:
    rc, out, _ = run_cmd(["file", "-b", path])
    return out.strip() if rc == 0 else "unknown"


def inspect_codesign(path: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "signed": False,
        "valid": False,
        "adhoc": False,
        "identifier": None,
        "authorities": [],
        "team_id": None,
        "timestamp": None,
        "error": None,
    }
    rc, out, err = run_cmd(["codesign", "-dv", "--verbose=2", path])
    combined = (err or "") + "\n" + (out or "")
    if "code object is not signed at all" in combined:
        info["error"] = "not signed"
        return info
    if rc != 0 and not combined.strip():
        info["error"] = f"codesign -dv exited {rc}"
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
        elif line.startswith("Timestamp="):
            info["timestamp"] = line.split("=", 1)[1].strip()
        elif line.startswith("Signature=adhoc") or "flags=0x2(adhoc)" in line or "adhoc," in line:
            info["adhoc"] = True

    vrc, _, verr = run_cmd(["codesign", "--verify", "--strict", path])
    if vrc == 0:
        info["valid"] = True
    else:
        info["valid"] = False
        info["error"] = (verr or "").strip() or f"verify exited {vrc}"
    return info


def is_apple_signed(cs: dict[str, Any]) -> bool:
    auths = cs.get("authorities") or []
    return cs.get("valid", False) and any(
        a in ("Apple Root CA", "Software Signing", "macOS Software Signing")
        for a in auths
    ) and not any("Developer ID Application:" in a for a in auths)


def has_developer_id(cs: dict[str, Any]) -> bool:
    auths = cs.get("authorities") or []
    return cs.get("valid", False) and any(
        a.startswith("Developer ID Application:") or a.startswith("Apple Distribution:")
        for a in auths
    )


def primary_authority(cs: dict[str, Any]) -> str:
    auths = cs.get("authorities") or []
    if auths:
        return auths[0]
    if cs.get("adhoc"):
        return "adhoc"
    if not cs.get("signed"):
        return "unsigned"
    return "unknown"


def launchctl_print_summary(domain: str, label: str) -> dict[str, Any]:
    target = f"{domain}/{label}"
    rc, out, err = run_cmd(["launchctl", "print", target])
    if rc != 0:
        return {"target": target, "loaded": False, "error": (err or out).strip()[:200]}
    summary: dict[str, Any] = {"target": target, "loaded": True}
    for key, pat in [
        ("state", r"^\s*state\s*=\s*(.+)$"),
        ("runs", r"^\s*runs\s*=\s*(\d+)"),
        ("last_exit_code", r"^\s*last exit code\s*=\s*(.+)$"),
        ("pid", r"^\s*pid\s*=\s*(\d+)"),
    ]:
        m = re.search(pat, out, re.M)
        if m:
            summary[key] = m.group(1).strip()
    return summary


# ---------------------------------------------------------------------------
# Check 1: Auto-start background services
# ---------------------------------------------------------------------------
def check_services() -> dict[str, Any]:
    installed_apps: list[str] = []
    for app_dir in [Path("/Applications"), HOME / "Applications"]:
        if app_dir.is_dir():
            installed_apps.extend(sorted(p.name for p in app_dir.iterdir()))

    locations = [
        ("/Library/LaunchDaemons", "system"),
        ("/Library/LaunchAgents", f"gui/{UID}"),
        (str(HOME / "Library/LaunchAgents"), f"gui/{UID}"),
    ]

    all_services: list[dict[str, Any]] = []
    flagged: list[dict[str, Any]] = []
    stub_count = 0

    for dpath, domain in locations:
        if not os.path.isdir(dpath):
            continue
        for p in sorted(glob.glob(os.path.join(dpath, "*.plist"))):
            fname = os.path.basename(p)
            st = os.lstat(p)
            entry: dict[str, Any] = {
                "path": p,
                "directory": dpath,
                "domain": domain,
                "btime": fmt_ts(getattr(st, "st_birthtime", None)),
                "btime_epoch": getattr(st, "st_birthtime", None),
                "mtime": fmt_ts(st.st_mtime),
                "reasons": [],
            }
            try:
                with open(p, "rb") as f:
                    data = plistlib.load(f)
            except Exception as exc:
                entry["reasons"].append(f"plist_parse_error: {exc}")
                flagged.append(entry)
                all_services.append(entry)
                continue

            if not data:
                # Empty <dict/> stub (commonly created by GoogleUpdater / Chromium updater migration)
                entry["stub"] = True
                stub_count += 1
                all_services.append(entry)
                continue

            label = data.get("Label")
            prog = data.get("Program")
            args = data.get("ProgramArguments") or []
            target = prog or (args[0] if isinstance(args, list) and args else None)
            exists = bool(target and os.path.exists(target))
            entry.update(
                {
                    "label": label,
                    "target": target,
                    "args": args,
                    "exists": exists,
                }
            )

            # Impersonation check
            impersonates_apple = bool(
                (label and (label.startswith("com.apple.") or "finder" in label.lower()))
                or fname.startswith("com.apple.")
                or "finder" in fname.lower()
            )

            # Shell runner with hidden file or suspicious inline command
            if target in SHELL_INTERPRETERS or (target and os.path.basename(target) in SHELL_INTERPRETERS):
                joined_args = " ".join(str(a) for a in args)
                if re.search(r"(/\.[^/\s]+|~/\.[^/\s]+|/tmp/|base64|curl\b|wget\b|osascript)", joined_args, re.I):
                    entry["reasons"].append("shell_runner_hidden_or_suspicious_args")
                else:
                    entry["reasons"].append("shell_interpreter_service")

            if not target or not exists:
                entry["reasons"].append("missing_target")
            else:
                ftype = file_type(target)
                entry["file_type"] = ftype
                if "Mach-O" in ftype:
                    cs = inspect_codesign(target)
                    entry["codesign"] = {
                        "valid": cs["valid"],
                        "authority": primary_authority(cs),
                        "team_id": cs["team_id"],
                        "identifier": cs["identifier"],
                        "error": cs["error"],
                    }
                    if impersonates_apple and not is_apple_signed(cs):
                        entry["reasons"].append("impersonates_apple_non_apple_signature")
                    elif not cs["valid"]:
                        entry["reasons"].append(f"invalid_signature: {cs['error']}")
                    elif cs["adhoc"] or not (has_developer_id(cs) or is_apple_signed(cs)):
                        entry["reasons"].append("adhoc_or_untrusted_signature")
                else:
                    # Script or non-Mach-O target (e.g., Wireshark ChmodBPF or ZeroTier launch.sh)
                    cs = inspect_codesign(target)
                    if cs["signed"]:
                        entry["codesign"] = {
                            "valid": cs["valid"],
                            "authority": primary_authority(cs),
                            "team_id": cs["team_id"],
                            "identifier": cs["identifier"],
                            "error": cs["error"],
                        }
                    # If the script itself carries a valid Developer ID or Apple signature (e.g. ChmodBPF), treat as verified
                    if has_developer_id(cs) or is_apple_signed(cs):
                        if impersonates_apple and not is_apple_signed(cs):
                            entry["reasons"].append("impersonates_apple_non_apple_signature")
                    else:
                        entry["reasons"].append("non_macho_script_target")
                        if st.st_size <= 8192 and os.path.getsize(target) <= 4096:
                            try:
                                with open(target, "r", encoding="utf-8", errors="replace") as sf:
                                    script_txt = sf.read(2048)
                                entry["script_preview"] = redact(script_txt).strip()
                                # If it execs a binary in the same directory, verify that binary too
                                m = re.search(r"^\s*exec\s+([^\s;|&]+)", script_txt, re.M)
                                if m:
                                    cand = m.group(1).strip("'\"")
                                    if not os.path.isabs(cand):
                                        cand = os.path.join(os.path.dirname(target), cand)
                                    if os.path.exists(cand) and "Mach-O" in file_type(cand):
                                        ccs = inspect_codesign(cand)
                                        entry["script_exec_target"] = {
                                            "path": cand,
                                            "valid": ccs["valid"],
                                            "authority": primary_authority(ccs),
                                            "team_id": ccs["team_id"],
                                        }
                            except Exception:
                                pass

            if impersonates_apple and "impersonates_apple_non_apple_signature" not in entry["reasons"]:
                if not entry.get("codesign", {}).get("valid"):
                    entry["reasons"].append("impersonates_apple_unverified")

            if entry["reasons"]:
                if label:
                    entry["launchctl_print"] = launchctl_print_summary(domain, label)
                flagged.append(entry)
            all_services.append(entry)

    # PrivilegedHelperTools
    helpers: list[dict[str, Any]] = []
    helper_dir = "/Library/PrivilegedHelperTools"
    if os.path.isdir(helper_dir):
        for p in sorted(glob.glob(os.path.join(helper_dir, "*"))):
            st = os.lstat(p)
            cs = inspect_codesign(p)
            h_entry = {
                "path": p,
                "btime": fmt_ts(getattr(st, "st_birthtime", None)),
                "btime_epoch": getattr(st, "st_birthtime", None),
                "size": st.st_size,
                "valid": cs["valid"],
                "authority": primary_authority(cs),
                "team_id": cs["team_id"],
                "identifier": cs["identifier"],
                "reasons": [],
            }
            if not cs["valid"] or cs["adhoc"]:
                h_entry["reasons"].append("invalid_or_adhoc_helper_signature")
                flagged.append(h_entry)
            helpers.append(h_entry)

    # Crontab check
    crc, cout, cerr = run_cmd(["crontab", "-l"])
    crontab_lines = [l for l in cout.splitlines() if l.strip() and not l.strip().startswith("#")] if crc == 0 else []

    # User launchctl list (non-Apple)
    lrc, lout, _ = run_cmd(["launchctl", "list"])
    non_apple_jobs: list[str] = []
    if lrc == 0:
        for line in lout.splitlines():
            if line.startswith("PID") or "com.apple." in line:
                continue
            parts = line.split("\t")
            if len(parts) == 3:
                non_apple_jobs.append(f"{parts[2]} (pid={parts[0]}, status={parts[1]})")

    return {
        "total_plists": len(all_services),
        "empty_stubs": stub_count,
        "privileged_helpers_count": len(helpers),
        "flagged_count": len(flagged),
        "flagged": flagged,
        "privileged_helpers": helpers,
        "all_services": all_services,
        "crontab_entries": crontab_lines,
        "non_apple_launchctl_jobs": non_apple_jobs,
        "installed_apps_count": len(installed_apps),
    }


# ---------------------------------------------------------------------------
# Check 2: Hidden implant files in ~ and staging areas
# ---------------------------------------------------------------------------
def check_hidden_files() -> dict[str, Any]:
    known_implant_hits: list[dict[str, Any]] = []
    hidden_executables: list[dict[str, Any]] = []
    unusual_dotfiles: list[dict[str, Any]] = []
    all_dot_entries: list[dict[str, Any]] = []

    for name in sorted(os.listdir(HOME)):
        if not name.startswith("."):
            continue
        p = HOME / name
        try:
            st = os.lstat(p)
        except OSError:
            continue
        is_link = stat.S_ISLNK(st.st_mode)
        is_dir = stat.S_ISDIR(st.st_mode)
        is_reg = stat.S_ISREG(st.st_mode)
        btime_epoch = getattr(st, "st_birthtime", None)
        meta: dict[str, Any] = {
            "path": str(p),
            "name": name,
            "type": "LNK" if is_link else ("DIR" if is_dir else "FILE"),
            "mode": stat.filemode(st.st_mode),
            "size": st.st_size,
            "btime": fmt_ts(btime_epoch),
            "btime_epoch": btime_epoch,
            "mtime": fmt_ts(st.st_mtime),
        }
        if is_link:
            try:
                meta["symlink_target"] = os.readlink(p)
            except OSError:
                pass

        all_dot_entries.append(meta)

        # NEVER read content of known implant / credential files
        if name.lower() in KNOWN_IMPLANT_NAMES:
            hit = dict(meta)
            hit["reason"] = "known_implant_or_stealer_filename"
            if is_reg and (st.st_mode & 0o111):
                hit["file_type"] = file_type(str(p))
                if "Mach-O" in hit["file_type"]:
                    hit["codesign"] = inspect_codesign(str(p))
            known_implant_hits.append(hit)
            continue

        # Any hidden executable file in ~
        if is_reg and (st.st_mode & 0o111):
            exe = dict(meta)
            exe["reason"] = "hidden_executable_in_home"
            exe["file_type"] = file_type(str(p))
            if "Mach-O" in exe["file_type"]:
                cs = inspect_codesign(str(p))
                exe["codesign"] = {
                    "valid": cs["valid"],
                    "authority": primary_authority(cs),
                    "team_id": cs["team_id"],
                    "error": cs["error"],
                }
            hidden_executables.append(exe)
            continue

        # Unexpected top-level regular hidden files (metadata only)
        if is_reg and name not in COMMON_HOME_DOTFILES:
            unusual = dict(meta)
            unusual["reason"] = "uncommon_hidden_file_in_home"
            unusual_dotfiles.append(unusual)

    # Check staging directories (/private/tmp and /Users/Shared)
    staging_findings: list[dict[str, Any]] = []
    for sdir in ["/private/tmp", "/Users/Shared"]:
        if not os.path.isdir(sdir):
            continue
        try:
            names = sorted(os.listdir(sdir))
        except OSError:
            continue
        for name in names:
            p = os.path.join(sdir, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            is_susp_name = (
                name in ("osascript", "out.zip", "output.zip")
                or (name.startswith(".") and name not in (".DS_Store", ".localized", ".betamigrated"))
            )
            is_exec = bool(st.st_mode & 0o111)
            if is_susp_name or (sdir == "/private/tmp" and is_exec):
                ftype = file_type(p)
                if is_susp_name or "Mach-O" in ftype:
                    item: dict[str, Any] = {
                        "path": p,
                        "mode": stat.filemode(st.st_mode),
                        "size": st.st_size,
                        "btime": fmt_ts(getattr(st, "st_birthtime", None)),
                        "btime_epoch": getattr(st, "st_birthtime", None),
                        "file_type": ftype,
                        "reason": "suspicious_staging_file",
                    }
                    if "Mach-O" in ftype:
                        cs = inspect_codesign(p)
                        item["codesign"] = {
                            "valid": cs["valid"],
                            "authority": primary_authority(cs),
                            "team_id": cs["team_id"],
                        }
                    staging_findings.append(item)

    # Check shell rc files for suspicious loaders (redacting any secrets)
    rc_suspicious: list[dict[str, Any]] = []
    rc_plaintext_secrets: list[dict[str, str]] = []
    rc_pat = re.compile(
        r"(curl\b|wget\b|base64\b|osascript\b|eval\s+[\"'$]|~/\.[a-zA-Z0-9_-]+\s*&|nohup\b|/tmp/)",
        re.I,
    )
    for rc_name in [".zshrc", ".zprofile", ".profile", ".bashrc", ".bash_profile"]:
        rc_path = HOME / rc_name
        if not rc_path.is_file():
            continue
        try:
            text = rc_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for idx, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m_sec = RC_SECRET_VAR_RE.match(stripped)
            if m_sec:
                val = m_sec.group(2).strip().strip("'\"")
                # Ignore references to another env var like $OPENAI_API_KEY
                if val and not val.startswith("$"):
                    rc_plaintext_secrets.append({"file": str(rc_path), "line": str(idx), "var": m_sec.group(1)})
            if rc_pat.search(stripped):
                rc_suspicious.append({"file": str(rc_path), "line": idx, "text": redact(stripped)[:220]})

    return {
        "total_home_dot_entries": len(all_dot_entries),
        "known_implant_hits": known_implant_hits,
        "hidden_executables": hidden_executables,
        "unusual_dotfiles": unusual_dotfiles,
        "staging_findings": staging_findings,
        "rc_suspicious_lines": rc_suspicious,
        "rc_plaintext_secret_vars": rc_plaintext_secrets,
        "all_dot_entries": all_dot_entries,
    }


# ---------------------------------------------------------------------------
# Check 3: Timeline & QuarantineEventsV2
# ---------------------------------------------------------------------------
def build_timeline(anchor_epoch: float, window_minutes: int = 30, reason: str = "") -> dict[str, Any]:
    start = anchor_epoch - window_minutes * 60
    end = anchor_epoch + window_minutes * 60

    roots: list[tuple[Path, int]] = [
        (HOME, 1),
        (HOME / ".claude", 2),
        (HOME / ".local/bin", 1),
        (HOME / ".local/share/uv", 2),
        (HOME / ".npm", 1),
        (Path("/Applications"), 1),
        (HOME / "Applications", 1),
        (Path("/Library/Application Support"), 2),
        (HOME / "Library/Application Support", 2),
        (Path("/Library/LaunchDaemons"), 1),
        (Path("/Library/LaunchAgents"), 1),
        (HOME / "Library/LaunchAgents", 1),
        (Path("/opt/homebrew/Cellar"), 2),
        (Path("/opt/homebrew/Caskroom"), 2),
    ]

    fs_events: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    def scan_dir(base: Path, max_depth: int, cur_depth: int = 0) -> None:
        if cur_depth > max_depth or not base.is_dir():
            return
        try:
            with os.scandir(base) as it:
                for entry in it:
                    p = entry.path
                    if p in seen_paths:
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    btime = getattr(st, "st_birthtime", None)
                    mtime = st.st_mtime
                    hit_b = btime is not None and start <= btime <= end
                    hit_m = start <= mtime <= end
                    if hit_b or hit_m:
                        seen_paths.add(p)
                        fs_events.append(
                            {
                                "path": p,
                                "type": "DIR" if entry.is_dir(follow_symlinks=False) else "FILE",
                                "btime": fmt_ts(btime),
                                "mtime": fmt_ts(mtime),
                                "sort_ts": btime if hit_b and btime is not None else mtime,
                            }
                        )
                    if (
                        cur_depth < max_depth
                        and entry.is_dir(follow_symlinks=False)
                        and entry.name not in (".git", "node_modules", ".Trash", "Caches")
                    ):
                        scan_dir(Path(p), max_depth, cur_depth + 1)
        except OSError:
            pass

    for root, depth in roots:
        scan_dir(root, depth)

    fs_events.sort(key=lambda e: e["sort_ts"])
    for e in fs_events:
        e.pop("sort_ts", None)

    # Read-only QuarantineEventsV2 lookup
    quarantine_hits: list[dict[str, Any]] = []
    qdb = HOME / "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
    q_error: str | None = None
    if qdb.exists():
        try:
            conn = sqlite3.connect(f"file:{qdb}?mode=ro", uri=True)
            cur = conn.cursor()
            # Core Data epoch: 2001-01-01 00:00:00 UTC (978307200 Unix seconds)
            cd_offset = 978307200.0
            cur.execute(
                """
                SELECT LSQuarantineTimeStamp, LSQuarantineAgentName,
                       LSQuarantineOriginURLString, LSQuarantineDataURLString
                FROM LSQuarantineEvent
                WHERE LSQuarantineTimeStamp BETWEEN ? AND ?
                ORDER BY LSQuarantineTimeStamp ASC
                """,
                (start - cd_offset, end - cd_offset),
            )
            for ts, agent, origin, data_url in cur.fetchall():
                quarantine_hits.append(
                    {
                        "time": fmt_ts(ts + cd_offset) if ts is not None else "N/A",
                        "agent": agent,
                        "origin_url": origin,
                        "data_url": data_url,
                    }
                )
            conn.close()
        except Exception as exc:
            q_error = str(exc)

    return {
        "anchor_time": fmt_ts(anchor_epoch),
        "window_minutes": window_minutes,
        "window_range": f"{fmt_ts(start)} .. {fmt_ts(end)}",
        "reason": reason,
        "filesystem_events_count": len(fs_events),
        "filesystem_events": fs_events[:80],
        "quarantine_events": quarantine_hits,
        "quarantine_error": q_error,
    }


# ---------------------------------------------------------------------------
# Check 4: Shell history & developer tool signatures
# ---------------------------------------------------------------------------
def check_history_and_tools() -> dict[str, Any]:
    hist_files: list[Path] = []
    for name in [".zsh_history", ".bash_history"]:
        p = HOME / name
        if p.is_file():
            hist_files.append(p)
    sess_dir = HOME / ".zsh_sessions"
    if sess_dir.is_dir():
        hist_files.extend(sorted(sess_dir.glob("*.history*")))

    patterns = [
        ("curl_wget_pipe_shell", re.compile(r"\b(curl|wget)\b.*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", re.I)),
        ("curl_wget_exec", re.compile(r"\b(curl|wget)\b.*(\bsh\b|\bbash\b|\bzsh\b|\bosascript\b|\bpython3?\b|\bperl\b)", re.I)),
        ("base64", re.compile(r"\bbase64\b", re.I)),
        ("osascript", re.compile(r"\bosascript\b", re.I)),
        ("quarantine_bypass", re.compile(r"\bxattr\b.*(-[dcr]|quarantine)|\bspctl\b.*--master-disable", re.I)),
        ("stealer_keyword", re.compile(r"(\.mainhelper|\.agent|\.helper|\.pass\b|dscl\s+\.|security\s+find-|/tmp/osascript)", re.I)),
    ]
    domain_re = re.compile(r"https?://([a-zA-Z0-9._-]+)")

    seen_cmds: dict[str, dict[str, Any]] = {}
    domains: set[str] = set()
    total_lines = 0

    for hf in hist_files:
        try:
            raw = hf.read_bytes().decode("utf-8", errors="replace")
        except OSError:
            continue
        lines = raw.splitlines()
        total_lines += len(lines)
        for line in lines:
            # Strip zsh extended_history prefix `: 1700000000:0;`
            cmd = re.sub(r"^:\s*\d+:\d+;", "", line).strip()
            if not cmd:
                continue
            for category, pat in patterns:
                if pat.search(cmd):
                    safe_cmd = redact(cmd)[:280]
                    key = f"{category}::{safe_cmd}"
                    if key not in seen_cmds:
                        seen_cmds[key] = {
                            "category": category,
                            "command": safe_cmd,
                            "sources": [hf.name],
                        }
                    elif hf.name not in seen_cmds[key]["sources"]:
                        seen_cmds[key]["sources"].append(hf.name)
                    for d in domain_re.findall(cmd):
                        domains.add(d.lower())
                    break

    # Developer tool signatures
    extra_paths = [
        str(HOME / ".local/bin"),
        str(HOME / ".bun/bin"),
        str(HOME / ".cargo/bin"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
    ]
    extra_paths.extend(sorted(glob.glob("/Library/Frameworks/Python.framework/Versions/*/bin")))
    extra_paths.extend(sorted(glob.glob(str(HOME / ".nvm/versions/node/*/bin"))))
    search_path = ":".join(extra_paths + [os.environ.get("PATH", "")])

    candidate_bins: list[tuple[str, str]] = []
    seen_real: set[str] = set()

    for t in DEV_TOOLS:
        found = shutil.which(t, path=search_path)
        if found:
            rp = os.path.realpath(found)
            if rp not in seen_real:
                seen_real.add(rp)
                candidate_bins.append((t, found))

    # Also check official Python framework + /usr/bin/python3 + all Mach-O in ~/.local/bin
    for extra in ["/usr/bin/python3"] + sorted(glob.glob("/Library/Frameworks/Python.framework/Versions/*/bin/python3")):
        if os.path.exists(extra):
            rp = os.path.realpath(extra)
            if rp not in seen_real:
                seen_real.add(rp)
                candidate_bins.append((f"python3 ({Path(extra).parent.parent.name})", extra))

    lbin = HOME / ".local/bin"
    if lbin.is_dir():
        for item in sorted(lbin.iterdir()):
            if item.is_file() or item.is_symlink():
                rp = os.path.realpath(item)
                if rp not in seen_real and os.path.exists(rp):
                    seen_real.add(rp)
                    candidate_bins.append((item.name, str(item)))

    verified_official: list[dict[str, Any]] = []
    verified_adhoc_expected: list[dict[str, Any]] = []
    flagged_tools: list[dict[str, Any]] = []

    for label, path in candidate_bins:
        rp = os.path.realpath(path)
        ftype = file_type(rp)
        if "Mach-O" not in ftype:
            continue
        cs = inspect_codesign(rp)
        rec = {
            "tool": label,
            "path": path,
            "realpath": rp,
            "valid": cs["valid"],
            "authority": primary_authority(cs),
            "team_id": cs["team_id"],
            "identifier": cs["identifier"],
            "error": cs["error"],
        }
        if has_developer_id(cs) or is_apple_signed(cs):
            verified_official.append(rec)
        elif cs["valid"] and cs["adhoc"] and (
            rp.startswith("/opt/homebrew/")
            or "/.local/share/uv/" in rp
            or "/.cargo/" in rp
            or "/.rustup/" in rp
        ):
            verified_adhoc_expected.append(rec)
        else:
            flagged_tools.append(rec)

    return {
        "history_files_scanned": [str(p) for p in hist_files],
        "history_lines_scanned": total_lines,
        "history_matches": list(seen_cmds.values()),
        "domains": sorted(domains),
        "tools_verified_official": verified_official,
        "tools_verified_adhoc_expected": verified_adhoc_expected,
        "tools_flagged": flagged_tools,
    }


# ---------------------------------------------------------------------------
# Compact Markdown / Text Formatter
# ---------------------------------------------------------------------------
def render_text(report: dict[str, Any], verbose: bool = False) -> str:
    lines: list[str] = []
    lines.append(f"# macOS Read-Only Security Scan ({report['scan_time']})")
    lines.append(f"Host: {report['hostname']} | User: {report['user']}")
    lines.append("")

    # 1. Services
    s = report["check1_services"]
    lines.append("## 1. Auto-Start Background Services")
    lines.append(
        f"- LaunchDaemons/LaunchAgents: {s['total_plists']} plists "
        f"({s['empty_stubs']} empty stubs), PrivilegedHelperTools: {s['privileged_helpers_count']}, "
        f"Flagged: {s['flagged_count']}, Crontab entries: {len(s['crontab_entries'])}"
    )
    if s["flagged"]:
        lines.append("### Flagged Services / Helpers (review needed)")
        for item in s["flagged"]:
            lines.append(f"- `{item['path']}` (btime={item.get('btime')}) reasons={item['reasons']}")
            if item.get("label"):
                lines.append(f"  - Label: `{item['label']}` | Target: `{item.get('target')}` (exists={item.get('exists')})")
            if item.get("codesign"):
                cs = item["codesign"]
                lines.append(f"  - Codesign: valid={cs['valid']} authority=`{cs['authority']}` team={cs['team_id']} err={cs['error']}")
            if item.get("script_preview"):
                preview = " ; ".join(l.strip() for l in item["script_preview"].splitlines() if l.strip())[:240]
                lines.append(f"  - Script preview: `{preview}`")
            if item.get("script_exec_target"):
                et = item["script_exec_target"]
                lines.append(f"  - Script exec target: `{et['path']}` valid={et['valid']} authority=`{et['authority']}`")
            if item.get("launchctl_print"):
                lp = item["launchctl_print"]
                lines.append(f"  - launchctl print: {lp}")
    if s["crontab_entries"]:
        lines.append("### Crontab Entries")
        for c in s["crontab_entries"]:
            lines.append(f"- `{redact(c)}`")
    if verbose:
        lines.append("### All Verified Services & Helpers")
        for item in s["all_services"]:
            if item.get("stub"):
                lines.append(f"- [STUB] `{item['path']}`")
            else:
                cs = item.get("codesign", {})
                lines.append(f"- `{item['path']}` -> `{item.get('target')}` | {cs.get('authority', item.get('file_type', ''))}")
        for h in s["privileged_helpers"]:
            lines.append(f"- [HELPER] `{h['path']}` | {h['authority']} (valid={h['valid']})")
        lines.append(f"### Non-Apple launchctl jobs ({len(s['non_apple_launchctl_jobs'])})")
        for j in s["non_apple_launchctl_jobs"]:
            lines.append(f"- {j}")
    lines.append("")

    # 2. Hidden files
    h = report["check2_hidden_files"]
    lines.append("## 2. Hidden Implant Files & Staging Areas")
    lines.append(
        f"- Home dot-entries: {h['total_home_dot_entries']} | "
        f"Known implant hits: {len(h['known_implant_hits'])} | "
        f"Hidden executables in ~: {len(h['hidden_executables'])} | "
        f"Uncommon hidden files: {len(h['unusual_dotfiles'])} | "
        f"Staging hits: {len(h['staging_findings'])}"
    )
    for label, key in [
        ("Known Implant Hits", "known_implant_hits"),
        ("Hidden Executables in ~", "hidden_executables"),
        ("Uncommon Hidden Files in ~ (metadata only)", "unusual_dotfiles"),
        ("Staging Findings (/private/tmp, /Users/Shared)", "staging_findings"),
    ]:
        if h[key]:
            lines.append(f"### {label}")
            for it in h[key]:
                extra = f" type={it.get('file_type', it.get('type'))}"
                if it.get("codesign"):
                    extra += f" codesign={it['codesign']}"
                lines.append(f"- `{it['path']}` {it['mode']} size={it['size']} btime={it['btime']}{extra}")
    if h["rc_suspicious_lines"]:
        lines.append("### Suspicious Shell RC Lines (redacted)")
        for r in h["rc_suspicious_lines"]:
            lines.append(f"- `{r['file']}:{r['line']}`: `{r['text']}`")
    if h["rc_plaintext_secret_vars"]:
        lines.append("### Security Hygiene Note (plaintext secret vars in shell rc — values NOT read/printed)")
        for r in h["rc_plaintext_secret_vars"]:
            lines.append(f"- `{r['file']}:{r['line']}` exports `{r['var']}`")
    if verbose:
        lines.append("### All Home Dot Entries (metadata only)")
        for it in h["all_dot_entries"]:
            lines.append(f"- {it['type']:4s} {it['mode']} {it['size']:8d} btime={it['btime']} {it['name']}")
    lines.append("")

    # 3. Timeline
    lines.append("## 3. Timeline & QuarantineEventsV2")
    timelines = report["check3_timelines"]
    if not timelines:
        lines.append("- Not triggered (no suspicious files found; pass `--around` or `--file` to run manually).")
    else:
        for tl in timelines:
            lines.append(f"### Anchor: {tl['anchor_time']} (±{tl['window_minutes']}m: {tl['window_range']}) — {tl['reason']}")
            lines.append(f"- Filesystem events: {tl['filesystem_events_count']}")
            for ev in tl["filesystem_events"]:
                safe_path = ev["path"].replace("\r", "\\r").replace("\n", "\\n")
                lines.append(f"  - [{ev['type']}] `{safe_path}` (btime={ev['btime']}, mtime={ev['mtime']})")
            lines.append(f"- QuarantineEventsV2 downloads: {len(tl['quarantine_events'])}")
            if tl.get("quarantine_error"):
                lines.append(f"  - Error: {tl['quarantine_error']}")
            for q in tl["quarantine_events"]:
                lines.append(f"  - {q['time']} | {q['agent']} | origin={q['origin_url']} | data={q['data_url']}")
    lines.append("")

    # 4. History & Dev tools
    ht = report["check4_history_and_tools"]
    lines.append("## 4. Shell History & Developer Tool Signatures")
    lines.append(
        f"- History files: {len(ht['history_files_scanned'])} ({ht['history_lines_scanned']} lines) | "
        f"Unique matched commands: {len(ht['history_matches'])} | "
        f"Domains: {', '.join(ht['domains']) if ht['domains'] else 'none'}"
    )
    if ht["history_matches"]:
        lines.append("### Matched History Commands (deduplicated & redacted)")
        for m in ht["history_matches"]:
            lines.append(f"- [{m['category']}] `{m['command']}`")
    lines.append(
        f"- Dev tool Mach-O binaries: "
        f"{len(ht['tools_verified_official'])} official Developer ID/Apple verified, "
        f"{len(ht['tools_verified_adhoc_expected'])} expected Homebrew/uv ad-hoc, "
        f"{len(ht['tools_flagged'])} flagged"
    )
    if ht["tools_flagged"]:
        lines.append("### Flagged Developer Tools")
        for t in ht["tools_flagged"]:
            lines.append(f"- `{t['tool']}` -> `{t['realpath']}` valid={t['valid']} authority=`{t['authority']}` err={t['error']}")
    if verbose or True:
        # Compact one-line summary of verified official tools so AI can spot vendor anomalies without bloat
        compact = [f"{t['tool']}({t['authority'].replace('Developer ID Application: ', '')})" for t in ht["tools_verified_official"]]
        if compact:
            lines.append(f"- Official verified: {'; '.join(compact)}")
        if verbose and ht["tools_verified_adhoc_expected"]:
            adhoc = [f"{t['tool']}({t['realpath']})" for t in ht["tools_verified_adhoc_expected"]]
            lines.append(f"- Expected ad-hoc: {'; '.join(adhoc)}")

    return "\n".join(lines)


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


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only macOS infostealer & environment security scan.")
    parser.add_argument("--around", type=parse_anchor_time, help="Run Check 3 timeline around timestamp ('YYYY-MM-DD HH:MM:SS' or epoch).")
    parser.add_argument("--file", dest="anchor_file", help="Run Check 3 timeline around a file's creation/birth time.")
    parser.add_argument("--window", type=int, default=30, help="Timeline window in minutes before/after anchor (default: 30).")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format (default: text).")
    parser.add_argument("--verbose", action="store_true", help="Include full clean/verified listings.")
    args = parser.parse_args()

    c1 = check_services()
    c2 = check_hidden_files()
    c4 = check_history_and_tools()

    timelines: list[dict[str, Any]] = []
    if args.around is not None:
        timelines.append(build_timeline(args.around, args.window, reason="manual --around"))
    if args.anchor_file:
        p = os.path.expanduser(args.anchor_file)
        if os.path.exists(p):
            st = os.lstat(p)
            ts = getattr(st, "st_birthtime", None) or st.st_mtime
            timelines.append(build_timeline(ts, args.window, reason=f"manual --file {p}"))
        else:
            print(f"Warning: --file not found: {p}", file=sys.stderr)

    # Auto-trigger Check 3 if high-signal suspicious artifacts were found
    if not timelines:
        auto_anchors: list[tuple[float, str]] = []
        for hit in c2["known_implant_hits"] + c2["hidden_executables"] + c2["staging_findings"]:
            if hit.get("btime_epoch"):
                auto_anchors.append((hit["btime_epoch"], f"auto: {hit['path']}"))
        for svc in c1["flagged"]:
            # Don't auto-trigger timeline solely for a benign non-Mach-O script whose exec target is validly signed
            only_signed_script = (
                svc.get("reasons") == ["non_macho_script_target"]
                and svc.get("script_exec_target", {}).get("valid")
            )
            if not only_signed_script and svc.get("btime_epoch"):
                auto_anchors.append((svc["btime_epoch"], f"auto: {svc['path']}"))

        # Deduplicate anchors within 10 minutes of each other
        seen_anchors: list[float] = []
        for ts, reason in sorted(auto_anchors, key=lambda x: x[0]):
            if all(abs(ts - prev) > 600 for prev in seen_anchors):
                seen_anchors.append(ts)
                timelines.append(build_timeline(ts, args.window, reason=reason))
            if len(timelines) >= 3:
                break

    report = {
        "scan_time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": os.uname().nodename,
        "user": os.environ.get("USER", str(UID)),
        "check1_services": c1,
        "check2_hidden_files": c2,
        "check3_timelines": timelines,
        "check4_history_and_tools": c4,
    }

    if args.format == "json":
        if not args.verbose:
            # Trim bulky clean arrays in non-verbose JSON mode
            c1.pop("all_services", None)
            c1.pop("non_apple_launchctl_jobs", None)
            c2.pop("all_dot_entries", None)
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_text(report, verbose=args.verbose))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
