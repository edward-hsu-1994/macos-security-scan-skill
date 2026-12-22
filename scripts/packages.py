#!/usr/bin/env python3
"""
Read-only local package inventory, vulnerability (OSV.dev / lifecycle), and update audit.

Lazily imported by scripts/scan.py when package auditing is enabled (on by default;
skip with `--no-packages`), keeping scripts/scan.py free of direct network imports.

PRIVACY & SAFETY GUARANTEES (AST-audited in tests/test_scan.py):
  * Zero direct file opens: every file read routes through `ctx.safe_read_text`,
    `ctx.safe_load_json`, or `ctx.safe_load_plist` (backed by scan.py's `_guard()`).
  * Allowlisted HTTPS only: every outbound request passes through `_https_request()`,
    enforcing `https://`, an exact host allowlist (including across HTTP redirects),
    default TLS verification, strict timeouts, and byte caps.
  * Minimal outbound payload: strictly `(ecosystem, name, version)` — never paths,
    usernames, hostnames, environment variables, or config contents.
  * Zero network under `--offline` or `--strict-privacy`.

Python 3.8+ standard library only.
"""

from __future__ import annotations

import concurrent.futures
import json
import math
import os
import re
import shutil
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Optional

HIGH, MEDIUM, LOW = "high", "medium", "low"

ALLOWED_HTTPS_HOSTS = frozenset({
    "api.osv.dev",
    "formulae.brew.sh",
    "pypi.org",
    "registry.npmjs.org",
    "crates.io",
    "rubygems.org",
    "proxy.golang.org",
})

DEFAULT_TIMEOUT_S = 8
BULK_TIMEOUT_S = 20
DEFAULT_MAX_BYTES = 2 * 1024 * 1024       # 2 MiB
BULK_HOMEBREW_MAX_BYTES = 32 * 1024 * 1024  # 32 MiB


class ScanContext:
    """Dependency-injected guarded helpers provided by scripts/scan.py."""

    def __init__(
        self,
        *,
        home: Path,
        target_uid: int,
        target_user: str,
        euid: int,
        version: str,
        run_cmd: Callable[..., tuple],
        run_user_cmd: Callable[..., tuple],
        safe_read_text: Callable[..., Any],
        safe_load_json: Callable[..., Any],
        safe_load_plist: Callable[..., Any],
        redact: Callable[[str], str],
        finding: Callable[..., dict],
        has_clt_or_xcode: Callable[[], bool],
    ) -> None:
        self.home = home
        self.target_uid = target_uid
        self.target_user = target_user
        self.euid = euid
        self.version = version
        self.run_cmd = run_cmd
        self.run_user_cmd = run_user_cmd
        self.safe_read_text = safe_read_text
        self.safe_load_json = safe_load_json
        self.safe_load_plist = safe_load_plist
        self.redact = redact
        self.finding = finding
        self.has_clt_or_xcode = has_clt_or_xcode


# ===========================================================================
# Allowlisted HTTPS Client
# ===========================================================================
def _validate_https_url(url: str) -> urllib.parse.SplitResult:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"Blocked non-HTTPS URL scheme: {parsed.scheme or '<empty>'}")
    if parsed.username or parsed.password:
        raise ValueError("Blocked URL containing userinfo credentials")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HTTPS_HOSTS:
        raise ValueError(f"Blocked non-allowlisted host: {host or '<empty>'}")
    if parsed.port not in (None, 443):
        raise ValueError(f"Blocked non-standard HTTPS port: {parsed.port}")
    return parsed


class _AllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Ensure every 30x redirect target stays on https:// and within ALLOWED_HTTPS_HOSTS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_https_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _build_https_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_AllowlistRedirectHandler())


def _https_request(
    url: str,
    *,
    method: str = "GET",
    json_body: Any = None,
    timeout: int = DEFAULT_TIMEOUT_S,
    max_bytes: int = DEFAULT_MAX_BYTES,
    user_agent: str = "macos-security-scan/2.4",
) -> Any:
    """Perform a strictly allowlisted HTTPS request and return decoded JSON."""
    _validate_https_url(url)
    headers = {
        "Accept": "application/json",
        "User-Agent": user_agent,
    }
    body_bytes: Optional[bytes] = None
    if json_body is not None:
        body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    opener = _build_https_opener()
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Response from {url} exceeded {max_bytes} byte limit")
    return json.loads(raw.decode("utf-8"))


# ===========================================================================
# Version Comparison
# ===========================================================================
_GO_PSEUDO_RE = re.compile(r"(?:^v?0\.0\.0-|-0\.)\d{14}-[0-9a-f]{12,}", re.I)
_HEX_HASH_RE = re.compile(r"^[0-9a-f]{7,40}$", re.I)
_PRERELEASE_SPLIT_RE = re.compile(
    r"^([0-9]+(?:\.[0-9]+)*)(?:[-._]?(alpha|a|beta|b|rc|pre|preview|dev)([-._0-9A-Za-z]*))?$",
    re.I,
)
_PRE_RANK = {
    "dev": 0,
    "alpha": 1, "a": 1,
    "beta": 2, "b": 2,
    "pre": 3, "preview": 3, "rc": 3,
}


def _is_incomparable_version(ver: str) -> bool:
    s = (ver or "").strip()
    if not s:
        return True
    low = s.lower()
    if low in ("latest", "head", "(devel)", "devel", "unknown", "*"):
        return True
    if low.startswith("head-") or "," in s and "${" in s:
        return True
    if _GO_PSEUDO_RE.search(s):
        return True
    if _HEX_HASH_RE.match(s):
        return True
    if any(ch in s for ch in ("*", "^", "~", ">", "<", "|", " ")):
        return True
    return False


def _tokenize_sub(text: str) -> tuple:
    parts = re.findall(r"\d+|[A-Za-z]+", text)
    out = []
    for p in parts:
        if p.isdigit():
            out.append((0, int(p)))
        else:
            out.append((1, p.lower()))
    return tuple(out)


def _parse_version_key(ver: str) -> Optional[tuple]:
    s = (ver or "").strip()
    if _is_incomparable_version(s):
        return None
    if s[:1] in ("v", "V") and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    # Strip build metadata (+...)
    s = s.split("+", 1)[0]
    m = _PRERELEASE_SPLIT_RE.match(s)
    if m:
        nums = [int(x) for x in m.group(1).split(".")]
        while len(nums) > 1 and nums[-1] == 0:
            nums.pop()
        pre_tag = (m.group(2) or "").lower()
        if not pre_tag:
            # Final release sorts AFTER any prerelease of the same numeric core (rank 1 vs 0)
            return (tuple(nums), 1, ())
        rank = _PRE_RANK.get(pre_tag, 0)
        rest = _tokenize_sub(m.group(3) or "")
        return (tuple(nums), 0, (rank,) + rest)

    # Fallback generic segment comparison for non-standard dotted versions (e.g. 2024.05.1_2 or 1.2.3.post1)
    segs = re.split(r"[.\-_]+", s)
    if not segs or not any(seg.isdigit() for seg in segs):
        return None
    norm = []
    for seg in segs:
        low = seg.lower()
        if seg.isdigit():
            norm.append((1, int(seg), ""))
        elif low in _PRE_RANK:
            norm.append((0, _PRE_RANK[low], ""))
        elif low.startswith("post") and low[4:].isdigit():
            norm.append((2, int(low[4:]), ""))
        else:
            norm.append((0, 0, low))
    return (tuple(norm), 1, ())


def _compare_versions(installed: str, latest: str) -> Optional[int]:
    """Return -1 if installed < latest, 0 if equal, 1 if installed > latest, None if incomparable."""
    ki = _parse_version_key(installed)
    kl = _parse_version_key(latest)
    if ki is None or kl is None:
        return None
    if ki < kl:
        return -1
    if ki > kl:
        return 1
    return 0


def _split_homebrew_revision(raw_ver: str) -> tuple:
    """Split Homebrew '1.2.3_2' into ('1.2.3', 2)."""
    s = (raw_ver or "").strip()
    if "_" in s:
        base, tail = s.rsplit("_", 1)
        if tail.isdigit():
            return base, int(tail)
    return s, 0


def _compare_homebrew_formula(installed_raw: str, latest_stable: str, latest_revision: int = 0) -> Optional[int]:
    base, rev = _split_homebrew_revision(installed_raw)
    cmp_base = _compare_versions(base, latest_stable)
    if cmp_base is None:
        return None
    if cmp_base != 0:
        return cmp_base
    lr = int(latest_revision or 0)
    if rev < lr:
        return -1
    if rev > lr:
        return 1
    return 0


# ===========================================================================
# Pure-Stdlib CVSS v3.0 / v3.1 Base Score & OSV Severity Mapping
# ===========================================================================
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _roundup_cvss(val: float) -> float:
    """CVSS v3 specification Roundup(): smallest 1-decimal float >= val ( avoiding IEEE float drift )."""
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _cvss_v3_score(vector: str) -> Optional[float]:
    """Compute CVSS v3.0 / v3.1 base score from vector string like 'CVSS:3.1/AV:N/AC:L/...'."""
    if not isinstance(vector, str):
        return None
    s = vector.strip()
    if s.isdigit():
        return float(s)
    try:
        return float(s)
    except ValueError:
        pass
    if not s.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    metrics: dict = {}
    for part in s.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v
    try:
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None
        av = _CVSS_AV[metrics["AV"]]
        ac = _CVSS_AC[metrics["AC"]]
        pr = (_CVSS_PR_C if scope == "C" else _CVSS_PR_U)[metrics["PR"]]
        ui = _CVSS_UI[metrics["UI"]]
        c = _CVSS_CIA[metrics["C"]]
        i = _CVSS_CIA[metrics["I"]]
        a = _CVSS_CIA[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = (impact + exploitability) if scope == "U" else (1.08 * (impact + exploitability))
    return _roundup_cvss(min(raw, 10.0))


def _map_label_to_sev(label: str) -> Optional[str]:
    u = (label or "").strip().upper()
    if u in ("CRITICAL", "HIGH"):
        return HIGH
    if u in ("MODERATE", "MEDIUM"):
        return MEDIUM
    if u in ("LOW", "INFORMATIONAL", "NONE"):
        return LOW
    return None


def _map_score_to_sev(score: float) -> str:
    if score >= 7.0:
        return HIGH
    if score >= 4.0:
        return MEDIUM
    return LOW


def _severity_from_osv(vuln: dict) -> str:
    """Extract normalized severity ('high' | 'medium' | 'low') from an OSV vulnerability object."""
    if not isinstance(vuln, dict):
        return LOW
    # Prefer CVSS v3 numeric/vector score when present, or explicit database/ecosystem severity labels.
    best_score: Optional[float] = None
    for sev_entry in (vuln.get("severity") or []):
        if not isinstance(sev_entry, dict):
            continue
        sc = _cvss_v3_score(str(sev_entry.get("score") or ""))
        if sc is not None:
            best_score = sc if best_score is None else max(best_score, sc)
    if best_score is not None:
        return _map_score_to_sev(best_score)

    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict):
        mapped = _map_label_to_sev(str(db_spec.get("severity") or ""))
        if mapped:
            return mapped

    for aff in (vuln.get("affected") or []):
        if not isinstance(aff, dict):
            continue
        for key in ("ecosystem_specific", "database_specific"):
            sub = aff.get(key)
            if isinstance(sub, dict):
                mapped = _map_label_to_sev(str(sub.get("severity") or ""))
                if mapped:
                    return mapped
        for sev_entry in (aff.get("severity") or []):
            if isinstance(sev_entry, dict):
                sc = _cvss_v3_score(str(sev_entry.get("score") or ""))
                if sc is not None:
                    return _map_score_to_sev(sc)
    return LOW


# ===========================================================================
# PackageRecord & Read-Only Local Ecosystem Collectors
# ===========================================================================
def _canon_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").strip()).lower()


def _make_record(
    ecosystem: str,
    name: str,
    version: str,
    source: str,
    *,
    raw_version: str = "",
    installed_path: str = "",
    tap: str = "",
    channel: str = "",
    osv_ecosystem: str = "",
    status: str = "ok",
    mas_id: str = "",
) -> dict:
    raw = raw_version or version
    st = status
    if st == "ok" and _is_incomparable_version(version):
        st = "unknown_version"
    rec = {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "raw_version": raw,
        "source": source,
        "sources": [source],
        "installed_path": str(installed_path) if installed_path else "",
        "tap": tap,
        "channel": channel,
        "osv_ecosystem": osv_ecosystem,
        "latest_version": "",
        "update_available": False,
        "lifecycle": "active",
        "lifecycle_reason": "",
        "vulns": [],
        "status": st,
    }
    if mas_id:
        rec["mas_id"] = mas_id
    return rec


def deduplicate_records(records: list) -> list:
    """Merge identical (ecosystem, name, raw_version) entries while preserving distinct dual-arch versions."""
    merged: dict = {}
    order: list = []
    for rec in records:
        key = (rec["ecosystem"], rec["name"], rec["raw_version"])
        existing = merged.get(key)
        if existing is None:
            cp = dict(rec)
            cp["sources"] = list(rec.get("sources") or [rec["source"]])
            merged[key] = cp
            order.append(key)
        else:
            for src in (rec.get("sources") or [rec["source"]]):
                if src not in existing["sources"]:
                    existing["sources"].append(src)
            if not existing.get("osv_ecosystem") and rec.get("osv_ecosystem"):
                existing["osv_ecosystem"] = rec["osv_ecosystem"]
            if not existing.get("installed_path") and rec.get("installed_path"):
                existing["installed_path"] = rec["installed_path"]
    return [merged[k] for k in order]


def _pick_highest_homebrew_dir(ver_names: list) -> str:
    best = ver_names[0]
    for cand in ver_names[1:]:
        b_base, b_rev = _split_homebrew_revision(best)
        c_base, c_rev = _split_homebrew_revision(cand)
        cmp_res = _compare_homebrew_formula(cand, b_base, b_rev)
        if cmp_res is not None and cmp_res > 0:
            best = cand
        elif cmp_res is None and (c_base, c_rev) > (b_base, b_rev):
            best = cand
    return best


def collect_homebrew(ctx: ScanContext, prefixes: Optional[list] = None) -> tuple:
    """Read-only Homebrew Cellar & Caskroom scan without running `brew`."""
    records: list = []
    errors: list = []
    if prefixes is None:
        prefixes = [
            (Path("/opt/homebrew"), "arm64"),
            (Path("/usr/local"), "x86_64"),
        ]
    for prefix_path, arch_tag in prefixes:
        prefix = Path(prefix_path)
        cellar = prefix / "Cellar"
        if cellar.is_dir():
            try:
                formula_dirs = sorted(p for p in cellar.iterdir() if not p.name.startswith(".") and p.is_dir())
            except OSError as exc:
                errors.append({"source": f"homebrew-cellar-{arch_tag}", "error": ctx.redact(str(exc))[:180]})
                formula_dirs = []
            for fdir in formula_dirs:
                try:
                    vdirs = [p.name for p in fdir.iterdir() if not p.name.startswith(".") and p.is_dir()]
                except OSError:
                    continue
                if not vdirs:
                    continue
                chosen_raw = _pick_highest_homebrew_dir(sorted(vdirs))
                vpath = fdir / chosen_raw
                receipt = ctx.safe_load_json(vpath / "INSTALL_RECEIPT.json", "Homebrew INSTALL_RECEIPT.json", allow_in_strict=True)
                tap = ""
                if isinstance(receipt, dict):
                    src_obj = receipt.get("source")
                    if isinstance(src_obj, dict):
                        tap = str(src_obj.get("tap") or "")
                base_ver, _ = _split_homebrew_revision(chosen_raw)
                records.append(_make_record(
                    "Homebrew", fdir.name, base_ver, f"homebrew-{arch_tag}",
                    raw_version=chosen_raw, installed_path=str(vpath), tap=tap,
                ))

        caskroom = prefix / "Caskroom"
        if caskroom.is_dir():
            try:
                cask_dirs = sorted(p for p in caskroom.iterdir() if not p.name.startswith(".") and p.is_dir())
            except OSError as exc:
                errors.append({"source": f"homebrew-caskroom-{arch_tag}", "error": ctx.redact(str(exc))[:180]})
                cask_dirs = []
            for cdir in cask_dirs:
                try:
                    vdirs = [p.name for p in cdir.iterdir() if not p.name.startswith(".") and p.is_dir()]
                except OSError:
                    continue
                if not vdirs:
                    continue
                chosen_ver = _pick_highest_homebrew_dir(sorted(vdirs))
                vpath = cdir / chosen_ver
                records.append(_make_record(
                    "Homebrew Cask", cdir.name, chosen_ver, f"homebrew-cask-{arch_tag}",
                    raw_version=chosen_ver, installed_path=str(vpath), tap="homebrew/cask",
                ))
    return records, errors


_MAS_LIST_RE = re.compile(r"^\s*(\d+)\s+(.+?)\s+\(([^()]+)\)\s*$")
_SWU_LABEL_RE = re.compile(r"^\s*\*\s*Label:\s*(.+?)\s*$")
_SWU_FIELD_RE = re.compile(r"(Title|Version|Recommended|Action):\s*([^,\n]+)")


def collect_macos_apps(
    ctx: ScanContext,
    app_dirs: Optional[list] = None,
    mas_bin: Optional[str] = None,
) -> tuple:
    """Collect /Applications, /Applications/Setapp, ~/Applications Info.plist and optional `mas list`."""
    records: list = []
    errors: list = []
    if app_dirs is None:
        app_dirs = [Path("/Applications"), Path("/Applications/Setapp"), ctx.home / "Applications"]
    for adir in app_dirs:
        pdir = Path(adir)
        if not pdir.is_dir():
            continue
        try:
            apps = sorted(p for p in pdir.iterdir() if p.name.endswith(".app") and not p.name.startswith(".") and p.is_dir())
        except OSError:
            continue
        for app in apps:
            info_path = app / "Contents" / "Info.plist"
            try:
                pl = ctx.safe_load_plist(info_path)
            except ValueError:
                continue
            if not isinstance(pl, dict):
                continue
            name = str(pl.get("CFBundleDisplayName") or pl.get("CFBundleName") or app.stem).strip()
            ver = str(pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion") or "").strip()
            if not name or not ver:
                continue
            records.append(_make_record(
                "Applications", name, ver, "applications",
                installed_path=str(app), status="unsupported",
            ))

    resolved_mas = mas_bin if mas_bin is not None else shutil.which("mas")
    if resolved_mas:
        rc, out, err = ctx.run_user_cmd([resolved_mas, "list"], timeout=15)
        if rc == 0 and out:
            for line in out.splitlines():
                m = _MAS_LIST_RE.match(line)
                if m:
                    app_id, title, ver = m.group(1), m.group(2).strip(), m.group(3).strip()
                    records.append(_make_record(
                        "Mac App Store", title, ver, "mas", mas_id=app_id,
                    ))
        elif rc not in (0, 127):
            errors.append({"source": "mas", "error": ctx.redact((err or out).strip())[:180]})
    return records, errors


def collect_macos_software_updates(ctx: ScanContext, online: bool = True) -> tuple:
    """Run read-only `softwareupdate -l` (or `--no-scan` when offline/strict-privacy)."""
    cmd = ["softwareupdate", "-l"] if online else ["softwareupdate", "-l", "--no-scan"]
    timeout = 45 if online else 15
    rc, out, err = ctx.run_cmd(cmd, timeout=timeout)
    updates: list = []
    errors: list = []
    combined = "\n".join(x for x in (out, err) if x)
    if rc not in (0, 127) and "No new software available" not in combined:
        errors.append({"source": "softwareupdate", "error": ctx.redact(combined.strip())[:180] or f"exit {rc}"})
        return updates, errors

    cur_label: Optional[str] = None
    for line in combined.splitlines():
        ml = _SWU_LABEL_RE.match(line)
        if ml:
            cur_label = ml.group(1).strip()
            continue
        if cur_label and ("Title:" in line or "Version:" in line):
            fields = {k: v.strip() for k, v in _SWU_FIELD_RE.findall(line)}
            title = fields.get("Title") or cur_label
            ver = fields.get("Version") or ""
            rec_flag = fields.get("Recommended", "").upper() == "YES"
            action = fields.get("Action", "").lower()
            updates.append({
                "label": cur_label,
                "title": title,
                "version": ver,
                "recommended": rec_flag,
                "action": action,
            })
            cur_label = None
    return updates, errors


def _discover_clt_safe_pythons(ctx: ScanContext, candidates: Optional[list] = None) -> list:
    if candidates is None:
        cands = [
            shutil.which("python3") or "",
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/opt/local/bin/python3",
        ]
        fw = Path("/Library/Frameworks/Python.framework/Versions")
        if fw.is_dir():
            try:
                cands.extend(sorted(str(p / "bin" / "python3") for p in fw.iterdir() if p.is_dir()))
            except OSError:
                pass
        cands.append("/usr/bin/python3")
    else:
        cands = list(candidates)

    usable: list = []
    seen_rp: set = set()
    clt_ok = None
    for raw in cands:
        if not raw:
            continue
        if raw.startswith(("/usr/bin/", "/Library/Developer/CommandLineTools/")):
            if clt_ok is None:
                clt_ok = bool(ctx.has_clt_or_xcode())
            if not clt_ok:
                continue
        if not os.path.isfile(raw) or not os.access(raw, os.X_OK):
            continue
        rp = os.path.realpath(raw)
        if rp.startswith(("/usr/bin/", "/Library/Developer/CommandLineTools/")):
            if clt_ok is None:
                clt_ok = bool(ctx.has_clt_or_xcode())
            if not clt_ok:
                continue
        if rp not in seen_rp:
            seen_rp.add(rp)
            usable.append(raw)
    return usable


_UV_RECEIPT_NAME_RE = re.compile(r'name\s*=\s*"([^"]+)"')
_UV_TOOL_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s+v([0-9][^\s]*)\s*$")


def collect_python_global(ctx: ScanContext, python_candidates: Optional[list] = None) -> tuple:
    """Collect global Python packages across pip, pipx (zero-subprocess first), and uv tool (zero-subprocess first)."""
    records: list = []
    errors: list = []

    for py in _discover_clt_safe_pythons(ctx, python_candidates):
        rc, out, err = ctx.run_user_cmd(
            [py, "-m", "pip", "list", "--format=json", "--disable-pip-version-check"],
            timeout=15,
        )
        if rc == 0 and out.strip():
            try:
                items = json.loads(out)
            except ValueError as exc:
                errors.append({"source": f"pip ({py})", "error": ctx.redact(str(exc))[:180]})
                continue
            if isinstance(items, list):
                for it in items:
                    if isinstance(it, dict) and it.get("name") and it.get("version"):
                        records.append(_make_record(
                            "PyPI", _canon_pypi_name(str(it["name"])), str(it["version"]).strip(),
                            "pip", installed_path=py, osv_ecosystem="PyPI",
                        ))

    # pipx: zero-subprocess pipx_metadata.json first
    pipx_found = False
    for rel in (".local/pipx/venvs", ".local/share/pipx/venvs"):
        vroot = ctx.home / rel
        if not vroot.is_dir():
            continue
        try:
            vdirs = sorted(p for p in vroot.iterdir() if not p.name.startswith(".") and p.is_dir())
        except OSError:
            continue
        for vd in vdirs:
            meta = ctx.safe_load_json(vd / "pipx_metadata.json", "pipx_metadata.json", allow_in_strict=True)
            if isinstance(meta, dict):
                mp = meta.get("main_package")
                if isinstance(mp, dict) and mp.get("package") and mp.get("package_version"):
                    pipx_found = True
                    records.append(_make_record(
                        "PyPI", _canon_pypi_name(str(mp["package"])), str(mp["package_version"]).strip(),
                        "pipx", installed_path=str(vd), osv_ecosystem="PyPI",
                    ))
    if not pipx_found and python_candidates is None:
        pipx_bin = shutil.which("pipx")
        if pipx_bin:
            rc, out, err = ctx.run_user_cmd([pipx_bin, "list", "--json"], timeout=15)
            if rc == 0 and out.strip():
                try:
                    data = json.loads(out)
                    venvs = (data.get("venvs") or {}) if isinstance(data, dict) else {}
                    for vname, vobj in venvs.items():
                        mp = ((vobj or {}).get("metadata") or {}).get("main_package") or {}
                        pkg = mp.get("package") or vname
                        ver = mp.get("package_version") or ""
                        if pkg and ver:
                            records.append(_make_record(
                                "PyPI", _canon_pypi_name(str(pkg)), str(ver).strip(),
                                "pipx", osv_ecosystem="PyPI",
                            ))
                except ValueError as exc:
                    errors.append({"source": "pipx", "error": ctx.redact(str(exc))[:180]})

    # uv tool: zero-subprocess uv-receipt.toml + venv dist-info METADATA first
    uv_found = False
    uv_tools_dir = ctx.home / ".local" / "share" / "uv" / "tools"
    if uv_tools_dir.is_dir():
        try:
            tdirs = sorted(p for p in uv_tools_dir.iterdir() if not p.name.startswith(".") and p.is_dir())
        except OSError:
            tdirs = []
        for td in tdirs:
            receipt_txt = ctx.safe_read_text(td / "uv-receipt.toml", 32768, "uv-receipt.toml", allow_in_strict=True)
            if not receipt_txt:
                continue
            m_name = _UV_RECEIPT_NAME_RE.search(receipt_txt)
            pkg_name = _canon_pypi_name(m_name.group(1) if m_name else td.name)
            ver = ""
            lib_dir = td / "lib"
            if lib_dir.is_dir():
                try:
                    for dist in lib_dir.glob("python*/site-packages/*.dist-info"):
                        meta_txt = ctx.safe_read_text(dist / "METADATA", 32768, "dist-info METADATA", allow_in_strict=True)
                        if not meta_txt:
                            continue
                        d_name, d_ver = "", ""
                        for ln in meta_txt.splitlines():
                            if ln.startswith("Name:"):
                                d_name = _canon_pypi_name(ln.split(":", 1)[1])
                            elif ln.startswith("Version:"):
                                d_ver = ln.split(":", 1)[1].strip()
                            if d_name and d_ver:
                                break
                        if d_name == pkg_name and d_ver:
                            ver = d_ver
                            break
                except OSError:
                    pass
            if pkg_name and ver:
                uv_found = True
                records.append(_make_record(
                    "PyPI", pkg_name, ver, "uv-tool", installed_path=str(td), osv_ecosystem="PyPI",
                ))
    if not uv_found and python_candidates is None:
        uv_bin = shutil.which("uv")
        if uv_bin:
            rc, out, _ = ctx.run_user_cmd([uv_bin, "tool", "list"], timeout=15)
            if rc == 0 and out:
                for ln in out.splitlines():
                    m = _UV_TOOL_LINE_RE.match(ln.strip())
                    if m:
                        records.append(_make_record(
                            "PyPI", _canon_pypi_name(m.group(1)), m.group(2),
                            "uv-tool", osv_ecosystem="PyPI",
                        ))
    return records, errors


def _scan_node_modules_dir(ctx: ScanContext, nm_dir: Path, source: str, filter_names: Optional[set] = None) -> list:
    out: list = []
    if not nm_dir.is_dir():
        return out
    try:
        entries = sorted(p for p in nm_dir.iterdir() if not p.name.startswith(".") and p.is_dir())
    except OSError:
        return out
    pkg_dirs: list = []
    for entry in entries:
        if entry.name.startswith("@"):
            try:
                pkg_dirs.extend(sorted(p for p in entry.iterdir() if not p.name.startswith(".") and p.is_dir()))
            except OSError:
                continue
        else:
            pkg_dirs.append(entry)
    for pdir in pkg_dirs:
        pjson = ctx.safe_load_json(pdir / "package.json", "node package.json", allow_in_strict=True)
        if not isinstance(pjson, dict):
            continue
        name = str(pjson.get("name") or "").strip()
        ver = str(pjson.get("version") or "").strip()
        if not name or not ver:
            continue
        if filter_names is not None and name not in filter_names:
            continue
        out.append(_make_record(
            "npm", name, ver, source, installed_path=str(pdir), osv_ecosystem="npm",
        ))
    return out


def collect_node_global(ctx: ScanContext, npm_module_roots: Optional[list] = None) -> tuple:
    """Collect global npm, pnpm, and bun packages via zero-subprocess package.json reads first (never touches .npmrc)."""
    records: list = []
    errors: list = []

    if npm_module_roots is None:
        roots: list = [
            Path("/opt/homebrew/lib/node_modules"),
            Path("/usr/local/lib/node_modules"),
        ]
        for pat in (
            ".nvm/versions/node/*/lib/node_modules",
            ".local/share/mise/installs/node/*/lib/node_modules",
            ".volta/tools/image/packages/*/lib/node_modules",
        ):
            try:
                roots.extend(sorted(ctx.home.glob(pat)))
            except OSError:
                pass
    else:
        roots = [Path(p) for p in npm_module_roots]

    seen_roots: set = set()
    npm_found = False
    for r in roots:
        if not r.is_dir():
            continue
        rp = os.path.realpath(r)
        if rp in seen_roots:
            continue
        seen_roots.add(rp)
        found = _scan_node_modules_dir(ctx, Path(rp), "npm-global")
        if found:
            npm_found = True
            records.extend(found)

    if not npm_found and npm_module_roots is None:
        npm_bin = shutil.which("npm")
        if npm_bin:
            rc, out, _ = ctx.run_user_cmd([npm_bin, "list", "-g", "--depth=0", "--json"], timeout=15)
            if rc == 0 and out.strip():
                try:
                    data = json.loads(out)
                    deps = (data.get("dependencies") or {}) if isinstance(data, dict) else {}
                    for name, info in deps.items():
                        ver = str((info or {}).get("version") or "").strip()
                        if name and ver:
                            records.append(_make_record("npm", name, ver, "npm-global", osv_ecosystem="npm"))
                except ValueError as exc:
                    errors.append({"source": "npm", "error": ctx.redact(str(exc))[:180]})

    # pnpm global
    for pnpm_base in (ctx.home / "Library" / "pnpm" / "global", ctx.home / ".local" / "share" / "pnpm" / "global"):
        if not pnpm_base.is_dir():
            continue
        try:
            gdirs = sorted(p for p in pnpm_base.iterdir() if not p.name.startswith(".") and p.is_dir())
        except OSError:
            continue
        for gd in gdirs:
            top_pj = ctx.safe_load_json(gd / "package.json", "pnpm global package.json", allow_in_strict=True)
            deps = (top_pj.get("dependencies") or {}) if isinstance(top_pj, dict) else {}
            if not isinstance(deps, dict) or not deps:
                continue
            resolved = _scan_node_modules_dir(ctx, gd / "node_modules", "pnpm-global", filter_names=set(deps.keys()))
            resolved_names = {r["name"] for r in resolved}
            records.extend(resolved)
            for dname, dspec in deps.items():
                if dname not in resolved_names:
                    records.append(_make_record(
                        "npm", str(dname), str(dspec), "pnpm-global",
                        installed_path=str(gd), osv_ecosystem="npm",
                    ))

    # bun global
    bun_global = ctx.home / ".bun" / "install" / "global"
    if bun_global.is_dir():
        top_pj = ctx.safe_load_json(bun_global / "package.json", "bun global package.json", allow_in_strict=True)
        deps = (top_pj.get("dependencies") or {}) if isinstance(top_pj, dict) else {}
        if isinstance(deps, dict) and deps:
            resolved = _scan_node_modules_dir(ctx, bun_global / "node_modules", "bun-global", filter_names=set(deps.keys()))
            resolved_names = {r["name"] for r in resolved}
            records.extend(resolved)
            for dname, dspec in deps.items():
                if dname not in resolved_names:
                    records.append(_make_record(
                        "npm", str(dname), str(dspec), "bun-global",
                        installed_path=str(bun_global), osv_ecosystem="npm",
                    ))
    return records, errors


_CARGO_CRATES2_RE = re.compile(r"^([A-Za-z0-9_\-]+)\s+([^\s]+)\s+\(([^)]+)\)$")


def collect_rust_cargo(ctx: ScanContext) -> tuple:
    """Zero-subprocess Rust cargo global install inventory via ~/.cargo/.crates2.json."""
    records: list = []
    errors: list = []
    cpath = ctx.home / ".cargo" / ".crates2.json"
    if not cpath.is_file():
        return records, errors
    data = ctx.safe_load_json(cpath, "cargo .crates2.json", allow_in_strict=True)
    if not isinstance(data, dict):
        return records, errors
    installs = data.get("installs")
    if not isinstance(installs, dict):
        return records, errors
    for key in sorted(installs.keys()):
        m = _CARGO_CRATES2_RE.match(str(key).strip())
        if not m:
            continue
        name, ver, origin = m.group(1), m.group(2), m.group(3)
        is_registry = origin.startswith("registry+")
        records.append(_make_record(
            "crates.io", name, ver, "cargo",
            installed_path=str(ctx.home / ".cargo" / "bin"),
            osv_ecosystem="crates.io" if is_registry else "",
            status="ok" if is_registry else "unsupported",
        ))
    return records, errors


_GO_HEADER_RE = re.compile(r":\s*go([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*$")


def collect_go_binaries(
    ctx: ScanContext,
    go_bin: Optional[str] = None,
    gobin_dirs: Optional[list] = None,
) -> tuple:
    """Inspect Go-installed binaries in ~/go/bin via read-only `go version -m`."""
    records: list = []
    errors: list = []
    resolved_go = go_bin if go_bin is not None else shutil.which("go")
    if not resolved_go:
        return records, errors
    if gobin_dirs is None:
        gopath = os.environ.get("GOPATH", "").strip()
        dirs = [Path(gopath) / "bin"] if gopath else [ctx.home / "go" / "bin"]
    else:
        dirs = [Path(d) for d in gobin_dirs]

    seen_stdlibs: set = set()
    inspected = 0
    for bdir in dirs:
        if not bdir.is_dir():
            continue
        try:
            bins = sorted(p for p in bdir.iterdir() if not p.name.startswith(".") and p.is_file() and os.access(p, os.X_OK))
        except OSError:
            continue
        for bp in bins:
            if inspected >= 100:
                break
            inspected += 1
            rc, out, _ = ctx.run_user_cmd([resolved_go, "version", "-m", str(bp)], timeout=10)
            if rc != 0 or not out:
                continue
            lines = out.splitlines()
            mh = _GO_HEADER_RE.search(lines[0]) if lines else None
            if mh:
                gover = mh.group(1)
                if gover not in seen_stdlibs:
                    seen_stdlibs.add(gover)
                    records.append(_make_record(
                        "Go", "stdlib", gover, "go-runtime",
                        installed_path=str(bp), osv_ecosystem="Go", status="unsupported",
                    ))
            for ln in lines[1:]:
                parts = ln.strip().split("\t")
                if len(parts) >= 3 and parts[0] == "mod":
                    mod_path, mod_ver = parts[1].strip(), parts[2].strip()
                    if mod_path:
                        records.append(_make_record(
                            "Go", mod_path, mod_ver, "go-bin",
                            installed_path=str(bp), osv_ecosystem="Go",
                        ))
                    break
    return records, errors


_MACPORTS_RE = re.compile(r"^\s*([A-Za-z0-9_.\-+]+)\s+@([^\s+]+)(?:\+[^\s]+)?\s+\(active\)\s*$")
_GEM_LIST_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s+\(([^)]+)\)\s*$")


def collect_macports(ctx: ScanContext, port_bin: Optional[str] = None) -> tuple:
    records: list = []
    errors: list = []
    pbin = port_bin if port_bin is not None else ("/opt/local/bin/port" if os.path.isfile("/opt/local/bin/port") else None)
    if not pbin:
        return records, errors
    rc, out, err = ctx.run_cmd([pbin, "installed", "active"], timeout=15)
    if rc == 0 and out:
        for ln in out.splitlines():
            m = _MACPORTS_RE.match(ln)
            if m:
                records.append(_make_record(
                    "MacPorts", m.group(1), m.group(2), "macports",
                    installed_path="/opt/local", status="unsupported",
                ))
    elif rc not in (0, 127):
        errors.append({"source": "macports", "error": ctx.redact((err or out).strip())[:180]})
    return records, errors


def collect_conda(ctx: ScanContext, prefixes: Optional[list] = None) -> tuple:
    records: list = []
    errors: list = []
    if prefixes is None:
        cands = [
            Path("/opt/homebrew/Caskroom/miniforge/base"),
            Path("/opt/homebrew/Caskroom/miniconda/base"),
            Path("/opt/anaconda3"),
            ctx.home / "miniforge3",
            ctx.home / "miniconda3",
            ctx.home / "mambaforge",
            ctx.home / "anaconda3",
        ]
        env_pref = os.environ.get("CONDA_PREFIX", "").strip()
        if env_pref:
            cands.append(Path(env_pref))
    else:
        cands = [Path(p) for p in prefixes]

    seen_rp: set = set()
    for pref in cands:
        cm = pref / "conda-meta"
        if not cm.is_dir():
            continue
        rp = os.path.realpath(cm)
        if rp in seen_rp:
            continue
        seen_rp.add(rp)
        try:
            jfiles = sorted(Path(rp).glob("*.json"))
        except OSError:
            continue
        for jf in jfiles:
            meta = ctx.safe_load_json(jf, "conda-meta package json", allow_in_strict=True)
            if not isinstance(meta, dict):
                continue
            name = str(meta.get("name") or "").strip()
            ver = str(meta.get("version") or "").strip()
            channel = str(meta.get("channel") or "").strip()
            if not name or not ver:
                continue
            is_pypi = channel.lower() == "pypi" or "/pypi" in channel.lower()
            records.append(_make_record(
                "Conda", _canon_pypi_name(name) if is_pypi else name, ver, "conda",
                installed_path=str(pref), channel=channel,
                osv_ecosystem="PyPI" if is_pypi else "",
                status="ok" if is_pypi else "unsupported",
            ))
    return records, errors


def collect_rubygems(ctx: ScanContext, gem_bin: Optional[str] = None) -> tuple:
    records: list = []
    errors: list = []
    gbin = gem_bin if gem_bin is not None else shutil.which("gem")
    if not gbin:
        return records, errors
    if gbin.startswith("/usr/bin/"):
        # macOS system Ruby gem default gems inventory is static OS base; still read-only safe
        pass
    rc, out, err = ctx.run_user_cmd([gbin, "list", "--local"], timeout=15)
    if rc == 0 and out:
        for ln in out.splitlines():
            m = _GEM_LIST_RE.match(ln.strip())
            if not m:
                continue
            name = m.group(1)
            raw_vers = [v.replace("default:", "").strip() for v in m.group(2).split(",")]
            vers = [v.split()[0] for v in raw_vers if v]
            if vers:
                records.append(_make_record(
                    "RubyGems", name, vers[0], "rubygems", osv_ecosystem="RubyGems",
                ))
    elif rc not in (0, 127):
        errors.append({"source": "rubygems", "error": ctx.redact((err or out).strip())[:180]})
    return records, errors


def collect_all_local(ctx: ScanContext, online: bool = True) -> tuple:
    """Run all local read-only collectors concurrently and return (deduped_records, macos_updates, errors)."""
    tasks = {
        "homebrew": lambda: collect_homebrew(ctx),
        "macos_apps": lambda: collect_macos_apps(ctx),
        "macos_swu": lambda: collect_macos_software_updates(ctx, online=online),
        "python": lambda: collect_python_global(ctx),
        "node": lambda: collect_node_global(ctx),
        "rust": lambda: collect_rust_cargo(ctx),
        "go": lambda: collect_go_binaries(ctx),
        "macports": lambda: collect_macports(ctx),
        "conda": lambda: collect_conda(ctx),
        "rubygems": lambda: collect_rubygems(ctx),
    }
    all_records: list = []
    macos_updates: list = []
    all_errors: list = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs = {name: pool.submit(fn) for name, fn in tasks.items()}
        for name, fut in futs.items():
            try:
                items, errs = fut.result()
                all_errors.extend(errs)
                if name == "macos_swu":
                    macos_updates = items
                else:
                    all_records.extend(items)
            except Exception as exc:  # pragma: no cover
                all_errors.append({"source": name, "error": ctx.redact(str(exc))[:180]})
    return deduplicate_records(all_records), macos_updates, all_errors


# ===========================================================================
# Online OSV.dev Batch Vulnerability Client & Registry Update Checkers
# ===========================================================================
OSV_BATCH_LIMIT = 500
MAX_OSV_DETAIL_FETCHES = 50
MAX_REGISTRY_CHECKS_PER_ECOSYSTEM = 200
MAX_CRATES_IO_UPDATE_CHECKS = 50

COVERAGE_NOTES = [
    "Homebrew CVEs are not fully indexed by OSV.dev; Homebrew lifecycle flags (deprecated/disabled) and available updates were checked instead.",
    "Outbound queries (when online) contact only allowlisted HTTPS registries/OSV.dev with (ecosystem, package_name, version) — zero local paths or configs are sent.",
]


def _fmt_http_error(ctx: ScanContext, exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, urllib.error.URLError):
        return ctx.redact(f"URL error: {exc.reason}")[:160]
    return ctx.redact(str(exc))[:160]


def _normalize_osv_query_version(osv_eco: str, pkg_name: str, version: str) -> str:
    v = (version or "").strip()
    if not v:
        return ""
    if osv_eco == "Go":
        if pkg_name == "stdlib":
            if v.lower().startswith("go"):
                v = v[2:]
            if v[:1] in ("v", "V"):
                v = v[1:]
            return v
        if not v.startswith("v") and v[0].isdigit():
            return f"v{v}"
        return v
    if v[:1] in ("v", "V") and len(v) > 1 and v[1].isdigit():
        return v[1:]
    return v


def _extract_fixed_version(vuln: dict, osv_eco: str, pkg_name: str) -> str:
    candidates: list = []
    for aff in (vuln.get("affected") or []):
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if isinstance(pkg, dict):
            a_eco = str(pkg.get("ecosystem") or "")
            a_name = str(pkg.get("name") or "")
            if a_eco and a_eco.lower() != osv_eco.lower():
                continue
            if a_name and a_name.lower() != pkg_name.lower():
                continue
        for rng in (aff.get("ranges") or []):
            if not isinstance(rng, dict):
                continue
            for ev in (rng.get("events") or []):
                if isinstance(ev, dict) and ev.get("fixed"):
                    candidates.append(str(ev["fixed"]).strip())
    if not candidates:
        return ""
    best = candidates[0]
    for cand in candidates[1:]:
        cmp_res = _compare_versions(cand, best)
        if cmp_res is not None and cmp_res < 0:
            best = cand
    return best


def check_osv_vulnerabilities(
    ctx: ScanContext,
    records: list,
    *,
    max_detail_fetches: int = MAX_OSV_DETAIL_FETCHES,
) -> tuple:
    """Batch-query OSV.dev for all eligible packages and populate `rec['vulns']`.
    Returns (truncated_detail_count, errors).
    """
    errors: list = []
    ua = f"macos-security-scan/{ctx.version}"

    key_to_records: dict = {}
    ordered_keys: list = []
    for rec in records:
        osv_eco = rec.get("osv_ecosystem") or ""
        if not osv_eco:
            continue
        if rec.get("status") == "unknown_version" or _is_incomparable_version(rec.get("version") or ""):
            continue
        q_ver = _normalize_osv_query_version(osv_eco, rec["name"], rec["version"])
        if not q_ver:
            continue
        qkey = (osv_eco, rec["name"], q_ver)
        if qkey not in key_to_records:
            key_to_records[qkey] = []
            ordered_keys.append(qkey)
        key_to_records[qkey].append(rec)

    if not ordered_keys:
        return 0, errors

    key_vuln_ids: dict = {}
    unique_ids: list = []
    seen_ids: set = set()

    for start in range(0, len(ordered_keys), OSV_BATCH_LIMIT):
        chunk = ordered_keys[start:start + OSV_BATCH_LIMIT]
        payload = {
            "queries": [
                {"package": {"name": name, "ecosystem": eco}, "version": ver}
                for (eco, name, ver) in chunk
            ]
        }
        try:
            resp = _https_request(
                "https://api.osv.dev/v1/querybatch",
                method="POST",
                json_body=payload,
                timeout=DEFAULT_TIMEOUT_S,
                max_bytes=DEFAULT_MAX_BYTES,
                user_agent=ua,
            )
        except Exception as exc:
            errors.append({"source": "osv.dev/querybatch", "error": _fmt_http_error(ctx, exc)})
            continue

        results = (resp.get("results") or []) if isinstance(resp, dict) else []
        for qkey, item in zip(chunk, results):
            if not isinstance(item, dict):
                continue
            vlist = item.get("vulns") or []
            if not isinstance(vlist, list) or not vlist:
                continue
            ids_for_key: list = []
            for vobj in vlist:
                if isinstance(vobj, dict) and vobj.get("id"):
                    vid = str(vobj["id"]).strip()
                    ids_for_key.append(vid)
                    if vid not in seen_ids:
                        seen_ids.add(vid)
                        unique_ids.append(vid)
            if ids_for_key:
                key_vuln_ids[qkey] = ids_for_key

    if not unique_ids:
        return 0, errors

    ids_to_fetch = unique_ids[:max_detail_fetches]
    unfetched_ids = set(unique_ids[max_detail_fetches:])
    truncated_count = len(unfetched_ids)

    vuln_details: dict = {}

    def _fetch_one(vid: str) -> tuple:
        safe_id = urllib.parse.quote(vid, safe="")
        data = _https_request(
            f"https://api.osv.dev/v1/vulns/{safe_id}",
            timeout=DEFAULT_TIMEOUT_S,
            max_bytes=DEFAULT_MAX_BYTES,
            user_agent=ua,
        )
        return vid, data

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(_fetch_one, vid): vid for vid in ids_to_fetch}
        for fut, vid in futs.items():
            try:
                _, detail = fut.result()
                if isinstance(detail, dict):
                    vuln_details[vid] = detail
            except Exception as exc:
                errors.append({"source": f"osv.dev/vulns/{vid}", "error": _fmt_http_error(ctx, exc)})

    for qkey, vids in key_vuln_ids.items():
        osv_eco, pkg_name, _ = qkey
        target_recs = key_to_records.get(qkey) or []
        for vid in vids:
            if vid in unfetched_ids or vid not in vuln_details:
                entry = {
                    "id": vid,
                    "cves": [vid] if vid.startswith("CVE-") else [],
                    "severity": MEDIUM,
                    "summary": "Advisory detail fetch skipped (rate/cap limit or error); review advisory ID manually.",
                    "fixed_version": "",
                    "unfetched_detail": True,
                }
            else:
                det = vuln_details[vid]
                if det.get("withdrawn"):
                    continue
                aliases = [str(a) for a in (det.get("aliases") or []) if isinstance(a, str)]
                cves = [a for a in ([vid] + aliases) if a.startswith("CVE-")]
                # Deduplicate preserving order
                cves = list(dict.fromkeys(cves))
                summary_raw = str(det.get("summary") or det.get("details") or "").strip().splitlines()
                summary = ctx.redact(summary_raw[0] if summary_raw else "")[:240]
                entry = {
                    "id": vid,
                    "cves": cves,
                    "severity": _severity_from_osv(det),
                    "summary": summary,
                    "fixed_version": _extract_fixed_version(det, osv_eco, pkg_name),
                    "unfetched_detail": False,
                }
            for rec in target_recs:
                rec["vulns"].append(dict(entry))

    return truncated_count, errors


def _escape_go_module_path(mod_path: str) -> str:
    """Escape uppercase letters as '!' + lowercase per Go module proxy protocol."""
    out: list = []
    for ch in mod_path:
        if "A" <= ch <= "Z":
            out.append("!" + ch.lower())
        else:
            out.append(ch)
    return "".join(out)


def _check_homebrew_updates(ctx: ScanContext, records: list, ua: str) -> list:
    errors: list = []
    formula_recs = [r for r in records if r["ecosystem"] == "Homebrew"]
    cask_recs = [r for r in records if r["ecosystem"] == "Homebrew Cask"]

    if formula_recs:
        try:
            items = _https_request(
                "https://formulae.brew.sh/api/formula.json",
                timeout=BULK_TIMEOUT_S,
                max_bytes=BULK_HOMEBREW_MAX_BYTES,
                user_agent=ua,
            )
            fmap = {str(it.get("name")): it for it in (items or []) if isinstance(it, dict) and it.get("name")}
            for rec in formula_recs:
                tap = rec.get("tap") or ""
                if tap and tap not in ("homebrew/core",):
                    if rec["name"] not in fmap:
                        rec["status"] = "unknown_tap"
                        continue
                meta = fmap.get(rec["name"])
                if not meta:
                    rec["status"] = "unknown_tap"
                    continue
                if meta.get("disabled"):
                    rec["lifecycle"] = "disabled"
                    rec["lifecycle_reason"] = ctx.redact(str(meta.get("disable_reason") or "disabled in homebrew/core"))[:160]
                elif meta.get("deprecated"):
                    rec["lifecycle"] = "deprecated"
                    rec["lifecycle_reason"] = ctx.redact(str(meta.get("deprecation_reason") or "deprecated in homebrew/core"))[:160]

                versions = meta.get("versions") or {}
                stable = str(versions.get("stable") or "").strip() if isinstance(versions, dict) else ""
                rev = int(meta.get("revision") or 0)
                if stable and rec["status"] != "unknown_version":
                    latest_disp = f"{stable}_{rev}" if rev > 0 else stable
                    rec["latest_version"] = latest_disp
                    cmp_res = _compare_homebrew_formula(rec["raw_version"], stable, rev)
                    if cmp_res == -1:
                        rec["update_available"] = True
        except Exception as exc:
            errors.append({"source": "formulae.brew.sh/formula.json", "error": _fmt_http_error(ctx, exc)})

    if cask_recs:
        try:
            items = _https_request(
                "https://formulae.brew.sh/api/cask.json",
                timeout=BULK_TIMEOUT_S,
                max_bytes=BULK_HOMEBREW_MAX_BYTES,
                user_agent=ua,
            )
            cmap = {str(it.get("token")): it for it in (items or []) if isinstance(it, dict) and it.get("token")}
            for rec in cask_recs:
                meta = cmap.get(rec["name"])
                if not meta:
                    rec["status"] = "unknown_tap"
                    continue
                if meta.get("disabled"):
                    rec["lifecycle"] = "disabled"
                    rec["lifecycle_reason"] = ctx.redact(str(meta.get("disable_reason") or "disabled in homebrew/cask"))[:160]
                elif meta.get("deprecated"):
                    rec["lifecycle"] = "deprecated"
                    rec["lifecycle_reason"] = ctx.redact(str(meta.get("deprecation_reason") or "deprecated in homebrew/cask"))[:160]

                latest_ver = str(meta.get("version") or "").strip()
                if latest_ver and rec["status"] != "unknown_version" and not _is_incomparable_version(latest_ver):
                    rec["latest_version"] = latest_ver
                    if _compare_versions(rec["version"], latest_ver) == -1:
                        rec["update_available"] = True
        except Exception as exc:
            errors.append({"source": "formulae.brew.sh/cask.json", "error": _fmt_http_error(ctx, exc)})

    return errors


_MAS_OUTDATED_RE = re.compile(r"^\s*(\d+)\s+(.+?)\s+\(([^()]+?)\s*->\s*([^()]+?)\)\s*$")


def _check_mas_updates(ctx: ScanContext, records: list) -> list:
    errors: list = []
    mas_recs = [r for r in records if r["ecosystem"] == "Mac App Store"]
    if not mas_recs:
        return errors
    mas_bin = shutil.which("mas")
    if not mas_bin:
        return errors
    rc, out, err = ctx.run_user_cmd([mas_bin, "outdated"], timeout=20)
    if rc == 0 and out:
        by_id = {r.get("mas_id"): r for r in mas_recs if r.get("mas_id")}
        by_name = {r["name"]: r for r in mas_recs}
        for ln in out.splitlines():
            m = _MAS_OUTDATED_RE.match(ln)
            if not m:
                continue
            aid, name, _cur, latest = m.group(1), m.group(2).strip(), m.group(3).strip(), m.group(4).strip()
            target = by_id.get(aid) or by_name.get(name)
            if target:
                target["latest_version"] = latest
                target["update_available"] = True
    elif rc not in (0, 127):
        errors.append({"source": "mas outdated", "error": ctx.redact((err or out).strip())[:160]})
    return errors


def _fetch_registry_latest(eco: str, name: str, ua: str) -> str:
    if eco == "PyPI":
        q = urllib.parse.quote(name, safe="")
        data = _https_request(f"https://pypi.org/pypi/{q}/json", user_agent=ua)
        return str(((data or {}).get("info") or {}).get("version") or "").strip()
    if eco == "npm":
        q = urllib.parse.quote(name, safe="")
        data = _https_request(f"https://registry.npmjs.org/{q}/latest", user_agent=ua)
        return str((data or {}).get("version") or "").strip()
    if eco == "crates.io":
        q = urllib.parse.quote(name, safe="")
        data = _https_request(f"https://crates.io/api/v1/crates/{q}", user_agent=ua)
        crate = (data or {}).get("crate") or {}
        return str(crate.get("max_stable_version") or crate.get("max_version") or "").strip()
    if eco == "Go":
        esc = _escape_go_module_path(name)
        q = urllib.parse.quote(esc, safe="/!._-~")
        data = _https_request(f"https://proxy.golang.org/{q}/@latest", user_agent=ua)
        return str((data or {}).get("Version") or "").strip()
    if eco == "RubyGems":
        q = urllib.parse.quote(name, safe="")
        data = _https_request(f"https://rubygems.org/api/v1/gems/{q}.json", user_agent=ua)
        return str((data or {}).get("version") or "").strip()
    return ""


def check_all_updates(ctx: ScanContext, records: list) -> list:
    """Check latest available versions across Homebrew, mas, PyPI, npm, crates.io, Go, and RubyGems."""
    errors: list = []
    ua = f"macos-security-scan/{ctx.version}"

    errors.extend(_check_homebrew_updates(ctx, records, ua))
    errors.extend(_check_mas_updates(ctx, records))

    registry_ecos = ("PyPI", "npm", "Go", "RubyGems", "crates.io")
    grouped: dict = {e: {} for e in registry_ecos}
    for rec in records:
        eco = rec["ecosystem"]
        if eco not in grouped:
            continue
        if rec.get("status") in ("unsupported", "unknown_version"):
            continue
        grouped[eco].setdefault(rec["name"], []).append(rec)

    # Parallel registry lookups for PyPI, npm, Go, RubyGems (capped at 200 unique names/ecosystem)
    parallel_jobs: list = []
    for eco in ("PyPI", "npm", "Go", "RubyGems"):
        names = sorted(grouped[eco].keys())
        for nm in names[:MAX_REGISTRY_CHECKS_PER_ECOSYSTEM]:
            parallel_jobs.append((eco, nm))
        for nm in names[MAX_REGISTRY_CHECKS_PER_ECOSYSTEM:]:
            for rec in grouped[eco][nm]:
                rec["status"] = "truncated"

    def _run_one(item: tuple) -> tuple:
        eco, nm = item
        latest = _fetch_registry_latest(eco, nm, ua)
        return eco, nm, latest

    if parallel_jobs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = {pool.submit(_run_one, job): job for job in parallel_jobs}
            for fut, (eco, nm) in futs.items():
                try:
                    _, _, latest = fut.result()
                    if latest:
                        for rec in grouped[eco][nm]:
                            rec["latest_version"] = latest
                            if _compare_versions(rec["version"], latest) == -1:
                                rec["update_available"] = True
                except Exception as exc:
                    for rec in grouped[eco][nm]:
                        rec["status"] = "error"
                    errors.append({"source": f"{eco}:{nm}", "error": _fmt_http_error(ctx, exc)})

    # Serialized crates.io update checks (concurrency=1, cap=50) to respect crates.io crawler policy
    crate_names = sorted(grouped["crates.io"].keys())
    for nm in crate_names[MAX_CRATES_IO_UPDATE_CHECKS:]:
        for rec in grouped["crates.io"][nm]:
            rec["status"] = "truncated"
    for nm in crate_names[:MAX_CRATES_IO_UPDATE_CHECKS]:
        try:
            latest = _fetch_registry_latest("crates.io", nm, ua)
            if latest:
                for rec in grouped["crates.io"][nm]:
                    rec["latest_version"] = latest
                    if _compare_versions(rec["version"], latest) == -1:
                        rec["update_available"] = True
        except Exception as exc:
            for rec in grouped["crates.io"][nm]:
                rec["status"] = "error"
            errors.append({"source": f"crates.io:{nm}", "error": _fmt_http_error(ctx, exc)})
            if isinstance(exc, urllib.error.HTTPError) and exc.code in (429, 403):
                # Stop further crates.io update requests immediately on rate-limit
                break

    return errors


def build_package_findings(ctx: ScanContext, records: list, macos_updates: list) -> list:
    """Convert CVEs, disabled/deprecated packages, and pending macOS updates into main scan findings."""
    findings: list = []
    seen_vuln_keys: set = set()

    for rec in records:
        eco = rec["ecosystem"]
        name = rec["name"]
        ver = rec["raw_version"]
        path = rec.get("installed_path") or None
        sources = ", ".join(rec.get("sources") or [rec["source"]])

        for v in (rec.get("vulns") or []):
            vid = v["id"]
            dedupe_k = (eco, name, ver, vid)
            if dedupe_k in seen_vuln_keys:
                continue
            seen_vuln_keys.add(dedupe_k)
            sev = v.get("severity") or LOW
            if v.get("unfetched_detail"):
                code = "pkg_vuln_unfetched_detail"
            else:
                code = f"pkg_vuln_{sev}"
            cves = v.get("cves") or []
            id_label = f"{vid} ({', '.join(cves)})" if (cves and vid not in cves) else vid
            fix_hint = f" (fixed in {v['fixed_version']})" if v.get("fixed_version") else ""
            findings.append(ctx.finding(
                sev, "packages", code,
                f"Vulnerable {eco} package `{name}` {ver}: {id_label}{fix_hint}",
                path=path,
                ecosystem=eco,
                package=name,
                installed_version=ver,
                vuln_id=vid,
                cves=cves,
                fixed_version=v.get("fixed_version") or "",
                summary=v.get("summary") or "",
                sources=sources,
            ))

        lifecycle = rec.get("lifecycle")
        if lifecycle == "disabled":
            findings.append(ctx.finding(
                MEDIUM, "packages", "pkg_disabled",
                f"Disabled {eco} package `{name}` {ver} is installed ({rec.get('lifecycle_reason') or 'disabled upstream'})",
                path=path,
                ecosystem=eco,
                package=name,
                installed_version=ver,
                reason=rec.get("lifecycle_reason") or "",
            ))
        elif lifecycle == "deprecated":
            findings.append(ctx.finding(
                LOW, "packages", "pkg_deprecated",
                f"Deprecated {eco} package `{name}` {ver} is installed ({rec.get('lifecycle_reason') or 'deprecated upstream'})",
                path=path,
                ecosystem=eco,
                package=name,
                installed_version=ver,
                reason=rec.get("lifecycle_reason") or "",
            ))

    for upd in macos_updates:
        rec_flag = bool(upd.get("recommended"))
        title = upd.get("title") or upd.get("label") or "macOS Update"
        ver = upd.get("version") or ""
        is_sec = rec_flag or any(w in title.lower() for w in ("security", "xprotect", "rapid security", "macos"))
        sev = MEDIUM if is_sec else LOW
        code = "macos_update_available" if is_sec else "macos_update_optional"
        findings.append(ctx.finding(
            sev, "packages", code,
            f"Pending macOS software update: {title}" + (f" ({ver})" if ver else ""),
            label=upd.get("label") or "",
            version=ver,
            recommended=rec_flag,
            action=upd.get("action") or "",
        ))

    return findings


def audit_packages(ctx: ScanContext, *, online: bool = True, strict_privacy: bool = False) -> dict:
    """Top-level orchestrator invoked by scripts/scan.py when `--packages` is enabled."""
    effective_online = bool(online and not strict_privacy)
    if strict_privacy:
        mode = "strict-privacy-offline"
        skipped_tier2: Optional[str] = "package_network_queries"
    elif not online:
        mode = "offline"
        skipped_tier2 = None
    else:
        mode = "online"
        skipped_tier2 = None

    records, macos_updates, errors = collect_all_local(ctx, online=effective_online)

    osv_truncated = 0
    if effective_online:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fut_osv = pool.submit(check_osv_vulnerabilities, ctx, records)
            fut_upd = pool.submit(check_all_updates, ctx, records)
            osv_truncated, osv_errs = fut_osv.result()
            upd_errs = fut_upd.result()
        errors.extend(osv_errs)
        errors.extend(upd_errs)
    else:
        for rec in records:
            if rec["status"] == "ok":
                rec["status"] = "offline"

    findings = build_package_findings(ctx, records, macos_updates)

    by_eco: dict = {}
    updates_list: list = []
    total_vulns = 0
    total_outdated = 0
    total_deprecated = 0
    total_disabled = 0

    for rec in records:
        eco = rec["ecosystem"]
        st = by_eco.setdefault(eco, {
            "installed": 0, "outdated": 0, "vulns": 0,
            "deprecated": 0, "disabled": 0, "truncated": 0,
        })
        st["installed"] += 1
        vcnt = len(rec.get("vulns") or [])
        if vcnt:
            st["vulns"] += vcnt
            total_vulns += vcnt
        if rec.get("update_available"):
            st["outdated"] += 1
            total_outdated += 1
            updates_list.append({
                "ecosystem": eco,
                "name": rec["name"],
                "version": rec["raw_version"],
                "latest_version": rec["latest_version"],
                "source": ", ".join(rec.get("sources") or [rec["source"]]),
            })
        if rec.get("lifecycle") == "deprecated":
            st["deprecated"] += 1
            total_deprecated += 1
        elif rec.get("lifecycle") == "disabled":
            st["disabled"] += 1
            total_disabled += 1
        if rec.get("status") == "truncated":
            st["truncated"] += 1

    updates_list.sort(key=lambda u: (u["ecosystem"], u["name"]))
    records.sort(key=lambda r: (r["ecosystem"], r["name"], r["raw_version"]))

    pkg_report = {
        "mode": mode,
        "stats": {
            "total_installed": len(records),
            "total_vulns": total_vulns,
            "total_outdated": total_outdated,
            "total_deprecated": total_deprecated,
            "total_disabled": total_disabled,
            "macos_updates_pending": len(macos_updates),
            "osv_detail_truncated": osv_truncated,
            "by_ecosystem": dict(sorted(by_eco.items())),
        },
        "coverage_notes": list(COVERAGE_NOTES),
        "macos_updates": macos_updates,
        "updates": updates_list,
        "errors": errors,
        "inventory": records,
    }
    return {
        "findings": findings,
        "report": pkg_report,
        "skipped_tier2": skipped_tier2,
    }
