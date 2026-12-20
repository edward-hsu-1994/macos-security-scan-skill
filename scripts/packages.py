#!/usr/bin/env python3
"""
Read-only local package inventory, vulnerability (OSV.dev / lifecycle), and update audit.

Imported lazily by scripts/scan.py ONLY when `--packages` is passed so default scans stay
100% offline with zero network client imports.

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
