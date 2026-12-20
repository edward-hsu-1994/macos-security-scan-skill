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

import json
import math
import re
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
