#!/usr/bin/env python3
"""
GitHub repository provenance and star audit for installed AI Agent Skills.

Lazily imported by scripts/scan.py when skill-repository auditing is enabled (on
by default; skip with `--no-skill-repos`), keeping scripts/scan.py free of direct
network imports.

PRIVACY & SAFETY GUARANTEES (AST-audited in tests/test_scan.py):
  * Zero direct filesystem access: this module has no file-opening or
    file-reading calls at all. All skill metadata arrives in memory from
    scripts/scan.py.
  * Allowlisted HTTPS only: every outbound request passes through
    `_https_request()`, enforcing `https://`, an exact host allowlist
    (`api.github.com`) including across HTTP redirects, default TLS
    verification, strict timeouts, and a 512 KiB response cap.
  * Zero credentials: never reads token environment variables, GitHub CLI
    config files, or any local file, and never sends a credential header.
  * Strictly read-only: never modifies local files.
  * Zero network under `--offline` or `--strict-privacy`.

Python 3.8+ standard library only.
"""

from __future__ import annotations

import concurrent.futures
import datetime
import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

HIGH, MEDIUM, LOW = "high", "medium", "low"

ALLOWED_HTTPS_HOSTS = frozenset({"api.github.com"})
DEFAULT_TIMEOUT_S = 8
MAX_REPO_BYTES = 512 * 1024
DEFAULT_MAX_REPOS = 40
MAX_WORKERS = 4

_GH_PART_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_GITHUB_TS_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})")


class SkillRepoContext:
    """Dependency-injected helpers provided by scripts/scan.py (no file access)."""

    def __init__(self, *, version: str, redact: Any, finding: Any) -> None:
        self.version = version
        self.redact = redact
        self.finding = finding


# ===========================================================================
# Validation & Allowlisted HTTPS Client
# ===========================================================================
def _valid_github_part(part: str) -> bool:
    return bool(part) and part not in (".", "..") and bool(_GH_PART_RE.match(part))


def _validate_repo_slug(slug: str) -> tuple:
    """Validate and normalize an `owner/repo` slug, rejecting traversal and odd characters."""
    if not isinstance(slug, str):
        raise ValueError("Invalid GitHub repository slug")
    parts = slug.strip().split("/")
    if len(parts) != 2:
        raise ValueError(f"Invalid GitHub repository slug: {slug!r}")
    owner, repo = parts
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not _valid_github_part(owner) or not _valid_github_part(repo):
        raise ValueError(f"Invalid GitHub owner/repo characters: {slug!r}")
    return owner, repo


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
    timeout: int = DEFAULT_TIMEOUT_S,
    max_bytes: int = MAX_REPO_BYTES,
    user_agent: str = "macos-security-scan/2.5.0",
) -> Any:
    """Perform a strictly allowlisted unauthenticated HTTPS GET and return decoded JSON."""
    _validate_https_url(url)
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": user_agent,
    }
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = _build_https_opener()
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Response from {url} exceeded {max_bytes} byte limit")
    return json.loads(raw.decode("utf-8"))


# ===========================================================================
# Repository Metadata Helpers
# ===========================================================================
def _as_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        return int(value)
    except (TypeError, ValueError):
        return default


def _trust_tier(stars: Any) -> str:
    n = _as_int(stars)
    if n >= 500:
        return "high"
    if n >= 50:
        return "moderate"
    if n >= 10:
        return "low"
    return "very_low"


def _parse_github_ts(value: Any) -> Optional[datetime.datetime]:
    if not isinstance(value, str):
        return None
    m = _GITHUB_TS_RE.match(value)
    if not m:
        return None
    try:
        return datetime.datetime(
            int(m.group(1)), int(m.group(2)), int(m.group(3)),
            int(m.group(4)), int(m.group(5)), int(m.group(6)),
            tzinfo=datetime.timezone.utc,
        )
    except ValueError:
        return None


def _age_days(created_at: Any, now: Any = None) -> Optional[int]:
    created = _parse_github_ts(created_at)
    if created is None:
        return None
    now_dt = now if isinstance(now, datetime.datetime) else datetime.datetime.now(datetime.timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=datetime.timezone.utc)
    try:
        return max(0, int((now_dt - created).total_seconds() // 86400))
    except Exception:
        return None


def _skill_static_content_codes(skill: dict) -> list:
    """Return static script/SKILL.md finding codes already collected by scripts/scan.py."""
    for key in ("content_finding_codes", "static_finding_codes", "finding_codes"):
        val = skill.get(key)
        if isinstance(val, (list, tuple, set)):
            codes = [str(c) for c in val if str(c).startswith(("skill_script_", "skill_md_"))]
            if codes:
                return sorted(set(codes))
    fs = skill.get("findings")
    if isinstance(fs, list):
        codes = [
            str(f.get("code")) for f in fs
            if isinstance(f, dict) and str(f.get("code") or "").startswith(("skill_script_", "skill_md_"))
        ]
        if codes:
            return sorted(set(codes))
    if skill.get("content_findings_count") or skill.get("static_findings_count"):
        return ["skill_static_finding"]
    for key in ("script_findings_count", "skill_findings_count", "static_findings"):
        val = skill.get(key)
        if isinstance(val, bool):
            if val:
                return ["skill_static_finding"]
        elif isinstance(val, (int, float)) and val > 0:
            return ["skill_static_finding"]
        elif isinstance(val, list) and val:
            return ["skill_static_finding"]
    return []


def _fetch_repo(slug: str, ctx: SkillRepoContext, stop_event: threading.Event, rate_hits: list) -> dict:
    try:
        owner, repo = _validate_repo_slug(slug)
    except ValueError as exc:
        return {"status": "error", "error": ctx.redact(str(exc))[:160]}
    if stop_event.is_set():
        return {"status": "rate_limited", "skipped_after_rate_limit": True}
    url = f"https://api.github.com/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}"
    try:
        data = _https_request(url, user_agent=f"macos-security-scan/{ctx.version}")
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        err_text = ctx.redact(str(exc))[:160]
        try:
            exc.close()
        except Exception:
            pass
        if code == 404:
            return {"status": "not_found", "requested_repo": slug, "http_status": 404}
        if code in (403, 429):
            rate_hits.append(code)
            stop_event.set()
            return {"status": "rate_limited", "requested_repo": slug, "http_status": code}
        return {"status": "error", "requested_repo": slug, "http_status": code, "error": err_text}
    except Exception as exc:
        return {"status": "error", "requested_repo": slug, "error": ctx.redact(str(exc))[:160]}
    if not isinstance(data, dict):
        return {"status": "error", "requested_repo": slug, "error": "unexpected GitHub API response"}

    full_name = str(data.get("full_name") or slug)
    stars = _as_int(data.get("stargazers_count"))
    created_at = data.get("created_at")
    pushed_at = data.get("pushed_at")
    owner_obj = data.get("owner") if isinstance(data.get("owner"), dict) else {}
    lic_obj = data.get("license") if isinstance(data.get("license"), dict) else {}
    html_url = str(data.get("html_url") or f"https://github.com/{full_name}")
    transferred_to = full_name if full_name.lower() != slug.lower() else None
    return {
        "status": "ok",
        "requested_repo": slug,
        "full_name": full_name,
        "html_url": ctx.redact(html_url)[:300],
        "stars": stars,
        "forks": _as_int(data.get("forks_count")),
        "open_issues": _as_int(data.get("open_issues_count")),
        "archived": bool(data.get("archived")),
        "disabled": bool(data.get("disabled")),
        "fork": bool(data.get("fork")),
        "created_at": str(created_at) if created_at else None,
        "pushed_at": str(pushed_at) if pushed_at else None,
        "owner_type": str(owner_obj.get("type")) if owner_obj.get("type") else None,
        "license": str(lic_obj.get("spdx_id")) if lic_obj.get("spdx_id") else None,
        "transferred_to": transferred_to,
        "trust_tier": _trust_tier(stars),
        "age_days": _age_days(created_at),
    }


def _skill_github_slug(skill: dict) -> str:
    for key in ("github_repo", "repo", "github", "githubSlug"):
        val = skill.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _annotate_skill(skill: dict, res: Optional[dict], mode: str) -> None:
    if not isinstance(skill, dict):
        return
    if not _skill_github_slug(skill):
        skill["repo_check"] = {"status": "not_applicable"}
        return
    if res is None:
        status = "skipped_strict_privacy" if mode == "strict-privacy-offline" else "skipped_offline"
        skill["repo_check"] = {"status": status, "mode": mode}
        return
    keys = (
        "status", "requested_repo", "full_name", "html_url", "stars", "forks", "open_issues",
        "archived", "disabled", "fork", "created_at", "pushed_at", "owner_type", "license",
        "transferred_to", "trust_tier", "age_days", "http_status", "error",
    )
    check = {k: res.get(k) for k in keys if res.get(k) is not None or k == "status"}
    if res.get("skipped_after_rate_limit"):
        check["skipped_after_rate_limit"] = True
    skill["repo_check"] = check


def audit_skill_repos(
    skills: list,
    ctx: SkillRepoContext,
    *,
    online: bool = True,
    strict_privacy: bool = False,
    max_repos: int = DEFAULT_MAX_REPOS,
) -> dict:
    """Query allowlisted GitHub repository metadata for discovered Agent Skills.

    Returns a summary block (mode, stats, coverage_notes, errors, repos) plus
    `findings` and `skipped_tier2` for scripts/scan.py integration. Mutates each
    skill dict by adding `repo_check` metadata.
    """
    if strict_privacy:
        mode = "strict-privacy-offline"
        skipped_tier2: Optional[str] = "skill_repo_network_queries"
    elif not online:
        mode = "offline"
        skipped_tier2 = None
    else:
        mode = "online"
        skipped_tier2 = None

    skills = [s for s in (skills or []) if isinstance(s, dict)]
    for skill in skills:
        skill.pop("repo_check", None)

    # Deduplicate unique owner/repo slugs case-insensitively while preserving skill links.
    slug_by_lower: dict = {}
    skills_by_key: dict = {}
    for skill in skills:
        slug = _skill_github_slug(skill)
        if not slug:
            continue
        try:
            owner, repo = _validate_repo_slug(slug)
        except ValueError:
            skill["repo_check"] = {"status": "error", "error": "invalid repo slug"}
            continue
        norm = f"{owner}/{repo}"
        key = norm.lower()
        if key not in slug_by_lower:
            slug_by_lower[key] = norm
            skills_by_key[key] = []
        skills_by_key[key].append(skill)

    all_keys = list(slug_by_lower.keys())
    total_unique = len(all_keys)
    covered = 0
    errors: list = []
    coverage_notes: list = []
    results: dict = {}

    if mode == "online":
        limit = max(0, _as_int(max_repos, DEFAULT_MAX_REPOS))
        query_keys = all_keys[:limit]
        covered = len(query_keys)
        if covered < total_unique:
            coverage_notes.append(
                f"Checked {covered} of {total_unique} unique GitHub repositories (max_repos={limit})."
            )
        if query_keys:
            stop_event = threading.Event()
            rate_hits: list = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
                futures = {
                    pool.submit(_fetch_repo, slug_by_lower[k], ctx, stop_event, rate_hits): k
                    for k in query_keys
                }
                for fut in concurrent.futures.as_completed(futures):
                    key = futures[fut]
                    try:
                        results[key] = fut.result()
                    except Exception as exc:
                        results[key] = {"status": "error", "error": ctx.redact(str(exc))[:160]}
            if rate_hits:
                coverage_notes.append(
                    f"GitHub API rate limit reached (HTTP {rate_hits[0]}); remaining repository queries were skipped."
                )
    else:
        covered = 0

    stats = {
        "total_unique_repos": total_unique,
        "queried": covered,
        "checked": covered,
        "ok": 0,
        "not_found": 0,
        "rate_limited": 0,
        "error": 0,
        "disabled": 0,
        "archived": 0,
        "transferred": 0,
        "high": 0,
        "moderate": 0,
        "low": 0,
        "very_low": 0,
    }
    findings: list = []
    repos_out: dict = {}

    for key in all_keys:
        slug = slug_by_lower[key]
        linked = skills_by_key.get(key) or []
        res = results.get(key)
        if res is None:
            continue
        repos_out[slug] = res
        for sk in linked:
            _annotate_skill(sk, res, mode)

        status = res.get("status")
        if status == "ok":
            stats["ok"] += 1
            stars = _as_int(res.get("stars"))
            age = res.get("age_days")
            if res.get("disabled"):
                stats["disabled"] += 1
            if res.get("archived"):
                stats["archived"] += 1
            if res.get("transferred_to"):
                stats["transferred"] += 1
            tier = res.get("trust_tier") or _trust_tier(stars)
            if tier in stats:
                stats[tier] += 1

            first = linked[0] if linked else {}
            first_path = first.get("realpath") or first.get("path")
            names = [str(s.get("name") or "") for s in linked if s.get("name")]
            repo_name = str(res.get("full_name") or slug)

            if res.get("disabled"):
                findings.append(ctx.finding(
                    HIGH, "toolchain", "skill_repo_disabled",
                    f"AI agent skill GitHub repository is disabled: {repo_name}",
                    path=first_path, repo=repo_name, requested_repo=slug,
                    skill=names[0] if names else None, skills=names,
                    stars=stars, archived=bool(res.get("archived")),
                    note="GitHub disabled this repository (e.g. ToS or malware takedown).",
                ))
            if res.get("archived"):
                findings.append(ctx.finding(
                    LOW, "toolchain", "skill_repo_archived",
                    f"AI agent skill GitHub repository is archived/unmaintained: {repo_name}",
                    path=first_path, repo=repo_name, requested_repo=slug,
                    skill=names[0] if names else None, skills=names, stars=stars,
                ))
            if res.get("transferred_to"):
                findings.append(ctx.finding(
                    LOW, "toolchain", "skill_repo_transferred",
                    f"AI agent skill GitHub repository redirected to a different owner/repo: {slug} -> {res['transferred_to']}",
                    path=first_path, repo=res["transferred_to"], requested_repo=slug,
                    skill=names[0] if names else None, skills=names, stars=stars,
                ))

            for sk in linked:
                sk_path = sk.get("realpath") or sk.get("path")
                sk_name = sk.get("name")
                static_codes = _skill_static_content_codes(sk)
                if static_codes and (stars < 10 or (age is not None and age < 30)):
                    findings.append(ctx.finding(
                        MEDIUM, "toolchain", "skill_repo_low_trust_with_findings",
                        f"AI agent skill `{sk_name}` has static script/SKILL.md findings and a low-trust GitHub repo ({repo_name}, {stars} stars)",
                        path=sk_path, skill=sk_name, repo=repo_name, requested_repo=slug,
                        stars=stars, trust_tier=tier, age_days=age, finding_codes=static_codes,
                        note="Low stars or a newly created repo combined with suspicious script patterns requires high-priority manual review.",
                    ))
                if not sk.get("self_scanner") and not sk.get("is_builtin") and stars < 10:
                    findings.append(ctx.finding(
                        LOW, "toolchain", "skill_repo_very_low_stars",
                        f"AI agent skill `{sk_name}` links to a very-low-star GitHub repo ({repo_name}, {stars} stars)",
                        path=sk_path, skill=sk_name, repo=repo_name, requested_repo=slug,
                        stars=stars, trust_tier=tier, age_days=age,
                        note="Low star count is a review-priority signal, not proof of malware (personal/custom skills naturally have low stars).",
                    ))
        elif status == "not_found":
            stats["not_found"] += 1
            first = linked[0] if linked else {}
            first_path = first.get("realpath") or first.get("path")
            names = [str(s.get("name") or "") for s in linked if s.get("name")]
            findings.append(ctx.finding(
                MEDIUM, "toolchain", "skill_repo_not_found",
                f"AI agent skill GitHub repository returned HTTP 404 (not found): {slug}",
                path=first_path, repo=slug, requested_repo=slug,
                skill=names[0] if names else None, skills=names, http_status=404,
                note="Repository was deleted, renamed, or is private (private repositories also return 404 to unauthenticated queries).",
            ))
            errors.append({"repo": slug, "http_status": 404, "error": "not found (deleted, renamed, or private)"})
        elif status == "rate_limited":
            stats["rate_limited"] += 1
            if res.get("http_status"):
                errors.append({"repo": slug, "http_status": res.get("http_status"), "error": "GitHub API rate limit"})
        else:
            stats["error"] += 1
            errors.append({
                "repo": slug,
                "http_status": res.get("http_status"),
                "error": str(res.get("error") or "request failed")[:160],
            })

    for skill in skills:
        if "repo_check" in skill:
            continue
        if _skill_github_slug(skill) and mode == "online":
            _annotate_skill(skill, {"status": "not_queried", "mode": mode}, mode)
        else:
            _annotate_skill(skill, None, mode)

    return {
        "mode": mode,
        "stats": stats,
        "coverage_notes": coverage_notes,
        "errors": errors,
        "repos": repos_out,
        "findings": findings,
        "skipped_tier2": skipped_tier2,
    }
