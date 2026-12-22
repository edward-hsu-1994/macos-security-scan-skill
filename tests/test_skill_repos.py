"""Unit tests for scripts/skill_repos.py (100% offline; stdlib unittest)."""

from __future__ import annotations

import datetime
import importlib.util
import io
import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCAN_PATH = ROOT / "scripts" / "scan.py"
SKILL_REPOS_PATH = ROOT / "scripts" / "skill_repos.py"

if "scan" not in sys.modules:
    _scan_spec = importlib.util.spec_from_file_location("scan", SCAN_PATH)
    _scan_mod = importlib.util.module_from_spec(_scan_spec)
    sys.modules["scan"] = _scan_mod
    _scan_spec.loader.exec_module(_scan_mod)
scan = sys.modules["scan"]


def _load_skill_repos():
    spec = importlib.util.spec_from_file_location("skill_repos", SKILL_REPOS_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["skill_repos"] = mod
    spec.loader.exec_module(mod)
    return mod


skill_repos = _load_skill_repos()


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200):
        self._buf = io.BytesIO(body)
        self.status = status

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _ctx():
    return skill_repos.SkillRepoContext(version=scan.VERSION, redact=scan.redact, finding=scan.finding)


def _make_skill(name: str, repo=None, **extra):
    d = {
        "name": name,
        "path": f"/fake/skills/{name}",
        "realpath": f"/fake/skills/{name}",
        "paths": [f"/fake/skills/{name}"],
        "github_repo": repo,
        "provenance_source": "git_remote" if repo else "local_only",
        "is_builtin": False,
        "self_scanner": False,
    }
    d.update(extra)
    return d


class TestHttpsAllowlistAndBounds(unittest.TestCase):
    def test_allows_only_exact_api_github_com_https(self):
        skill_repos._validate_https_url("https://api.github.com/repos/owner/repo")
        for bad in (
            "http://api.github.com/repos/owner/repo",
            "https://evil.com/repos/owner/repo",
            "https://api.github.com.evil.com/repos/owner/repo",
            "https://sub.api.github.com/repos/owner/repo",
            "https://user:pass@api.github.com/repos/owner/repo",
            "https://api.github.com:8443/repos/owner/repo",
            "file:///etc/passwd",
            "ftp://api.github.com/repos/owner/repo",
        ):
            with self.assertRaises(ValueError, msg=bad):
                skill_repos._validate_https_url(bad)

    def test_redirect_handler_blocks_off_host_redirects(self):
        handler = skill_repos._AllowlistRedirectHandler()
        req = urllib.request.Request("https://api.github.com/repos/owner/repo")
        ok = handler.redirect_request(
            req, None, 301, "Moved Permanently", {}, "https://api.github.com/repos/newowner/newrepo"
        )
        self.assertIsNotNone(ok)
        for bad in (
            "http://api.github.com/repos/newowner/newrepo",
            "https://evil.example/repos/newowner/newrepo",
            "https://user@api.github.com/repos/newowner/newrepo",
        ):
            with self.assertRaises(ValueError, msg=bad):
                handler.redirect_request(req, None, 302, "Found", {}, bad)

    def test_repo_slug_validation_rejects_traversal_and_bad_chars(self):
        self.assertEqual(skill_repos._validate_repo_slug("Owner.Name/repo-1_x.git"), ("Owner.Name", "repo-1_x"))
        for bad in ("", "owner", "owner/", "/repo", "a/b/c", ".", "../etc/passwd", "own er/repo",
                    "owner/re po", "owner/..", "../repo", "owner/repo?x=1", "owner/repo#frag"):
            with self.assertRaises(ValueError, msg=bad):
                skill_repos._validate_repo_slug(bad)

    def test_https_request_headers_cap_and_json_parse(self):
        payload = json.dumps({"full_name": "owner/repo", "stargazers_count": 42}).encode("utf-8")
        fake_opener = mock.MagicMock()
        fake_opener.open.return_value = _FakeHTTPResponse(payload)
        with mock.patch.object(skill_repos, "_build_https_opener", return_value=fake_opener):
            data = skill_repos._https_request(
                "https://api.github.com/repos/owner/repo",
                max_bytes=1024,
                user_agent="macos-security-scan/2.5.0",
            )
        self.assertEqual(data["stargazers_count"], 42)
        sent_req = fake_opener.open.call_args[0][0]
        self.assertEqual(sent_req.get_method(), "GET")
        self.assertEqual(sent_req.get_header("Accept"), "application/vnd.github+json")
        self.assertEqual(sent_req.get_header("User-agent"), "macos-security-scan/2.5.0")
        self.assertFalse(any(str(k).lower() == "authorization" for k in sent_req.headers))
        self.assertNotIn("GITHUB_TOKEN", json.dumps(dict(sent_req.headers)))

        too_big = b'{"x":"' + (b"a" * 2048) + b'"}'
        fake_opener.open.return_value = _FakeHTTPResponse(too_big)
        with mock.patch.object(skill_repos, "_build_https_opener", return_value=fake_opener):
            with self.assertRaises(ValueError):
                skill_repos._https_request("https://api.github.com/repos/owner/repo", max_bytes=512)


class TestTrustTiersAndAge(unittest.TestCase):
    def test_star_trust_tiers(self):
        self.assertEqual(skill_repos._trust_tier(500), "high")
        self.assertEqual(skill_repos._trust_tier(9999), "high")
        self.assertEqual(skill_repos._trust_tier(50), "moderate")
        self.assertEqual(skill_repos._trust_tier(499), "moderate")
        self.assertEqual(skill_repos._trust_tier(10), "low")
        self.assertEqual(skill_repos._trust_tier(49), "low")
        self.assertEqual(skill_repos._trust_tier(9), "very_low")
        self.assertEqual(skill_repos._trust_tier(0), "very_low")
        self.assertEqual(skill_repos._trust_tier(None), "very_low")

    def test_age_days_parsing(self):
        now = datetime.datetime(2026, 12, 22, 0, 0, 0, tzinfo=datetime.timezone.utc)
        self.assertEqual(skill_repos._age_days("2026-12-01T00:00:00Z", now), 21)
        self.assertIsNone(skill_repos._age_days("not-a-date", now))
        self.assertIsNone(skill_repos._age_days(None, now))


class TestAuditSkillRepos(unittest.TestCase):
    def _repo_payload(self, full_name, stars, **extra):
        data = {
            "full_name": full_name,
            "html_url": f"https://github.com/{full_name}",
            "stargazers_count": stars,
            "forks_count": 7,
            "open_issues_count": 3,
            "archived": False,
            "disabled": False,
            "fork": False,
            "created_at": "2020-01-01T00:00:00Z",
            "pushed_at": "2026-12-01T00:00:00Z",
            "owner": {"type": "User"},
            "license": {"spdx_id": "MIT"},
        }
        data.update(extra)
        return data

    def test_online_statuses_tiers_findings_and_annotations(self):
        skills = [
            _make_skill("high", "high/repo"),
            _make_skill("arch", "arch/old"),
            _make_skill("disabled", "disabled/evil"),
            _make_skill("gone", "gone/missing"),
            _make_skill("moved", "old/name"),
            _make_skill("tiny", "tiny/project"),
            _make_skill("risky", "fresh/new", content_findings_count=1,
                        content_finding_codes=["skill_script_credential_access"]),
            _make_skill("selfscan", "self/repo", self_scanner=True),
            _make_skill("builtin", "builtin/repo", is_builtin=True),
            _make_skill("localonly", None),
        ]
        responses = {
            "https://api.github.com/repos/high/repo": self._repo_payload("high/repo", 600),
            "https://api.github.com/repos/arch/old": self._repo_payload("arch/old", 120, archived=True),
            "https://api.github.com/repos/disabled/evil": self._repo_payload("disabled/evil", 200, disabled=True),
            "https://api.github.com/repos/old/name": self._repo_payload("new/name", 70),
            "https://api.github.com/repos/tiny/project": self._repo_payload("tiny/project", 2),
            "https://api.github.com/repos/fresh/new": self._repo_payload(
                "fresh/new", 5, created_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            ),
            "https://api.github.com/repos/self/repo": self._repo_payload("self/repo", 1),
            "https://api.github.com/repos/builtin/repo": self._repo_payload("builtin/repo", 1),
        }

        def fake_http(url, **kwargs):
            self.assertEqual(kwargs.get("user_agent"), f"macos-security-scan/{scan.VERSION}")
            if "gone/missing" in url:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            if url not in responses:
                raise AssertionError(f"unexpected URL {url}")
            return responses[url]

        with mock.patch.object(skill_repos, "_https_request", side_effect=fake_http):
            res = skill_repos.audit_skill_repos(skills, _ctx(), online=True, strict_privacy=False)

        self.assertEqual(res["mode"], "online")
        self.assertIsNone(res["skipped_tier2"])
        by_code = {}
        for f in res["findings"]:
            by_code.setdefault(f["code"], []).append(f)
        self.assertEqual(by_code["skill_repo_disabled"][0]["severity"], "high")
        self.assertEqual(by_code["skill_repo_not_found"][0]["severity"], "medium")
        self.assertEqual(by_code["skill_repo_archived"][0]["severity"], "low")
        self.assertEqual(by_code["skill_repo_transferred"][0]["severity"], "low")
        self.assertIn("old/name -> new/name", by_code["skill_repo_transferred"][0]["title"])
        self.assertEqual([f["severity"] for f in by_code["skill_repo_low_trust_with_findings"]], ["medium"])
        self.assertEqual(by_code["skill_repo_low_trust_with_findings"][0]["detail"]["repo"], "fresh/new")
        very_low_names = {f["detail"]["skill"] for f in by_code["skill_repo_very_low_stars"]}
        self.assertIn("tiny", very_low_names)
        self.assertIn("risky", very_low_names)
        self.assertNotIn("selfscan", very_low_names)
        self.assertNotIn("builtin", very_low_names)
        # Low stars is explicitly note-only, not proof of malware.
        self.assertIn("not proof of malware", by_code["skill_repo_very_low_stars"][0]["detail"]["note"])

        self.assertEqual(res["stats"]["total_unique_repos"], 9)
        self.assertEqual(res["stats"]["ok"], 8)
        self.assertEqual(res["stats"]["not_found"], 1)
        self.assertEqual(res["stats"]["disabled"], 1)
        self.assertEqual(res["stats"]["archived"], 1)
        self.assertEqual(res["stats"]["transferred"], 1)

        self.assertEqual(skills[0]["repo_check"]["stars"], 600)
        self.assertEqual(skills[0]["repo_check"]["trust_tier"], "high")
        self.assertEqual(skills[0]["repo_check"]["owner_type"], "User")
        self.assertEqual(skills[0]["repo_check"]["license"], "MIT")
        self.assertEqual(skills[3]["repo_check"]["status"], "not_found")
        self.assertEqual(skills[4]["repo_check"]["transferred_to"], "new/name")
        self.assertEqual(skills[-1]["repo_check"]["status"], "not_applicable")
        self.assertIn("tiny/project", res["repos"])
        self.assertEqual(skills[0]["repo_check"]["forks"], 7)
        self.assertEqual(skills[0]["repo_check"]["open_issues"], 3)

    def test_low_star_new_repo_with_findings_escalates_even_with_moderate_stars(self):
        skills = [_make_skill("newish", "new/repo", content_finding_codes=["skill_md_risky_command"])]
        created = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = self._repo_payload("new/repo", 25, created_at=created)
        with mock.patch.object(skill_repos, "_https_request", return_value=payload):
            res = skill_repos.audit_skill_repos(skills, _ctx(), online=True, strict_privacy=False)
        codes = [f["code"] for f in res["findings"]]
        self.assertIn("skill_repo_low_trust_with_findings", codes)
        self.assertNotIn("skill_repo_very_low_stars", codes)
        ltf = next(f for f in res["findings"] if f["code"] == "skill_repo_low_trust_with_findings")
        self.assertEqual(ltf["detail"]["age_days"], 5)

    def test_deduplicates_repos_case_insensitively(self):
        skills = [_make_skill("one", "Owner/Repo"), _make_skill("two", "owner/repo")]
        payload = self._repo_payload("Owner/Repo", 600)
        calls = []

        def fake_http(url, **kwargs):
            calls.append(url)
            return payload

        with mock.patch.object(skill_repos, "_https_request", side_effect=fake_http):
            res = skill_repos.audit_skill_repos(skills, _ctx(), online=True, strict_privacy=False)
        self.assertEqual(calls, ["https://api.github.com/repos/Owner/Repo"])
        self.assertEqual(res["stats"]["total_unique_repos"], 1)
        self.assertEqual(res["stats"]["queried"], 1)
        self.assertEqual(skills[0]["repo_check"]["stars"], 600)
        self.assertEqual(skills[1]["repo_check"]["stars"], 600)

    def test_rate_limit_stops_further_queries_and_records_coverage_note(self):
        skills = [_make_skill(f"s{i}", f"owner/repo{i}") for i in range(12)]
        call_count = []

        def fake_http(url, **kwargs):
            call_count.append(url)
            raise urllib.error.HTTPError(url, 403, "rate limit exceeded", {}, None)

        with mock.patch.object(skill_repos, "_https_request", side_effect=fake_http):
            res = skill_repos.audit_skill_repos(skills, _ctx(), online=True, strict_privacy=False, max_repos=10)
        self.assertTrue(any("rate limit" in n.lower() for n in res["coverage_notes"]))
        self.assertEqual(res["stats"]["rate_limited"], 10)
        self.assertLessEqual(len(call_count), skill_repos.MAX_WORKERS)
        self.assertTrue(res["errors"])

    def test_max_repos_cap_records_coverage_note(self):
        skills = [_make_skill(f"s{i}", f"owner/repo{i}") for i in range(5)]
        payload = self._repo_payload("owner/repo0", 600)
        calls = []

        def fake_http(url, **kwargs):
            calls.append(url)
            return payload

        with mock.patch.object(skill_repos, "_https_request", side_effect=fake_http):
            res = skill_repos.audit_skill_repos(skills, _ctx(), online=True, strict_privacy=False, max_repos=2)
        self.assertEqual(len(calls), 2)
        self.assertEqual(res["stats"]["queried"], 2)
        self.assertEqual(res["stats"]["total_unique_repos"], 5)
        self.assertTrue(any("max_repos" in n for n in res["coverage_notes"]))

    def test_offline_and_strict_privacy_make_zero_network_calls(self):
        skills = [_make_skill("one", "owner/repo")]
        with mock.patch.object(skill_repos, "_https_request", side_effect=AssertionError("Network forbidden!")):
            off = skill_repos.audit_skill_repos(skills, _ctx(), online=False, strict_privacy=False)
            self.assertEqual(off["mode"], "offline")
            self.assertIsNone(off["skipped_tier2"])
            self.assertEqual(off["stats"]["queried"], 0)
            self.assertEqual(skills[0]["repo_check"]["status"], "skipped_offline")

            strict = skill_repos.audit_skill_repos(skills, _ctx(), online=True, strict_privacy=True)
            self.assertEqual(strict["mode"], "strict-privacy-offline")
            self.assertEqual(strict["skipped_tier2"], "skill_repo_network_queries")
            self.assertEqual(strict["stats"]["queried"], 0)
            self.assertEqual(skills[0]["repo_check"]["status"], "skipped_strict_privacy")

    def test_http_errors_degrade_gracefully(self):
        skills = [_make_skill("err", "owner/repo")]
        with mock.patch.object(skill_repos, "_https_request", side_effect=urllib.error.URLError("timed out")):
            res = skill_repos.audit_skill_repos(skills, _ctx(), online=True, strict_privacy=False)
        self.assertEqual(res["stats"]["error"], 1)
        self.assertEqual(skills[0]["repo_check"]["status"], "error")
        self.assertTrue(res["errors"])


def _fake_pkg_result():
    return {
        "findings": [],
        "report": {
            "mode": "strict-privacy-offline",
            "stats": {"total_installed": 0, "total_vulns": 0, "total_outdated": 0,
                      "total_deprecated": 0, "total_disabled": 0, "macos_updates_pending": 0,
                      "osv_detail_truncated": 0, "by_ecosystem": {}},
            "coverage_notes": [], "macos_updates": [], "updates": [], "errors": [], "inventory": [],
        },
        "skipped_tier2": None,
    }


class TestScanPySkillReposIntegration(unittest.TestCase):
    def _mocks(self, skills):
        return (
            mock.patch.object(scan, "check_baseline", return_value={"findings": [], "info": {
                "macos": "26.0", "arch": "arm64", "sip": "enabled", "gatekeeper": "enabled",
                "filevault": "on", "firewall": "enabled", "xprotect": "1",
                "full_disk_access": True, "is_root": False,
            }}),
            mock.patch.object(scan, "check_persistence", return_value={"findings": []}),
            mock.patch.object(scan, "check_implants", return_value={"findings": []}),
            mock.patch.object(scan, "check_processes", return_value={"findings": []}),
            mock.patch.object(scan, "check_toolchain", return_value={
                "findings": [],
                "stats": {
                    "history_files": 0, "history_lines": 0, "path_dirs": 0,
                    "dev_tools_verified": 0, "dev_tools_expected_adhoc": 0,
                    "dev_tools_managed_scripts": 0, "dev_tools_flagged": 0,
                    "git_keys": 0, "agent_config_files": 0, "agent_hooks": 0,
                    "agent_mcp_servers": 0, "agent_unpinned_packages": 0,
                    "agent_skills_scanned": len(skills), "agent_skill_scripts_scanned": 1,
                    "agent_skills_flagged": 0, "agent_skill_repos_checked": 0,
                },
                "history_domains": [], "dev_tools": [], "shadow_notes": [],
                "git_keys": [], "agent_entries": [], "agent_skills": skills,
                "_timed_history": [],
            }),
            mock.patch.object(scan, "query_quarantine", return_value=([], None)),
            mock.patch.object(scan, "_invoke_packages_audit", return_value=_fake_pkg_result()),
        )

    def test_strict_privacy_check_skill_repos_json_and_text(self):
        skills = [_make_skill("demo", "owner/repo", trust_tier="high", stars=700)]
        p0, p1, p2, p3, p4, p5, p6 = self._mocks(skills)
        with p0, p1, p2, p3, p4, p5, p6, \
                mock.patch.dict(sys.modules, {"_macos_scan_skill_repos": skill_repos}), \
                mock.patch.object(skill_repos, "_https_request", side_effect=AssertionError("Network forbidden!")):
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = scan.main(["--strict-privacy", "--check-skill-repos", "--no-auto-timeline", "--format", "json"])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["skill_repos"]["mode"], "strict-privacy-offline")
            self.assertTrue(rep["meta"]["skill_repos"])
            self.assertEqual(rep["meta"]["skill_repos_mode"], "strict-privacy-offline")
            self.assertIn("skill_repo_network_queries", rep["meta"]["skipped_tier2"])
            self.assertEqual(len(rep["toolchain"]["agent_skills"]), 1)
            self.assertEqual(rep["toolchain"]["stats"]["agent_skill_repos_checked"], 0)
            self.assertIn("agent_skills", rep["snapshot"])

            tbuf = io.StringIO()
            with mock.patch("sys.stdout", tbuf):
                scan.main(["--strict-privacy", "--check-skill-repos", "--no-auto-timeline"])
            txt = tbuf.getvalue()
            self.assertIn("## Agent Skills & GitHub Provenance", txt)
            self.assertIn("owner/repo", txt)
            self.assertIn("1 skills (1 scripts, 1 GitHub-linked, 0 local-only)", txt)
            self.assertIn("demo", txt)

    def test_online_check_skill_repos_reports_stars_and_prunes_off(self):
        skills = [_make_skill("demo", "owner/repo")]
        payload = {
            "full_name": "owner/repo", "html_url": "https://github.com/owner/repo",
            "stargazers_count": 501, "forks_count": 1, "open_issues_count": 0,
            "archived": False, "disabled": False, "fork": False,
            "created_at": "2020-01-01T00:00:00Z", "pushed_at": "2026-01-01T00:00:00Z",
            "owner": {"type": "Organization"}, "license": {"spdx_id": "MIT"},
        }
        p0, p1, p2, p3, p4, p5, p6 = self._mocks(skills)
        with p0, p1, p2, p3, p4, p5, p6, \
                mock.patch.dict(sys.modules, {"_macos_scan_skill_repos": skill_repos}), \
                mock.patch.object(skill_repos, "_https_request", return_value=payload):
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                scan.main(["--check-skill-repos", "--no-auto-timeline", "--format", "json"])
            rep = json.loads(buf.getvalue())
        self.assertEqual(rep["skill_repos"]["mode"], "online")
        self.assertEqual(rep["skill_repos"]["stats"]["queried"], 1)
        self.assertEqual(rep["toolchain"]["stats"]["agent_skill_repos_checked"], 1)
        rc = rep["toolchain"]["agent_skills"][0]["repo_check"]
        self.assertEqual(rc["stars"], 501)
        self.assertEqual(rc["trust_tier"], "high")
        self.assertNotIn("findings", rep["skill_repos"])

    def test_default_scan_invokes_skill_repos_automatically(self):
        skills = [_make_skill("demo", "owner/repo")]
        payload = {
            "full_name": "owner/repo", "html_url": "https://github.com/owner/repo",
            "stargazers_count": 42, "forks_count": 0, "open_issues_count": 0,
            "archived": False, "disabled": False, "fork": False,
            "created_at": "2024-01-01T00:00:00Z", "pushed_at": "2026-01-01T00:00:00Z",
            "owner": {"type": "User"}, "license": {"spdx_id": "MIT"},
        }
        p0, p1, p2, p3, p4, p5, p6 = self._mocks(skills)
        with p0, p1, p2, p3, p4, p5, p6, \
                mock.patch.dict(sys.modules, {"_macos_scan_skill_repos": skill_repos}), \
                mock.patch.object(skill_repos, "_https_request", return_value=payload):
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = scan.main(["--no-packages", "--no-auto-timeline", "--format", "json"])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
        self.assertTrue(rep["meta"]["skill_repos"])
        self.assertEqual(rep["meta"]["skill_repos_mode"], "online")
        self.assertIn("skill_repos", rep)
        self.assertIn("agent_skills", rep["toolchain"])
        self.assertEqual(rep["skill_repos"]["stats"]["queried"], 1)

    def test_no_skill_repos_flags_skip_check_and_prune_agent_skills(self):
        skills = [_make_skill("demo", "owner/repo")]
        for flag in ("--no-skill-repos", "--no-check-skill-repos"):
            with self.subTest(flag=flag):
                p0, p1, p2, p3, p4, p5, p6 = self._mocks(skills)
                with p0, p1, p2, p3, p4, p5, p6, \
                        mock.patch.object(scan, "_invoke_skill_repos_audit",
                                          side_effect=AssertionError("should be skipped")) as sr:
                    buf = io.StringIO()
                    with mock.patch("sys.stdout", buf):
                        rc = scan.main([
                            "--no-packages", flag, "--no-auto-timeline", "--format", "json",
                        ])
                    self.assertEqual(rc, 0)
                    rep = json.loads(buf.getvalue())
                sr.assert_not_called()
                self.assertNotIn("skill_repos", rep)
                self.assertNotIn("skill_repos", rep["meta"])
                self.assertNotIn("agent_skills", rep["toolchain"])


if __name__ == "__main__":
    unittest.main()
