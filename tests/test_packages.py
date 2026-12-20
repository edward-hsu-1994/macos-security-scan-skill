"""Unit tests for scripts/packages.py (100% offline; stdlib unittest)."""

from __future__ import annotations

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
PACKAGES_PATH = ROOT / "scripts" / "packages.py"

if "scan" not in sys.modules:
    _scan_spec = importlib.util.spec_from_file_location("scan", SCAN_PATH)
    _scan_mod = importlib.util.module_from_spec(_scan_spec)
    sys.modules["scan"] = _scan_mod
    _scan_spec.loader.exec_module(_scan_mod)
scan = sys.modules["scan"]


def _load_packages():
    spec = importlib.util.spec_from_file_location("packages", PACKAGES_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["packages"] = mod
    spec.loader.exec_module(mod)
    return mod


packages = _load_packages()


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


class TestHttpsAllowlistAndBounds(unittest.TestCase):
    def test_allows_exact_allowlisted_https_hosts(self):
        for host in ("api.osv.dev", "formulae.brew.sh", "pypi.org", "registry.npmjs.org",
                     "crates.io", "rubygems.org", "proxy.golang.org"):
            packages._validate_https_url(f"https://{host}/some/path")

    def test_rejects_http_and_non_allowlisted_hosts(self):
        for bad in (
            "http://api.osv.dev/v1/querybatch",
            "https://evil.com/api",
            "https://api.osv.dev.evil.com/v1/querybatch",
            "https://sub.pypi.org/pypi/foo/json",
            "file:///etc/passwd",
            "ftp://formulae.brew.sh/api/formula.json",
            "https://user:pass@pypi.org/pypi/foo/json",
        ):
            with self.assertRaises(ValueError, msg=bad):
                packages._validate_https_url(bad)

    def test_redirect_handler_blocks_cross_host_non_allowlisted_redirect(self):
        handler = packages._AllowlistRedirectHandler()
        req = urllib.request.Request("https://pypi.org/pypi/requests/json")
        # Redirect within allowlist succeeds
        new_req = handler.redirect_request(
            req, None, 302, "Found", {}, "https://pypi.org/pypi/requests/json/"
        )
        self.assertIsNotNone(new_req)
        # Redirect to HTTP or non-allowlisted host raises ValueError
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://pypi.org/pypi/requests/json")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.com/payload.json")

    def test_https_request_enforces_response_cap_and_json_parse(self):
        payload = json.dumps({"ok": True}).encode("utf-8")
        fake_opener = mock.MagicMock()
        fake_opener.open.return_value = _FakeHTTPResponse(payload)
        with mock.patch.object(packages, "_build_https_opener", return_value=fake_opener):
            data = packages._https_request("https://pypi.org/pypi/pip/json", max_bytes=1024)
        self.assertEqual(data, {"ok": True})

        too_big = b'{"x":"' + (b"a" * 2048) + b'"}'
        fake_opener.open.return_value = _FakeHTTPResponse(too_big)
        with mock.patch.object(packages, "_build_https_opener", return_value=fake_opener):
            with self.assertRaises(ValueError):
                packages._https_request("https://pypi.org/pypi/pip/json", max_bytes=512)


class TestVersionComparison(unittest.TestCase):
    def test_standard_semver_and_v_prefix(self):
        self.assertEqual(packages._compare_versions("1.2.3", "1.2.4"), -1)
        self.assertEqual(packages._compare_versions("1.2.3", "1.2.3"), 0)
        self.assertEqual(packages._compare_versions("1.10.0", "1.9.5"), 1)
        self.assertEqual(packages._compare_versions("v0.17.0", "v0.18.0"), -1)
        self.assertEqual(packages._compare_versions("v1.2.0", "1.2.0"), 0)

    def test_prerelease_sorts_before_final_release(self):
        self.assertEqual(packages._compare_versions("2.0.0rc1", "2.0.0"), -1)
        self.assertEqual(packages._compare_versions("2.0.0-alpha.1", "2.0.0-beta.1"), -1)
        self.assertEqual(packages._compare_versions("2.0.0", "2.0.1a1"), -1)
        self.assertEqual(packages._compare_versions("2.0.0", "2.0.0-rc.1"), 1)

    def test_incomparable_versions_return_none(self):
        for ver in ("", "latest", "HEAD", "HEAD-abcdef1", "(devel)",
                    "v0.0.0-20240501120000-abcdef123456",
                    "v1.2.4-0.20240501120000-abcdef123456"):
            self.assertIsNone(packages._compare_versions(ver, "1.5.0"), ver)

    def test_homebrew_revision_comparison(self):
        # 1.2.3_1 vs stable 1.2.3 rev 2 -> outdated
        self.assertEqual(packages._compare_homebrew_formula("1.2.3_1", "1.2.3", 2), -1)
        # 1.2.3_2 vs stable 1.2.3 rev 2 -> up to date
        self.assertEqual(packages._compare_homebrew_formula("1.2.3_2", "1.2.3", 2), 0)
        # 1.2.3 vs stable 1.2.3 rev 1 -> outdated
        self.assertEqual(packages._compare_homebrew_formula("1.2.3", "1.2.3", 1), -1)
        # 1.2.2_5 vs stable 1.2.3 rev 0 -> outdated
        self.assertEqual(packages._compare_homebrew_formula("1.2.2_5", "1.2.3", 0), -1)


class TestCvssV3AndOsvSeverity(unittest.TestCase):
    def test_cvss_v3_vector_scores_match_nvd_spec(self):
        # Critical 9.8: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
        self.assertAlmostEqual(
            packages._cvss_v3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            9.8, places=1,
        )
        # Medium 6.1 (Scope Changed): AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
        self.assertAlmostEqual(
            packages._cvss_v3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            6.1, places=1,
        )
        # Low 3.3: AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
        self.assertAlmostEqual(
            packages._cvss_v3_score("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"),
            3.3, places=1,
        )
        self.assertIsNone(packages._cvss_v3_score("not-a-vector"))

    def test_severity_mapping_from_osv_detail(self):
        # 1) database_specific.severity
        self.assertEqual(
            packages._severity_from_osv({"database_specific": {"severity": "CRITICAL"}}),
            "high",
        )
        self.assertEqual(
            packages._severity_from_osv({"database_specific": {"severity": "MODERATE"}}),
            "medium",
        )
        # 2) CVSS vector fallback when database_specific is absent (typical PyPI / Rust / Go OSV)
        self.assertEqual(
            packages._severity_from_osv({
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
            }),
            "high",
        )
        self.assertEqual(
            packages._severity_from_osv({
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}]
            }),
            "medium",
        )
        self.assertEqual(
            packages._severity_from_osv({
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}]
            }),
            "low",
        )
        # 3) Missing severity defaults safely to low
        self.assertEqual(packages._severity_from_osv({}), "low")


if __name__ == "__main__":
    unittest.main()
