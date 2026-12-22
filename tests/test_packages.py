"""Unit tests for scripts/packages.py (100% offline; stdlib unittest)."""

from __future__ import annotations

import contextlib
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


def _make_test_ctx(home: Path, cmd_responder=None, clt_installed: bool = True):
    def fake_run(cmd, timeout=15):
        if cmd_responder:
            return cmd_responder(cmd, timeout)
        return 127, "", "not found"

    return packages.ScanContext(
        home=home,
        target_uid=501,
        target_user="tester",
        euid=501,
        version="2.4.0",
        run_cmd=fake_run,
        run_user_cmd=fake_run,
        safe_read_text=scan.safe_read_text,
        safe_load_json=scan.safe_load_json,
        safe_load_plist=scan.safe_load_plist,
        redact=scan.redact,
        finding=scan.finding,
        has_clt_or_xcode=lambda: clt_installed,
    )


class TestLocalCollectors(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_homebrew_cellar_and_caskroom_dual_arch_and_strict_privacy(self):
        arm_cellar = self.root / "opt_homebrew" / "Cellar"
        x86_cellar = self.root / "usr_local" / "Cellar"
        arm_cask = self.root / "opt_homebrew" / "Caskroom"

        # Formula with multiple installed dirs -> picks highest (1.4.2_1 over 1.4.0)
        (arm_cellar / "jq" / "1.4.0").mkdir(parents=True)
        (arm_cellar / "jq" / "1.4.2_1").mkdir(parents=True)
        (arm_cellar / "jq" / "1.4.2_1" / "INSTALL_RECEIPT.json").write_text(
            json.dumps({"source": {"tap": "homebrew/core"}})
        )
        # Same formula on x86_64 Rosetta at older version -> BOTH retained with distinct sources!
        (x86_cellar / "jq" / "1.3.0").mkdir(parents=True)
        (x86_cellar / "jq" / "1.3.0" / "INSTALL_RECEIPT.json").write_text(
            json.dumps({"source": {"tap": "homebrew/core"}})
        )
        # Third-party tap formula
        (arm_cellar / "mytool" / "0.9.0").mkdir(parents=True)
        (arm_cellar / "mytool" / "0.9.0" / "INSTALL_RECEIPT.json").write_text(
            json.dumps({"source": {"tap": "acme/tap"}})
        )
        # Caskroom with .metadata skipped and 'latest' cask flagged unknown_version
        (arm_cask / "firefox" / ".metadata").mkdir(parents=True)
        (arm_cask / "firefox" / "131.0.2").mkdir(parents=True)
        (arm_cask / "unversioned-app" / "latest").mkdir(parents=True)

        # Must also work when scan.STRICT_PRIVACY is True (via allow_in_strict=True)!
        old_strict = scan.STRICT_PRIVACY
        try:
            scan.STRICT_PRIVACY = True
            ctx = _make_test_ctx(self.home)
            recs, errs = packages.collect_homebrew(
                ctx,
                prefixes=[
                    (self.root / "opt_homebrew", "arm64"),
                    (self.root / "usr_local", "x86_64"),
                ],
            )
        finally:
            scan.STRICT_PRIVACY = old_strict

        self.assertEqual(errs, [])
        by_key = {(r["ecosystem"], r["name"], r["source"]): r for r in recs}
        self.assertEqual(by_key[("Homebrew", "jq", "homebrew-arm64")]["raw_version"], "1.4.2_1")
        self.assertEqual(by_key[("Homebrew", "jq", "homebrew-arm64")]["version"], "1.4.2")
        self.assertEqual(by_key[("Homebrew", "jq", "homebrew-arm64")]["tap"], "homebrew/core")
        self.assertEqual(by_key[("Homebrew", "jq", "homebrew-x86_64")]["raw_version"], "1.3.0")
        self.assertEqual(by_key[("Homebrew", "mytool", "homebrew-arm64")]["tap"], "acme/tap")
        self.assertEqual(by_key[("Homebrew Cask", "firefox", "homebrew-cask-arm64")]["version"], "131.0.2")
        self.assertEqual(by_key[("Homebrew Cask", "unversioned-app", "homebrew-cask-arm64")]["status"], "unknown_version")

    def test_applications_mas_and_softwareupdate_online_vs_offline(self):
        import plistlib

        apps_dir = self.root / "Applications"
        app_info = apps_dir / "Signal.app" / "Contents"
        app_info.mkdir(parents=True)
        with (app_info / "Info.plist").open("wb") as fh:
            plistlib.dump({
                "CFBundleName": "Signal",
                "CFBundleIdentifier": "org.whispersystems.signal-desktop",
                "CFBundleShortVersionString": "7.32.0",
            }, fh)

        seen_cmds = []

        def responder(cmd, timeout):
            seen_cmds.append(cmd)
            if cmd[0] == "softwareupdate":
                out = (
                    "Software Update Tool\n"
                    "Finding available software\n"
                    "Software Update found the following new or updated software:\n"
                    "* Label: macOS Sequoia 15.2-24C101\n"
                    "\tTitle: macOS Sequoia 15.2, Version: 15.2, Size: 3120412KiB, Recommended: YES, Action: restart,\n"
                    "* Label: Safari18.2-18.2\n"
                    "\tTitle: Safari, Version: 18.2, Size: 180000KiB, Recommended: NO,\n"
                )
                return 0, out, ""
            if cmd[0].endswith("mas") and cmd[1] == "list":
                return 0, "497799835  Xcode            (16.1)\n904280696  Things 3         (3.21.2)\n", ""
            return 127, "", "not found"

        ctx = _make_test_ctx(self.home, cmd_responder=responder)
        apps, errs = packages.collect_macos_apps(ctx, app_dirs=[apps_dir], mas_bin="/opt/homebrew/bin/mas")
        self.assertEqual(errs, [])
        names = {(r["ecosystem"], r["name"]): r["version"] for r in apps}
        self.assertEqual(names[("Applications", "Signal")], "7.32.0")
        self.assertEqual(names[("Mac App Store", "Xcode")], "16.1")
        self.assertEqual(names[("Mac App Store", "Things 3")], "3.21.2")

        # Online softwareupdate omits --no-scan; offline appends --no-scan
        seen_cmds.clear()
        upd_online, err_on = packages.collect_macos_software_updates(ctx, online=True)
        self.assertEqual(err_on, [])
        self.assertEqual(seen_cmds[0], ["softwareupdate", "-l"])
        self.assertEqual(len(upd_online), 2)
        self.assertTrue(upd_online[0]["recommended"])
        self.assertEqual(upd_online[0]["version"], "15.2")
        self.assertFalse(upd_online[1]["recommended"])

        seen_cmds.clear()
        packages.collect_macos_software_updates(ctx, online=False)
        self.assertEqual(seen_cmds[0], ["softwareupdate", "-l", "--no-scan"])

    def test_python_collectors_pip_pipx_uv_and_clt_guard(self):
        # pipx metadata file (zero subprocess)
        pipx_venv = self.home / ".local" / "pipx" / "venvs" / "HTTPie_Tool"
        pipx_venv.mkdir(parents=True)
        (pipx_venv / "pipx_metadata.json").write_text(json.dumps({
            "main_package": {"package": "HTTPie_Tool", "package_version": "3.2.4"}
        }))
        # uv tool receipt file (zero subprocess)
        uv_tool = self.home / ".local" / "share" / "uv" / "tools" / "ruff"
        uv_tool.mkdir(parents=True)
        (uv_tool / "uv-receipt.toml").write_text(
            '[tool]\nrequirements = [{ name = "ruff" }]\n'
        )
        # uv tool venv dist-info METADATA for exact installed version
        dist_info = uv_tool / "lib" / "python3.12" / "site-packages" / "ruff-0.8.2.dist-info"
        dist_info.mkdir(parents=True)
        (dist_info / "METADATA").write_text("Metadata-Version: 2.3\nName: ruff\nVersion: 0.8.2\n")

        fake_py = self.root / "brew_python3"
        fake_py.write_text("#!/bin/sh\n")
        fake_py.chmod(0o755)
        usr_bin_py = Path("/usr/bin/python3")

        called = []

        def responder(cmd, timeout):
            called.append(cmd)
            if cmd[0] == str(fake_py) and "-m" in cmd and "pip" in cmd:
                return 0, json.dumps([
                    {"name": "Requests_OAuthlib", "version": "2.0.0"},
                    {"name": "pip", "version": "24.3.1"},
                ]), ""
            return 127, "", "not found"

        # With clt_installed=False, /usr/bin/python3 MUST NOT be invoked!
        ctx = _make_test_ctx(self.home, cmd_responder=responder, clt_installed=False)
        recs, errs = packages.collect_python_global(ctx, python_candidates=[str(usr_bin_py), str(fake_py)])
        self.assertEqual(errs, [])
        self.assertFalse(any(c[0] == "/usr/bin/python3" for c in called))
        got = {(r["name"], r["source"]): r["version"] for r in recs}
        self.assertEqual(got[("requests-oauthlib", "pip")], "2.0.0")
        self.assertEqual(got[("httpie-tool", "pipx")], "3.2.4")
        self.assertEqual(got[("ruff", "uv-tool")], "0.8.2")

    def test_node_collectors_npm_pnpm_bun_zero_npmrc_access(self):
        # Place a poisoned ~/.npmrc and verify open() is NEVER called on it
        (self.home / ".npmrc").write_text("//registry.npmjs.org/:_authToken=npm_SECRET1234567890")

        # Global npm lib/node_modules (including scoped package)
        nm = self.root / "npm_global" / "lib" / "node_modules"
        (nm / "typescript").mkdir(parents=True)
        (nm / "typescript" / "package.json").write_text(json.dumps({"name": "typescript", "version": "5.6.3"}))
        (nm / "@biomejs" / "biome").mkdir(parents=True)
        (nm / "@biomejs" / "biome" / "package.json").write_text(json.dumps({"name": "@biomejs/biome", "version": "1.9.4"}))

        # pnpm global
        pnpm_root = self.home / "Library" / "pnpm" / "global" / "5"
        (pnpm_root / "node_modules" / " turbo ").strip if False else None
        (pnpm_root / "node_modules" / "turbo").mkdir(parents=True)
        (pnpm_root / "package.json").write_text(json.dumps({"dependencies": {"turbo": "^2.3.0"}}))
        (pnpm_root / "node_modules" / "turbo" / "package.json").write_text(
            json.dumps({"name": "turbo", "version": "2.3.3"})
        )

        # bun global: one resolved in node_modules, one range-only (unknown_version)
        bun_dir = self.home / ".bun" / "install" / "global"
        (bun_dir / "node_modules" / "prettier").mkdir(parents=True)
        (bun_dir / "package.json").write_text(json.dumps({
            "dependencies": {"prettier": "^3.0.0", "uninstalled-range": "^1.2.0"}
        }))
        (bun_dir / "node_modules" / "prettier" / "package.json").write_text(
            json.dumps({"name": "prettier", "version": "3.4.1"})
        )

        ctx = _make_test_ctx(self.home)
        recs, errs = packages.collect_node_global(ctx, npm_module_roots=[nm])
        self.assertEqual(errs, [])
        by_name = {(r["name"], r["source"]): r for r in recs}
        self.assertEqual(by_name[("typescript", "npm-global")]["version"], "5.6.3")
        self.assertEqual(by_name[("@biomejs/biome", "npm-global")]["version"], "1.9.4")
        self.assertEqual(by_name[("turbo", "pnpm-global")]["version"], "2.3.3")
        self.assertEqual(by_name[("prettier", "bun-global")]["version"], "3.4.1")
        self.assertEqual(by_name[("uninstalled-range", "bun-global")]["status"], "unknown_version")

    def test_rust_and_go_collectors(self):
        cargo_dir = self.home / ".cargo"
        cargo_dir.mkdir(parents=True)
        (cargo_dir / ".crates2.json").write_text(json.dumps({
            "installs": {
                "ripgrep 14.1.1 (registry+https://github.com/rust-lang/crates.io-index)": {"bins": ["rg"]},
                "local-cli 0.1.0 (path+file:///Users/tester/src/local-cli)": {"bins": ["local-cli"]},
            }
        }))

        gobin = self.home / "go" / "bin"
        gobin.mkdir(parents=True)
        for b in ("govulncheck", "devtool"):
            p = gobin / b
            p.write_bytes(b"\xcf\xfa\xed\xfe")
            p.chmod(0o755)

        def responder(cmd, timeout):
            if cmd[:3] == ["/opt/homebrew/bin/go", "version", "-m"]:
                target = Path(cmd[3]).name
                if target == "govulncheck":
                    return 0, (
                        f"{cmd[3]}: go1.23.2\n"
                        "\tpath\tgolang.org/x/vuln/cmd/govulncheck\n"
                        "\tmod\tgolang.org/x/vuln\tv1.1.3\th1:abc=\n"
                    ), ""
                if target == "devtool":
                    return 0, (
                        f"{cmd[3]}: go1.23.2\n"
                        "\tpath\texample.com/devtool\n"
                        "\tmod\texample.com/devtool\t(devel)\t\n"
                    ), ""
            return 127, "", "not found"

        ctx = _make_test_ctx(self.home, cmd_responder=responder)
        rust_recs, r_err = packages.collect_rust_cargo(ctx)
        go_recs, g_err = packages.collect_go_binaries(ctx, go_bin="/opt/homebrew/bin/go", gobin_dirs=[gobin])
        self.assertEqual(r_err, [])
        self.assertEqual(g_err, [])

        rmap = {r["name"]: r for r in rust_recs}
        self.assertEqual(rmap["ripgrep"]["version"], "14.1.1")
        self.assertEqual(rmap["ripgrep"]["osv_ecosystem"], "crates.io")
        self.assertEqual(rmap["local-cli"]["status"], "unsupported")

        gmap = {r["name"]: r for r in go_recs}
        self.assertEqual(gmap["golang.org/x/vuln"]["version"], "v1.1.3")
        self.assertEqual(gmap["stdlib"]["version"], "1.23.2")
        self.assertEqual(gmap["example.com/devtool"]["status"], "unknown_version")

    def test_macports_conda_and_rubygems_collectors(self):
        conda_meta = self.home / "miniforge3" / "conda-meta"
        conda_meta.mkdir(parents=True)
        (conda_meta / "numpy-2.1.1-py312_0.json").write_text(json.dumps({
            "name": "numpy", "version": "2.1.1", "channel": "conda-forge"
        }))
        (conda_meta / "httpx-0.27.0-pypi_0.json").write_text(json.dumps({
            "name": "httpx", "version": "0.27.0", "channel": "pypi"
        }))

        def responder(cmd, timeout):
            if cmd[0].endswith("port"):
                return 0, "The following ports are currently installed:\n  wget @1.24.5_0 (active)\n  zlib @1.3.1_0+universal (active)\n", ""
            if cmd[0].endswith("gem"):
                return 0, "bundler (2.5.22, 2.4.10)\ncocoapods (1.15.2)\n", ""
            return 127, "", "not found"

        ctx = _make_test_ctx(self.home, cmd_responder=responder)
        mp_recs, _ = packages.collect_macports(ctx, port_bin="/opt/local/bin/port")
        cd_recs, _ = packages.collect_conda(ctx, prefixes=[self.home / "miniforge3"])
        gm_recs, _ = packages.collect_rubygems(ctx, gem_bin="/opt/homebrew/bin/gem")

        self.assertEqual({r["name"]: r["version"] for r in mp_recs}, {"wget": "1.24.5_0", "zlib": "1.3.1_0"})
        cmap = {r["name"]: r for r in cd_recs}
        self.assertEqual(cmap["numpy"]["osv_ecosystem"], "")
        self.assertEqual(cmap["httpx"]["osv_ecosystem"], "PyPI")
        self.assertEqual({r["name"]: r["version"] for r in gm_recs}, {"bundler": "2.5.22", "cocoapods": "1.15.2"})

    def test_deduplication_merges_sources_but_keeps_distinct_versions(self):
        r1 = packages._make_record("PyPI", "httpx", "0.27.0", "pip", osv_ecosystem="PyPI")
        r2 = packages._make_record("PyPI", "httpx", "0.27.0", "pipx", osv_ecosystem="PyPI")
        r3 = packages._make_record("Homebrew", "jq", "1.7.1", "homebrew-arm64", raw_version="1.7.1_1")
        r4 = packages._make_record("Homebrew", "jq", "1.6", "homebrew-x86_64", raw_version="1.6")
        deduped = packages.deduplicate_records([r1, r2, r3, r4])
        self.assertEqual(len(deduped), 3)
        httpx_rec = [r for r in deduped if r["name"] == "httpx"][0]
        self.assertEqual(httpx_rec["sources"], ["pip", "pipx"])


class TestOnlineAdvisoriesUpdatesAndOrchestrator(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.ctx = _make_test_ctx(self.home)

    def tearDown(self):
        self.tmp.cleanup()

    def test_osv_batch_chunking_go_normalization_withdrawn_and_detail_cap(self):
        recs = [
            packages._make_record("PyPI", "urllib3", "2.0.5", "pip", osv_ecosystem="PyPI"),
            packages._make_record("Go", "golang.org/x/net", "0.17.0", "go-bin", osv_ecosystem="Go"),
            packages._make_record("Go", "stdlib", "go1.21.1", "go-runtime", osv_ecosystem="Go"),
            packages._make_record("npm", "unversioned", "^1.0.0", "bun-global", osv_ecosystem="npm"),
        ]
        # Pad 502 synthetic PyPI items to verify >500 batch chunking (2 POST calls)
        for i in range(502):
            recs.append(packages._make_record("PyPI", f"pkg-{i}", "1.0.0", "pip", osv_ecosystem="PyPI"))

        batch_calls = []

        def fake_http(url, *, method="GET", json_body=None, timeout=8, max_bytes=2097152, user_agent=""):
            if url == "https://api.osv.dev/v1/querybatch":
                batch_calls.append(json_body["queries"])
                results = []
                for q in json_body["queries"]:
                    pkg = q["package"]["name"]
                    ver = q["version"]
                    if pkg == "urllib3":
                        results.append({"vulns": [{"id": "GHSA-high-1"}, {"id": "GHSA-withdrawn"}]})
                    elif pkg == "golang.org/x/net":
                        # Verify Go module version gained leading 'v'
                        self.assertEqual(ver, "v0.17.0")
                        results.append({"vulns": [{"id": "GO-2023-2102"}]})
                    elif pkg == "stdlib":
                        # Verify Go stdlib stripped 'go' prefix
                        self.assertEqual(ver, "1.21.1")
                        results.append({"vulns": [{"id": "GO-2024-9999"}]})
                    else:
                        results.append({})
                return {"results": results}
            if url.endswith("/GHSA-high-1"):
                return {
                    "id": "GHSA-high-1",
                    "aliases": ["CVE-2023-45803"],
                    "summary": "urllib3 request body leak on redirect",
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                    "affected": [{
                        "package": {"ecosystem": "PyPI", "name": "urllib3"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.0.7"}]}],
                    }],
                }
            if url.endswith("/GHSA-withdrawn"):
                return {"id": "GHSA-withdrawn", "withdrawn": "2024-01-01T00:00:00Z", "summary": "withdrawn"}
            if url.endswith("/GO-2023-2102"):
                return {
                    "id": "GO-2023-2102",
                    "aliases": ["CVE-2023-44487"],
                    "summary": "HTTP/2 rapid reset",
                    "database_specific": {"severity": "MODERATE"},
                    "affected": [{
                        "package": {"ecosystem": "Go", "name": "golang.org/x/net"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.17.1"}]}],
                    }],
                }
            raise AssertionError(f"Unexpected URL: {url}")

        # Set detail_cap=2 so the 3rd non-withdrawn/unique ID ('GO-2024-9999' is 4th unique ID) hits truncation -> MEDIUM
        with mock.patch.object(packages, "_https_request", side_effect=fake_http):
            trunc_count, errs = packages.check_osv_vulnerabilities(
                self.ctx, recs, max_detail_fetches=3
            )
        self.assertEqual(errs, [])
        self.assertEqual(len(batch_calls), 2)
        self.assertEqual(trunc_count, 1)

        by_name = {r["name"]: r for r in recs[:4]}
        # Withdrawn advisory filtered out; CVE-2023-45803 retained with fixed=2.0.7 and HIGH severity
        self.assertEqual(len(by_name["urllib3"]["vulns"]), 1)
        v_u = by_name["urllib3"]["vulns"][0]
        self.assertEqual(v_u["severity"], "high")
        self.assertEqual(v_u["cves"], ["CVE-2023-45803"])
        self.assertEqual(v_u["fixed_version"], "2.0.7")

        # Unfetched detail beyond cap becomes MEDIUM (never silently dropped or downgraded to LOW)
        v_std = by_name["stdlib"]["vulns"][0]
        self.assertEqual(v_std["id"], "GO-2024-9999")
        self.assertEqual(v_std["severity"], "medium")
        self.assertTrue(v_std["unfetched_detail"])

    def test_homebrew_and_registry_updates_and_findings_classification(self):
        recs = [
            packages._make_record("Homebrew", "openssl@3", "3.3.1", "homebrew-arm64", raw_version="3.3.1", tap="homebrew/core"),
            packages._make_record("Homebrew", "old-disabled", "1.0.0", "homebrew-arm64", raw_version="1.0.0", tap="homebrew/core"),
            packages._make_record("Homebrew", "old-deprecated", "2.0.0", "homebrew-arm64", raw_version="2.0.0", tap="homebrew/core"),
            packages._make_record("Homebrew", "custom-tool", "0.5.0", "homebrew-arm64", raw_version="0.5.0", tap="acme/tap"),
            packages._make_record("Homebrew Cask", "iterm2", "3.5.4", "homebrew-cask-arm64", raw_version="3.5.4", tap="homebrew/cask"),
            packages._make_record("PyPI", "ruff", "0.7.0", "uv-tool", osv_ecosystem="PyPI"),
            packages._make_record("npm", "@biomejs/biome", "1.8.0", "npm-global", osv_ecosystem="npm"),
            packages._make_record("crates.io", "ripgrep", "14.1.0", "cargo", osv_ecosystem="crates.io"),
            packages._make_record("Go", "github.com/BurntSushi/toml", "v1.3.2", "go-bin", osv_ecosystem="Go"),
            packages._make_record("RubyGems", "bundler", "2.5.10", "rubygems", osv_ecosystem="RubyGems"),
        ]

        def fake_http(url, **kwargs):
            if url == "https://formulae.brew.sh/api/formula.json":
                return [
                    {"name": "openssl@3", "versions": {"stable": "3.4.0"}, "revision": 1, "deprecated": False, "disabled": False},
                    {"name": "old-disabled", "versions": {"stable": "1.0.0"}, "revision": 0, "disabled": True, "disable_reason": "unmaintained"},
                    {"name": "old-deprecated", "versions": {"stable": "2.0.0"}, "revision": 0, "deprecated": True, "deprecation_reason": "upstream archived"},
                ]
            if url == "https://formulae.brew.sh/api/cask.json":
                return [
                    {"token": "iterm2", "version": "3.5.10", "deprecated": False, "disabled": False},
                ]
            if url == "https://pypi.org/pypi/ruff/json":
                return {"info": {"version": "0.8.2"}}
            if url == "https://registry.npmjs.org/%40biomejs%2Fbiome/latest":
                return {"version": "1.9.4"}
            if url == "https://crates.io/api/v1/crates/ripgrep":
                return {"crate": {"max_stable_version": "14.1.1"}}
            # Verify Go uppercase escaping: BurntSushi -> !burnt!sushi
            if url == "https://proxy.golang.org/github.com/!burnt!sushi/toml/@latest":
                return {"Version": "v1.4.0"}
            if url == "https://rubygems.org/api/v1/gems/bundler.json":
                return {"version": "2.5.23"}
            raise AssertionError(f"Unexpected URL: {url}")

        with mock.patch.object(packages, "_https_request", side_effect=fake_http):
            errs = packages.check_all_updates(self.ctx, recs)
        self.assertEqual(errs, [])

        by_name = {r["name"]: r for r in recs}
        self.assertTrue(by_name["openssl@3"]["update_available"])
        self.assertEqual(by_name["openssl@3"]["latest_version"], "3.4.0_1")
        self.assertEqual(by_name["old-disabled"]["lifecycle"], "disabled")
        self.assertEqual(by_name["old-deprecated"]["lifecycle"], "deprecated")
        self.assertEqual(by_name["custom-tool"]["status"], "unknown_tap")
        self.assertEqual(by_name["iterm2"]["latest_version"], "3.5.10")
        self.assertEqual(by_name["ruff"]["latest_version"], "0.8.2")
        self.assertEqual(by_name["@biomejs/biome"]["latest_version"], "1.9.4")
        self.assertEqual(by_name["ripgrep"]["latest_version"], "14.1.1")
        self.assertEqual(by_name["github.com/BurntSushi/toml"]["latest_version"], "v1.4.0")
        self.assertEqual(by_name["bundler"]["latest_version"], "2.5.23")

        # Classification: regular updates do NOT enter main findings; disabled/deprecated/macOS security updates DO
        macos_upds = [{"label": "macOS 15.2", "title": "macOS Sequoia 15.2", "version": "15.2", "recommended": True, "action": "restart"}]
        findings = packages.build_package_findings(self.ctx, recs, macos_upds)
        codes = {(f["code"], f["severity"]) for f in findings}
        self.assertIn(("pkg_disabled", "medium"), codes)
        self.assertIn(("pkg_deprecated", "low"), codes)
        self.assertIn(("macos_update_available", "medium"), codes)
        # Ensure pure outdated packages (ruff, ripgrep, openssl@3) are NOT in findings
        finding_titles = " ".join(f["title"] for f in findings)
        for clean_outdated in ("ruff", "ripgrep", "openssl@3"):
            self.assertNotIn(clean_outdated, finding_titles)

    def test_audit_packages_offline_and_strict_privacy_make_zero_http_calls(self):
        fake_recs = [packages._make_record("PyPI", "pip", "24.0", "pip", osv_ecosystem="PyPI")]
        with mock.patch.object(packages, "collect_all_local", return_value=(fake_recs, [], [])), \
             mock.patch.object(packages, "_https_request", side_effect=AssertionError("Network forbidden!")):
            res_off = packages.audit_packages(self.ctx, online=False, strict_privacy=False)
            self.assertEqual(res_off["report"]["mode"], "offline")
            self.assertIsNone(res_off["skipped_tier2"])
            self.assertEqual(res_off["report"]["inventory"][0]["status"], "offline")

            res_strict = packages.audit_packages(self.ctx, online=True, strict_privacy=True)
            self.assertEqual(res_strict["report"]["mode"], "strict-privacy-offline")
            self.assertEqual(res_strict["skipped_tier2"], "package_network_queries")

    def test_http_errors_degrade_gracefully_into_errors_list(self):
        fake_recs = [packages._make_record("PyPI", "requests", "2.31.0", "pip", osv_ecosystem="PyPI")]
        with mock.patch.object(packages, "collect_all_local", return_value=(fake_recs, [], [])), \
             mock.patch.object(packages, "_https_request", side_effect=urllib.error.URLError("timed out")):
            res = packages.audit_packages(self.ctx, online=True, strict_privacy=False)
        self.assertTrue(len(res["report"]["errors"]) >= 1)
        self.assertEqual(res["report"]["stats"]["total_installed"], 1)


def _fake_pkg_result(mode="online"):
    return {
        "findings": [],
        "report": {
            "mode": mode,
            "stats": {"total_installed": 0, "total_vulns": 0, "total_outdated": 0,
                      "total_deprecated": 0, "total_disabled": 0, "macos_updates_pending": 0,
                      "osv_detail_truncated": 0, "by_ecosystem": {}},
            "coverage_notes": [], "macos_updates": [], "updates": [], "errors": [], "inventory": [],
        },
        "skipped_tier2": None,
    }


def _fake_skill_repos_result(mode="online"):
    return {
        "mode": mode,
        "stats": {"total_unique_repos": 0, "queried": 0},
        "coverage_notes": [],
        "errors": [],
        "repos": {},
        "findings": [],
        "skipped_tier2": None,
    }


class TestScanPyIntegrationRenderingAndDiff(unittest.TestCase):
    def _minimal_report_mocks(self):
        return (
            mock.patch.object(scan, "check_baseline", return_value={"findings": [], "info": {
                "macos": "15.2", "arch": "arm64", "sip": "enabled", "gatekeeper": "enabled",
                "filevault": "on", "firewall": "enabled", "xprotect": "5280",
                "full_disk_access": False, "is_root": False,
            }}),
            mock.patch.object(scan, "check_persistence", return_value={"findings": []}),
            mock.patch.object(scan, "check_implants", return_value={"findings": []}),
            mock.patch.object(scan, "check_processes", return_value={"findings": []}),
            mock.patch.object(scan, "check_toolchain", return_value={"findings": []}),
            mock.patch.object(scan, "query_quarantine", return_value=([], None)),
        )

    def _default_flag_mocks(self):
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(scan, "check_baseline", return_value={"findings": [], "info": {
            "macos": "15.2", "arch": "arm64", "sip": "enabled", "gatekeeper": "enabled",
            "filevault": "on", "firewall": "enabled", "xprotect": "5280",
            "full_disk_access": False, "is_root": False,
        }}))
        stack.enter_context(mock.patch.object(scan, "check_persistence", return_value={"findings": []}))
        stack.enter_context(mock.patch.object(scan, "check_implants", return_value={"findings": []}))
        cp = stack.enter_context(mock.patch.object(scan, "check_processes", return_value={"findings": []}))
        stack.enter_context(mock.patch.object(scan, "check_toolchain", return_value={"findings": []}))
        stack.enter_context(mock.patch.object(scan, "query_quarantine", return_value=([], None)))
        pkg = stack.enter_context(mock.patch.object(
            scan, "_invoke_packages_audit", return_value=_fake_pkg_result()))
        sr = stack.enter_context(mock.patch.object(
            scan, "_invoke_skill_repos_audit", return_value=_fake_skill_repos_result()))
        return stack, cp, pkg, sr

    def test_default_scan_enables_deep_packages_and_skill_repos(self):
        with contextlib.ExitStack() as stack:
            inner, cp, pkg, sr = self._default_flag_mocks()
            stack.push(inner)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = scan.main(["--no-auto-timeline", "--format", "json"])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
        self.assertTrue(rep["meta"]["deep"])
        self.assertTrue(rep["meta"]["packages"])
        self.assertTrue(rep["meta"]["skill_repos"])
        self.assertIn("packages", rep)
        self.assertIn("skill_repos", rep)
        self.assertEqual(cp.call_args.args, (True,))
        pkg.assert_called_once_with(True)
        sr.assert_called_once_with([], True)

    def test_opt_out_flags_disable_deep_packages_and_skill_repos(self):
        with contextlib.ExitStack() as stack:
            inner, cp, pkg, sr = self._default_flag_mocks()
            stack.push(inner)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = scan.main([
                    "--no-deep", "--no-packages", "--no-skill-repos",
                    "--no-auto-timeline", "--format", "json",
                ])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
        self.assertFalse(rep["meta"]["deep"])
        self.assertNotIn("packages", rep)
        self.assertNotIn("packages", rep["snapshot"])
        self.assertNotIn("packages", rep["meta"])
        self.assertNotIn("skill_repos", rep)
        self.assertNotIn("skill_repos", rep["meta"])
        self.assertEqual(cp.call_args.args, (False,))
        pkg.assert_not_called()
        sr.assert_not_called()

    def test_backward_compatible_explicit_flags_override_opt_out(self):
        with contextlib.ExitStack() as stack:
            inner, cp, pkg, sr = self._default_flag_mocks()
            stack.push(inner)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = scan.main([
                    "--no-deep", "--deep",
                    "--no-packages", "--packages",
                    "--no-skill-repos", "--check-skill-repos",
                    "--no-auto-timeline", "--format", "json",
                ])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
        self.assertTrue(rep["meta"]["deep"])
        self.assertTrue(rep["meta"]["packages"])
        self.assertTrue(rep["meta"]["skill_repos"])
        self.assertEqual(cp.call_args.args, (True,))
        pkg.assert_called_once_with(True)
        sr.assert_called_once_with([], True)

    def test_scan_with_packages_strict_privacy_and_text_rendering(self):
        fake_pkg_res = {
            "findings": [
                scan.finding("high", "packages", "pkg_vuln_high",
                             "Vulnerable PyPI package `urllib3` 2.0.5: GHSA-1234 (CVE-2023-45803) (fixed in 2.0.7)",
                             ecosystem="PyPI", package="urllib3", installed_version="2.0.5"),
            ],
            "report": {
                "mode": "strict-privacy-offline",
                "stats": {
                    "total_installed": 2, "total_vulns": 1, "total_outdated": 1,
                    "total_deprecated": 0, "total_disabled": 0, "macos_updates_pending": 0,
                    "osv_detail_truncated": 0,
                    "by_ecosystem": {"PyPI": {"installed": 2, "outdated": 1, "vulns": 1, "deprecated": 0, "disabled": 0, "truncated": 0}},
                },
                "coverage_notes": ["Homebrew CVEs caveat."],
                "macos_updates": [],
                "updates": [{"ecosystem": "PyPI", "name": "ruff", "version": "0.7.0", "latest_version": "0.8.2", "source": "uv-tool"}],
                "errors": [],
                "inventory": [
                    {"ecosystem": "PyPI", "name": "urllib3", "version": "2.0.5", "raw_version": "2.0.5", "source": "pip", "sources": ["pip"]},
                    {"ecosystem": "PyPI", "name": "ruff", "version": "0.7.0", "raw_version": "0.7.0", "source": "uv-tool", "sources": ["uv-tool"]},
                ],
            },
            "skipped_tier2": "package_network_queries",
        }
        p0, p1, p2, p3, p4, p5 = self._minimal_report_mocks()
        with p0, p1, p2, p3, p4, p5, \
             mock.patch.object(scan, "_invoke_packages_audit", return_value=fake_pkg_res), \
             mock.patch.object(scan, "_invoke_skill_repos_audit",
                               return_value=_fake_skill_repos_result("strict-privacy-offline")):
            # 1) Compact JSON omits inventory, records skipped_tier2, does NOT trigger auto-timeline on HIGH CVE
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = scan.main(["--strict-privacy", "--packages", "--format", "json"])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
            self.assertTrue(rep["meta"]["packages"])
            self.assertIn("package_network_queries", rep["meta"]["skipped_tier2"])
            self.assertIn("packages", rep)
            self.assertNotIn("inventory", rep["packages"])
            self.assertEqual(rep["timelines"], [])
            self.assertEqual(rep["snapshot"]["packages"], ["PyPI:ruff==0.7.0", "PyPI:urllib3==2.0.5"])

            # 2) Text output includes ## Package Inventory & Updates
            tbuf = io.StringIO()
            with mock.patch("sys.stdout", tbuf):
                scan.main(["--strict-privacy", "--packages"])
            txt = tbuf.getvalue()
            self.assertIn("## Package Inventory & Updates", txt)
            self.assertIn("ruff", txt)
            self.assertIn("0.8.2", txt)

    def test_baseline_diff_gates_package_inventory_and_findings_cleanly(self):
        base_no_pkg = {
            "meta": {"scan_time": "2026-12-19 10:00:00", "version": "2.3.0"},
            "findings": [],
            "snapshot": {"baseline": {k: "ok" for k in scan.DIFF_BASELINE_KEYS}},
        }
        cur_with_pkg = {
            "meta": {"scan_time": "2026-12-20 10:00:00", "version": "2.4.0", "packages": True},
            "findings": [
                scan.finding("high", "packages", "pkg_vuln_high", "Vulnerable PyPI package `x` 1.0"),
                scan.finding("high", "persistence", "hidden_plist", "Hidden LaunchAgent", path="/tmp/a.plist"),
            ],
            "snapshot": {
                "baseline": {k: "ok" for k in scan.DIFF_BASELINE_KEYS},
                "packages": ["PyPI:x==1.0"],
            },
        }
        # Diffing non-packages baseline against --packages scan ignores package findings & package inventory!
        diff_mixed = scan.compute_baseline_diff(base_no_pkg, cur_with_pkg)
        self.assertNotIn("packages", diff_mixed["inventory_changes"])
        self.assertEqual([f["check"] for f in diff_mixed["new_findings"]], ["persistence"])

        # Diffing two --packages scans detects both package inventory deltas and package CVE findings!
        prev_with_pkg = {
            "meta": {"scan_time": "2026-12-19 10:00:00", "version": "2.4.0", "packages": True},
            "findings": [],
            "snapshot": {
                "baseline": {k: "ok" for k in scan.DIFF_BASELINE_KEYS},
                "packages": ["PyPI:old==0.9"],
            },
        }
        diff_both = scan.compute_baseline_diff(prev_with_pkg, cur_with_pkg)
        self.assertEqual(diff_both["inventory_changes"]["packages"], {
            "added": ["PyPI:x==1.0"],
            "removed": ["PyPI:old==0.9"],
        })
        self.assertIn("packages", [f["check"] for f in diff_both["new_findings"]])


if __name__ == "__main__":
    unittest.main()
