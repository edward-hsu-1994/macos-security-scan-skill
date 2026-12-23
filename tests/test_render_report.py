"""Unit, integration, privacy-boundary, and determinism tests for scripts/render_report.py."""

from __future__ import annotations

import ast
import contextlib
import copy
import hashlib
import io
import html
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RENDER_PATH = SCRIPTS / "render_report.py"
FIXTURE_SCAN = ROOT / "tests" / "fixtures" / "report_example_scan.json"
FIXTURE_TRIAGE = ROOT / "tests" / "fixtures" / "report_example_triage.json"
EXAMPLE_HTML = ROOT / "report-example.html"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import render_report as rr  # noqa: E402
import scan  # noqa: E402

SECRETS = [
    "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4",
    "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789",
    "AKIA" + "ABCDEFGHIJKLMNOP",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
]


def minimal_scan(findings=None, **overrides):
    doc = {
        "meta": {
            "version": "2.7.0", "scan_time": "2026-01-01 00:00:00", "duration_s": 1.0,
            "hostname": "host.example", "user": "tester", "strict_privacy": False,
            "deep": True, "since_days": 14, "skipped_tier2": [], "blocked_sensitive_reads": 0,
            "packages": True, "packages_mode": "offline",
            "skill_repos": True, "skill_repos_mode": "offline",
        },
        "summary": {"high": 0, "medium": 0, "low": 0},
        "findings": findings or [],
        "baseline": {"info": {
            "macos": "15.4", "arch": "arm64", "sip": "enabled", "gatekeeper": "enabled",
            "filevault": "on", "firewall": "enabled", "xprotect": "5380",
            "full_disk_access": True, "is_root": False, "auto_login_enabled": False,
            "managed_preference_domains": [], "active_proxies": {},
            "custom_admin_root_cas": [], "active_system_extensions": [],
        }},
        "persistence": {"stats": {}, "recent_persistence": []},
        "implants": {"stats": {}},
        "processes": {"stats": {}},
        "toolchain": {"stats": {}, "agent_skills": []},
        "timelines": [],
        "recent_installers": [],
        "recent_installers_summary": {},
        "recent_installers_error": None,
        "recent_quarantined_apps": [],
    }
    doc.update(overrides)
    return doc


def minimal_triage(**overrides):
    doc = {"schema_version": 1, "language": "en"}
    doc.update(overrides)
    return doc


def finding_doc(severity="medium", title="Example finding", code="code_a", check="baseline",
                path="/tmp/example.txt", **extra):
    f = {"severity": severity, "check": check, "code": code, "title": title}
    if path is not None:
        f["path"] = path
    f.update(extra)
    f["finding_key"] = scan.finding_key(f)
    return f


def load_fixture():
    return json.loads(FIXTURE_SCAN.read_text(encoding="utf-8")), json.loads(FIXTURE_TRIAGE.read_text(encoding="utf-8"))


def run_cli(args, stdin_bytes=None, env=None):
    proc_env = dict(os.environ)
    if env:
        proc_env.update(env)
    return subprocess.run(
        [sys.executable, str(RENDER_PATH)] + list(args),
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=proc_env,
    )


def render_doc(scan_doc, triage=None, fmt="html", lang="en", title=None):
    args = [sys.executable, str(RENDER_PATH), "--format", fmt, "--lang", lang]
    if title is not None:
        args += ["--title", title]
    with tempfile.TemporaryDirectory() as d:
        if triage is not None:
            tp = Path(d) / "triage.json"
            tp.write_text(json.dumps(triage), encoding="utf-8")
            args += ["--triage-json", str(tp)]
        proc = subprocess.run(
            args,
            input=json.dumps(scan_doc).encode("utf-8"),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    if proc.returncode != 0:
        raise AssertionError(proc.stderr.decode("utf-8", "replace"))
    return proc.stdout.decode("utf-8")


def _walk_shuffle(value):
    if isinstance(value, dict):
        return {k: _walk_shuffle(value[k]) for k in reversed(list(value.keys()))}
    if isinstance(value, list):
        return [_walk_shuffle(v) for v in reversed(value)]
    return value


class _IdCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.tags = []
        self.scripts = []
        self.attrs = []
        self._script = None

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        self.tags.append(tag)
        self.attrs.append((tag, d))
        if "id" in d:
            self.ids.append(d["id"])
        if tag == "script":
            self._script = []

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._script is not None:
            self.scripts.append("".join(self._script))
            self._script = None


def html_section(html_doc, sid):
    marker = '<section id="%s"' % sid
    start = html_doc.index(marker)
    nxt = re.search(r'<section id=|</main>', html_doc[start + 1:])
    end = start + 1 + (nxt.start() if nxt else len(html_doc))
    return html_doc[start:end]


class TestLocalization(unittest.TestCase):
    def test_dictionary_key_sets_match_and_required_labels(self):
        en = rr.LABELS["en"]
        zh = rr.LABELS["zh-TW"]
        self.assertEqual(set(en), set(zh))
        required = {
            "report_title", "verdict_label", "verdict_clean", "verdict_review", "verdict_compromised",
            "confidence", "confidence_high", "confidence_medium", "confidence_low",
            "credentials_opened", "coverage", "baseline_diff",
            "section_1", "section_2", "section_3", "section_4", "section_5",
            "section_6", "section_7", "control", "status", "assessment",
            "enabled", "disabled", "on", "off", "yes", "no", "unknown", "all",
            "search_placeholder", "copy", "copied", "copy_failed", "evidence",
            "triage_assessment", "recommended_action", "immediate_remediation",
            "credential_rotation", "optional_hardening", "none", "not_applicable",
            "osv_homebrew_caveat", "read_only_boundary",
        }
        self.assertTrue(required <= set(en))
        exact = {
            "report_title": ("macOS Security Scan Report", "macOS 資安掃描報告"),
            "verdict_label": ("Verdict", "判定"),
            "verdict_clean": ("No Compromise Detected", "未偵測到入侵跡象"),
            "verdict_review": ("Needs Manual Review", "需要人工複核"),
            "verdict_compromised": ("Likely Compromised", "疑似已遭入侵"),
            "credentials_opened": ("Credentials Opened", "已開啟憑證檔案"),
            "coverage": ("Scan Coverage", "掃描涵蓋範圍"),
            "baseline_diff": ("Baseline Diff", "系統基線差異"),
            "section_1": ("1. System Security Baseline", "1. 系統安全基線"),
            "section_2": ("2. Findings", "2. 異常與注意事項"),
            "section_3": ("3. Agent Skills & GitHub Provenance", "3. Agent Skills 與 GitHub 來源"),
            "section_4": ("4. Package Inventory & Updates", "4. 套件盤點與更新"),
            "section_5": ("5. Timeline & Recent Context", "5. 時間軸與近期脈絡"),
            "section_6": ("6. Recommended Next Steps", "6. 建議後續步驟"),
            "section_7": ("7. Incident Response & Containment Guide", "7. 事件應變與遏制指南"),
            "copy": ("Copy path", "複製路徑"),
            "copied": ("Copied", "已複製"),
            "copy_failed": ("Copy failed", "複製失敗"),
        }
        for key, (en_val, zh_val) in exact.items():
            self.assertEqual(en[key], en_val, key)
            self.assertEqual(zh[key], zh_val, key)

    def test_every_label_is_translated_nonempty(self):
        en, zh = rr.LABELS["en"], rr.LABELS["zh-TW"]
        for key in en:
            self.assertTrue(en[key].strip(), key)
            self.assertTrue(zh[key].strip(), key)

    def test_zh_tw_report_translates_standard_labels_but_keeps_tokens(self):
        scan_doc = minimal_scan([finding_doc(severity="high")])
        md = render_doc(scan_doc, fmt="markdown", lang="zh-TW")
        self.assertIn("macOS 資安掃描報告", md)
        self.assertIn("需要人工複核", md)
        self.assertIn("HIGH: 1 | MEDIUM: 0 | LOW: 0", md)
        self.assertIn("2. 異常與注意事項", md)
        self.assertNotIn("2. Findings", md)
        self.assertIn("[!WARNING]", md)

    def test_triage_language_mismatch_rejected(self):
        scan_doc = minimal_scan()
        triage = minimal_triage(language="zh-TW")
        with self.assertRaises(rr.ReportError) as ctx:
            rr.validate_triage_document(triage, "en")
        self.assertEqual(ctx.exception.code, 4)


class TestStrictJsonAndValidation(unittest.TestCase):
    def test_reject_duplicate_keys_and_constants(self):
        with self.assertRaises(rr.JsonContractError) as ctx:
            json.loads('{"a":1,"a":2}', object_pairs_hook=rr.reject_duplicate_object_keys)
        self.assertEqual(str(ctx.exception), "duplicate object key")
        with self.assertRaises(rr.JsonContractError):
            json.loads('{"a":{"b":1,"b":2}}', object_pairs_hook=rr.reject_duplicate_object_keys)
        with self.assertRaises(rr.JsonContractError):
            json.loads('{"a":NaN}', parse_constant=rr.reject_json_constant)
        with self.assertRaises(rr.JsonContractError):
            json.loads('{"a":Infinity}', parse_constant=rr.reject_json_constant)

    def test_validate_scan_required_shapes_and_severity(self):
        bad_docs = [
            [],
            {"meta": {}, "baseline": {"info": {}}},
            {"meta": {}, "baseline": {}, "findings": []},
            {"meta": {}, "baseline": {"info": {}}, "findings": [{"severity": "info", "check": "a", "code": "b", "title": "c"}]},
            {"meta": {}, "baseline": {"info": {}}, "findings": [{"severity": "low", "check": 1, "code": "b", "title": "c"}]},
        ]
        for doc in bad_docs:
            with self.assertRaises(rr.ReportError) as ctx:
                rr.validate_scan_document(doc)
            self.assertEqual(ctx.exception.code, 4)

    def test_case_insensitive_severity_normalized(self):
        scan_doc = minimal_scan([finding_doc(severity="MeDiUm")])
        rr.validate_scan_document(scan_doc)
        view = rr.normalize_report(scan_doc, None, "en", None)
        self.assertEqual(view["counts"]["MEDIUM"], 1)
        self.assertEqual(view["findings"][0]["severity"], "MEDIUM")

    def test_mismatched_finding_key_rejected(self):
        f = finding_doc()
        f["finding_key"] = "f_" + "0" * 64
        doc = minimal_scan([f])
        with self.assertRaises(rr.ReportError) as ctx:
            rr.validate_scan_document(doc)
        self.assertEqual(ctx.exception.code, 4)

    def test_old_scan_without_keys_accepted(self):
        f = finding_doc()
        f.pop("finding_key")
        rr.validate_scan_document(minimal_scan([f]))
        view = rr.normalize_report(minimal_scan([f]), None, "en", None)
        self.assertEqual(view["findings"][0]["finding_key"], scan.finding_key(f))

    def test_triage_schema_strictness(self):
        good = {
            "schema_version": 1, "language": "en", "verdict": "Needs Manual Review",
            "confidence": "Medium", "verdict_summary": "Summary.",
            "confidence_reason": "Reason.", "suspected_compromise_time": "None identified",
            "finding_assessments": [{
                "finding_key": "f_" + "a" * 64, "disposition": "needs_review",
                "assessment": "Assessed.", "recommended_action": "Review.",
            }],
            "recommended_next_steps": {
                "immediate_remediation": ["Do this."],
                "credential_rotation": ["Rotate."],
                "optional_hardening": ["Harden."],
            },
        }
        rr.validate_triage_document(good, "en")
        mutations = [
            {"schema_version": True},
            {"schema_version": 2},
            {"language": "fr"},
            {"verdict": "Compromised"},
            {"confidence": "Very High"},
            {"verdict_summary": ""},
            {"verdict_summary": "x" * 1201},
            {"confidence_reason": None},
            {"unknown": 1},
            {"finding_assessments": [{"finding_key": "abc", "assessment": "x"}]},
            {"finding_assessments": [{"finding_key": "f_" + "a" * 64, "assessment": "x", "disposition": "bad"}]},
            {"finding_assessments": [{"finding_key": "f_" + "a" * 64, "assessment": "x", "extra": 1}]},
            {"finding_assessments": [
                {"finding_key": "f_" + "a" * 64, "assessment": "x"},
                {"finding_key": "f_" + "a" * 64, "assessment": "y"},
            ]},
            {"finding_assessments": [{"finding_key": "f_" + "a" * 64}]},
            {"finding_assessments": "nope"},
            {"recommended_next_steps": []},
            {"recommended_next_steps": {"immediate_remediation": ["x"], "extra": []}},
            {"recommended_next_steps": {"immediate_remediation": [""]}},
            {"recommended_next_steps": {"immediate_remediation": ["x" * 1001]}},
            {"recommended_next_steps": {"immediate_remediation": ["x"] * 21}},
        ]
        for mut in mutations:
            doc = copy.deepcopy(good)
            doc.update(mut)
            with self.assertRaises(rr.ReportError, msg=repr(mut)) as ctx:
                rr.validate_triage_document(doc, "en")
            self.assertEqual(ctx.exception.code, 4)


class TestFindingKeysAndNormalization(unittest.TestCase):
    def test_finding_key_invariance_and_sensitivity(self):
        base = {"check": "persistence", "code": "x", "path": "/a", "title": "T",
                "severity": "low", "time_epoch": 1, "detail": {"b": 2, "a": 1}}
        key = rr.finding_key(base)
        self.assertRegex(key, r"^f_[0-9a-f]{64}$")
        self.assertEqual(key, rr.finding_key(dict(base)))
        self.assertEqual(key, rr.finding_key({**base, "severity": "high", "time_epoch": 99, "detail": {"z": 1}}))
        self.assertEqual(key, scan.finding_key(base))
        for field, val in (("check", "other"), ("code", "y"), ("path", "/b"), ("title", "U")):
            changed = dict(base)
            changed[field] = val
            self.assertNotEqual(key, rr.finding_key(changed), field)

    def test_ordering_independent_of_input_order_and_summary(self):
        f1 = finding_doc(severity="low", code="low_a")
        f2 = finding_doc(severity="high", code="high_b")
        f3 = finding_doc(severity="medium", code="med_c")
        doc_a = minimal_scan([f1, f2, f3])
        doc_b = minimal_scan([f3, f1, f2])
        doc_b["summary"] = {"high": 99, "medium": 99, "low": 99}
        view_a = rr.normalize_report(doc_a, None, "en", None)
        view_b = rr.normalize_report(doc_b, None, "en", None)
        self.assertEqual([f["code"] for f in view_a["findings"]], ["high_b", "med_c", "low_a"])
        self.assertEqual([f["code"] for f in view_b["findings"]], ["high_b", "med_c", "low_a"])
        self.assertEqual(view_a["counts"], {"HIGH": 1, "MEDIUM": 1, "LOW": 1})

    def test_verdict_and_confidence_defaults(self):
        clean = rr.normalize_report(minimal_scan([]), None, "en", None)
        self.assertEqual(clean["verdict_key"], "clean")
        self.assertEqual(clean["confidence"], "Medium")
        low_only = rr.normalize_report(minimal_scan([finding_doc(severity="low")]), None, "en", None)
        self.assertEqual(low_only["verdict_key"], "clean")
        medium = rr.normalize_report(minimal_scan([finding_doc(severity="medium")]), None, "en", None)
        self.assertEqual(medium["verdict_key"], "review")
        self.assertNotEqual(medium["verdict_key"], "compromised")
        self.assertNotEqual(medium["confidence"], "High")
        strict = minimal_scan([])
        strict["meta"]["strict_privacy"] = True
        self.assertEqual(rr.normalize_report(strict, None, "en", None)["confidence"], "Low")
        no_fda = minimal_scan([])
        no_fda["baseline"]["info"]["full_disk_access"] = False
        self.assertEqual(rr.normalize_report(no_fda, None, "en", None)["confidence"], "Low")
        no_fda["baseline"]["info"]["full_disk_access"] = None
        self.assertEqual(rr.normalize_report(no_fda, None, "en", None)["confidence"], "Low")
        err = minimal_scan([])
        err["packages"] = {"mode": "error", "errors": [{"source": "x", "error": "boom"}]}
        self.assertEqual(rr.normalize_report(err, None, "en", None)["confidence"], "Low")
        skipped = minimal_scan([])
        skipped["meta"]["skipped_tier2"] = ["shell history"]
        self.assertEqual(rr.normalize_report(skipped, None, "en", None)["confidence"], "Low")

    def test_triage_overrides_judgment_only(self):
        f = finding_doc(severity="high")
        triage = minimal_triage(
            verdict="Likely Compromised", confidence="High",
            verdict_summary="Custom summary.", confidence_reason="Custom reason.",
            finding_assessments=[{
                "finding_key": f["finding_key"], "disposition": "malicious",
                "assessment": "Custom assessment.", "recommended_action": "Custom action.",
            }],
        )
        view = rr.normalize_report(minimal_scan([f]), triage, "en", None)
        self.assertEqual(view["verdict_key"], "compromised")
        self.assertEqual(view["confidence"], "High")
        self.assertEqual(view["summary"], "Custom summary.")
        self.assertEqual(view["reason"], "Custom reason.")
        self.assertEqual(view["counts"], {"HIGH": 1, "MEDIUM": 0, "LOW": 0})
        rendered = view["findings"][0]
        self.assertEqual(rendered["assessment"], "Custom assessment.")
        self.assertEqual(rendered["recommended_action"], "Custom action.")
        self.assertEqual(rendered["disposition_label"], "Malicious")

    def test_stale_triage_warning_and_duplicate_identity(self):
        f = finding_doc(severity="medium", title="Dup", code="dup", path="/same")
        f_dup = dict(f)
        stale_key = "f_" + "b" * 64
        triage = minimal_triage(finding_assessments=[
            {"finding_key": stale_key, "assessment": "Stale."},
            {"finding_key": f["finding_key"], "assessment": "Shared assessment."},
        ])
        scan_doc = minimal_scan([f, f_dup])
        view = rr.normalize_report(scan_doc, triage, "en", None)
        self.assertEqual(view["counts"]["MEDIUM"], 2)
        self.assertEqual(len(view["findings"]), 2)
        self.assertTrue(all(x["assessment"] == "Shared assessment." for x in view["findings"]))
        self.assertTrue(any("1 triage assessments did not match this scan" in w for w in view["warnings"]))
        md = rr.render_markdown(view)
        self.assertIn("1 triage assessments did not match this scan", md)

    def test_recomputed_counts_win_over_scan_summary(self):
        doc = minimal_scan([finding_doc(severity="high")])
        doc["summary"] = {"high": 0, "medium": 5, "low": 9}
        html_doc = rr.render_html(rr.normalize_report(doc, None, "en", None))
        self.assertIn('<div class="kpi-label">HIGH</div><div class="kpi-value">1</div>', html_doc)
        self.assertIn("HIGH (1)", html_doc)
        self.assertIn("MEDIUM (0)", html_doc)


class TestCliAndIo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_version_and_usage_errors(self):
        p = run_cli(["--version"])
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.decode().strip(), "2.7.0")
        self.assertEqual(run_cli(["--format", "pdf"]).returncode, 2)
        self.assertEqual(run_cli(["--lang", "fr"]).returncode, 2)
        self.assertEqual(run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", "-"]).returncode, 2)
        self.assertEqual(run_cli(["--scan-json", str(FIXTURE_SCAN), "--title", ""]).returncode, 2)
        self.assertEqual(run_cli(["--scan-json", str(FIXTURE_SCAN), "--title", "x" * 121]).returncode, 2)

    def test_stdin_stdout_both_formats_and_languages(self):
        data = FIXTURE_SCAN.read_bytes()
        for fmt in ("html", "markdown"):
            for lang in ("en", "zh-TW"):
                p = run_cli(["--format", fmt, "--lang", lang], stdin_bytes=data)
                self.assertEqual(p.returncode, 0, p.stderr.decode())
                self.assertTrue(p.stdout.endswith(b"\n"))
                self.assertFalse(p.stdout.endswith(b"\n\n"))
                self.assertNotIn(b"\xef\xbb\xbf", p.stdout)
                p.stdout.decode("utf-8")

    def test_file_inputs_and_output_roundtrip(self):
        out = self.dir / "report.html"
        p = run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(FIXTURE_TRIAGE),
                     "--format", "html", "--output", str(out)])
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assertEqual(p.stdout, b"")
        data = out.read_bytes()
        self.assertTrue(data.endswith(b"\n"))
        self.assertEqual(data.count(b"\n"), data.rstrip(b"\n").count(b"\n") + 1)
        out_md = self.dir / "report.md"
        p = run_cli(["--scan-json", str(FIXTURE_SCAN), "--format", "markdown", "--output", str(out_md)])
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assertTrue(out_md.read_text(encoding="utf-8").startswith("# "))

    def test_input_errors_exit_codes_and_no_partial_output(self):
        out = self.dir / "out.html"
        self.assertEqual(run_cli(["--scan-json", str(self.dir / "missing.json"), "--output", str(out)]).returncode, 3)
        self.assertFalse(out.exists())
        bad = self.dir / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        self.assertEqual(run_cli(["--scan-json", str(bad), "--output", str(out)]).returncode, 4)
        dup = self.dir / "dup.json"
        dup.write_text('{"meta": {}, "meta": {}, "baseline": {"info": {}}, "findings": []}', encoding="utf-8")
        self.assertEqual(run_cli(["--scan-json", str(dup)]).returncode, 4)
        nan = self.dir / "nan.json"
        nan.write_text('{"meta": {}, "baseline": {"info": {}}, "findings": [], "x": NaN}', encoding="utf-8")
        self.assertEqual(run_cli(["--scan-json", str(nan)]).returncode, 4)
        binary = self.dir / "bin.json"
        binary.write_bytes(b"\xff\xfe\x00")
        self.assertEqual(run_cli(["--scan-json", str(binary)]).returncode, 4)
        self.assertEqual(run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(bad)]).returncode, 4)
        self.assertFalse(out.exists())

    def test_oversized_input_rejected(self):
        with open(FIXTURE_SCAN, "rb") as fh:
            with self.assertRaises(rr.ReportError) as ctx:
                rr.read_json_document(str(FIXTURE_SCAN), kind="scan", max_bytes=10)
        self.assertEqual(ctx.exception.code, 3)

    def test_output_errors_exit_5(self):
        data = FIXTURE_SCAN.read_bytes()
        self.assertEqual(run_cli(["--format", "html", "--output", str(self.dir / "bad.txt")], stdin_bytes=data).returncode, 5)
        self.assertEqual(run_cli(["--format", "markdown", "--output", str(self.dir / "bad.html")], stdin_bytes=data).returncode, 5)
        self.assertEqual(run_cli(["--format", "html", "--output", str(self.dir / "nope" / "x.html")], stdin_bytes=data).returncode, 5)
        self.assertEqual(run_cli(["--format", "html", "--output", str(self.dir / "secret-out.html")], stdin_bytes=data).returncode, 5)
        self.assertFalse((self.dir / "secret-out.html").exists())

    def test_sensitive_paths_direct_symlink_and_case_refused(self):
        scan_copy = self.dir / "scan.json"
        scan_copy.write_bytes(FIXTURE_SCAN.read_bytes())
        secret_input = self.dir / "secret-scan.json"
        secret_input.write_bytes(FIXTURE_SCAN.read_bytes())
        self.assertEqual(run_cli(["--scan-json", str(secret_input)]).returncode, 3)
        upper = self.dir / "SECRET-scan.json"
        self.assertEqual(run_cli(["--scan-json", str(upper)]).returncode, 3)
        link = self.dir / "innocent-link.json"
        os.symlink(str(secret_input), str(link))
        self.assertEqual(run_cli(["--scan-json", str(link)]).returncode, 3)
        triage_link = self.dir / "innocent-triage.json"
        secret_triage = self.dir / "secret-triage.json"
        secret_triage.write_bytes(FIXTURE_TRIAGE.read_bytes())
        os.symlink(str(secret_triage), str(triage_link))
        self.assertEqual(run_cli(["--scan-json", str(scan_copy), "--triage-json", str(triage_link)]).returncode, 3)
        out_link = self.dir / "innocent-out.html"
        os.symlink(str(self.dir / "secret-target.html"), str(out_link))
        self.assertEqual(run_cli(["--scan-json", str(scan_copy), "--output", str(out_link)]).returncode, 5)

    def test_input_output_alias_refused(self):
        same = self.dir / "report.html"
        same.write_bytes(FIXTURE_SCAN.read_bytes())
        p = run_cli(["--scan-json", str(same), "--output", str(same)])
        self.assertEqual(p.returncode, 5)
        self.assertEqual(same.read_bytes(), FIXTURE_SCAN.read_bytes())

    def test_bom_accepted_and_title_trimmed(self):
        data = b"\xef\xbb\xbf" + FIXTURE_SCAN.read_bytes()
        p = run_cli(["--format", "html", "--title", "  Custom title  "], stdin_bytes=data)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assertIn("<title>Custom title</title>", p.stdout.decode())


class TestHtmlContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scan_doc, triage = load_fixture()
        cls.view = rr.normalize_report(scan_doc, triage, "en", "macOS Security Scan Report (Anonymized Example)")
        cls.html = rr.render_html(cls.view)

    def test_section_order_and_required_ids(self):
        p = _IdCollector()
        p.feed(self.html)
        ordered = [i for i in p.ids if i in {
            "security-report", "report-header", "kpis", "coverage", "baseline-diff",
            "section-1-baseline", "section-2-findings", "finding-search", "triage-warnings",
            "priority-findings", "low-details", "finding-empty", "finding-truncation",
            "section-3-skills", "section-4-packages", "section-5-timeline",
            "section-6-next-steps", "section-7-incident-response",
        }]
        expected_core = [
            "security-report", "report-header", "kpis", "coverage", "baseline-diff",
            "section-1-baseline", "section-2-findings", "finding-search", "triage-warnings",
            "priority-findings", "low-details", "finding-empty", "finding-truncation",
            "section-3-skills", "section-4-packages", "section-5-timeline", "section-6-next-steps",
        ]
        self.assertEqual(ordered[:len(expected_core)], expected_core)
        self.assertNotIn("section-7-incident-response", ordered)

    def test_zero_data_keeps_sections_and_standard_messages(self):
        html_doc = render_doc(minimal_scan([]))
        p = _IdCollector()
        p.feed(html_doc)
        for sid in ("kpis", "coverage", "section-1-baseline", "section-2-findings",
                    "section-3-skills", "section-4-packages", "section-5-timeline", "section-6-next-steps"):
            self.assertIn(sid, p.ids)
        self.assertNotIn("baseline-diff", p.ids)
        self.assertNotIn("section-7-incident-response", p.ids)
        self.assertIn("No suspicious or notable findings were reported.", html_doc)
        self.assertIn("No installed Agent Skills were discovered.", html_doc)
        self.assertIn("Skipped: --no-packages disabled package inventory, vulnerability, and update auditing.", html_doc)
        self.assertIn("Skipped: --no-skill-repos disabled GitHub provenance checks.", html_doc)
        self.assertIn("No ±30m timeline was triggered; recent context is summarized above.", html_doc)
        self.assertIn("No recent persistence items, installer downloads, or quarantined apps were reported.", html_doc)
        self.assertIn("HIGH (0)", html_doc)
        self.assertIn("All (0)", html_doc)

    def test_opt_out_and_diff_slots(self):
        doc = minimal_scan([])
        doc["packages"] = {"mode": "offline", "stats": {}, "coverage_notes": [], "macos_updates": [], "updates": [], "errors": []}
        doc["skill_repos"] = {"mode": "offline", "stats": {}, "coverage_notes": [], "errors": [], "repos": {}}
        doc["diff"] = {"previous_scan_time": "2026-01-01 00:00:00", "previous_version": "2.7.0",
                       "has_changes": False, "baseline_changes": {}, "new_findings": [],
                       "resolved_findings": [], "inventory_changes": {}}
        html_doc = render_doc(doc)
        p = _IdCollector()
        p.feed(html_doc)
        idx = p.ids.index("baseline-diff")
        self.assertEqual(p.ids[idx - 1], "coverage")
        self.assertEqual(p.ids[idx + 1], "section-1-baseline")
        self.assertIn("No changes detected since the previous baseline.", html_doc)
        doc2 = minimal_scan([])
        doc2["diff"] = {"error": "Could not load baseline"}
        p = _IdCollector()
        p.feed(render_doc(doc2))
        self.assertEqual(p.ids[p.ids.index("baseline-diff") + 1], "section-1-baseline")

    def test_compromised_section7_appears_last(self):
        triage = minimal_triage(verdict="Likely Compromised")
        html_doc = render_doc(minimal_scan([]), triage=triage)
        p = _IdCollector()
        p.feed(html_doc)
        self.assertIn("section-7-incident-response", p.ids)
        self.assertGreater(p.ids.index("section-7-incident-response"), p.ids.index("section-6-next-steps"))
        self.assertIn("Contain before cleanup", html_doc)

    def test_escaping_xss_and_copy_roundtrip(self):
        payload = '</script><script>alert(1)</script><img src=x onerror=alert(1)>"\'<!--'
        title_payload = '<svg onload=alert(1)> & "quoted"'
        path_payload = '/tmp/x"><script>alert(2)</script>&copy=1'
        f = finding_doc(severity="high", title=payload, code="xss", path=path_payload,
                        detail={"payload": payload, "quote": 'a"b\'c'})
        triage = minimal_triage(
            verdict="Needs Manual Review",
            verdict_summary=payload,
            confidence_reason=payload,
            finding_assessments=[{"finding_key": f["finding_key"], "assessment": payload,
                                  "recommended_action": payload}],
            recommended_next_steps={"immediate_remediation": [payload]},
        )
        scan_doc = minimal_scan([f])
        html_doc = render_doc(scan_doc, triage=triage, title=title_payload)
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertNotIn("<img src=x", html_doc)
        self.assertNotIn("<svg onload", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)
        p = _IdCollector()
        p.feed(html_doc)
        self.assertEqual(len(p.scripts), 1)
        self.assertNotIn("alert(", p.scripts[0])
        for tag, attrs in p.attrs:
            for key in ("href", "src"):
                if key in attrs:
                    self.assertNotRegex(attrs[key], r"^(https?:|file:|javascript:)")
        copy_attrs = [d["data-copy"] for tag, d in p.attrs if "data-copy" in d]
        self.assertEqual(copy_attrs, [path_payload])
        # Title is escaped in both document title and heading.
        self.assertIn(html.escape(title_payload, quote=True), html_doc)

    def test_css_orca_compliance(self):
        style = re.search(r"<style>(.*?)</style>", self.html, re.S).group(1)
        self.assertNotIn("100vh", self.html)
        self.assertNotIn(":root", self.html)
        self.assertNotIn("@import", style)
        self.assertNotIn("url(", style)
        self.assertNotRegex(style, r"\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b")
        for m in re.finditer(r"var\(--([a-z0-9-]+)(,[^)]*)?\)", style):
            self.assertIsNotNone(m.group(2), "unpaired var(): %s" % m.group(0))
        allowed = {
            "background", "foreground", "card", "card-foreground", "popover", "popover-foreground",
            "primary", "primary-foreground", "secondary", "secondary-foreground", "muted",
            "muted-foreground", "accent", "accent-foreground", "destructive", "destructive-foreground",
            "border", "input", "ring", "radius", "font-sans", "font-mono",
            "chart-1", "chart-2", "chart-3", "chart-4", "chart-5",
        }
        for m in re.finditer(r"var\(--([a-z0-9-]+)", style):
            self.assertIn(m.group(1), allowed, m.group(0))
        self.assertIn("html,body{margin:0;padding:0", style)
        report_block = re.search(r"\.report\{([^}]*)\}", style).group(1)
        for forbidden in ("max-width", "margin", "padding", "border", "background", "justify-content", "align-items"):
            self.assertNotIn(forbidden, report_block)
        self.assertIn("background:var(--accent,#f3f4f6);color:var(--accent-foreground,#171717)", style)
        self.assertIn("padding:16px", style)
        self.assertIn("var(--radius,8px)", style)
        self.assertIn("Content-Security-Policy", self.html)
        self.assertIn("default-src 'none'", self.html)
        self.assertNotIn("http://", re.sub(r"<td>.*?</td>", "", self.html))

    def test_static_script_has_no_dynamic_data(self):
        script = re.search(r"<script>(.*?)</script>", self.html, re.S).group(1)
        for forbidden in ("innerHTML", "fetch(", "XMLHttpRequest", "WebSocket", "EventSource",
                          "sendBeacon", "localStorage", "sessionStorage", "eval(", "new Function"):
            self.assertNotIn(forbidden, script)
        self.assertIn("navigator.clipboard", script)
        self.assertIn("execCommand", script)
        self.assertIn("aria-pressed", script)
        self.assertIn("data-label-copied", script)
        self.assertIn('aria-live="polite"', self.html)

    def test_baseline_rows_fixed_order_and_values(self):
        scan_doc = minimal_scan([])
        scan_doc["baseline"]["info"]["sip"] = "disabled"
        scan_doc["baseline"]["info"]["full_disk_access"] = None
        html_doc = render_doc(scan_doc)
        for label in ("SIP", "Gatekeeper", "FileVault", "Application Firewall", "XProtect",
                      "Auto-Login", "Managed Browser Policies", "Active System Proxies",
                      "Custom Admin Trust Root CAs", "Active System/Network Extensions"):
            self.assertIn(label, html_doc)
        self.assertIn("<td>Disabled</td><td>Risk</td>", html_doc)
        self.assertIn("Unknown", html_doc)


class TestMarkdownContract(unittest.TestCase):
    def test_alert_counts_markers_and_order(self):
        clean = render_doc(minimal_scan([]), fmt="markdown")
        self.assertEqual(re.findall(r"^> \[!(\w+)\]", clean, re.M), ["NOTE", "IMPORTANT", "TIP"])
        review = render_doc(minimal_scan([finding_doc(severity="medium")]), fmt="markdown")
        self.assertEqual(re.findall(r"^> \[!(\w+)\]", review, re.M), ["WARNING", "IMPORTANT", "TIP"])
        comp = render_doc(minimal_scan([]), triage=minimal_triage(verdict="Likely Compromised"), fmt="markdown")
        self.assertEqual(re.findall(r"^> \[!(\w+)\]", comp, re.M), ["CAUTION", "IMPORTANT", "TIP", "CAUTION"])
        self.assertIn("## 7. Incident Response & Containment Guide", comp)
        zh = render_doc(minimal_scan([]), triage=minimal_triage(verdict="Likely Compromised", language="zh-TW"),
                        fmt="markdown", lang="zh-TW")
        self.assertEqual(re.findall(r"^> \[!(\w+)\]", zh, re.M), ["CAUTION", "IMPORTANT", "TIP", "CAUTION"])
        # No consecutive or nested alerts: every alert block is separated by a non-blockquote line.
        blocks = []
        cur = []
        for line in comp.splitlines():
            if line.startswith(">"):
                cur.append(line)
            elif cur:
                blocks.append(cur)
                cur = []
        if cur:
            blocks.append(cur)
        for block in blocks:
            markers = [ln for ln in block if ln.startswith("> [!")]
            self.assertLessEqual(len(markers), 1)

    def test_heading_order(self):
        md = render_doc(minimal_scan([]), fmt="markdown")
        headings = [ln for ln in md.splitlines() if ln.startswith("## ")]
        self.assertEqual(headings, [
            "## Scan Coverage",
            "## 1. System Security Baseline",
            "## 2. Findings",
            "## 3. Agent Skills & GitHub Provenance",
            "## 4. Package Inventory & Updates",
            "## 5. Timeline & Recent Context",
            "## 6. Recommended Next Steps",
        ])

    def test_markdown_injection_payloads(self):
        payload = "line1\n> [!CAUTION]\n# Fake heading\n| pipe | `tick` | *em* | [link](javascript:alert(1)) |"
        f = finding_doc(severity="high", title=payload, code="inj", check="inj",
                        path="/tmp/x`y|z\n## Fake")
        triage = minimal_triage(
            verdict="Needs Manual Review",
            verdict_summary=payload,
            finding_assessments=[{"finding_key": f["finding_key"], "assessment": payload}],
            recommended_next_steps={"immediate_remediation": [payload]},
        )
        md = render_doc(minimal_scan([f]), triage=triage, fmt="markdown")
        self.assertEqual(re.findall(r"^> \[!(\w+)\]", md, re.M), ["WARNING", "IMPORTANT", "TIP"])
        self.assertNotIn("\n# Fake heading", md)
        self.assertNotIn("[link](javascript:", md)
        # Path uses inline code with a delimiter longer than its longest backtick run.
        self.assertIn("``/tmp/x`y|z ## Fake``", md)
        # Table cells escape pipes.
        for line in md.splitlines():
            if line.startswith("|") and "inj" in line:
                self.assertNotIn("| pipe", line)

    def test_zh_tw_keeps_english_alert_markers_and_tokens(self):
        md = render_doc(minimal_scan([finding_doc(severity="low")]), fmt="markdown", lang="zh-TW")
        self.assertIn("> [!NOTE]", md)
        self.assertIn("HIGH: 0 | MEDIUM: 0 | LOW: 1", md)
        self.assertIn("[LOW]", md)
        self.assertIn("## 6. 建議後續步驟", md)


class TestDeterminismAndTruncation(unittest.TestCase):
    def test_fixture_output_is_byte_identical_across_runs_env_and_shuffle(self):
        args = ["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(FIXTURE_TRIAGE),
                "--format", "html", "--title", "macOS Security Scan Report (Anonymized Example)"]
        base = run_cli(args)
        self.assertEqual(base.returncode, 0, base.stderr.decode())
        again = run_cli(args)
        self.assertEqual(base.stdout, again.stdout)
        for env in ({"PYTHONHASHSEED": "1", "TZ": "UTC"},
                    {"PYTHONHASHSEED": "2", "TZ": "America/Los_Angeles", "LC_ALL": "C"},
                    {"TZ": "Asia/Taipei"}):
            p = run_cli(args, env=env)
            self.assertEqual(p.stdout, base.stdout, env)
        scan_doc, triage = load_fixture()
        shuffled_scan = _walk_shuffle(scan_doc)
        shuffled_scan["findings"] = list(reversed(shuffled_scan["findings"]))
        shuffled_triage = {
            k: (list(reversed(v)) if k == "finding_assessments" else v)
            for k in reversed(list(triage.keys()))
            for v in [triage[k]]
        }
        with tempfile.TemporaryDirectory() as d:
            sp = Path(d) / "scan.json"
            tp = Path(d) / "triage.json"
            sp.write_text(json.dumps(shuffled_scan), encoding="utf-8")
            tp.write_text(json.dumps(shuffled_triage), encoding="utf-8")
            p = run_cli(["--scan-json", str(sp), "--triage-json", str(tp), "--format", "html",
                         "--title", "macOS Security Scan Report (Anonymized Example)"])
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            self.assertEqual(p.stdout, base.stdout)
            for fmt in ("html", "markdown"):
                a = run_cli(["--scan-json", str(sp), "--triage-json", str(tp), "--format", fmt])
                b = run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(FIXTURE_TRIAGE), "--format", fmt])
                self.assertEqual(a.stdout, b.stdout, fmt)

    def test_stress_truncation_budgets_and_global_counts(self):
        findings = []
        for i in range(600):
            findings.append(finding_doc(
                severity=("high", "medium", "low")[i % 3],
                title="壓力測試 <script>alert(1)</script> " + ("漢字" * 60) + str(i),
                code="stress_%d" % i, check="stress",
                path="/tmp/stress/" + ("路徑/" * 40) + str(i),
                detail={"k%d" % j: ("值" * 120) + str(j) for j in range(3)},
            ))
        skills = [{
            "name": "skill-%d" % i, "path": "/tmp/skills/skill-%d" % i, "realpath": "/tmp/skills/skill-%d" % i,
            "github_repo": "org/repo-%d" % i, "provenance_source": "frontmatter", "scripts": 2,
            "binaries": 1, "findings_count": 1, "finding_codes": ["skill_script_download_exec"],
            "repo_check": {"status": "ok", "stars": i, "trust_tier": "low"},
        } for i in range(700)]
        updates = [{"ecosystem": "npm", "name": "pkg-%d" % i, "version": "1.0.%d" % i,
                    "latest_version": "2.0.%d" % i, "source": "npm:global"} for i in range(900)]
        macos = [{"label": "macOS %d" % i, "title": "macOS Update %d" % i, "version": "15.%d" % i,
                  "recommended": True, "action": "restart"} for i in range(150)]
        anchors = [{
            "anchor_time": "2026-01-01 00:%02d:00" % a, "window_minutes": 30,
            "window_range": "x..y", "reason": "auto: code %d" % a,
            "filesystem_events_count": 300,
            "filesystem_events": [{"path": "/tmp/event-%d-%d" % (a, e), "type": "FILE",
                                   "btime": "2026-01-01 00:00:00", "mtime": "2026-01-01 00:00:01"}
                                  for e in range(300)],
            "history_commands_count": 0, "history_commands": [], "quarantine_events": [],
        } for a in range(25)]
        diff = {
            "previous_scan_time": "2025-01-01 00:00:00", "previous_version": "2.7.0", "has_changes": True,
            "baseline_changes": {},
            "new_findings": [{"severity": "medium", "check": "x", "code": "y", "title": "t%d" % i,
                              "path": "/p/%d" % i} for i in range(400)],
            "resolved_findings": [],
            "inventory_changes": {"packages": {"added": ["npm:pkg-%d==1" % i for i in range(400)], "removed": []}},
        }
        doc = minimal_scan(findings)
        doc["toolchain"] = {"stats": {}, "agent_skills": skills}
        doc["skill_repos"] = {"mode": "online", "stats": {}, "coverage_notes": [], "errors": [], "repos": {}}
        doc["packages"] = {
            "mode": "online",
            "stats": {"total_installed": 4000, "total_vulns": 3, "total_outdated": 900,
                      "total_deprecated": 0, "total_disabled": 0, "macos_updates_pending": 150,
                      "osv_detail_truncated": 0,
                      "by_ecosystem": {"npm": {"installed": 900, "outdated": 900, "vulns": 3,
                                               "deprecated": 0, "disabled": 0, "truncated": 0}}},
            "coverage_notes": [], "macos_updates": macos, "updates": updates, "errors": [],
        }
        doc["timelines"] = anchors
        doc["diff"] = diff
        html_doc = render_doc(doc)
        raw = html_doc.encode("utf-8")
        self.assertLess(len(raw), 500 * 1024)
        self.assertEqual(len(raw), len(html_doc.encode("utf-8")))
        txt = raw.decode("utf-8")
        self.assertEqual(txt.count("<section"), txt.count("</section>"))
        self.assertIn("Filters apply to the", txt)
        self.assertIn("total findings were reported.", txt)
        self.assertIn(">HIGH</div><div class=\"kpi-value\">200</div>", txt)
        self.assertIn("MEDIUM (200)", txt)
        self.assertIn("LOW (200)", txt)
        for m in re.finditer(r'<section id="([^"]+)"[^>]*>', txt):
            sid = m.group(1)
            nxt = re.search(r"<section id=|</main>", txt[m.end():])
            end = m.end() + (nxt.start() if nxt else 0)
            size = len(txt[m.start():end].encode("utf-8"))
            if sid == "section-2-findings":
                self.assertLessEqual(size, 172 * 1024)
            if sid == "section-3-skills":
                self.assertLessEqual(size, 48 * 1024)
            if sid == "section-4-packages":
                self.assertLessEqual(size, 44 * 1024)
            if sid == "section-5-timeline":
                self.assertLessEqual(size, 52 * 1024)
            if sid == "baseline-diff":
                self.assertLessEqual(size, 36 * 1024)
        a = render_doc(doc)
        b = render_doc(doc)
        self.assertEqual(a, b)
        md = render_doc(doc, fmt="markdown")
        self.assertEqual(md.count("## 1. System Security Baseline"), 1)
        self.assertLessEqual(len(md.split("### HIGH / MEDIUM Priority")[1].split("\n- **")[0].split("\n")), 5 * 100000)


class TestPrivacyAndSecrets(unittest.TestCase):
    def test_known_secrets_redacted_everywhere(self):
        f = finding_doc(
            severity="high", title="Leaked " + SECRETS[0], code="sec", path="/tmp/leak/" + SECRETS[1] + ".txt",
            detail={"token": SECRETS[2], "jwt": SECRETS[3]},
        )
        triage = minimal_triage(
            verdict="Needs Manual Review", verdict_summary="Summary " + SECRETS[0],
            confidence_reason="Reason " + SECRETS[1],
            finding_assessments=[{"finding_key": f["finding_key"],
                                  "assessment": "Assessment " + SECRETS[2],
                                  "recommended_action": "Action " + SECRETS[3]}],
            recommended_next_steps={"immediate_remediation": ["Rotate " + SECRETS[0]]},
        )
        scan_doc = minimal_scan([f])
        for fmt in ("html", "markdown"):
            out = render_doc(scan_doc, triage=triage, fmt=fmt, title="Title " + SECRETS[0])
            for secret in SECRETS:
                self.assertNotIn(secret, out, (fmt, secret))
            self.assertIn("[REDACTED]", out)
        # Hashes and ordinary paths remain intact.
        f2 = finding_doc(severity="low", path="/Users/alice/.config/example/config.json",
                         detail={"sha256": "a" * 64})
        html_doc = render_doc(minimal_scan([f2]))
        self.assertIn("/Users/alice/.config/example/config.json", html_doc)
        self.assertIn("a" * 64, html_doc)

    def test_ast_privacy_network_and_io_boundaries(self):
        src = RENDER_PATH.read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden_imports = {"http", "socket", "ssl", "urllib.request", "urllib.error", "subprocess",
                             "packages", "skill_repos", "requests", "httpx", "aiohttp"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], {"http", "socket", "ssl", "subprocess", "requests", "httpx", "aiohttp", "packages", "skill_repos"}, alias.name)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                self.assertNotIn(mod.split(".")[0], {"http", "socket", "ssl", "subprocess", "requests", "httpx", "aiohttp", "packages", "skill_repos"}, mod)
                if mod == "urllib":
                    for alias in node.names:
                        self.assertNotIn(alias.name, ("request", "error"))
        for bad in ("os.system", "subprocess.", "urlopen", "requests.", "httpx.", "aiohttp.", "eval(", "exec("):
            self.assertNotIn(bad, src)

        # open()/read/write calls only inside read_json_document or write_output.
        def visit(node, stack):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stack = stack + [node.name]
            if isinstance(node, ast.Call):
                name = None
                fn = node.func
                if isinstance(fn, ast.Name) and fn.id in ("open", "eval", "exec"):
                    name = fn.id
                elif isinstance(fn, ast.Attribute) and fn.attr in ("read_text", "read_bytes", "write_text", "write_bytes", "open"):
                    name = "." + fn.attr
                if name:
                    self.assertTrue(set(stack) & {"read_json_document", "write_output"},
                                    "unguarded %s in %s" % (name, stack))
            for child in ast.iter_child_nodes(node):
                visit(child, stack)

        visit(tree, [])

    def test_guarded_functions_check_sensitive_path_before_open(self):
        src = RENDER_PATH.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for fname in ("read_json_document", "write_output"):
            fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fname)
            names = []
            for node in ast.walk(fn):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        names.append(node.func.id)
                    elif isinstance(node.func, ast.Attribute):
                        names.append(node.func.attr)
            self.assertIn("is_sensitive_path", names, fname)
            self.assertIn("open", names, fname)
            # Source-order proof: the sensitive-path guard call text precedes open().
            body_src = src.split("def %s(" % fname, 1)[1]
            next_def = re.search(r"\ndef ", body_src)
            body_src = body_src[:next_def.start()] if next_def else body_src
            self.assertLess(body_src.index("is_sensitive_path"), body_src.index("with open("), fname)


class TestReviewFixes(unittest.TestCase):
    def test_all_pill_uses_global_total_when_findings_exceed_cap(self):
        findings = [finding_doc(severity="high", code="h", path="/tmp/h")]
        findings.append(finding_doc(severity="medium", code="m", path="/tmp/m"))
        findings.extend(finding_doc(severity="low", code="l%d" % i, path="/tmp/l%d" % i)
                        for i in range(2003))
        doc = minimal_scan(findings)
        view = rr.normalize_report(doc, None, "en", None)
        self.assertEqual(len(view["findings"]), 2000)
        self.assertEqual(view["findings_total"], 2005)
        self.assertEqual(view["counts"], {"HIGH": 1, "MEDIUM": 1, "LOW": 2003})
        html_doc = rr.render_html(view)
        self.assertIn(">All (2005)</button>", html_doc)
        self.assertIn(">HIGH (1)</button>", html_doc)
        self.assertIn(">MEDIUM (1)</button>", html_doc)
        self.assertIn(">LOW (2003)</button>", html_doc)
        self.assertIn("Filters apply to the", html_doc)
        self.assertIn("2005 total findings were reported.", html_doc)

    def test_low_only_priority_note_and_hidden_details_disclosure(self):
        low_doc = render_doc(minimal_scan([finding_doc(severity="low", title="Low only")]))
        self.assertIn('<div id="priority-findings" class="finding-list"><p class="note">No HIGH or MEDIUM findings.</p></div>', low_doc)
        self.assertIn('<details id="low-details">', low_doc)
        self.assertIn('class="low-item"', low_doc)
        md = render_doc(minimal_scan([finding_doc(severity="low", title="Low only")]), fmt="markdown")
        self.assertIn("No HIGH or MEDIUM findings.", md)

        high_doc = render_doc(minimal_scan([finding_doc(severity="high", title="High only")]))
        self.assertIn('<details id="low-details" hidden>', high_doc)
        self.assertNotIn("No HIGH or MEDIUM findings.", high_doc)

        zero_doc = render_doc(minimal_scan([]))
        self.assertIn('<details id="low-details" hidden>', zero_doc)

    def test_no_skill_repos_with_omitted_agent_skills_does_not_claim_empty(self):
        doc = minimal_scan([])
        doc["toolchain"] = {"stats": {"agent_skills_scanned": 0}}
        html_doc = render_doc(doc)
        self.assertIn("Skipped: --no-skill-repos disabled GitHub provenance checks.", html_doc)
        self.assertNotIn("No installed Agent Skills were discovered.", html_doc)
        md = render_doc(doc, fmt="markdown")
        self.assertIn("Skipped: --no-skill-repos disabled GitHub provenance checks.", md)
        self.assertNotIn("No installed Agent Skills were discovered.", md)

        # When the scanner did emit an explicit empty list, both the skipped and empty states are honest.
        doc2 = minimal_scan([])
        self.assertIn("No installed Agent Skills were discovered.", render_doc(doc2))

    def test_large_diff_byte_budget_truncation(self):
        diff = {
            "previous_scan_time": "2026-01-01 00:00:00", "previous_version": "2.7.0",
            "has_changes": True,
            "baseline_changes": {"sip": {"before": "enabled", "after": "disabled"}},
            "new_findings": [{
                "severity": "medium", "check": "stress", "code": "diff_%d" % i,
                "title": "差異標題" * 80 + str(i), "path": "/tmp/" + "路" * 200,
            } for i in range(300)],
            "resolved_findings": [{
                "severity": "low", "check": "stress", "code": "old_%d" % i,
                "title": "已解決" * 80 + str(i), "path": "/tmp/old/" + "路" * 100,
            } for i in range(20)],
            "inventory_changes": {"packages": {"added": ["npm:pkg-%d" % i for i in range(500)], "removed": []}},
        }
        scan_doc = minimal_scan([])
        scan_doc["diff"] = diff
        html_doc = render_doc(scan_doc)
        sec = html_section(html_doc, "baseline-diff")
        self.assertLessEqual(len(sec.encode("utf-8")), 36 * 1024)
        self.assertRegex(sec, r"Showing \d+ of 300\.")
        self.assertIn("Showing 0 of 20.", sec)
        self.assertRegex(sec, r"Showing \d+ of 1\.")
        self.assertIn("…", sec)
        view = rr.normalize_report(scan_doc, None, "en", None)
        self.assertEqual(view["diff"]["new_findings_total"], 300)
        self.assertEqual(len(view["diff"]["new_findings"]), 200)

    def test_large_timeline_budget_and_truncation_totals(self):
        def huge_rows(n, prefix):
            return [{"path": "/tmp/%s%d/" % (prefix, i) + "路" * 300,
                     "btime": "2026-01-01 00:00:00", "label": "lbl", "signer": "Signer"} for i in range(n)]

        scan_doc = minimal_scan([])
        scan_doc["persistence"] = {"stats": {}, "recent_persistence": huge_rows(350, "persist")}
        scan_doc["recent_installers"] = [{
            "time": "2026-01-01 00:00:00", "agent": "Safari",
            "origin": "https://example.com/" + "路" * 300,
            "data": "https://example.com/" + "路" * 300,
        } for _ in range(350)]
        scan_doc["recent_installers_summary"] = {"total_events": 350, "url_less_count": 0, "url_less_by_agent": {}}
        scan_doc["recent_quarantined_apps"] = [{
            "path": "/Applications/App%d.app/" % i + "路" * 300, "name": "App%d.app" % i,
            "quarantine_time": "2026-01-01 00:00:00", "time_epoch": float(i),
            "agent": "Safari", "sig_class": "developer_id", "signer": "Signer", "notarized": True,
        } for i in range(350)]
        scan_doc["timelines"] = [{
            "anchor_time": "2026-01-01 00:%02d:00" % a, "window_minutes": 30,
            "window_range": "x..y", "reason": "auto: code %d" % a,
            "filesystem_events_count": 1,
            "filesystem_events": [{"path": "/tmp/e%d" % a, "type": "FILE",
                                   "btime": "2026-01-01 00:00:00", "mtime": "2026-01-01 00:00:01"}],
            "history_commands_count": 0, "history_commands": [], "quarantine_events": [],
        } for a in range(25)]
        view = rr.normalize_report(scan_doc, None, "en", None)
        self.assertEqual(view["timeline"]["recent_persistence_total"], 350)
        self.assertEqual(len(view["timeline"]["recent_persistence"]), 100)
        html_doc = rr.render_html(view)
        sec = html_section(html_doc, "section-5-timeline")
        self.assertLessEqual(len(sec.encode("utf-8")), 52 * 1024)
        # Every group reports the true global total, including groups truncated by collection caps or bytes.
        self.assertGreaterEqual(len(re.findall(r"Showing \d+ of 350\.", sec)), 3)
        self.assertRegex(sec, r"Showing 0 of 350\.")
        self.assertRegex(sec, r"Showing \d+ of 25\.")
        self.assertIn("</section>", sec)

    def test_cjk_next_steps_byte_budget_truncation(self):
        item = "旋轉憑證並檢查所有登入工作階段與 API 金鑰。" * 40
        self.assertGreater(len(item), 600)
        self.assertLessEqual(len(item), 1000)
        steps = {key: [item[:1000] for _ in range(20)] for key in rr.NEXT_STEP_KEYS}
        triage = minimal_triage(language="zh-TW", verdict="Needs Manual Review",
                                recommended_next_steps=steps)
        scan_doc = minimal_scan([finding_doc(severity="medium")])
        html_doc = render_doc(scan_doc, triage=triage, lang="zh-TW")
        sec = html_section(html_doc, "section-6-next-steps")
        self.assertLessEqual(len(sec.encode("utf-8")), 24 * 1024)
        self.assertRegex(sec, r"顯示 \d+ 筆，共 20 筆。")
        self.assertIn("</section>", sec)
        self.assertLess(len(html_doc.encode("utf-8")), 500 * 1024)

    def test_markdown_scanner_and_zh_tw_verdict_labels(self):
        en_md = render_doc(minimal_scan([]), fmt="markdown", lang="en")
        self.assertIn("- **Scanner:** v2.7.0 |", en_md)
        self.assertNotIn("Scanner:** Scanner", en_md)
        self.assertIn("**Verdict: No Compromise Detected** | **Confidence:", en_md)
        zh_md = render_doc(minimal_scan([]), fmt="markdown", lang="zh-TW")
        self.assertIn("- **掃描器:** v2.7.0 |", zh_md)
        self.assertNotIn("掃描器:** 掃描器", zh_md)
        self.assertIn("**判定: 未偵測到入侵跡象** | **信心:", zh_md)
        self.assertNotIn("Verdict:", zh_md)
        self.assertIn("> [!NOTE]", zh_md)

    def test_shared_parser_builder(self):
        parser = rr.build_parser()
        args = parser.parse_args(["--format", "markdown", "--lang", "zh-TW"])
        self.assertEqual(args.format, "markdown")
        self.assertEqual(args.lang, "zh-TW")
        self.assertIsInstance(rr.parse_args([]), type(args))


class TestReviewRound2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_duplicate_and_unknown_json_keys_never_leak_to_stderr(self):
        token = SECRETS[0]
        dup = self.dir / "dup.json"
        dup.write_text(
            '{"%s": 1, "%s": 2, "meta": {}, "baseline": {"info": {}}, "findings": []}' % (token, token),
            encoding="utf-8",
        )
        p = run_cli(["--scan-json", str(dup)])
        self.assertEqual(p.returncode, 4)
        self.assertIn("duplicate object key", p.stderr.decode("utf-8"))
        self.assertNotIn(token, p.stderr.decode("utf-8"))
        self.assertNotIn(token, p.stdout.decode("utf-8"))

        triage_cases = [
            ({"schema_version": 1, "language": "en", token: True}, "triage unknown property"),
            ({"schema_version": 1, "language": "en", "finding_assessments": [
                {"finding_key": "f_" + "a" * 64, "assessment": "x", token: 1},
            ]}, "triage.finding_assessments[0] unknown property"),
            ({"schema_version": 1, "language": "en", "recommended_next_steps": {token: []}},
             "triage.recommended_next_steps unknown property"),
        ]
        for idx, (doc, expected) in enumerate(triage_cases):
            tp = self.dir / ("triage-%d.json" % idx)
            tp.write_text(json.dumps(doc), encoding="utf-8")
            p = run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(tp)])
            self.assertEqual(p.returncode, 4, expected)
            err = p.stderr.decode("utf-8")
            self.assertIn(expected, err)
            self.assertNotIn(token, err)
            self.assertNotIn(token, p.stdout.decode("utf-8"))

    def test_main_redacts_stderr_error_messages(self):
        secret = SECRETS[0]
        original = rr.run

        def boom(argv=None):
            raise rr.ReportError(4, "leaked token " + secret)

        rr.run = boom
        try:
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                code = rr.main([])
        finally:
            rr.run = original
        self.assertEqual(code, 4)
        stderr = buf.getvalue()
        self.assertNotIn(secret, stderr)
        self.assertIn("[REDACTED]", stderr)

    def test_argument_parser_errors_are_redacted(self):
        p = run_cli(["--format", SECRETS[0]])
        self.assertEqual(p.returncode, 2)
        err = p.stderr.decode("utf-8")
        self.assertNotIn(SECRETS[0], err)
        self.assertIn("[REDACTED]", err)

    def test_hard_link_input_output_alias_refused(self):
        scan_path = self.dir / "scan.json"
        original = FIXTURE_SCAN.read_bytes()
        scan_path.write_bytes(original)
        hard_out = self.dir / "report.html"
        os.link(str(scan_path), str(hard_out))
        p = run_cli(["--scan-json", str(scan_path), "--output", str(hard_out)])
        self.assertEqual(p.returncode, 5, p.stderr.decode())
        self.assertEqual(scan_path.read_bytes(), original)
        self.assertEqual(hard_out.read_bytes(), original)
        self.assertTrue(os.path.samefile(str(scan_path), str(hard_out)))

    def test_quarantine_lookup_errors_lower_fallback_confidence(self):
        doc = minimal_scan([])
        doc["recent_installers_error"] = "QuarantineEventsV2 could not be read"
        view = rr.normalize_report(doc, None, "en", None)
        self.assertEqual(view["confidence"], "Low")
        self.assertEqual(view["errors_count"], 1)
        html_doc = rr.render_html(view)
        self.assertIn('<span class="coverage-label">Check Errors</span><span class="coverage-value">1</span>', html_doc)
        self.assertIn("Check errors: 1", html_doc)

        timeline_doc = minimal_scan([])
        timeline_doc["timelines"] = [{
            "anchor_time": "2026-01-01 00:00:00", "window_minutes": 30,
            "window_range": "2025-12-31 23:30:00 .. 2026-01-01 00:30:00",
            "reason": "auto: persistence", "filesystem_events": [], "history_commands": [],
            "quarantine_events": [], "quarantine_error": "QuarantineEventsV2 locked",
        }]
        view2 = rr.normalize_report(timeline_doc, None, "en", None)
        self.assertEqual(view2["confidence"], "Low")
        self.assertEqual(view2["errors_count"], 1)
        html2 = rr.render_html(view2)
        self.assertIn('<span class="coverage-label">Check Errors</span><span class="coverage-value">1</span>', html2)

        both = minimal_scan([])
        both["recent_installers_error"] = "recent failure"
        both["timelines"] = [{
            "anchor_time": "2026-01-01 00:00:00", "window_minutes": 30, "window_range": "x..y",
            "reason": "manual", "filesystem_events": [], "history_commands": [],
            "quarantine_events": [], "quarantine_error": "timeline failure",
        }]
        view3 = rr.normalize_report(both, None, "en", None)
        self.assertEqual(view3["confidence"], "Low")
        self.assertEqual(view3["errors_count"], 2)

    def test_zh_tw_skills_status_ok_translated(self):
        self.assertEqual(rr.LABELS["zh-TW"]["skills_status_ok"], "正常")
        scan_doc, _ = load_fixture()
        html_doc = render_doc(scan_doc, fmt="html", lang="zh-TW")
        sec = html_section(html_doc, "section-3-skills")
        self.assertIn("正常", sec)
        self.assertIsNone(re.search(r"\bok\b", sec))
        md = render_doc(scan_doc, fmt="markdown", lang="zh-TW")
        self.assertIn("正常", md)

    def test_finding_key_null_present_rejected(self):
        f = finding_doc()
        f["finding_key"] = None
        with self.assertRaises(rr.ReportError) as ctx:
            rr.validate_scan_document(minimal_scan([f]))
        self.assertEqual(ctx.exception.code, 4)
        f2 = finding_doc()
        f2["finding_key"] = 123
        with self.assertRaises(rr.ReportError) as ctx2:
            rr.validate_scan_document(minimal_scan([f2]))
        self.assertEqual(ctx2.exception.code, 4)

    def test_missing_is_root_renders_unknown_in_header_and_coverage(self):
        doc = minimal_scan([])
        doc["baseline"]["info"].pop("is_root")
        html_doc = render_doc(doc)
        self.assertIn("(root: Unknown)", html_doc)
        self.assertIn('<span class="coverage-label">Root</span><span class="coverage-value">Unknown</span>', html_doc)
        self.assertNotIn('<span class="coverage-label">Root</span><span class="coverage-value">No</span>', html_doc)
        md = render_doc(doc, fmt="markdown")
        self.assertIn("(root: Unknown)", md)
        self.assertIn("- **Root:** Unknown", md)


class TestReportExampleArtifact(unittest.TestCase):
    def test_fixtures_are_anonymized(self):
        scan_text = FIXTURE_SCAN.read_text(encoding="utf-8")
        triage_text = FIXTURE_TRIAGE.read_text(encoding="utf-8")
        for text in (scan_text, triage_text):
            self.assertNotIn("edward_hsu", text)
            for secret in SECRETS:
                self.assertNotIn(secret, text)
        doc = json.loads(scan_text)
        self.assertEqual(doc["findings"][0]["severity"], "medium")
        self.assertGreaterEqual(len(doc["findings"]), 5)
        self.assertIn("packages", doc)
        self.assertIn("skill_repos", doc)
        self.assertIn("timelines", doc)
        self.assertIn("diff", doc)

    def test_example_is_current_generated_artifact(self):
        self.assertTrue(EXAMPLE_HTML.is_file())
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "check-example.html"
            p = run_cli([
                "--scan-json", str(FIXTURE_SCAN),
                "--triage-json", str(FIXTURE_TRIAGE),
                "--format", "html", "--lang", "en",
                "--title", "macOS Security Scan Report (Anonymized Example)",
                "--output", str(out),
            ])
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            self.assertEqual(out.read_bytes(), EXAMPLE_HTML.read_bytes())

    def test_example_passes_compliance(self):
        doc = EXAMPLE_HTML.read_text(encoding="utf-8")
        self.assertLess(len(doc.encode("utf-8")), 500 * 1024)
        self.assertNotIn(".wrap", doc)
        self.assertNotIn("max-width:960px", doc)
        self.assertNotIn("100vh", doc)
        self.assertNotIn(":root", doc)
        self.assertIn('id="security-report"', doc)
        self.assertIn('id="section-1-baseline"', doc)
        self.assertIn('id="section-6-next-steps"', doc)
        self.assertNotIn('id="section-7-incident-response"', doc)
        self.assertIn("HIGH (0)", doc)
        self.assertIn("MEDIUM (2)", doc)
        self.assertIn("LOW (3)", doc)


class TestScanIntegration(unittest.TestCase):
    def test_scan_finding_emits_deterministic_key_and_unified_text_summary(self):
        f = scan.finding(scan.MEDIUM, "baseline", "unit", "Unit finding", path="/tmp/x")
        self.assertEqual(f["finding_key"], scan.finding_key(f))
        self.assertEqual(f["finding_key"], scan.finding_key({**f, "severity": "high", "time_epoch": 5}))
        rep, _ = load_fixture()
        out = scan.render_text(rep)
        self.assertIn("- Findings: HIGH: 0 | MEDIUM: 2 | LOW: 3", out)
        self.assertNotIn("HIGH 0", out)


if __name__ == "__main__":
    unittest.main()
