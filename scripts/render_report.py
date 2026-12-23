#!/usr/bin/env python3
"""Deterministic macOS security scan report renderer (HTML + GFM Markdown).

Python 3.8+ standard library only. Zero network imports, zero child processes,
zero third-party packages. Reads a scan JSON document (from scan.py --format json)
and an optional schema-validated triage overlay, then renders a deterministic
report.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import scan

VERSION = "2.7.0"
MAX_SCAN_BYTES = 64 * 1024 * 1024
MAX_TRIAGE_BYTES = 2 * 1024 * 1024
HTML_MAX_BYTES = 500 * 1024

CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
       "connect-src 'none'; img-src 'none'; base-uri 'none'; form-action 'none'")

SEV_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
CLEAN = "No Compromise Detected"
REVIEW = "Needs Manual Review"
COMPROMISED = "Likely Compromised"
VERDICT_KEYS = {CLEAN: "clean", REVIEW: "review", COMPROMISED: "compromised"}
CONFIDENCE_VALUES = ("High", "Medium", "Low")
DISPOSITIONS = ("malicious", "suspicious", "needs_review", "likely_benign", "benign", "informational")
NEXT_STEP_KEYS = ("immediate_remediation", "credential_rotation", "optional_hardening")
FINDING_KEY_RE = re.compile(r"^f_[0-9a-f]{64}$")

DIFF_INVENTORY_KEYS = (
    "launchd_services", "privileged_helpers", "authorization_plugins", "system_extensions",
    "managed_preferences", "agent_entries", "dev_tools", "packages", "agent_skills",
)

# Collection maxima bounding pathological input before HTML budgeting.
CAP_FINDINGS = 2000
CAP_SKILLS = 500
CAP_PACKAGE_UPDATES = 500
CAP_MACOS_UPDATES = 100
CAP_TIMELINE_ANCHORS = 20
CAP_TIMELINE_EVENTS = 200
CAP_RECENT_ITEMS = 100
CAP_DIFF_FINDINGS = 200
CAP_DIFF_INVENTORY = 200

# Display caps (Unicode code points).
CAP_TITLE = 300
CAP_DETAIL_KEY = 80
CAP_DETAIL_VALUE = 1000
CAP_PATH_DISPLAY = 1024
CAP_PATH_STORE = 4096
CAP_ASSESSMENT = 2000
CAP_ACTION = 1000
CAP_NEXT_STEP = 600
CAP_NOTE = 600

LABELS: Dict[str, Dict[str, str]] = {
    "en": {
        "report_title": "macOS Security Scan Report",
        "verdict_label": "Verdict",
        "verdict_clean": "No Compromise Detected",
        "verdict_review": "Needs Manual Review",
        "verdict_compromised": "Likely Compromised",
        "confidence": "Confidence",
        "confidence_high": "High",
        "confidence_medium": "Medium",
        "confidence_low": "Low",
        "credentials_opened": "Credentials Opened",
        "coverage": "Scan Coverage",
        "baseline_diff": "Baseline Diff",
        "section_1": "1. System Security Baseline",
        "section_2": "2. Findings",
        "section_3": "3. Agent Skills & GitHub Provenance",
        "section_4": "4. Package Inventory & Updates",
        "section_5": "5. Timeline & Recent Context",
        "section_6": "6. Recommended Next Steps",
        "section_7": "7. Incident Response & Containment Guide",
        "control": "Control",
        "status": "Status",
        "assessment": "Assessment",
        "enabled": "Enabled",
        "disabled": "Disabled",
        "on": "On",
        "off": "Off",
        "yes": "Yes",
        "no": "No",
        "unknown": "Unknown",
        "all": "All",
        "search_placeholder": "Filter by path, signer, code, or keyword…",
        "copy": "Copy path",
        "copied": "Copied",
        "copy_failed": "Copy failed",
        "evidence": "Evidence",
        "triage_assessment": "Triage Assessment",
        "recommended_action": "Recommended Action",
        "immediate_remediation": "Immediate Remediation",
        "credential_rotation": "Credential Rotation",
        "optional_hardening": "Optional Hardening",
        "none": "None",
        "empty_no_findings": "No suspicious or notable findings were reported.",
        "empty_no_priority": "No HIGH or MEDIUM findings.",
        "not_applicable": "N/A",
        "osv_homebrew_caveat": "Homebrew CVEs are not fully indexed by OSV.dev; lifecycle flags and available updates are shown separately.",
        "read_only_boundary": "Read-Only Scan: 0 files modified, 0 services unloaded, 0 processes killed, and 0 credential files opened. Explicit confirmation is required before remediation.",
        "row_sip": "SIP",
        "row_gatekeeper": "Gatekeeper",
        "row_filevault": "FileVault",
        "row_firewall": "Application Firewall",
        "row_xprotect": "XProtect",
        "row_auto_login": "Auto-Login",
        "row_managed_browser_policies": "Managed Browser Policies",
        "row_active_system_proxies": "Active System Proxies",
        "row_custom_admin_trust_root_cas": "Custom Admin Trust Root CAs",
        "row_system_extensions": "Active System/Network Extensions",
        "assess_ok": "OK",
        "assess_risk": "Risk",
        "assess_review": "Review",
        "assess_hygiene": "Hygiene",
        "assess_unknown": "Unknown",
        "cov_privacy": "Privacy Mode",
        "cov_deep": "Deep Scan",
        "cov_packages": "Packages",
        "cov_skill_repos": "Skill Repos",
        "cov_not_run": "Not run",
        "cov_fda": "Full Disk Access",
        "cov_root": "Root",
        "cov_since_days": "Since Days",
        "cov_refused_reads": "Credential Paths Refused",
        "cov_skipped_tier2": "Skipped Tier-2 Items",
        "cov_persistence": "Persistence Items",
        "cov_staging": "Staging Entries",
        "cov_processes": "Processes",
        "cov_history": "History Lines",
        "cov_dev_tools": "Dev Tools",
        "cov_hooks": "Agent Hooks",
        "cov_mcp": "MCP Servers",
        "cov_skills": "Agent Skills",
        "cov_check_errors": "Check Errors",
        "cov_mode_standard": "standard",
        "cov_mode_strict": "strict-privacy",
        "meta_scanner": "Scanner",
        "meta_scan_time": "Scan Time",
        "meta_duration": "Duration",
        "meta_hostname": "Hostname",
        "meta_macos": "macOS",
        "meta_user": "User",
        "meta_privacy": "Privacy",
        "meta_root": "root",
        "f_all": "All",
        "f_low_summary": "LOW Hygiene Notes ({n})",
        "f_no_match": "No findings match the current filter.",
        "f_filter_note": "Filters apply to the {rendered} rendered findings; {total} total findings were reported.",
        "stale_triage_warning": "{n} triage assessments did not match this scan",
        "truncated_showing": "Showing {shown} of {total}.",
        "f_check": "Check",
        "f_code": "Code",
        "f_timestamp": "Timestamp",
        "f_disposition": "Disposition",
        "default_assessment": "No AI triage assessment supplied; deterministic evidence only.",
        "suspected_time_none": "None identified",
        "disp_malicious": "Malicious",
        "disp_suspicious": "Suspicious",
        "disp_needs_review": "Needs Review",
        "disp_likely_benign": "Likely Benign",
        "disp_benign": "Benign",
        "disp_informational": "Informational",
        "summary_clean": "Deterministic checks reported no HIGH or MEDIUM findings; LOW findings remain hygiene notes.",
        "summary_review": "{high} HIGH and {medium} MEDIUM findings require manual review.",
        "summary_compromised": "Evidence indicates likely compromise; follow the containment guide before any cleanup.",
        "conf_reason_template": "Deterministic mode: {mode} | Full Disk Access: {fda} | Skipped Tier-2 items: {skipped} | Check errors: {errors}",
        "default_step_review": "Review each listed finding read-only before taking any action.",
        "default_step_rotate_none": "No credential rotation is indicated by deterministic evidence alone.",
        "default_step_rotate_compromised": "Rotate credentials only from a separate clean device after containment.",
        "default_step_baseline": "Save a clean JSON baseline and address baseline hygiene items.",
        "skills_mode": "Mode",
        "skills_coverage": "Coverage Notes",
        "skills_errors": "Errors",
        "skills_name": "Skill",
        "skills_path": "Canonical Path",
        "skills_repo": "GitHub Repo",
        "skills_trust": "Trust / Status",
        "skills_verdict": "Script / SKILL.md Verdict",
        "skills_empty": "No installed Agent Skills were discovered.",
        "skills_skipped": "Skipped: --no-skill-repos disabled GitHub provenance checks.",
        "skills_local_only": "local_only",
        "skills_builtin": "builtin",
        "skills_trust_high": "high",
        "skills_trust_moderate": "moderate",
        "skills_trust_low": "low",
        "skills_trust_very_low": "very low",
        "skills_stars": "{n} stars",
        "skills_status_ok": "ok",
        "skills_status_not_found": "not found (404)",
        "skills_status_rate_limited": "rate limited",
        "skills_status_error": "error",
        "skills_status_disabled": "disabled",
        "skills_status_archived": "archived",
        "skills_status_transferred": "transferred",
        "skills_status_skipped": "skipped",
        "skills_status_not_applicable": "N/A",
        "skills_clean": "clean",
        "skills_flagged": "flagged",
        "skills_signals": "{findings} findings, {scripts} scripts, {binaries} binaries",
        "skills_no_repo": "No GitHub repository linked",
        "skills_truncated": "truncated",
        "pkg_installed": "Installed",
        "pkg_vulns": "Vulnerabilities",
        "pkg_outdated": "Outdated",
        "pkg_deprecated": "Deprecated",
        "pkg_disabled": "Disabled",
        "pkg_macos_pending": "Pending macOS Updates",
        "pkg_osv_truncated": "OSV Details Truncated",
        "pkg_ecosystem": "Ecosystem",
        "pkg_macos_updates": "Pending macOS Updates",
        "pkg_updates": "Available Updates",
        "pkg_coverage": "Coverage Notes",
        "pkg_errors": "Errors",
        "pkg_name": "Name",
        "pkg_version": "Version",
        "pkg_latest": "Latest Version",
        "pkg_source": "Source",
        "pkg_label": "Label",
        "pkg_title": "Title",
        "pkg_recommended": "Recommended",
        "pkg_action": "Action",
        "pkg_truncated": "Truncated",
        "pkg_metric": "Metric",
        "pkg_value": "Value",
        "pkg_mode": "Mode",
        "pkg_skipped": "Skipped: --no-packages disabled package inventory, vulnerability, and update auditing.",
        "pkg_empty": "No installed packages or available updates were reported.",
        "tl_suspected": "Suspected Compromise Time",
        "tl_new_persistence": "New Persistence Items ({days}d)",
        "tl_installers": "Installer Downloads (QuarantineEventsV2)",
        "tl_quarantined_apps": "Recently Quarantined Apps",
        "tl_dev_tools": "Dev Toolchain Verification",
        "tl_dev_tools_value": "{verified} verified ({flagged} flagged; {adhoc} expected ad-hoc; {managed} package-manager scripts)",
        "tl_agent_config": "AI Agent Config Audit",
        "tl_agent_config_value": "{files} config files, {hooks} hooks/statuslines, {mcp} MCP servers ({unpinned} unpinned auto-fetch npx/uvx)",
        "tl_recent_persistence": "Recent Persistence",
        "tl_recent_installers": "Recent Installer Downloads",
        "tl_recent_quarantined": "Recent Quarantined Apps",
        "tl_timeline": "±{window}m Timeline: {reason}",
        "tl_fs_events": "Filesystem Events",
        "tl_history_commands": "History Commands",
        "tl_quarantine_events": "Quarantine Events",
        "tl_time": "Time",
        "tl_path": "Path",
        "tl_type": "Type",
        "tl_btime": "Birth Time",
        "tl_mtime": "Modified Time",
        "tl_command": "Command",
        "tl_agent": "Agent",
        "tl_origin": "Origin",
        "tl_data": "Data URL",
        "tl_name": "Name",
        "tl_signer": "Signer",
        "tl_notarized": "Notarized",
        "tl_reason": "Reason",
        "tl_anchor": "Anchor Time",
        "tl_window": "Window",
        "tl_range": "Range",
        "tl_no_timeline": "No ±30m timeline was triggered; recent context is summarized above.",
        "tl_no_recent": "No recent persistence items, installer downloads, or quarantined apps were reported.",
        "tl_url_less": "URL-less browser quarantine events: {count} ({agents})",
        "tl_summary_header": "Context Summary",
        "tl_error": "Error: {error}",
        "tl_qerror": "Quarantine lookup: {error}",
        "ir_caution": "Contain before cleanup — never rotate credentials on a potentially compromised Mac.",
        "ir_intro": "Remain strictly read-only until the user explicitly confirms every mutating step. Disconnect network first if active exfiltration or a running implant is present, preserve hashes and timestamps, and rotate credentials only from a separate clean device.",
        "ir_step1_title": "Isolate before deleting",
        "ir_step1_body": "If active exfiltration, C2 listeners, or a running implant is present, disconnect Wi-Fi/Ethernet first so data cannot leave while preserving evidence.",
        "ir_step2_title": "Preserve triage evidence",
        "ir_step2_body": "Record flagged binary SHA-256 hashes, file paths, timestamps, and the ±30m timeline before removing artifacts.",
        "ir_step3_title": "Safe macOS removal order (only after explicit confirmation)",
        "ir_step3_sub1": "Unload LaunchAgents/LaunchDaemons cleanly before deleting plists so KeepAlive cannot respawn the implant.",
        "ir_step3_sub2": "Terminate the remaining processes, remove the implant binary and staging artifacts, and clean injected lines in shell rc files, Git config, Python .pth, or AI agent hooks/MCP configs.",
        "ir_step3_sub3": "Verify System Settings → General → Login Items & Extensions and run profiles list for rogue BTM entries or MDM profiles.",
        "ir_step4_title": "Rotate credentials from a separate clean device",
        "ir_step4_body": "Never rotate passwords or API keys on a Mac that may still have an active implant. Prioritize macOS login/Apple Account, browser-saved passwords and active sessions, SSH keys, cloud/CLI tokens, password-manager vaults, and crypto wallets.",
        "diff_unchanged": "No changes detected since the previous baseline.",
        "diff_error": "Baseline diff could not be computed: {error}",
        "diff_baseline_changes": "Baseline Changes",
        "diff_new_findings": "New Findings",
        "diff_resolved_findings": "Resolved Findings",
        "diff_inventory_changes": "Inventory Changes",
        "diff_before": "Before",
        "diff_after": "After",
        "diff_added": "Added",
        "diff_removed": "Removed",
        "diff_previous_meta": "Previous Scan Time: {time} | Previous Version: {version}",
        "inv_launchd_services": "LaunchD services",
        "inv_privileged_helpers": "Privileged helpers",
        "inv_authorization_plugins": "Authorization plugins",
        "inv_system_extensions": "Active system extensions",
        "inv_managed_preferences": "Managed preference domains",
        "inv_agent_entries": "AI agent hooks & MCP servers",
        "inv_dev_tools": "Developer tools",
        "inv_packages": "Installed packages",
        "inv_agent_skills": "Installed AI agent skills",
        "priority_findings": "HIGH / MEDIUM Priority",
        "low_findings": "LOW Priority & Hygiene Notes",
        "tip_workflow": "Save a clean JSON baseline for future --diff comparison, grant Full Disk Access for deeper coverage, enable FileVault and Application Firewall, update outdated packages, and pin npx/uvx versions where possible.",
        "time_anchor_details": "Timeline details",
    },
    "zh-TW": {
        "report_title": "macOS 資安掃描報告",
        "verdict_label": "判定",
        "verdict_clean": "未偵測到入侵跡象",
        "verdict_review": "需要人工複核",
        "verdict_compromised": "疑似已遭入侵",
        "confidence": "信心",
        "confidence_high": "高",
        "confidence_medium": "中",
        "confidence_low": "低",
        "credentials_opened": "已開啟憑證檔案",
        "coverage": "掃描涵蓋範圍",
        "baseline_diff": "系統基線差異",
        "section_1": "1. 系統安全基線",
        "section_2": "2. 異常與注意事項",
        "section_3": "3. Agent Skills 與 GitHub 來源",
        "section_4": "4. 套件盤點與更新",
        "section_5": "5. 時間軸與近期脈絡",
        "section_6": "6. 建議後續步驟",
        "section_7": "7. 事件應變與遏制指南",
        "control": "控制項",
        "status": "狀態",
        "assessment": "評估",
        "enabled": "已啟用",
        "disabled": "已停用",
        "on": "開啟",
        "off": "關閉",
        "yes": "是",
        "no": "否",
        "unknown": "未知",
        "all": "全部",
        "search_placeholder": "依路徑、簽章者、代碼或關鍵字篩選…",
        "copy": "複製路徑",
        "copied": "已複製",
        "copy_failed": "複製失敗",
        "evidence": "證據",
        "triage_assessment": "AI 分診評估",
        "recommended_action": "建議處置",
        "immediate_remediation": "立即修復",
        "credential_rotation": "憑證輪換",
        "optional_hardening": "選擇性強化",
        "none": "無",
        "empty_no_findings": "未回報任何可疑或值得注意的項目。",
        "empty_no_priority": "沒有 HIGH 或 MEDIUM 項目。",
        "not_applicable": "不適用",
        "osv_homebrew_caveat": "OSV.dev 未完整收錄 Homebrew CVE；生命週期狀態與可用更新會另外列出。",
        "read_only_boundary": "唯讀掃描：修改 0 個檔案、卸載 0 個服務、終止 0 個程序、開啟 0 個憑證檔案。任何修復前都必須明確確認。",
        "row_sip": "SIP",
        "row_gatekeeper": "Gatekeeper",
        "row_filevault": "FileVault",
        "row_firewall": "應用程式防火牆",
        "row_xprotect": "XProtect",
        "row_auto_login": "自動登入",
        "row_managed_browser_policies": "受管理瀏覽器策略",
        "row_active_system_proxies": "作用中系統代理",
        "row_custom_admin_trust_root_cas": "自訂管理信任根 CA",
        "row_system_extensions": "作用中系統／網路擴充功能",
        "assess_ok": "正常",
        "assess_risk": "風險",
        "assess_review": "需複核",
        "assess_hygiene": "衛生",
        "assess_unknown": "未知",
        "cov_privacy": "隱私模式",
        "cov_deep": "深度掃描",
        "cov_packages": "套件",
        "cov_skill_repos": "Skill 儲存庫",
        "cov_not_run": "未執行",
        "cov_fda": "Full Disk Access",
        "cov_root": "Root",
        "cov_since_days": "回溯天數",
        "cov_refused_reads": "已拒絕的憑證路徑",
        "cov_skipped_tier2": "略過的 Tier-2 項目",
        "cov_persistence": "常駐項目",
        "cov_staging": "暫存區項目",
        "cov_processes": "程序",
        "cov_history": "歷史指令行數",
        "cov_dev_tools": "開發工具",
        "cov_hooks": "Agent Hooks",
        "cov_mcp": "MCP 伺服器",
        "cov_skills": "Agent Skills",
        "cov_check_errors": "檢查錯誤",
        "cov_mode_standard": "standard",
        "cov_mode_strict": "strict-privacy",
        "meta_scanner": "掃描器",
        "meta_scan_time": "掃描時間",
        "meta_duration": "耗時",
        "meta_hostname": "主機名稱",
        "meta_macos": "macOS",
        "meta_user": "使用者",
        "meta_privacy": "隱私",
        "meta_root": "root",
        "f_all": "全部",
        "f_low_summary": "LOW 衛生注意事項（{n}）",
        "f_no_match": "沒有符合目前篩選條件的項目。",
        "f_filter_note": "篩選套用於已顯示的 {rendered} 筆項目；原始回報共 {total} 筆。",
        "stale_triage_warning": "{n} 筆分診評估未對應本次掃描",
        "truncated_showing": "顯示 {shown} 筆，共 {total} 筆。",
        "f_check": "檢查",
        "f_code": "代碼",
        "f_timestamp": "時間戳",
        "f_disposition": "處置分類",
        "default_assessment": "未提供 AI 分診評估；僅呈現確定性證據。",
        "suspected_time_none": "未判定入侵時間",
        "disp_malicious": "惡意",
        "disp_suspicious": "可疑",
        "disp_needs_review": "需人工複核",
        "disp_likely_benign": "可能良性",
        "disp_benign": "良性",
        "disp_informational": "資訊性",
        "summary_clean": "確定性檢查未回報 HIGH 或 MEDIUM 項目；LOW 項目僅列為衛生注意事項。",
        "summary_review": "{high} 筆 HIGH 與 {medium} 筆 MEDIUM 項目需要人工複核。",
        "summary_compromised": "證據顯示可能已遭入侵；請在任何清理前依遏制指南處理。",
        "conf_reason_template": "確定性模式：{mode} | Full Disk Access：{fda} | 略過的 Tier-2 項目：{skipped} | 檢查錯誤：{errors}",
        "default_step_review": "在採取任何行動前，先以唯讀方式複核每筆列出的項目。",
        "default_step_rotate_none": "僅憑確定性證據不足以判定需要輪換憑證。",
        "default_step_rotate_compromised": "僅在遏制完成後，從另一台乾淨裝置輪換憑證。",
        "default_step_baseline": "儲存乾淨的 JSON 基線並處理基線衛生項目。",
        "skills_mode": "模式",
        "skills_coverage": "涵蓋範圍說明",
        "skills_errors": "錯誤",
        "skills_name": "Skill",
        "skills_path": "正規路徑",
        "skills_repo": "GitHub 儲存庫",
        "skills_trust": "信任度／狀態",
        "skills_verdict": "腳本／SKILL.md 判定",
        "skills_empty": "未發現已安裝的 Agent Skills。",
        "skills_skipped": "已略過：--no-skill-repos 停用 GitHub 來源檢查。",
        "skills_local_only": "local_only",
        "skills_builtin": "builtin",
        "skills_trust_high": "高",
        "skills_trust_moderate": "中",
        "skills_trust_low": "低",
        "skills_trust_very_low": "極低",
        "skills_stars": "{n} 顆星",
        "skills_status_ok": "正常",
        "skills_status_not_found": "找不到（404）",
        "skills_status_rate_limited": "受速率限制",
        "skills_status_error": "錯誤",
        "skills_status_disabled": "已停用",
        "skills_status_archived": "已封存",
        "skills_status_transferred": "已轉移",
        "skills_status_skipped": "已略過",
        "skills_status_not_applicable": "不適用",
        "skills_clean": "乾淨",
        "skills_flagged": "已標記",
        "skills_signals": "{findings} 筆異常、{scripts} 個腳本、{binaries} 個二進位檔",
        "skills_no_repo": "未連結 GitHub 儲存庫",
        "skills_truncated": "已截斷",
        "pkg_installed": "已安裝",
        "pkg_vulns": "弱點",
        "pkg_outdated": "可更新",
        "pkg_deprecated": "已棄用",
        "pkg_disabled": "已停用",
        "pkg_macos_pending": "待安裝 macOS 更新",
        "pkg_osv_truncated": "OSV 細節已截斷",
        "pkg_ecosystem": "生態系",
        "pkg_macos_updates": "待安裝 macOS 更新",
        "pkg_updates": "可用更新",
        "pkg_coverage": "涵蓋範圍說明",
        "pkg_errors": "錯誤",
        "pkg_name": "名稱",
        "pkg_version": "版本",
        "pkg_latest": "最新版本",
        "pkg_source": "來源",
        "pkg_label": "標籤",
        "pkg_title": "標題",
        "pkg_recommended": "建議安裝",
        "pkg_action": "動作",
        "pkg_truncated": "已截斷",
        "pkg_metric": "指標",
        "pkg_value": "數值",
        "pkg_mode": "模式",
        "pkg_skipped": "已略過：--no-packages 停用套件盤點、弱點與更新稽核。",
        "pkg_empty": "未回報任何已安裝套件或可用更新。",
        "tl_suspected": "疑似入侵時間",
        "tl_new_persistence": "新增常駐項目（{days} 天）",
        "tl_installers": "安裝程式下載（QuarantineEventsV2）",
        "tl_quarantined_apps": "近期隔離的應用程式",
        "tl_dev_tools": "開發工具鏈驗證",
        "tl_dev_tools_value": "{verified} 項已驗證（{flagged} 項標記；{adhoc} 項預期 ad-hoc；{managed} 個套件管理器腳本）",
        "tl_agent_config": "AI Agent 設定稽核",
        "tl_agent_config_value": "{files} 個設定檔、{hooks} 個 hooks/statuslines、{mcp} 個 MCP 伺服器（{unpinned} 個未固定版本的 npx/uvx 自動下載）",
        "tl_recent_persistence": "近期常駐項目",
        "tl_recent_installers": "近期安裝程式下載",
        "tl_recent_quarantined": "近期隔離的應用程式",
        "tl_timeline": "±{window} 分鐘時間軸：{reason}",
        "tl_fs_events": "檔案系統事件",
        "tl_history_commands": "歷史指令",
        "tl_quarantine_events": "隔離事件",
        "tl_time": "時間",
        "tl_path": "路徑",
        "tl_type": "類型",
        "tl_btime": "建立時間",
        "tl_mtime": "修改時間",
        "tl_command": "指令",
        "tl_agent": "Agent",
        "tl_origin": "來源網址",
        "tl_data": "資料網址",
        "tl_name": "名稱",
        "tl_signer": "簽章者",
        "tl_notarized": "已公證",
        "tl_reason": "原因",
        "tl_anchor": "錨點時間",
        "tl_window": "視窗",
        "tl_range": "範圍",
        "tl_no_timeline": "未觸發 ±30 分鐘時間軸；近期脈絡已彙整於上方。",
        "tl_no_recent": "未回報近期常駐項目、安裝程式下載或隔離應用程式。",
        "tl_url_less": "無網址的瀏覽器隔離事件：{count} 筆（{agents}）",
        "tl_summary_header": "脈絡摘要",
        "tl_error": "錯誤：{error}",
        "tl_qerror": "隔離查詢：{error}",
        "ir_caution": "先遏制再清理 — 切勿在可能已遭入侵的 Mac 上輪換憑證。",
        "ir_intro": "在使用者明確確認每個變更步驟前，維持嚴格唯讀。若存在主動外洩或執行中的惡意程式，先中斷網路、保留雜湊與時間戳，並僅從另一台乾淨裝置輪換憑證。",
        "ir_step1_title": "先隔離再刪除",
        "ir_step1_body": "若存在主動外洩、C2 監聽或執行中的惡意程式，先中斷 Wi-Fi／乙太網路，避免資料外流並保留證據。",
        "ir_step2_title": "保留初篩證據",
        "ir_step2_body": "移除任何檔案前，先記錄被標記二進位檔的 SHA-256 雜湊、檔案路徑、時間戳與 ±30 分鐘時間軸。",
        "ir_step3_title": "安全的 macOS 移除順序（僅在明確確認後）",
        "ir_step3_sub1": "先乾淨卸載 LaunchAgents／LaunchDaemons，再刪除 plist，避免 KeepAlive 立即重新啟動惡意程式。",
        "ir_step3_sub2": "終止殘留程序、移除惡意程式與暫存檔案，並清理 shell rc、Git 設定、Python .pth 或 AI agent hooks／MCP 設定中的注入內容。",
        "ir_step3_sub3": "檢查「系統設定 → 一般 → 登入項目與擴充功能」，並執行 profiles list 檢查可疑 BTM 項目或 MDM 描述檔。",
        "ir_step4_title": "從另一台乾淨裝置輪換憑證",
        "ir_step4_body": "切勿在可能仍有惡意程式的 Mac 上輪換密碼或 API 金鑰。優先處理 macOS 登入／Apple 帳號、瀏覽器密碼與工作階段、SSH 金鑰、雲端／CLI Token、密碼管理器金庫與加密貨幣錢包。",
        "diff_unchanged": "與先前基線相比未偵測到變更。",
        "diff_error": "無法計算基線差異：{error}",
        "diff_baseline_changes": "基線變更",
        "diff_new_findings": "新增異常",
        "diff_resolved_findings": "已解決異常",
        "diff_inventory_changes": "盤點變更",
        "diff_before": "先前",
        "diff_after": "目前",
        "diff_added": "新增",
        "diff_removed": "移除",
        "diff_previous_meta": "先前掃描時間：{time} | 先前版本：{version}",
        "inv_launchd_services": "LaunchD 服務",
        "inv_privileged_helpers": "特權輔助工具",
        "inv_authorization_plugins": "授權外掛",
        "inv_system_extensions": "作用中系統擴充功能",
        "inv_managed_preferences": "受管理偏好設定網域",
        "inv_agent_entries": "AI agent hooks 與 MCP 伺服器",
        "inv_dev_tools": "開發工具",
        "inv_packages": "已安裝套件",
        "inv_agent_skills": "已安裝 AI agent skills",
        "priority_findings": "HIGH／MEDIUM 優先項目",
        "low_findings": "LOW 優先與衛生注意事項",
        "tip_workflow": "儲存乾淨的 JSON 基線以供日後 --diff 比對、授予 Full Disk Access 以擴大涵蓋範圍、啟用 FileVault 與應用程式防火牆、更新過期套件，並盡可能固定 npx／uvx 版本。",
        "time_anchor_details": "時間軸細節",
    },
}


class ReportError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class JsonContractError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Strict JSON parsing and guarded I/O
# ---------------------------------------------------------------------------
def reject_duplicate_object_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise JsonContractError("duplicate object key")
        out[key] = value
    return out


def reject_json_constant(value: str) -> Any:
    raise JsonContractError("invalid JSON constant: %s" % (value,))


def _decode_json_bytes(data: bytes, kind: str) -> Any:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ReportError(4, "%s input is not valid UTF-8" % kind)
    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicate_object_keys,
            parse_constant=reject_json_constant,
        )
    except JsonContractError as exc:
        raise ReportError(4, "%s JSON contract error: %s" % (kind, _one_line(str(exc))))
    except json.JSONDecodeError as exc:
        raise ReportError(4, "%s JSON syntax error: %s" % (kind, _one_line(str(exc))))


def read_json_document(path: str, *, kind: str, max_bytes: int) -> Any:
    """Guarded JSON reader: only this function (and write_output) opens files."""
    if path == "-":
        try:
            data = sys.stdin.buffer.read(max_bytes + 1)
        except OSError as exc:
            raise ReportError(3, "cannot read %s input: %s" % (kind, _one_line(str(exc))))
        if len(data) > max_bytes:
            raise ReportError(3, "%s input exceeds %d bytes" % (kind, max_bytes))
        return _decode_json_bytes(data, kind)
    expanded = os.path.abspath(os.path.expanduser(path))
    if scan.is_sensitive_path(expanded):
        raise ReportError(3, "refusing sensitive %s input path" % kind)
    try:
        with open(expanded, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError as exc:
        raise ReportError(3, "cannot read %s input: %s" % (kind, _one_line(str(exc))))
    if len(data) > max_bytes:
        raise ReportError(3, "%s input exceeds %d bytes" % (kind, max_bytes))
    return _decode_json_bytes(data, kind)


def write_output(path: str, data: bytes) -> None:
    """Guarded output writer; refuses sensitive paths."""
    if path == "-":
        try:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        except OSError as exc:
            raise ReportError(5, "cannot write output: %s" % _one_line(str(exc)))
        return
    expanded = os.path.abspath(os.path.expanduser(path))
    if scan.is_sensitive_path(expanded):
        raise ReportError(5, "refusing sensitive output path")
    parent = os.path.dirname(expanded) or "."
    if not os.path.isdir(parent):
        raise ReportError(5, "output directory does not exist")
    try:
        with open(expanded, "wb") as fh:
            fh.write(data)
    except OSError as exc:
        raise ReportError(5, "cannot write output: %s" % _one_line(str(exc)))


def _one_line(text: Any) -> str:
    s = str(text).replace("\r", " ").replace("\n", " ")
    s = re.sub(r"\s+", " ", s).strip()
    return s[:400]


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
def finding_key(finding: Dict[str, Any]) -> str:
    identity = {
        "check": str(finding.get("check") or ""),
        "code": str(finding.get("code") or ""),
        "path": str(finding.get("path") or ""),
        "title": str(finding.get("title") or ""),
    }
    blob = json.dumps(identity, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "f_" + hashlib.sha256(blob).hexdigest()


def validate_scan_document(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ReportError(4, "scan JSON root must be an object")
    for key in ("meta", "baseline"):
        if not isinstance(value.get(key), dict):
            raise ReportError(4, "scan root field %r must be an object" % key)
    if not isinstance(value["baseline"].get("info"), dict):
        raise ReportError(4, "scan baseline.info must be an object")
    if not isinstance(value.get("findings"), list):
        raise ReportError(4, "scan root field 'findings' must be an array")
    for idx, f in enumerate(value["findings"]):
        if not isinstance(f, dict):
            raise ReportError(4, "finding[%d] must be an object" % idx)
        sev = f.get("severity")
        if not isinstance(sev, str) or sev.lower() not in ("high", "medium", "low"):
            raise ReportError(4, "finding[%d] has unsupported severity" % idx)
        for field in ("check", "code", "title"):
            if not isinstance(f.get(field), str):
                raise ReportError(4, "finding[%d].%s must be a string" % (idx, field))
        if f.get("path") is not None and not isinstance(f.get("path"), str):
            raise ReportError(4, "finding[%d].path must be a string" % idx)
        if f.get("detail") is not None and not isinstance(f.get("detail"), dict):
            raise ReportError(4, "finding[%d].detail must be an object" % idx)
        te = f.get("time_epoch")
        if te is not None and (isinstance(te, bool) or not isinstance(te, (int, float))):
            raise ReportError(4, "finding[%d].time_epoch must be a number" % idx)
        computed = finding_key(f)
        if "finding_key" in f:
            supplied = f["finding_key"]
            if not isinstance(supplied, str) or supplied != computed:
                raise ReportError(4, "finding[%d].finding_key does not match its identity" % idx)
    for key in ("persistence", "implants", "processes", "toolchain", "packages", "skill_repos"):
        if key in value and value[key] is not None and not isinstance(value[key], dict):
            raise ReportError(4, "scan field %r must be an object" % key)
    if "timelines" in value and value["timelines"] is not None and not isinstance(value["timelines"], list):
        raise ReportError(4, "scan field 'timelines' must be an array")
    if "diff" in value and value["diff"] is not None and not isinstance(value["diff"], dict):
        raise ReportError(4, "scan field 'diff' must be an object")
    return value


def _require_string(obj: Dict[str, Any], key: str, max_len: int, path: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ReportError(4, "%s.%s must be a non-empty string" % (path, key))
    if len(val) > max_len:
        raise ReportError(4, "%s.%s exceeds %d code points" % (path, key, max_len))
    return val


def validate_triage_document(value: Any, lang: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ReportError(4, "triage JSON root must be an object")
    allowed_root = {
        "schema_version", "language", "verdict", "confidence", "verdict_summary",
        "confidence_reason", "suspected_compromise_time", "finding_assessments",
        "recommended_next_steps",
    }
    for key in value:
        if key not in allowed_root:
            raise ReportError(4, "triage unknown property")
    sv = value.get("schema_version")
    if type(sv) is not int or sv != 1:
        raise ReportError(4, "triage schema_version must be integer 1")
    language = value.get("language")
    if language not in ("en", "zh-TW"):
        raise ReportError(4, "triage language must be 'en' or 'zh-TW'")
    if language != lang:
        raise ReportError(4, "triage language does not match --lang")
    if "verdict" in value and value["verdict"] not in (CLEAN, REVIEW, COMPROMISED):
        raise ReportError(4, "triage verdict is not a canonical enum value")
    if "confidence" in value and value["confidence"] not in CONFIDENCE_VALUES:
        raise ReportError(4, "triage confidence is not a canonical enum value")
    if "verdict_summary" in value:
        _require_string(value, "verdict_summary", 1200, "triage")
    if "confidence_reason" in value:
        _require_string(value, "confidence_reason", 600, "triage")
    if "suspected_compromise_time" in value:
        _require_string(value, "suspected_compromise_time", 300, "triage")
    if "finding_assessments" in value:
        arr = value["finding_assessments"]
        if not isinstance(arr, list):
            raise ReportError(4, "triage.finding_assessments must be an array")
        if len(arr) > 2000:
            raise ReportError(4, "triage.finding_assessments exceeds 2000 entries")
        seen = set()
        allowed_item = {"finding_key", "disposition", "assessment", "recommended_action"}
        for idx, item in enumerate(arr):
            if not isinstance(item, dict):
                raise ReportError(4, "triage.finding_assessments[%d] must be an object" % idx)
            for key in item:
                if key not in allowed_item:
                    raise ReportError(4, "triage.finding_assessments[%d] unknown property" % idx)
            fk = item.get("finding_key")
            if not isinstance(fk, str) or not FINDING_KEY_RE.match(fk):
                raise ReportError(4, "triage.finding_assessments[%d].finding_key is invalid" % idx)
            if fk in seen:
                raise ReportError(4, "duplicate triage finding_key: %s" % fk)
            seen.add(fk)
            if "disposition" in item and item["disposition"] not in DISPOSITIONS:
                raise ReportError(4, "triage.finding_assessments[%d].disposition is invalid" % idx)
            _require_string(item, "assessment", 4000, "triage.finding_assessments[%d]" % idx)
            if "recommended_action" in item:
                _require_string(item, "recommended_action", 2000, "triage.finding_assessments[%d]" % idx)
    if "recommended_next_steps" in value:
        steps = value["recommended_next_steps"]
        if not isinstance(steps, dict):
            raise ReportError(4, "triage.recommended_next_steps must be an object")
        for key in steps:
            if key not in NEXT_STEP_KEYS:
                raise ReportError(4, "triage.recommended_next_steps unknown property")
        for key in NEXT_STEP_KEYS:
            if key not in steps:
                continue
            items = steps[key]
            if not isinstance(items, list):
                raise ReportError(4, "triage.recommended_next_steps.%s must be an array" % key)
            if len(items) > 20:
                raise ReportError(4, "triage.recommended_next_steps.%s exceeds 20 items" % key)
            for idx, item in enumerate(items):
                if not isinstance(item, str) or not item.strip():
                    raise ReportError(4, "triage.recommended_next_steps.%s[%d] must be a non-empty string" % (key, idx))
                if len(item) > 1000:
                    raise ReportError(4, "triage.recommended_next_steps.%s[%d] exceeds 1000 code points" % (key, idx))
    return value


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------
def _cap(text: Any, limit: int) -> str:
    s = str(text)
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 1)] + "…"


def _rk(value: Any) -> str:
    return scan.redact_known("" if value is None else str(value))


def _rt(value: Any) -> str:
    return scan.redact("" if value is None else str(value))


def _scalar_str(value: Any, labels: Dict[str, str]) -> str:
    if value is None:
        return labels["not_applicable"]
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(_canonicalize(value, labels), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return _rk(value)


def _canonicalize(value: Any, labels: Dict[str, str]) -> Any:
    """Redact and recursively normalize scanner-origin values for stable JSON."""
    if isinstance(value, dict):
        return {_rk(k): _canonicalize(value[k], labels) for k in sorted(value, key=lambda x: str(x))}
    if isinstance(value, list):
        return [_canonicalize(v, labels) for v in value]
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    return _rk(value)


def _detail_evidence(detail: Any, labels: Dict[str, str]) -> str:
    if not isinstance(detail, dict) or not detail:
        return labels["not_applicable"]
    parts: List[str] = []
    for key in sorted(detail, key=lambda x: str(x)):
        k = _cap(_rk(key), CAP_DETAIL_KEY)
        val = detail[key]
        if isinstance(val, (dict, list)):
            rendered = json.dumps(_canonicalize(val, labels), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        else:
            rendered = _scalar_str(val, labels)
        parts.append("%s: %s" % (k, _cap(rendered, CAP_DETAIL_VALUE)))
    return "; ".join(parts)


def _yes_no(value: Any, labels: Dict[str, str]) -> str:
    if value is True:
        return labels["yes"]
    if value is False:
        return labels["no"]
    return labels["unknown"]


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_str_list(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    out: List[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            out.append(item)
    return out


def _check_error_count(report: Dict[str, Any]) -> int:
    count = 0
    for section in ("baseline", "persistence", "implants", "processes", "toolchain"):
        block = report.get(section)
        if isinstance(block, dict) and block.get("error"):
            count += 1
    pkg = report.get("packages")
    if isinstance(pkg, dict):
        errs = pkg.get("errors")
        count += len(errs) if isinstance(errs, list) else 1 if errs else 0
    sr = report.get("skill_repos")
    if isinstance(sr, dict):
        errs = sr.get("errors")
        count += len(errs) if isinstance(errs, list) else 1 if errs else 0
    if report.get("recent_installers_error"):
        count += 1
    timelines = report.get("timelines")
    if isinstance(timelines, list):
        for entry in timelines:
            if isinstance(entry, dict) and entry.get("quarantine_error"):
                count += 1
    return count


def _baseline_rows(info: Dict[str, Any], labels: Dict[str, str]) -> List[Dict[str, str]]:
    def row(key_label: str, status: str, assessment: str) -> Dict[str, str]:
        return {"control": labels[key_label], "status": status, "assessment": labels[assessment]}

    sip = str(info.get("sip") or "unknown").lower()
    gk = str(info.get("gatekeeper") or "unknown").lower()
    fv = str(info.get("filevault") or "unknown").lower()
    fw = str(info.get("firewall") or "unknown").lower()
    xp = str(info.get("xprotect") or "unknown")
    auto_login = info.get("auto_login_enabled")
    domains = sorted(_as_str_list(info.get("managed_preference_domains")))
    proxies = info.get("active_proxies") if isinstance(info.get("active_proxies"), dict) else {}
    cas = info.get("custom_admin_root_cas") if isinstance(info.get("custom_admin_root_cas"), list) else []
    sysexts = info.get("active_system_extensions") if isinstance(info.get("active_system_extensions"), list) else []

    sip_status = labels["enabled"] if sip == "enabled" else labels["disabled"] if sip == "disabled" else labels["unknown"]
    gk_status = labels["enabled"] if gk == "enabled" else labels["disabled"] if gk == "disabled" else labels["unknown"]
    fv_status = labels["on"] if fv == "on" else labels["off"] if fv == "off" else labels["unknown"]
    fw_status = labels["enabled"] if fw in ("enabled", "blocking") else labels["disabled"] if fw == "disabled" else labels["unknown"]

    rows = [
        row("row_sip", sip_status, "assess_ok" if sip == "enabled" else "assess_risk" if sip == "disabled" else "assess_unknown"),
        row("row_gatekeeper", gk_status, "assess_ok" if gk == "enabled" else "assess_risk" if gk == "disabled" else "assess_unknown"),
        row("row_filevault", fv_status, "assess_ok" if fv == "on" else "assess_risk" if fv == "off" else "assess_unknown"),
        row("row_firewall", fw_status, "assess_ok" if fw in ("enabled", "blocking") else "assess_risk" if fw == "disabled" else "assess_unknown"),
        row("row_xprotect", _cap(_rk(xp), 80), "assess_ok" if xp and xp != "unknown" else "assess_unknown"),
    ]
    if auto_login is True:
        rows.append(row("row_auto_login", labels["enabled"] if "enabled" in labels else labels["yes"], "assess_risk"))
    elif auto_login is False:
        rows.append(row("row_auto_login", labels["disabled"], "assess_ok"))
    else:
        rows.append(row("row_auto_login", labels["unknown"], "assess_unknown"))
    rows.append(row("row_managed_browser_policies",
                    ", ".join(_cap(_rk(d), 120) for d in domains) if domains else labels["none"],
                    "assess_review" if domains else "assess_ok"))
    if proxies:
        proxy_keys = sorted(str(k) for k in proxies)
        rows.append(row("row_active_system_proxies", _cap(", ".join(proxy_keys), 300), "assess_review"))
    else:
        rows.append(row("row_active_system_proxies", labels["none"], "assess_ok"))
    if cas:
        rows.append(row("row_custom_admin_trust_root_cas", str(len(cas)), "assess_review"))
    else:
        rows.append(row("row_custom_admin_trust_root_cas", labels["none"], "assess_ok"))
    if sysexts:
        names = []
        for item in sysexts:
            if isinstance(item, dict):
                nm = str(item.get("name") or item.get("bundle_id") or item.get("team_id") or "?")
                names.append(_cap(_rk(nm), 120))
            else:
                names.append(_cap(_rk(item), 120))
        rows.append(row("row_system_extensions", str(len(sysexts)) + " — " + ", ".join(names[:8]), "assess_review"))
    else:
        rows.append(row("row_system_extensions", labels["none"], "assess_ok"))
    return rows


def _coverage_items(report: Dict[str, Any], meta: Dict[str, Any], info: Dict[str, Any],
                    labels: Dict[str, str], errors_count: int) -> List[Dict[str, str]]:
    strict = bool(meta.get("strict_privacy"))
    pkgs_meta = meta.get("packages")
    sr_meta = meta.get("skill_repos")
    persistence = report.get("persistence") if isinstance(report.get("persistence"), dict) else {}
    pstats = persistence.get("stats") if isinstance(persistence.get("stats"), dict) else {}
    implants = report.get("implants") if isinstance(report.get("implants"), dict) else {}
    istats = implants.get("stats") if isinstance(implants.get("stats"), dict) else {}
    staging_map = istats.get("staging_entries_scanned") if isinstance(istats.get("staging_entries_scanned"), dict) else {}
    staging = sum(_as_int(v) for v in staging_map.values())
    procs = report.get("processes") if isinstance(report.get("processes"), dict) else {}
    prstats = procs.get("stats") if isinstance(procs.get("stats"), dict) else {}
    tc = report.get("toolchain") if isinstance(report.get("toolchain"), dict) else {}
    tstats = tc.get("stats") if isinstance(tc.get("stats"), dict) else {}
    skipped = _as_str_list(meta.get("skipped_tier2"))
    items = [
        (labels["cov_privacy"], labels["cov_mode_strict"] if strict else labels["cov_mode_standard"]),
        (labels["cov_deep"], _yes_no(bool(meta.get("deep")), labels)),
        (labels["cov_packages"], _rk(meta.get("packages_mode")) if pkgs_meta else labels["cov_not_run"]),
        (labels["cov_skill_repos"], _rk(meta.get("skill_repos_mode")) if sr_meta else labels["cov_not_run"]),
        (labels["cov_fda"], _yes_no(info.get("full_disk_access"), labels)),
        (labels["cov_root"], _yes_no(info.get("is_root"), labels)),
        (labels["cov_since_days"], str(_as_int(meta.get("since_days"), 0))),
        (labels["cov_refused_reads"], str(_as_int(meta.get("blocked_sensitive_reads"), 0))),
        (labels["cov_skipped_tier2"], str(len(skipped)) + (" — " + ", ".join(_cap(_rk(s), 120) for s in skipped) if skipped else "")),
        (labels["cov_persistence"], str(_as_int(pstats.get("launchd_plists"), 0))),
        (labels["cov_staging"], str(staging)),
        (labels["cov_processes"], str(_as_int(prstats.get("processes"), 0))),
        (labels["cov_history"], str(_as_int(tstats.get("history_lines"), 0))),
        (labels["cov_dev_tools"], str(sum(_as_int(tstats.get(k), 0) for k in (
            "dev_tools_verified", "dev_tools_expected_adhoc", "dev_tools_managed_scripts", "dev_tools_flagged")))),
        (labels["cov_hooks"], str(_as_int(tstats.get("agent_hooks"), 0))),
        (labels["cov_mcp"], str(_as_int(tstats.get("agent_mcp_servers"), 0))),
        (labels["cov_skills"], str(_as_int(tstats.get("agent_skills_scanned"), 0))),
        (labels["cov_check_errors"], str(errors_count)),
    ]
    return [{"label": label, "value": _cap(value, CAP_NOTE)} for label, value in items]


def _normalize_findings(raw_findings: List[Dict[str, Any]], labels: Dict[str, str],
                        assessments: Dict[str, Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    out: List[Dict[str, Any]] = []
    for raw in raw_findings:
        key = finding_key(raw)
        sev = str(raw.get("severity") or "").upper()
        path = raw.get("path")
        path_full = _cap(_rk(path), CAP_PATH_STORE) if path else ""
        detail = raw.get("detail") if isinstance(raw.get("detail"), dict) else {}
        canonical_detail = _canonicalize(detail, labels)
        detail_json = json.dumps(canonical_detail, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        time_epoch = raw.get("time_epoch")
        if isinstance(time_epoch, bool) or not isinstance(time_epoch, (int, float)):
            time_epoch = 0
        ts = raw.get("time")
        time_text = _cap(_rk(ts), 120) if ts else ""
        if time_text and raw.get("time_kind"):
            time_text = "%s (%s)" % (time_text, _cap(_rk(raw.get("time_kind")), 40))
        evaluation = assessments.get(key) or {}
        assessment_text = _cap(_rt(evaluation.get("assessment")), CAP_ASSESSMENT) if evaluation.get("assessment") else labels["default_assessment"]
        action_text = _cap(_rt(evaluation.get("recommended_action")), CAP_ACTION) if evaluation.get("recommended_action") else ""
        disposition = evaluation.get("disposition") or "needs_review"
        out.append({
            "severity": sev,
            "check": _cap(_rk(raw.get("check")), 120),
            "code": _cap(_rk(raw.get("code")), 120),
            "title": _cap(_rk(raw.get("title")), CAP_TITLE),
            "path": path_full,
            "path_display": _cap(path_full, CAP_PATH_DISPLAY),
            "time": time_text,
            "time_epoch": float(time_epoch) if isinstance(time_epoch, (int, float)) else 0.0,
            "detail": canonical_detail,
            "evidence": _detail_evidence(canonical_detail, labels),
            "detail_json": detail_json,
            "finding_key": key,
            "assessment": assessment_text,
            "recommended_action": action_text,
            "disposition": disposition,
            "disposition_label": labels.get("disp_" + disposition, labels["disp_needs_review"]),
            "has_triage": bool(evaluation),
        })
    out.sort(key=lambda f: (
        SEV_RANK.get(f["severity"], 9),
        f["check"],
        f["code"],
        -float(f["time_epoch"] or 0),
        f["path"],
        f["title"],
        f["finding_key"],
        f["detail_json"],
    ))
    total = len(out)
    return out, total


def _normalize_skills(scan_report: Dict[str, Any], labels: Dict[str, str]) -> Dict[str, Any]:
    toolchain = scan_report.get("toolchain") if isinstance(scan_report.get("toolchain"), dict) else {}
    skills_list_present = isinstance(toolchain.get("agent_skills"), list)
    raw_skills = toolchain.get("agent_skills") if skills_list_present else []
    skill_repos = scan_report.get("skill_repos") if isinstance(scan_report.get("skill_repos"), dict) else None
    out: List[Dict[str, Any]] = []
    for raw in raw_skills:
        if not isinstance(raw, dict):
            continue
        name = _cap(_rk(raw.get("name")), 200)
        realpath = _cap(_rk(raw.get("realpath") or raw.get("path")), CAP_PATH_STORE)
        repo = raw.get("github_repo") or raw.get("repo")
        provenance = raw.get("provenance_source") or ("github" if repo else "local_only")
        repo_check = raw.get("repo_check") if isinstance(raw.get("repo_check"), dict) else {}
        scripts = _as_int(raw.get("scripts"), 0)
        binaries = _as_int(raw.get("binaries"), 0)
        finding_codes = list(_as_str_list(raw.get("finding_codes"))) + list(_as_str_list(raw.get("content_finding_codes")))
        findings_count = _as_int(raw.get("findings_count"), 0) + _as_int(raw.get("content_findings_count"), 0)
        flagged = bool(finding_codes or findings_count or raw.get("flagged"))
        linked = bool(repo)
        rank = 0 if flagged else 1 if linked else 2 if scripts > 0 else 3
        status = str(repo_check.get("status") or "not_applicable")
        trust = str(repo_check.get("trust_tier") or "")
        stars = repo_check.get("stars")
        trust_label = ""
        if trust in ("high", "moderate", "low", "very_low") and ("skills_trust_" + trust) in labels:
            trust_label = labels["skills_trust_" + trust]
        status_label = labels.get("skills_status_" + status, _cap(_rk(status), 80))
        repo_display = _cap(_rk(repo), 200) if repo else ""
        provenance_display = _cap(_rk(provenance), 80)
        out.append({
            "name": name,
            "realpath": realpath,
            "path_display": _cap(realpath, CAP_PATH_DISPLAY),
            "repo": repo_display,
            "repo_text": repo_display if repo_display else (labels["skills_builtin"] if provenance == "builtin" else labels["skills_local_only"]),
            "provenance": provenance_display,
            "repo_status": status_label,
            "stars": stars if isinstance(stars, (int, float)) and not isinstance(stars, bool) else None,
            "trust": trust_label,
            "scripts": scripts,
            "binaries": binaries,
            "findings_count": findings_count,
            "finding_codes": finding_codes,
            "flagged": flagged,
            "truncated": bool(raw.get("truncated")),
            "sort_key": (rank, name, realpath),
        })
    out.sort(key=lambda s: s["sort_key"])
    for s in out:
        s.pop("sort_key", None)
    total = len(out)
    out = out[:CAP_SKILLS]
    return {
        "present": True,
        "skills_list_present": skills_list_present,
        "repos_present": skill_repos is not None,
        "mode": _cap(_rk(skill_repos.get("mode")), 80) if isinstance(skill_repos, dict) and skill_repos.get("mode") else "",
        "coverage_notes": [_cap(_rk(x), CAP_NOTE) for x in (_as_str_list(skill_repos.get("coverage_notes")) if isinstance(skill_repos, dict) else [])],
        "errors": [_cap(_rk(x), CAP_NOTE) for x in _skill_repo_errors(skill_repos)],
        "items": out,
        "total": total,
    }


def _skill_repo_errors(skill_repos: Any) -> List[str]:
    if not isinstance(skill_repos, dict):
        return []
    errs = skill_repos.get("errors")
    if not isinstance(errs, list):
        return []
    out: List[str] = []
    for item in errs:
        if isinstance(item, dict):
            parts = [str(item.get(k)) for k in sorted(item) if item.get(k) is not None]
            out.append(": ".join(parts))
        else:
            out.append(str(item))
    return out


def _packages_view(scan_report: Dict[str, Any], labels: Dict[str, str]) -> Optional[Dict[str, Any]]:
    pkg = scan_report.get("packages")
    if not isinstance(pkg, dict):
        return None
    stats = pkg.get("stats") if isinstance(pkg.get("stats"), dict) else {}
    by_eco_raw = stats.get("by_ecosystem") if isinstance(stats.get("by_ecosystem"), dict) else {}
    ecosystems: List[Dict[str, Any]] = []
    for eco in sorted(by_eco_raw, key=lambda x: str(x)):
        v = by_eco_raw[eco] if isinstance(by_eco_raw[eco], dict) else {}
        ecosystems.append({
            "ecosystem": _cap(_rk(eco), 120),
            "installed": _as_int(v.get("installed"), 0),
            "outdated": _as_int(v.get("outdated"), 0),
            "vulns": _as_int(v.get("vulns"), 0),
            "deprecated": _as_int(v.get("deprecated"), 0),
            "disabled": _as_int(v.get("disabled"), 0),
            "truncated": _as_int(v.get("truncated"), 0),
        })
    macos_updates_raw = pkg.get("macos_updates") if isinstance(pkg.get("macos_updates"), list) else []
    macos_updates: List[Dict[str, str]] = []
    for item in macos_updates_raw:
        if not isinstance(item, dict):
            continue
        macos_updates.append({
            "label": _cap(_rk(item.get("label")), 160),
            "title": _cap(_rk(item.get("title")), 200),
            "version": _cap(_rk(item.get("version")), 80),
            "recommended": labels["yes"] if item.get("recommended") else labels["no"],
            "action": _cap(_rk(item.get("action") or labels["none"]), 80),
        })
    macos_updates.sort(key=lambda x: (x["label"], x["title"], x["version"]))
    macos_total = len(macos_updates)
    macos_updates = macos_updates[:CAP_MACOS_UPDATES]
    updates_raw = pkg.get("updates") if isinstance(pkg.get("updates"), list) else []
    updates: List[Dict[str, str]] = []
    for item in updates_raw:
        if not isinstance(item, dict):
            continue
        updates.append({
            "ecosystem": _cap(_rk(item.get("ecosystem")), 80),
            "name": _cap(_rk(item.get("name")), 200),
            "version": _cap(_rk(item.get("version")), 120),
            "latest_version": _cap(_rk(item.get("latest_version")), 120),
            "source": _cap(_rk(item.get("source")), 200),
        })
    updates.sort(key=lambda x: (x["ecosystem"], x["name"], x["version"], x["latest_version"], x["source"]))
    updates_total = len(updates)
    updates = updates[:CAP_PACKAGE_UPDATES]
    return {
        "mode": _cap(_rk(pkg.get("mode")), 80),
        "stats": {k: _as_int(stats.get(k), 0) for k in (
            "total_installed", "total_vulns", "total_outdated", "total_deprecated", "total_disabled",
            "macos_updates_pending", "osv_detail_truncated")},
        "ecosystems": ecosystems,
        "macos_updates": macos_updates,
        "macos_updates_total": macos_total,
        "updates": updates,
        "updates_total": updates_total,
        "coverage_notes": [_cap(_rk(x), CAP_NOTE) for x in _as_str_list(pkg.get("coverage_notes"))],
        "errors": [_cap(_rk(x), CAP_NOTE) for x in _pkg_errors(pkg)],
    }


def _pkg_errors(pkg: Dict[str, Any]) -> List[str]:
    errs = pkg.get("errors")
    if not isinstance(errs, list):
        return []
    out: List[str] = []
    for item in errs:
        if isinstance(item, dict):
            source = item.get("source") or item.get("repo") or ""
            err = item.get("error") or ""
            out.append(("%s: %s" % (source, err)).strip(": ") if source or err else json.dumps(item, sort_keys=True))
        else:
            out.append(str(item))
    return out


def _normalize_timeline(scan_report: Dict[str, Any], meta: Dict[str, Any], labels: Dict[str, str]) -> Dict[str, Any]:
    persistence = scan_report.get("persistence") if isinstance(scan_report.get("persistence"), dict) else {}
    persistence_stats = persistence.get("stats") if isinstance(persistence.get("stats"), dict) else {}
    recent_persistence_raw = persistence.get("recent_persistence") if isinstance(persistence.get("recent_persistence"), list) else []
    recent_persistence: List[Dict[str, str]] = []
    for item in recent_persistence_raw:
        if not isinstance(item, dict):
            continue
        recent_persistence.append({
            "path": _cap(_rk(item.get("path") or item.get("realpath")), CAP_PATH_STORE),
            "path_display": _cap(_rk(item.get("path") or item.get("realpath")), CAP_PATH_DISPLAY),
            "btime": _cap(_rk(item.get("btime")), 120),
            "label": _cap(_rk(item.get("label")), 160),
            "signer": _cap(_rk(item.get("signer")), 200),
        })
    recent_persistence.sort(key=lambda x: (x["btime"], x["path"]))
    recent_persistence_total = len(recent_persistence)
    recent_persistence = recent_persistence[:CAP_RECENT_ITEMS]

    installers_raw = scan_report.get("recent_installers") if isinstance(scan_report.get("recent_installers"), list) else []
    installers: List[Dict[str, str]] = []
    for item in installers_raw:
        if not isinstance(item, dict):
            continue
        installers.append({
            "time": _cap(_rk(item.get("time")), 120),
            "agent": _cap(_rk(item.get("agent")), 120),
            "origin": _cap(_rk(item.get("origin")), 400),
            "data": _cap(_rk(item.get("data")), 400),
        })
    installers.sort(key=lambda x: (x["time"], x["agent"], x["origin"], x["data"]))
    installers_total = len(installers)
    installers = installers[:CAP_RECENT_ITEMS]
    summary = scan_report.get("recent_installers_summary") if isinstance(scan_report.get("recent_installers_summary"), dict) else {}
    url_less_by_agent = summary.get("url_less_by_agent") if isinstance(summary.get("url_less_by_agent"), dict) else {}
    agent_pairs = sorted(url_less_by_agent.items(), key=lambda kv: (-_as_int(kv[1]), str(kv[0])))
    recent_agents = ", ".join("%s=%d" % (_cap(_rk(k), 80), _as_int(v)) for k, v in agent_pairs[:10])
    recent_installers_error = _cap(_rk(scan_report.get("recent_installers_error")), CAP_NOTE) if scan_report.get("recent_installers_error") else ""

    quarantined_raw = scan_report.get("recent_quarantined_apps") if isinstance(scan_report.get("recent_quarantined_apps"), list) else []
    quarantined: List[Dict[str, str]] = []
    for item in quarantined_raw:
        if not isinstance(item, dict):
            continue
        quarantined.append({
            "name": _cap(_rk(item.get("name")), 200),
            "path": _cap(_rk(item.get("path")), CAP_PATH_STORE),
            "path_display": _cap(_rk(item.get("path")), CAP_PATH_DISPLAY),
            "quarantine_time": _cap(_rk(item.get("quarantine_time")), 120),
            "time_epoch": float(item.get("time_epoch") or 0) if isinstance(item.get("time_epoch"), (int, float)) and not isinstance(item.get("time_epoch"), bool) else 0.0,
            "agent": _cap(_rk(item.get("agent")), 120),
            "signer": _cap(_rk(item.get("signer")), 200),
            "sig_class": _cap(_rk(item.get("sig_class")), 80),
            "notarized": labels["yes"] if item.get("notarized") is True else labels["no"] if item.get("notarized") is False else labels["unknown"],
        })
    quarantined.sort(key=lambda x: (x["quarantine_time"], x["path"]))
    quarantined_total = len(quarantined)
    quarantined = quarantined[:CAP_RECENT_ITEMS]

    anchors_raw = scan_report.get("timelines") if isinstance(scan_report.get("timelines"), list) else []
    anchors: List[Dict[str, Any]] = []
    for raw in anchors_raw:
        if not isinstance(raw, dict):
            continue
        fs_events_raw = raw.get("filesystem_events") if isinstance(raw.get("filesystem_events"), list) else []
        fs_events: List[Dict[str, str]] = []
        for ev in fs_events_raw:
            if not isinstance(ev, dict):
                continue
            fs_events.append({
                "path": _cap(_rk(ev.get("path")), CAP_PATH_STORE),
                "path_display": _cap(_rk(ev.get("path")), CAP_PATH_DISPLAY),
                "type": _cap(_rk(ev.get("type")), 40),
                "btime": _cap(_rk(ev.get("btime")), 120),
                "mtime": _cap(_rk(ev.get("mtime")), 120),
                "qtime": _cap(_rk(ev.get("qtime")), 120),
                "agent": _cap(_rk(ev.get("agent")), 120),
            })
        fs_events.sort(key=lambda x: (x["qtime"], x["btime"], x["mtime"], x["path"], x["type"]))
        fs_total = len(fs_events)
        fs_events = fs_events[:CAP_TIMELINE_EVENTS]
        cmds_raw = raw.get("history_commands") if isinstance(raw.get("history_commands"), list) else []
        cmds: List[Dict[str, str]] = []
        for c in cmds_raw:
            if not isinstance(c, dict):
                continue
            cmds.append({"time": _cap(_rk(c.get("time")), 120), "command": _cap(_rk(c.get("command")), 300)})
        cmds.sort(key=lambda x: (x["time"], x["command"]))
        cmds_total = len(cmds)
        cmds = cmds[:CAP_TIMELINE_EVENTS]
        qevents_raw = raw.get("quarantine_events") if isinstance(raw.get("quarantine_events"), list) else []
        qevents: List[Dict[str, str]] = []
        for q in qevents_raw:
            if not isinstance(q, dict):
                continue
            qevents.append({
                "time": _cap(_rk(q.get("time")), 120),
                "agent": _cap(_rk(q.get("agent")), 120),
                "origin": _cap(_rk(q.get("origin")), 400),
                "data": _cap(_rk(q.get("data")), 400),
            })
        qevents.sort(key=lambda x: (x["time"], x["origin"], x["data"], x["agent"]))
        qevents_total = len(qevents)
        qevents = qevents[:CAP_TIMELINE_EVENTS]
        anchors.append({
            "anchor_time": _cap(_rk(raw.get("anchor_time")), 120),
            "window_minutes": _as_int(raw.get("window_minutes"), 0),
            "window_range": _cap(_rk(raw.get("window_range")), 240),
            "reason": _cap(_rk(raw.get("reason")), 240),
            "filesystem_events": fs_events,
            "filesystem_events_total": fs_total,
            "history_commands": cmds,
            "history_commands_total": cmds_total,
            "quarantine_events": qevents,
            "quarantine_events_total": qevents_total,
            "quarantine_error": _cap(_rk(raw.get("quarantine_error")), CAP_NOTE) if raw.get("quarantine_error") else "",
        })
    anchors.sort(key=lambda x: (x["anchor_time"], x["reason"]))
    anchors_total = len(anchors)
    anchors = anchors[:CAP_TIMELINE_ANCHORS]

    toolchain = scan_report.get("toolchain") if isinstance(scan_report.get("toolchain"), dict) else {}
    tstats = toolchain.get("stats") if isinstance(toolchain.get("stats"), dict) else {}
    return {
        "recent_persistence": recent_persistence,
        "recent_persistence_total": recent_persistence_total,
        "recent_installers": installers,
        "recent_installers_total": installers_total,
        "recent_installers_summary": {
            "total_events": _as_int(summary.get("total_events"), 0),
            "url_less_count": _as_int(summary.get("url_less_count"), 0),
            "agents": recent_agents,
        },
        "recent_installers_error": recent_installers_error,
        "recent_quarantined": quarantined,
        "recent_quarantined_total": quarantined_total,
        "anchors": anchors,
        "anchors_total": anchors_total,
        "persistence_count": _as_int(persistence_stats.get("launchd_plists"), 0),
        "since_days": _as_int(meta.get("since_days"), 0),
        "toolchain_stats": {k: _as_int(tstats.get(k), 0) for k in (
            "dev_tools_verified", "dev_tools_expected_adhoc", "dev_tools_managed_scripts", "dev_tools_flagged",
            "agent_config_files", "agent_hooks", "agent_mcp_servers", "agent_unpinned_packages")},
    }


def _normalize_diff(scan_report: Dict[str, Any], labels: Dict[str, str]) -> Optional[Dict[str, Any]]:
    if "diff" not in scan_report:
        return None
    diff = scan_report.get("diff")
    if not isinstance(diff, dict):
        return {"error": labels["not_applicable"]}
    if diff.get("error"):
        return {"error": _cap(_rk(diff.get("error")), CAP_NOTE)}
    has_changes = bool(diff.get("has_changes"))
    out: Dict[str, Any] = {
        "error": "",
        "has_changes": has_changes,
        "previous_scan_time": _cap(_rk(diff.get("previous_scan_time") or "unknown"), 120),
        "previous_version": _cap(_rk(diff.get("previous_version") or "unknown"), 80),
        "baseline_changes": [],
        "baseline_changes_total": 0,
        "new_findings": [],
        "resolved_findings": [],
        "new_findings_total": 0,
        "resolved_findings_total": 0,
        "inventory_changes": [],
        "inventory_changes_total": 0,
    }
    bc = diff.get("baseline_changes") if isinstance(diff.get("baseline_changes"), dict) else {}
    for key in sorted(bc, key=lambda x: str(x)):
        change = bc[key] if isinstance(bc[key], dict) else {}
        out["baseline_changes"].append({
            "key": _cap(_rk(key), 120),
            "before": _cap(_scalar_str(change.get("before"), labels), 300),
            "after": _cap(_scalar_str(change.get("after"), labels), 300),
        })
    out["baseline_changes_total"] = len(out["baseline_changes"])
    for direction in ("new_findings", "resolved_findings"):
        raw = diff.get(direction) if isinstance(diff.get(direction), list) else []
        items: List[Dict[str, str]] = []
        for f in raw:
            if not isinstance(f, dict):
                continue
            sev = str(f.get("severity") or "").upper()
            if sev not in SEV_RANK:
                sev = labels["unknown"]
            items.append({
                "severity": sev,
                "check": _cap(_rk(f.get("check")), 120),
                "code": _cap(_rk(f.get("code")), 120),
                "title": _cap(_rk(f.get("title")), CAP_TITLE),
                "path": _cap(_rk(f.get("path") or ""), CAP_PATH_DISPLAY),
            })
        items.sort(key=lambda x: (SEV_RANK.get(x["severity"], 9), x["check"], x["code"], x["path"], x["title"]))
        out[direction + "_total"] = len(items)
        out[direction] = items[:CAP_DIFF_FINDINGS]
    inv = diff.get("inventory_changes") if isinstance(diff.get("inventory_changes"), dict) else {}
    for key in DIFF_INVENTORY_KEYS:
        change = inv.get(key)
        if not isinstance(change, dict):
            continue
        added = sorted(str(x) for x in (change.get("added") or []))
        removed = sorted(str(x) for x in (change.get("removed") or []))
        out["inventory_changes"].append({
            "label": labels["inv_" + key],
            "added": [_cap(_rk(x), 400) for x in added[:CAP_DIFF_INVENTORY]],
            "removed": [_cap(_rk(x), 400) for x in removed[:CAP_DIFF_INVENTORY]],
            "added_total": len(added),
            "removed_total": len(removed),
        })
    out["inventory_changes_total"] = len(out["inventory_changes"])
    return out


def _normalize_next_steps(triage: Optional[Dict[str, Any]], verdict_key: str,
                          labels: Dict[str, str]) -> List[Dict[str, Any]]:
    supply = triage.get("recommended_next_steps") if isinstance(triage, dict) and isinstance(triage.get("recommended_next_steps"), dict) else {}
    defaults = {
        "immediate_remediation": [labels["default_step_review"]],
        "credential_rotation": [labels["default_step_rotate_compromised"] if verdict_key == "compromised" else labels["default_step_rotate_none"]],
        "optional_hardening": [labels["default_step_baseline"]],
    }
    out: List[Dict[str, Any]] = []
    for key in NEXT_STEP_KEYS:
        if key in supply:
            items = [_cap(_rt(x), CAP_NEXT_STEP) for x in supply[key]]
        else:
            items = defaults[key]
        out.append({"key": key, "title": labels[key], "items": items})
    return out


def normalize_report(scan_report: Dict[str, Any], triage: Optional[Dict[str, Any]],
                     lang: str, title: Optional[str]) -> Dict[str, Any]:
    labels = LABELS[lang]
    meta_in = scan_report.get("meta") if isinstance(scan_report.get("meta"), dict) else {}
    baseline_in = scan_report.get("baseline") if isinstance(scan_report.get("baseline"), dict) else {}
    info = baseline_in.get("info") if isinstance(baseline_in.get("info"), dict) else {}

    triage = triage or {}
    findings_all = scan_report.get("findings") if isinstance(scan_report.get("findings"), list) else []

    # Triage assessments keyed by finding_key; stale entries warned and ignored.
    assessments: Dict[str, Dict[str, Any]] = {}
    for item in (triage.get("finding_assessments") or []):
        assessments[item["finding_key"]] = item
    present_keys = {finding_key(f) for f in findings_all}
    stale_keys = sorted(k for k in assessments if k not in present_keys)
    warnings: List[str] = []
    if stale_keys:
        warnings.append(labels["stale_triage_warning"].format(n=len(stale_keys)))

    findings, findings_total = _normalize_findings(findings_all, labels, assessments)
    counts = {
        "HIGH": sum(1 for f in findings if f["severity"] == "HIGH"),
        "MEDIUM": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        "LOW": sum(1 for f in findings if f["severity"] == "LOW"),
    }
    errors_count = _check_error_count(scan_report)
    skipped = _as_str_list(meta_in.get("skipped_tier2"))

    # Verdict: explicit triage overrides judgment; otherwise deterministic fallback.
    tri_verdict = triage.get("verdict")
    if tri_verdict in VERDICT_KEYS:
        verdict_key = VERDICT_KEYS[tri_verdict]
    else:
        verdict_key = "review" if (counts["HIGH"] + counts["MEDIUM"]) > 0 else "clean"
    verdict_label = labels["verdict_" + verdict_key]

    if triage.get("confidence") in CONFIDENCE_VALUES:
        confidence = triage["confidence"]
    else:
        low_conf = bool(
            meta_in.get("strict_privacy")
            or info.get("full_disk_access") is not True
            or errors_count > 0
            or len(skipped) > 0
        )
        confidence = "Low" if low_conf else "Medium"
    confidence_label = labels["confidence_" + confidence.lower()]

    if triage.get("verdict_summary"):
        summary = _cap(_rt(triage["verdict_summary"]), 1200)
    else:
        summary = labels["summary_" + verdict_key].format(high=counts["HIGH"], medium=counts["MEDIUM"], low=counts["LOW"])

    if triage.get("confidence_reason"):
        reason = _cap(_rt(triage["confidence_reason"]), 600)
    else:
        mode_label = labels["cov_mode_strict"] if meta_in.get("strict_privacy") else labels["cov_mode_standard"]
        reason = labels["conf_reason_template"].format(
            mode=mode_label,
            fda=_yes_no(info.get("full_disk_access"), labels),
            skipped=len(skipped),
            errors=errors_count,
        )

    suspected = _cap(_rt(triage["suspected_compromise_time"]), 300) if triage.get("suspected_compromise_time") else labels["suspected_time_none"]

    safe_title = _cap(_rt(title), 120) if title else labels["report_title"]
    if not safe_title.strip():
        safe_title = labels["report_title"]

    meta_view = {
        "version": _cap(_rk(meta_in.get("version") or VERSION), 40),
        "scan_time": _cap(_rk(meta_in.get("scan_time") or labels["unknown"]), 80),
        "duration_s": _cap(_rk(meta_in.get("duration_s")), 40),
        "hostname": _cap(_rk(meta_in.get("hostname") or labels["unknown"]), 200),
        "user": _cap(_rk(meta_in.get("user") or labels["unknown"]), 120),
        "strict_privacy": bool(meta_in.get("strict_privacy")),
        "deep": bool(meta_in.get("deep")),
        "macos": _cap(_rk(info.get("macos") or labels["unknown"]), 80),
        "arch": _cap(_rk(info.get("arch") or labels["unknown"]), 80),
        "is_root": info.get("is_root") is True,
        "privacy_label": labels["cov_mode_strict"] if meta_in.get("strict_privacy") else labels["cov_mode_standard"],
        "root_label": _yes_no(info.get("is_root"), labels),
    }

    view = {
        "lang": lang,
        "labels": labels,
        "title": safe_title,
        "meta": meta_view,
        "counts": counts,
        "verdict_key": verdict_key,
        "verdict": verdict_label,
        "confidence": confidence,
        "confidence_label": confidence_label,
        "summary": summary,
        "reason": reason,
        "suspected_time": suspected,
        "warnings": warnings,
        "baseline_rows": _baseline_rows(info, labels),
        "coverage_items": _coverage_items(scan_report, meta_in, info, labels, errors_count),
        "diff": _normalize_diff(scan_report, labels),
        "findings": findings[:CAP_FINDINGS],
        "findings_total": findings_total,
        "skills": _normalize_skills(scan_report, labels),
        "packages": _packages_view(scan_report, labels),
        "timeline": _normalize_timeline(scan_report, meta_in, labels),
        "next_steps": _normalize_next_steps(triage if triage else None, verdict_key, labels),
        "errors_count": errors_count,
    }
    if stale_keys:
        view["stale_warning_stderr"] = "warning: %d triage assessment(s) did not match this scan" % len(stale_keys)
    return view


# ---------------------------------------------------------------------------
# HTML renderer
# ---------------------------------------------------------------------------
_CSS = """
*,*::before,*::after{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--background,#ffffff);color:var(--foreground,#171717);font-family:var(--font-sans,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif);font-size:14px;line-height:1.5}
[hidden]{display:none!important}
.mono{font-family:var(--font-mono,ui-monospace,SFMono-Regular,Menlo,monospace);font-size:12px}
.report{display:flex;flex-direction:column;gap:14px}
.report-header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:12px;padding-bottom:12px;border-bottom:1px solid var(--border,#e5e7eb)}
.title-block{min-width:0}
.title{margin:0;font-size:19px;font-weight:650;overflow-wrap:anywhere}
.meta{margin:6px 0 0;color:var(--muted-foreground,#6b7280);overflow-wrap:anywhere}
.verdict-block{display:flex;flex-direction:column;align-items:flex-start;gap:4px;min-width:0}
.badge{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;border:1px solid var(--border,#e5e7eb);background:var(--muted,#f3f4f6);color:var(--muted-foreground,#4b5563);font-size:11.5px;font-weight:700;letter-spacing:.02em;white-space:nowrap}
.badge-high{color:var(--destructive,#b91c1c);border-color:var(--destructive,#b91c1c)}
.badge-medium{color:var(--chart-3,#b45309);border-color:var(--chart-3,#b45309)}
.badge-low{color:var(--muted-foreground,#4b5563)}
.verdict-clean{color:var(--chart-2,#15803d);border-color:var(--chart-2,#15803d)}
.verdict-review{color:var(--chart-3,#b45309);border-color:var(--chart-3,#b45309)}
.verdict-compromised{color:var(--destructive,#b91c1c);border-color:var(--destructive,#b91c1c)}
.verdict-summary{margin:4px 0 0;font-weight:600;overflow-wrap:anywhere}
.confidence-reason{margin:0;color:var(--muted-foreground,#6b7280);overflow-wrap:anywhere}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}
.kpi{background:var(--card,#f9fafb);color:var(--card-foreground,#171717);border:1px solid var(--border,#e5e7eb);border-radius:var(--radius,8px);padding:16px}
.kpi-label{font-size:11.5px;color:var(--muted-foreground,#6b7280);margin-bottom:4px}
.kpi-value{font-size:22px;font-weight:750;line-height:1.2}
.kpi-high .kpi-value{color:var(--destructive,#b91c1c)}
.kpi-medium .kpi-value{color:var(--chart-3,#b45309)}
.kpi-low .kpi-value{color:var(--muted-foreground,#4b5563)}
.coverage-strip{background:var(--card,#f9fafb);color:var(--card-foreground,#171717);border:1px solid var(--border,#e5e7eb);border-radius:var(--radius,8px);padding:16px}
.coverage-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:8px 14px}
.coverage-item{min-width:0}
.coverage-label{display:block;font-size:11px;color:var(--muted-foreground,#6b7280)}
.coverage-value{display:block;overflow-wrap:anywhere;font-weight:600}
.section{background:var(--card,#ffffff);color:var(--card-foreground,#171717);border:1px solid var(--border,#e5e7eb);border-radius:var(--radius,8px);padding:16px}
.section h2{margin:0 0 12px;font-size:15px;font-weight:650;overflow-wrap:anywhere}
.section h3{margin:14px 0 8px;font-size:13.5px;font-weight:650}
.table-wrap{width:100%;overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;vertical-align:top;padding:7px 9px;border-bottom:1px solid var(--border,#e5e7eb);overflow-wrap:anywhere}
th{color:var(--muted-foreground,#6b7280);font-size:11.5px;font-weight:650;white-space:nowrap}
.toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:10px}
.pills{display:flex;flex-wrap:wrap;gap:6px}
.pill,.copy-btn{font:inherit;font-size:12px;font-weight:600;cursor:pointer;border:1px solid var(--border,#e5e7eb);border-radius:calc(var(--radius,8px) * .75);background:var(--secondary,#f3f4f6);color:var(--secondary-foreground,#171717);padding:5px 10px}
.pill:hover,.copy-btn:hover{background:var(--accent,#f3f4f6);color:var(--accent-foreground,#171717)}
.pill[aria-pressed="true"]{border-color:var(--primary,#171717);background:var(--primary,#171717);color:var(--primary-foreground,#ffffff)}
.search{font:inherit;font-size:12.5px;min-width:220px;flex:1 1 220px;max-width:100%;padding:6px 10px;border:1px solid var(--input,#d1d5db);border-radius:calc(var(--radius,8px) * .75);background:var(--background,#ffffff);color:var(--foreground,#171717)}
.search:focus{outline:2px solid var(--ring,#2563eb);outline-offset:1px}
.notes{display:flex;flex-direction:column;gap:4px;margin-bottom:8px}
.note{margin:0;color:var(--muted-foreground,#6b7280);font-size:12.5px;overflow-wrap:anywhere}
.finding-list{display:flex;flex-direction:column;gap:10px}
.finding{background:var(--card,#ffffff);color:var(--card-foreground,#171717);border:1px solid var(--border,#e5e7eb);border-radius:var(--radius,8px);padding:16px}
.finding-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:6px}
.finding-title{margin:0;font-size:14px;font-weight:650;overflow-wrap:anywhere}
.path-chip{display:inline-flex;flex-wrap:wrap;align-items:center;gap:6px;max-width:100%;margin:2px 0 6px}
.path-text{font-family:var(--font-mono,ui-monospace,SFMono-Regular,Menlo,monospace);font-size:12px;overflow-wrap:anywhere;word-break:break-word}
.finding-grid{display:grid;grid-template-columns:minmax(110px,180px) 1fr;gap:4px 12px;margin:8px 0 0;font-size:12.5px}
.finding-grid dt{color:var(--muted-foreground,#6b7280);font-weight:650}
.finding-grid dd{margin:0;overflow-wrap:anywhere}
.low-list{margin:0;padding:0 0 0 18px;display:flex;flex-direction:column;gap:10px}
.low-item{padding:2px 0}
.low-title{overflow-wrap:anywhere}
.low-meta{margin:4px 0 0;color:var(--muted-foreground,#6b7280);font-size:12px;overflow-wrap:anywhere}
.low-text{margin:2px 0 0;font-size:12.5px;overflow-wrap:anywhere}
details{margin-top:10px}
summary{cursor:pointer;font-weight:650;padding:6px 0}
.empty-note,.truncation-note{margin:8px 0 0;color:var(--muted-foreground,#6b7280);font-size:12.5px}
.truncation-note{font-weight:600}
.detail-grid{display:grid;grid-template-columns:minmax(120px,200px) 1fr;gap:5px 12px;margin:0;font-size:12.5px}
.detail-grid dt{color:var(--muted-foreground,#6b7280);font-weight:650}
.detail-grid dd{margin:0;overflow-wrap:anywhere}
.copy-status{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
@media (max-width:640px){.finding-grid,.detail-grid{grid-template-columns:1fr}}
"""

_JS = """
(function(){
  var pills = Array.prototype.slice.call(document.querySelectorAll('.pill[data-severity]'));
  var search = document.getElementById('finding-search');
  var cards = Array.prototype.slice.call(document.querySelectorAll('#priority-findings .finding[data-severity]'));
  var lowItems = Array.prototype.slice.call(document.querySelectorAll('#low-details .low-item[data-severity]'));
  var lowDetails = document.getElementById('low-details');
  var empty = document.getElementById('finding-empty');
  var status = document.getElementById('copy-status');
  var body = document.body;
  var active = 'ALL';
  function apply(){
    var q = (search && search.value ? search.value : '').trim().toLowerCase();
    var visible = 0;
    cards.forEach(function(el){
      var sev = el.getAttribute('data-severity');
      var ok = (active === 'ALL' || active === sev) && (!q || (el.textContent || '').toLowerCase().indexOf(q) !== -1);
      el.hidden = !ok;
      if (ok) visible++;
    });
    var lowVisible = 0;
    lowItems.forEach(function(el){
      var ok = (active === 'ALL' || active === 'LOW') && (!q || (el.textContent || '').toLowerCase().indexOf(q) !== -1);
      el.hidden = !ok;
      if (ok) lowVisible++;
    });
    if (lowDetails) {
      lowDetails.hidden = lowVisible === 0;
      if ((active === 'LOW' || q) && lowVisible > 0) lowDetails.open = true;
    }
    if (empty) empty.hidden = (visible + lowVisible) !== 0;
  }
  pills.forEach(function(p){
    p.addEventListener('click', function(){
      active = p.getAttribute('data-severity');
      pills.forEach(function(b){ b.setAttribute('aria-pressed', String(b === p)); });
      apply();
    });
  });
  if (search) search.addEventListener('input', apply);
  document.addEventListener('click', function(ev){
    var target = ev.target;
    var btn = target && target.closest ? target.closest('.copy-btn[data-copy]') : null;
    if (!btn) return;
    var text = btn.getAttribute('data-copy');
    var okLabel = body.getAttribute('data-label-copied');
    var failLabel = body.getAttribute('data-label-copy-failed');
    var base = body.getAttribute('data-label-copy');
    function announce(label){
      if (status) status.textContent = label;
      btn.textContent = label;
      window.setTimeout(function(){ btn.textContent = base; }, 1200);
    }
    function fallback(){
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      announce(ok ? okLabel : failLabel);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function(){ announce(okLabel); }, function(){ fallback(); });
    } else {
      fallback();
    }
  });
})();
"""

OMIT_MARK = "@@OMIT@@"


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _meta_line(view: Dict[str, Any]) -> str:
    L = view["labels"]
    m = view["meta"]
    return (
        "%s v%s · %s %s · %s %ss · %s %s · %s %s (%s) · %s %s (%s: %s) · %s: %s"
        % (L["meta_scanner"], m["version"], L["meta_scan_time"], m["scan_time"],
           L["meta_duration"], m["duration_s"], L["meta_hostname"], m["hostname"],
           L["meta_macos"], m["macos"], m["arch"], L["meta_user"], m["user"],
           L["meta_root"], m["root_label"], L["meta_privacy"], m["privacy_label"])
    )


def _html_path_chip(full_path: str, display_path: str, labels: Dict[str, str]) -> str:
    if not full_path:
        return ""
    return (
        '<span class="path-chip"><code class="path-text">%s</code>'
        '<button class="copy-btn" type="button" data-copy="%s" aria-label="%s">%s</button></span>'
        % (esc(display_path), esc(full_path), esc(labels["copy"]), esc(labels["copy"]))
    )


def _html_finding_card(f: Dict[str, Any], labels: Dict[str, str]) -> str:
    sev = f["severity"]
    cls = "badge-high" if sev == "HIGH" else "badge-medium" if sev == "MEDIUM" else "badge-low"
    rows = [
        (labels["f_check"], f["check"] or labels["not_applicable"]),
        (labels["f_code"], f["code"] or labels["not_applicable"]),
        (labels["f_timestamp"], f["time"] or labels["not_applicable"]),
        (labels["evidence"], f["evidence"]),
        (labels["f_disposition"], f["disposition_label"]),
        (labels["triage_assessment"], f["assessment"]),
    ]
    if f["recommended_action"]:
        rows.append((labels["recommended_action"], f["recommended_action"]))
    dl = "".join("<dt>%s</dt><dd>%s</dd>" % (esc(k), esc(v)) for k, v in rows)
    return (
        '<article class="finding" data-severity="%s" data-finding-key="%s">'
        '<div class="finding-head"><span class="badge %s">%s</span><h3 class="finding-title">%s</h3></div>'
        '%s<dl class="finding-grid">%s</dl></article>'
        % (esc(sev), esc(f["finding_key"]), cls, esc(sev), esc(f["title"]),
           _html_path_chip(f["path"], f["path_display"], labels), dl)
    )


def _html_low_item(f: Dict[str, Any], labels: Dict[str, str]) -> str:
    return (
        '<li class="low-item" data-severity="LOW" data-finding-key="%s">'
        '<div class="finding-head"><span class="badge badge-low">LOW</span><strong class="low-title">%s</strong></div>'
        '%s<p class="low-meta">%s: %s | %s: %s | %s: %s | %s: %s</p>'
        '<p class="low-text">%s: %s — %s</p></li>'
        % (esc(f["finding_key"]), esc(f["title"]),
           _html_path_chip(f["path"], f["path_display"], labels),
           esc(labels["f_check"]), esc(f["check"]), esc(labels["f_code"]), esc(f["code"]),
           esc(labels["f_timestamp"]), esc(f["time"] or labels["not_applicable"]),
           esc(labels["f_disposition"]), esc(f["disposition_label"]),
           esc(labels["evidence"]), esc(f["evidence"]), esc(f["assessment"]))
    )


def _fit_html(budget: int, fixed: str, items: List[Any], render_item: Any,
              omission_template: str, total_for_omission: int) -> str:
    max_note = omission_template.format(shown=0, total=total_for_omission) if OMIT_MARK in fixed else ""
    expanded = fixed.replace("@@ITEMS@@", "").replace(OMIT_MARK, max_note)
    room = budget - len(expanded.encode("utf-8"))
    if room < 0:
        raise ReportError(5, "report section fixed shell exceeds its byte budget")
    chosen: List[str] = []
    for item in items:
        frag = render_item(item)
        size = len(frag.encode("utf-8"))
        if size > room:
            break
        chosen.append(frag)
        room -= size
    omitted = total_for_omission - len(chosen)
    note = "" if omitted <= 0 else omission_template.format(shown=len(chosen), total=total_for_omission)
    return fixed.replace("@@ITEMS@@", "".join(chosen)).replace(OMIT_MARK, note)


def _render_section2_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    counts = view["counts"]
    total = view["findings_total"]
    all_findings = view["findings"]
    priority = [f for f in all_findings if f["severity"] in ("HIGH", "MEDIUM")]
    low = [f for f in all_findings if f["severity"] == "LOW"]
    warnings = view["warnings"]
    warn_html = "".join('<p class="note">%s</p>' % esc(w) for w in warnings)
    max_note = L["f_filter_note"].format(rendered=total, total=total)
    empty_note = L["empty_no_findings"] if total == 0 else L["f_no_match"]
    fixed = (
        '<section id="section-2-findings" class="section">'
        '<h2>%s</h2>'
        '<div class="toolbar">'
        '<div class="pills" role="group" aria-label="%s">'
        '<button class="pill" type="button" data-severity="ALL" aria-pressed="true">%s (%d)</button>'
        '<button class="pill" type="button" data-severity="HIGH" aria-pressed="false">HIGH (%d)</button>'
        '<button class="pill" type="button" data-severity="MEDIUM" aria-pressed="false">MEDIUM (%d)</button>'
        '<button class="pill" type="button" data-severity="LOW" aria-pressed="false">LOW (%d)</button>'
        '</div>'
        '<input id="finding-search" class="search" type="search" aria-label="%s" placeholder="%s">'
        '</div>'
        '<div id="triage-warnings" class="notes">%s</div>'
        '<div id="priority-findings" class="finding-list">%s</div>'
        '<details id="low-details"@@LOWATTR@@><summary>%s</summary><ul class="low-list">%s</ul></details>'
        '<p id="finding-empty" class="empty-note"%s>%s</p>'
        '<p id="finding-truncation" class="truncation-note">%s</p>'
        '</section>'
    ) % (
        esc(L["section_2"]), esc(L["f_all"]),
        esc(L["f_all"]), total,
        counts["HIGH"], counts["MEDIUM"], counts["LOW"],
        esc(L["search_placeholder"]), esc(L["search_placeholder"]),
        warn_html,
        OMIT_MARK,  # priority items placeholder A
        esc(L["f_low_summary"].format(n=counts["LOW"])),
        OMIT_MARK,  # low items placeholder B (resolved below)
        ' hidden' if total > 0 else '',
        esc(empty_note),
        OMIT_MARK,  # truncation note placeholder
    )
    # Replace the truncation placeholder with a max-width note for budget reservation.
    # Walk items in canonical order (HIGH, MEDIUM, then LOW), appending complete fragments only.
    # Build markers for priority and low lists separately.
    parts = fixed.split(OMIT_MARK)
    # parts: [head..priority-open, between-priority-and-low, between-low-and-truncation, tail]
    if len(parts) != 4:
        raise ReportError(1, "internal section-2 skeleton marker mismatch")
    head, mid, low_mid, tail = parts
    # LOW-only scans show the explicit "no HIGH or MEDIUM findings" note inside the priority list.
    if total > 0 and not priority:
        mid = '<p class="note">%s</p>' % esc(L["empty_no_priority"]) + mid
    # Budget reservation: worst-case note, LOW details hidden attr, and fixed wrappers.
    mid_reserved = mid.replace("@@LOWATTR@@", " hidden")
    used = len((head + max_note + mid_reserved + low_mid + tail).encode("utf-8"))
    room = budget - used
    if room < 0:
        raise ReportError(5, "report section 2 fixed shell exceeds its byte budget")
    prio_html: List[str] = []
    for f in priority:
        frag = _html_finding_card(f, L)
        size = len(frag.encode("utf-8"))
        if size > room:
            break
        prio_html.append(frag)
        room -= size
    rendered = len(prio_html)
    low_html: List[str] = []
    if rendered == len(priority):
        for f in low:
            frag = _html_low_item(f, L)
            size = len(frag.encode("utf-8"))
            if size > room:
                break
            low_html.append(frag)
            room -= size
        rendered += len(low_html)
    omitted = total - rendered
    note = "" if omitted <= 0 else L["f_filter_note"].format(rendered=rendered, total=total)
    if len(note.encode("utf-8")) > len(max_note.encode("utf-8")):
        raise ReportError(5, "report section 2 truncation note exceeded its reserve")
    mid_final = mid.replace("@@LOWATTR@@", "" if low_html else " hidden")
    return head + "".join(prio_html) + mid_final + "".join(low_html) + low_mid + note + tail


def _render_skills_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    s = view["skills"]
    meta_lines = []
    if s["mode"]:
        meta_lines.append("<p class=\"note\"><strong>%s:</strong> %s</p>" % (esc(L["skills_mode"]), esc(s["mode"])))
    for note in s["coverage_notes"]:
        meta_lines.append('<p class="note">%s</p>' % esc(note))
    if s["errors"]:
        meta_lines.append("<p class=\"note\"><strong>%s:</strong> %s</p>" % (
            esc(L["skills_errors"]), esc("; ".join(s["errors"]))))
    if not s["repos_present"]:
        meta_lines.append('<p class="note">%s</p>' % esc(L["skills_skipped"]))
    skills_omitted = (not s["repos_present"]) and (not s["skills_list_present"]) and (not s["items"])
    if not s["items"] and not skills_omitted:
        meta_lines.append('<p class="note">%s</p>' % esc(L["skills_empty"]))
    if not s["items"]:
        return ('<section id="section-3-skills" class="section"><h2>%s</h2>%s</section>'
                % (esc(L["section_3"]), "".join(meta_lines)))
    head = (
        '<section id="section-3-skills" class="section"><h2>%s</h2>%s'
        '<div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
        % (esc(L["section_3"]), "".join(meta_lines), esc(L["skills_name"]), esc(L["skills_path"]),
           esc(L["skills_repo"]), esc(L["skills_trust"]), esc(L["skills_verdict"]))
    )
    tail = '</tbody></table></div><p class="truncation-note">%s</p></section>' % OMIT_MARK

    def render_row(skill: Dict[str, Any]) -> str:
        trust_bits = []
        if skill["stars"] is not None:
            trust_bits.append(L["skills_stars"].format(n=int(skill["stars"])))
        if skill["trust"]:
            trust_bits.append(skill["trust"])
        if skill["repo_status"]:
            trust_bits.append(skill["repo_status"])
        trust_text = ", ".join(trust_bits) if trust_bits else L["not_applicable"]
        verdict_bits = [L["skills_flagged"] if skill["flagged"] else L["skills_clean"]]
        verdict_bits.append(L["skills_signals"].format(
            findings=skill["findings_count"], scripts=skill["scripts"], binaries=skill["binaries"]))
        if skill["finding_codes"]:
            verdict_bits.append(", ".join(skill["finding_codes"][:12]))
        if skill["truncated"]:
            verdict_bits.append(L["skills_truncated"])
        return (
            "<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (esc(skill["name"]), esc(skill["path_display"]), esc(skill["repo_text"]),
               esc(trust_text), esc(" — ".join(verdict_bits)))
        )

    fixed = head + "@@ITEMS@@" + tail
    return _fit_html(budget, fixed, s["items"], render_row, L["truncated_showing"], s["total"])


def _render_packages_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    pkg = view["packages"]
    if pkg is None:
        return ('<section id="section-4-packages" class="section"><h2>%s</h2>'
                '<p class="note">%s</p></section>' % (esc(L["section_4"]), esc(L["pkg_skipped"])))
    st = pkg["stats"]
    metrics = [
        (L["pkg_mode"], pkg["mode"] or L["unknown"]),
        (L["pkg_installed"], str(st["total_installed"])),
        (L["pkg_vulns"], str(st["total_vulns"])),
        (L["pkg_outdated"], str(st["total_outdated"])),
        (L["pkg_deprecated"], str(st["total_deprecated"])),
        (L["pkg_disabled"], str(st["total_disabled"])),
        (L["pkg_macos_pending"], str(st["macos_updates_pending"])),
        (L["pkg_osv_truncated"], str(st["osv_detail_truncated"])),
    ]
    metric_rows = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (esc(k), esc(v)) for k, v in metrics)
    eco_rows = "".join(
        "<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>"
        % (esc(e["ecosystem"]), e["installed"], e["outdated"], e["vulns"], e["deprecated"],
           e["disabled"], e["truncated"])
        for e in pkg["ecosystems"])
    head_bits = [
        '<section id="section-4-packages" class="section"><h2>%s</h2>' % esc(L["section_4"]),
        '<div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div>'
        % (esc(L["pkg_metric"]), esc(L["pkg_value"]), metric_rows),
        '<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div>'
        % (esc(L["pkg_ecosystem"]), esc(L["pkg_ecosystem"]), esc(L["pkg_installed"]), esc(L["pkg_outdated"]),
           esc(L["pkg_vulns"]), esc(L["pkg_deprecated"]), esc(L["pkg_disabled"]), esc(L["pkg_truncated"]), eco_rows),
    ]
    notes_bits = []
    for note in pkg["coverage_notes"]:
        notes_bits.append('<p class="note"><strong>%s:</strong> %s</p>' % (esc(L["pkg_coverage"]), esc(note)))
    if pkg["errors"]:
        notes_bits.append('<p class="note"><strong>%s:</strong> %s</p>' % (esc(L["pkg_errors"]), esc("; ".join(pkg["errors"]))))
    notes_bits.append('<p class="note">%s</p>' % esc(L["osv_homebrew_caveat"]))
    if not pkg["ecosystems"] and not pkg["updates"] and not pkg["macos_updates"]:
        notes_bits.append('<p class="note">%s</p>' % esc(L["pkg_empty"]))

    macos_head = (
        '<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
        % (esc(L["pkg_macos_updates"]), esc(L["pkg_label"]), esc(L["pkg_title"]), esc(L["pkg_version"]),
           esc(L["pkg_recommended"]), esc(L["pkg_action"]))
    )
    upd_head = (
        '<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
        % (esc(L["pkg_updates"]), esc(L["pkg_ecosystem"]), esc(L["pkg_name"]), esc(L["pkg_version"]),
           esc(L["pkg_latest"]), esc(L["pkg_source"]))
    )
    macos_total = pkg["macos_updates_total"]
    updates_total = pkg["updates_total"]
    tail = "</tbody></table></div>" + "".join(notes_bits) + "</section>"

    # Reserve wrappers + a combined truncation note (one per table, conservative max).
    reserve_row = '<tr><td colspan="5">%s</td></tr>'
    max_note = (reserve_row % L["truncated_showing"].format(shown=0, total=macos_total)
                + reserve_row % L["truncated_showing"].format(shown=0, total=updates_total))
    fixed_max = ("".join(head_bits) + macos_head + max_note + "</tbody></table></div>"
                 + upd_head + max_note + tail)
    room = budget - len(fixed_max.encode("utf-8"))
    if room < 0:
        raise ReportError(5, "report section 4 fixed shell exceeds its byte budget")

    def render_macos(item: Dict[str, str]) -> str:
        return "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            esc(item["label"]), esc(item["title"]), esc(item["version"]),
            esc(item["recommended"]), esc(item["action"]))

    def render_update(item: Dict[str, str]) -> str:
        return "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            esc(item["ecosystem"]), esc(item["name"]), esc(item["version"]),
            esc(item["latest_version"]), esc(item["source"]))

    macos_rows: List[str] = []
    for item in pkg["macos_updates"]:
        frag = render_macos(item)
        size = len(frag.encode("utf-8"))
        if size > room:
            break
        macos_rows.append(frag)
        room -= size
    update_rows: List[str] = []
    if len(macos_rows) == len(pkg["macos_updates"]):
        for item in pkg["updates"]:
            frag = render_update(item)
            size = len(frag.encode("utf-8"))
            if size > room:
                break
            update_rows.append(frag)
            room -= size
    macos_note = "" if len(macos_rows) >= macos_total else L["truncated_showing"].format(
        shown=len(macos_rows), total=macos_total)
    updates_note = "" if len(update_rows) >= updates_total else L["truncated_showing"].format(
        shown=len(update_rows), total=updates_total)
    out = (
        "".join(head_bits) + macos_head + "".join(macos_rows)
        + (('<tr><td colspan="5">%s</td></tr>' % esc(macos_note)) if macos_note else "")
        + "</tbody></table></div>" + upd_head + "".join(update_rows)
        + (('<tr><td colspan="5">%s</td></tr>' % esc(updates_note)) if updates_note else "")
        + tail
    )
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report section 4 exceeds its byte budget")
    return out


def _render_timeline_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    tl = view["timeline"]
    ts = tl["toolchain_stats"]
    ris = tl["recent_installers_summary"]
    summary_rows = [
        (L["tl_suspected"], view["suspected_time"]),
        (L["tl_new_persistence"].format(days=tl["since_days"]), str(tl["recent_persistence_total"])),
        (L["tl_installers"], str(ris["total_events"]) + (
            " — " + L["tl_url_less"].format(count=ris["url_less_count"], agents=ris["agents"] or L["none"])
            if ris["url_less_count"] else "")),
        (L["tl_quarantined_apps"], str(tl["recent_quarantined_total"])),
        (L["tl_dev_tools"], L["tl_dev_tools_value"].format(
            verified=ts["dev_tools_verified"], flagged=ts["dev_tools_flagged"],
            adhoc=ts["dev_tools_expected_adhoc"], managed=ts["dev_tools_managed_scripts"])),
        (L["tl_agent_config"], L["tl_agent_config_value"].format(
            files=ts["agent_config_files"], hooks=ts["agent_hooks"], mcp=ts["agent_mcp_servers"],
            unpinned=ts["agent_unpinned_packages"])),
    ]
    summary_html = "".join("<tr><td>%s</td><td>%s</td></tr>" % (esc(k), esc(v)) for k, v in summary_rows)
    fixed = (
        '<section id="section-5-timeline" class="section"><h2>%s</h2>'
        '<h3>%s</h3><div class="table-wrap"><table><tbody>%s</tbody></table></div>'
        % (esc(L["section_5"]), esc(L["tl_summary_header"]), summary_html)
    )
    footer_bits: List[str] = []
    if tl["recent_installers_error"]:
        footer_bits.append('<p class="note">%s</p>' % esc(L["tl_error"].format(error=tl["recent_installers_error"])))
    if not (tl["recent_persistence"] or tl["recent_installers"] or tl["recent_quarantined"]):
        footer_bits.append('<p class="note">%s</p>' % esc(L["tl_no_recent"]))
    if not tl["anchors"]:
        footer_bits.append('<p class="note">%s</p>' % esc(L["tl_no_timeline"]))
    footer = "".join(footer_bits) + "</section>"

    def row_cells(cells: List[str]) -> str:
        return "<tr>" + "".join("<td>%s</td>" % esc(c) for c in cells) + "</tr>"

    # Each group: (table heading + open markup, rendered row fragments, columns, global total count).
    groups: List[Tuple[str, List[str], int, int]] = []
    if tl["recent_persistence"]:
        head = ('<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
                % (esc(L["tl_recent_persistence"]), esc(L["tl_path"]), esc(L["tl_btime"]),
                   esc(L["tl_name"]), esc(L["tl_signer"])))
        rows = [row_cells([r["path_display"], r["btime"], r["label"], r["signer"]]) for r in tl["recent_persistence"]]
        groups.append((head, rows, 4, tl["recent_persistence_total"]))
    if tl["recent_installers"]:
        head = ('<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
                % (esc(L["tl_recent_installers"]), esc(L["tl_time"]), esc(L["tl_agent"]),
                   esc(L["tl_origin"]), esc(L["tl_data"])))
        rows = [row_cells([r["time"], r["agent"], r["origin"], r["data"]]) for r in tl["recent_installers"]]
        groups.append((head, rows, 4, tl["recent_installers_total"]))
    if tl["recent_quarantined"]:
        head = ('<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
                % (esc(L["tl_recent_quarantined"]), esc(L["tl_name"]), esc(L["tl_path"]),
                   esc(L["tl_time"]), esc(L["tl_agent"]), esc(L["tl_signer"])))
        rows = [row_cells([r["name"], r["path_display"], r["quarantine_time"], r["agent"], r["signer"]])
                for r in tl["recent_quarantined"]]
        groups.append((head, rows, 5, tl["recent_quarantined_total"]))

    anchor_blocks: List[str] = []
    for anchor in tl["anchors"]:
        inner: List[str] = []
        if anchor["quarantine_error"]:
            inner.append('<p class="note">%s</p>' % esc(L["tl_qerror"].format(error=anchor["quarantine_error"])))
        if anchor["filesystem_events"]:
            rows = "".join(
                row_cells([e["path_display"], e["type"], e["btime"], e["mtime"], e["agent"]])
                for e in anchor["filesystem_events"])
            inner.append(
                '<h4>%s</h4><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div>'
                % (esc(L["tl_fs_events"]), esc(L["tl_path"]), esc(L["tl_type"]), esc(L["tl_btime"]),
                   esc(L["tl_mtime"]), esc(L["tl_agent"]), rows))
        if anchor["history_commands"]:
            rows = "".join(row_cells([c["time"], c["command"]]) for c in anchor["history_commands"])
            inner.append(
                '<h4>%s</h4><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div>'
                % (esc(L["tl_history_commands"]), esc(L["tl_time"]), esc(L["tl_command"]), rows))
        if anchor["quarantine_events"]:
            rows = "".join(row_cells([q["time"], q["agent"], q["origin"], q["data"]]) for q in anchor["quarantine_events"])
            inner.append(
                '<h4>%s</h4><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div>'
                % (esc(L["tl_quarantine_events"]), esc(L["tl_time"]), esc(L["tl_agent"]),
                   esc(L["tl_origin"]), esc(L["tl_data"]), rows))
        anchor_blocks.append(
            '<details class="timeline-anchor"><summary>%s</summary><dl class="detail-grid">'
            '<dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd></dl>%s</details>'
            % (esc(L["tl_timeline"].format(window=anchor["window_minutes"], reason=anchor["reason"])),
               esc(L["tl_anchor"]), esc(anchor["anchor_time"]), esc(L["tl_range"]), esc(anchor["window_range"]),
               esc(L["tl_reason"]), esc(anchor["reason"]), "".join(inner))
        )

    # Reserve fixed wrappers, every group's worst-case truncation row, and the anchor truncation note.
    wrappers = "".join(head for head, _rows, _cols, _total in groups)
    reserve = 0
    for _head, _rows, cols, total_count in groups:
        max_note = '<tr><td colspan="%d">%s</td></tr>' % (
            cols, L["truncated_showing"].format(shown=total_count, total=total_count))
        reserve += len(max_note.encode("utf-8"))
    if anchor_blocks or tl["anchors_total"] > 0:
        max_anchor_note = '<p class="truncation-note">%s</p>' % esc(
            L["truncated_showing"].format(shown=tl["anchors_total"], total=tl["anchors_total"]))
        reserve += len(max_anchor_note.encode("utf-8"))
    base = fixed + wrappers + "</tbody></table></div>" * len(groups) + footer
    room = budget - len(base.encode("utf-8")) - reserve
    if room < 0:
        raise ReportError(5, "report section 5 fixed shell exceeds its byte budget")
    chunks: List[str] = [fixed]
    for head, rows, cols, total_count in groups:
        chunks.append(head)
        shown = 0
        for frag in rows:
            size = len(frag.encode("utf-8"))
            if size > room:
                break
            chunks.append(frag)
            room -= size
            shown += 1
        if shown < total_count:
            chunks.append('<tr><td colspan="%d">%s</td></tr>' % (
                cols, esc(L["truncated_showing"].format(shown=shown, total=total_count))))
        chunks.append("</tbody></table></div>")
    # Anchor details are added whole while they fit; otherwise stop and report the exact rendered count.
    omitted_anchors = 0
    for idx, block in enumerate(anchor_blocks):
        size = len(block.encode("utf-8"))
        if size > room:
            omitted_anchors = len(anchor_blocks) - idx
            break
        chunks.append(block)
        room -= size
    if omitted_anchors:
        chunks.append('<p class="truncation-note">%s</p>' % esc(
            L["truncated_showing"].format(
                shown=len(anchor_blocks) - omitted_anchors, total=tl["anchors_total"])))
    elif tl["anchors_total"] > len(anchor_blocks):
        chunks.append('<p class="truncation-note">%s</p>' % esc(
            L["truncated_showing"].format(shown=len(anchor_blocks), total=tl["anchors_total"])))
    chunks.append(footer)
    out = "".join(chunks)
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report section 5 exceeds its byte budget")
    return out


def _render_next_steps_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    head = ('<section id="section-6-next-steps" class="section"><h2>%s</h2>'
            '<p class="note readonly-boundary">%s</p>' % (esc(L["section_6"]), esc(L["read_only_boundary"])))
    steps = view["next_steps"]
    step_parts: List[Dict[str, Any]] = []
    base_bits = [head]
    reserve = 0
    for step in steps:
        items = step["items"]
        title_html = "<h3>%s</h3>" % esc(step["title"])
        if items:
            base_bits.append(title_html + '<ul></ul>')
            max_note = '<p class="truncation-note">%s</p>' % esc(
                L["truncated_showing"].format(shown=len(items), total=len(items)))
            reserve += len(max_note.encode("utf-8"))
            step_parts.append({"title": title_html, "items": items, "empty": False})
        else:
            base_bits.append(title_html + '<p class="note">%s</p>' % esc(L["none"]))
            step_parts.append({"title": title_html, "items": [], "empty": True})
    base_bits.append("</section>")
    room = budget - len("".join(base_bits).encode("utf-8")) - reserve
    if room < 0:
        raise ReportError(5, "report section 6 fixed shell exceeds its byte budget")
    chunks: List[str] = [head]
    exhausted = False
    for part in step_parts:
        if part["empty"]:
            chunks.append(part["title"] + '<p class="note">%s</p>' % esc(L["none"]))
            continue
        items = part["items"]
        chunks.append(part["title"] + "<ul>")
        shown = 0
        for item in items:
            if exhausted:
                break
            frag = "<li>%s</li>" % esc(item)
            size = len(frag.encode("utf-8"))
            if size > room:
                exhausted = True
                break
            chunks.append(frag)
            room -= size
            shown += 1
        chunks.append("</ul>")
        if shown < len(items):
            chunks.append('<p class="truncation-note">%s</p>' % esc(
                L["truncated_showing"].format(shown=shown, total=len(items))))
    chunks.append("</section>")
    out = "".join(chunks)
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report section 6 exceeds its byte budget")
    return out


def _render_incident_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    out = (
        '<section id="section-7-incident-response" class="section conditional">'
        '<h2>%s</h2>'
        '<p class="note"><strong>%s</strong></p><p>%s</p>'
        '<ol>'
        '<li><strong>%s</strong> — %s</li>'
        '<li><strong>%s</strong> — %s</li>'
        '<li><strong>%s</strong><ul><li>%s</li><li>%s</li><li>%s</li></ul></li>'
        '<li><strong>%s</strong> — %s</li>'
        '</ol></section>'
        % (esc(L["section_7"]), esc(L["ir_caution"]), esc(L["ir_intro"]),
           esc(L["ir_step1_title"]), esc(L["ir_step1_body"]),
           esc(L["ir_step2_title"]), esc(L["ir_step2_body"]),
           esc(L["ir_step3_title"]), esc(L["ir_step3_sub1"]), esc(L["ir_step3_sub2"]), esc(L["ir_step3_sub3"]),
           esc(L["ir_step4_title"]), esc(L["ir_step4_body"]))
    )
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report section 7 exceeds its byte budget")
    return out


def _render_diff_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    diff = view["diff"]
    if diff is None:
        return ""
    if diff.get("error"):
        return ('<section id="baseline-diff" class="section conditional"><h2>%s</h2>'
                '<p class="note">%s</p></section>'
                % (esc(L["baseline_diff"]), esc(L["diff_error"].format(error=diff["error"]))))
    head = ('<section id="baseline-diff" class="section conditional"><h2>%s</h2>'
            '<p class="meta">%s</p>'
            % (esc(L["baseline_diff"]),
               esc(L["diff_previous_meta"].format(time=diff["previous_scan_time"], version=diff["previous_version"]))))
    if not diff["has_changes"]:
        return head + '<p class="note">%s</p></section>' % esc(L["diff_unchanged"])

    # Each section: (heading + table open, row fragments, columns, global total count).
    sections: List[Tuple[str, List[str], int, int]] = []
    if diff["baseline_changes"]:
        rows = ["<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            esc(c["key"]), esc(c["before"]), esc(c["after"])) for c in diff["baseline_changes"]]
        open_html = ('<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
                     % (esc(L["diff_baseline_changes"]), esc(L["control"]), esc(L["diff_before"]),
                        esc(L["diff_after"])))
        sections.append((open_html, rows, 3, diff.get("baseline_changes_total", len(rows))))
    for direction, title_key in (("new_findings", "diff_new_findings"), ("resolved_findings", "diff_resolved_findings")):
        items = diff[direction]
        if items:
            rows = ["<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(i["severity"]), esc(i["check"]), esc(i["code"]), esc(i["title"]), esc(i["path"]))
                for i in items]
            open_html = ('<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
                         % (esc(L[title_key]), esc(L["status"]), esc(L["f_check"]), esc(L["f_code"]),
                            esc(L["pkg_title"]), esc(L["tl_path"])))
            sections.append((open_html, rows, 5, diff.get(direction + "_total", len(rows))))
    if diff["inventory_changes"]:
        inv_rows = []
        for change in diff["inventory_changes"]:
            added = ", ".join(change["added"]) if change["added"] else L["none"]
            removed = ", ".join(change["removed"]) if change["removed"] else L["none"]
            if change["added_total"] > len(change["added"]):
                added += " …"
            if change["removed_total"] > len(change["removed"]):
                removed += " …"
            inv_rows.append("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(change["label"]), esc(added), esc(removed)))
        open_html = ('<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
                     % (esc(L["diff_inventory_changes"]), esc(L["pkg_metric"]), esc(L["diff_added"]),
                        esc(L["diff_removed"])))
        sections.append((open_html, inv_rows, 3, diff.get("inventory_changes_total", len(inv_rows))))

    table_close = "</tbody></table></div>"
    reserve = 0
    for _open, _rows, cols, total_count in sections:
        max_note = '<tr><td colspan="%d">%s</td></tr>' % (
            cols, L["truncated_showing"].format(shown=total_count, total=total_count))
        reserve += len(max_note.encode("utf-8"))
    base = head + "".join(open_html for open_html, _r, _c, _t in sections) + table_close * len(sections) + "</section>"
    room = budget - len(base.encode("utf-8")) - reserve
    if room < 0:
        raise ReportError(5, "report baseline diff fixed shell exceeds its byte budget")
    chunks: List[str] = [head]
    exhausted = False
    for open_html, rows, cols, total_count in sections:
        chunks.append(open_html)
        shown = 0
        for frag in rows:
            if exhausted:
                break
            size = len(frag.encode("utf-8"))
            if size > room:
                exhausted = True
                break
            chunks.append(frag)
            room -= size
            shown += 1
        if shown < total_count:
            chunks.append('<tr><td colspan="%d">%s</td></tr>' % (
                cols, esc(L["truncated_showing"].format(shown=shown, total=total_count))))
        chunks.append(table_close)
    chunks.append("</section>")
    out = "".join(chunks)
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report baseline diff exceeds its byte budget")
    return out


def render_html(view: Dict[str, Any]) -> str:
    L = view["labels"]
    counts = view["counts"]
    # Shell budget: 32 KiB
    shell_head = (
        '<!DOCTYPE html>\n<html lang="%s">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="%s">\n'
        '<title>%s</title>\n<style>%s</style>\n</head>\n<body data-label-copy="%s" data-label-copied="%s" data-label-copy-failed="%s">\n'
        '<main id="security-report" class="report" data-report-schema="1">\n'
        % (esc(view["lang"]), CSP, esc(view["title"]), _CSS,
           esc(L["copy"]), esc(L["copied"]), esc(L["copy_failed"]))
    )
    shell_tail = (
        '</main>\n<span id="copy-status" class="copy-status" role="status" aria-live="polite"></span>\n'
        '<script>%s</script>\n</body>\n</html>\n' % _JS
    )
    if len((shell_head + shell_tail).encode("utf-8")) > 32 * 1024:
        raise ReportError(5, "report shell exceeds its byte budget")

    verdict_cls = "verdict-" + ("clean" if view["verdict_key"] == "clean" else "review" if view["verdict_key"] == "review" else "compromised")
    header_html = (
        '<header id="report-header" class="report-header">'
        '<div class="title-block"><h1 class="title">%s</h1><p class="meta mono">%s</p></div>'
        '<div class="verdict-block">'
        '<span class="badge verdict %s">%s</span>'
        '<span class="badge confidence">%s: %s</span>'
        '<p class="verdict-summary">%s</p><p class="confidence-reason">%s</p>'
        '</div></header>'
        % (esc(view["title"]), esc(_meta_line(view)), verdict_cls, esc(view["verdict"]),
           esc(L["confidence"]), esc(view["confidence_label"]), esc(view["summary"]), esc(view["reason"]))
    )
    kpi_html = (
        '<section id="kpis" class="kpi-grid" aria-label="%s">'
        '<div class="kpi kpi-high"><div class="kpi-label">HIGH</div><div class="kpi-value">%d</div></div>'
        '<div class="kpi kpi-medium"><div class="kpi-label">MEDIUM</div><div class="kpi-value">%d</div></div>'
        '<div class="kpi kpi-low"><div class="kpi-label">LOW</div><div class="kpi-value">%d</div></div>'
        '<div class="kpi kpi-credentials"><div class="kpi-label">%s</div><div class="kpi-value">0</div></div>'
        '</section>'
        % (esc(L["coverage"]), counts["HIGH"], counts["MEDIUM"], counts["LOW"], esc(L["credentials_opened"]))
    )
    cov_html = '<section id="coverage" class="coverage-strip"><div class="coverage-grid">' + "".join(
        '<div class="coverage-item"><span class="coverage-label">%s</span><span class="coverage-value">%s</span></div>'
        % (esc(item["label"]), esc(item["value"])) for item in view["coverage_items"]
    ) + '</div></section>'
    s1_rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
        esc(r["control"]), esc(r["status"]), esc(r["assessment"])) for r in view["baseline_rows"])
    s1_html = (
        '<section id="section-1-baseline" class="section"><h2>%s</h2>'
        '<div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead>'
        '<tbody>%s</tbody></table></div></section>'
        % (esc(L["section_1"]), esc(L["control"]), esc(L["status"]), esc(L["assessment"]), s1_rows)
    )
    top_block = header_html + kpi_html + cov_html
    if len((top_block + s1_html).encode("utf-8")) > 40 * 1024:
        raise ReportError(5, "report header/baseline block exceeds its byte budget")

    diff_html = _render_diff_html(view, 36 * 1024)
    s2_html = _render_section2_html(view, 172 * 1024)
    s3_html = _render_skills_html(view, 48 * 1024)
    s4_html = _render_packages_html(view, 44 * 1024)
    s5_html = _render_timeline_html(view, 52 * 1024)
    s6_html = _render_next_steps_html(view, 24 * 1024)
    s7_html = _render_incident_html(view, 16 * 1024) if view["verdict_key"] == "compromised" else ""

    doc = shell_head + top_block + diff_html + s1_html + s2_html + s3_html + s4_html + s5_html + s6_html + s7_html + shell_tail
    # Apply final known-token redaction safety net, then enforce the hard byte ceiling.
    doc = scan.redact_known(doc)
    if not doc.endswith("\n"):
        doc += "\n"
    if len(doc.encode("utf-8")) > HTML_MAX_BYTES:
        raise ReportError(5, "rendered HTML exceeds the 500 KiB byte limit")
    return doc


# ---------------------------------------------------------------------------
# Markdown renderer
# ---------------------------------------------------------------------------
def _single_line(value: Any) -> str:
    s = "" if value is None else str(value)
    s = s.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    for ch in ("\u2028", "\u2029", "\u0085"):
        s = s.replace(ch, " ")
    s = re.sub(r"\s+", " ", s).strip()
    return s


def md_text(value: Any) -> str:
    """Single-line Markdown-safe text; can never start a heading/list/alert block."""
    s = _single_line(value)
    s = s.replace("\\", "\\\\")
    for ch in ("`", "*", "_", "[", "]", "<", ">", "|", "#", "~"):
        s = s.replace(ch, "\\" + ch)
    if s[:1] in ("-", "+", "="):
        s = "\\" + s
    return s


def md_code(value: Any, *, table: bool = False) -> str:
    s = _single_line(value)
    longest = 0
    run = 0
    for ch in s:
        if ch == "`":
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    fence = "`" * (longest + 1)
    if table:
        s = s.replace("|", "\\|")
    if s.startswith("`") or s.endswith("`"):
        s = " " + s + " "
    return fence + s + fence


def _md_alert(marker: str, lines: List[str]) -> str:
    body = "".join("> %s\n" % line for line in lines)
    return "> [!%s]\n%s" % (marker, body)


def render_markdown(view: Dict[str, Any]) -> str:
    L = view["labels"]
    counts = view["counts"]
    out: List[str] = []
    out.append("# %s\n" % md_text(view["title"]))
    out.append("")
    marker = "NOTE" if view["verdict_key"] == "clean" else "WARNING" if view["verdict_key"] == "review" else "CAUTION"
    out.append(_md_alert(marker, [
        "**%s: %s** | **%s: %s**" % (
            md_text(L["verdict_label"]), md_text(view["verdict"]),
            md_text(L["confidence"]), md_text(view["confidence_label"])),
        "%s %s | **HIGH: %d | MEDIUM: %d | LOW: %d** | **%s: 0**" % (
            md_text(view["summary"]), md_text(view["reason"]), counts["HIGH"], counts["MEDIUM"], counts["LOW"],
            md_text(L["credentials_opened"])),
    ]))
    out.append("")
    m = view["meta"]
    out.append("- **%s:** v%s | %s %s | %s %ss" % (
        md_text(L["meta_scanner"]), md_text(m["version"]),
        md_text(L["meta_scan_time"]), md_text(m["scan_time"]),
        md_text(L["meta_duration"]), md_text(m["duration_s"])))
    out.append("- **%s:** %s | macOS %s (%s) | %s: %s (%s: %s) | %s: %s" % (
        md_text(L["cov_privacy"]), md_text(m["privacy_label"]),
        md_text(m["macos"]), md_text(m["arch"]), md_text(L["meta_user"]), md_text(m["user"]),
        md_text(L["meta_root"]), md_text(m["root_label"]), md_text(L["meta_hostname"]), md_text(m["hostname"])))
    out.append("")
    out.append("## %s" % md_text(L["coverage"]))
    out.append("")
    for item in view["coverage_items"]:
        out.append("- **%s:** %s" % (md_text(item["label"]), md_text(item["value"])))
    out.append("")

    if view["diff"] is not None:
        diff = view["diff"]
        out.append("## %s" % md_text(L["baseline_diff"]))
        out.append("")
        if diff.get("error"):
            out.append(md_text(L["diff_error"].format(error=diff["error"])))
        else:
            out.append(md_text(L["diff_previous_meta"].format(
                time=diff["previous_scan_time"], version=diff["previous_version"])))
            out.append("")
            if not diff["has_changes"]:
                out.append(md_text(L["diff_unchanged"]))
            else:
                if diff["baseline_changes"]:
                    out.append("### %s" % md_text(L["diff_baseline_changes"]))
                    out.append("")
                    out.append("| %s | %s | %s |" % (md_text(L["control"]), md_text(L["diff_before"]), md_text(L["diff_after"])))
                    out.append("| :--- | :--- | :--- |")
                    for c in diff["baseline_changes"]:
                        out.append("| %s | %s | %s |" % (md_text(c["key"]), md_text(c["before"]), md_text(c["after"])))
                    out.append("")
                for direction, title_key in (("new_findings", "diff_new_findings"), ("resolved_findings", "diff_resolved_findings")):
                    if diff[direction]:
                        out.append("### %s" % md_text(L[title_key]))
                        out.append("")
                        out.append("| %s | %s | %s | %s | %s |" % (
                            md_text(L["status"]), md_text(L["f_check"]), md_text(L["f_code"]),
                            md_text(L["pkg_title"]), md_text(L["tl_path"])))
                        out.append("| :--- | :--- | :--- | :--- | :--- |")
                        for i in diff[direction]:
                            out.append("| %s | %s | %s | %s | %s |" % (
                                md_text(i["severity"]), md_text(i["check"]), md_text(i["code"]),
                                md_text(i["title"]), md_code(i["path"], table=True)))
                        out.append("")
                if diff["inventory_changes"]:
                    out.append("### %s" % md_text(L["diff_inventory_changes"]))
                    out.append("")
                    for change in diff["inventory_changes"]:
                        out.append("- **%s**" % md_text(change["label"]))
                        out.append("  - %s: %s" % (md_text(L["diff_added"]), ", ".join(md_code(x) for x in change["added"]) or md_text(L["none"])))
                        out.append("  - %s: %s" % (md_text(L["diff_removed"]), ", ".join(md_code(x) for x in change["removed"]) or md_text(L["none"])))
                    out.append("")

    out.append("## %s" % md_text(L["section_1"]))
    out.append("")
    out.append("| %s | %s | %s |" % (md_text(L["control"]), md_text(L["status"]), md_text(L["assessment"])))
    out.append("| :--- | :--- | :--- |")
    for r in view["baseline_rows"]:
        out.append("| %s | %s | %s |" % (md_text(r["control"]), md_text(r["status"]), md_text(r["assessment"])))
    out.append("")

    out.append("## %s" % md_text(L["section_2"]))
    out.append("")
    out.append("**HIGH: %d | MEDIUM: %d | LOW: %d**" % (counts["HIGH"], counts["MEDIUM"], counts["LOW"]))
    out.append("")
    for w in view["warnings"]:
        out.append("- %s" % md_text(w))
    if view["warnings"]:
        out.append("")
    priority = [f for f in view["findings"] if f["severity"] in ("HIGH", "MEDIUM")]
    low = [f for f in view["findings"] if f["severity"] == "LOW"]
    out.append("### %s" % md_text(L["priority_findings"]))
    out.append("")
    if priority:
        for f in priority:
            title = md_text(f["title"])
            path_bit = (" — %s" % md_code(f["path"])) if f["path"] else ""
            out.append("- **[%s] %s**%s" % (f["severity"], title, path_bit))
            out.append("  - **%s:** %s" % (md_text(L["f_check"]), md_text(f["check"])))
            out.append("  - **%s:** %s" % (md_text(L["f_code"]), md_text(f["code"])))
            out.append("  - **%s:** %s" % (md_text(L["f_timestamp"]), md_text(f["time"] or L["not_applicable"])))
            out.append("  - **%s:** %s" % (md_text(L["evidence"]), md_text(f["evidence"])))
            out.append("  - **%s:** %s" % (md_text(L["f_disposition"]), md_text(f["disposition_label"])))
            out.append("  - **%s:** %s" % (md_text(L["triage_assessment"]), md_text(f["assessment"])))
            if f["recommended_action"]:
                out.append("  - **%s:** %s" % (md_text(L["recommended_action"]), md_text(f["recommended_action"])))
    elif not view["findings"]:
        out.append(md_text(L["empty_no_findings"]))
    else:
        out.append(md_text(L["empty_no_priority"]))
    out.append("")
    out.append("### %s" % md_text(L["low_findings"]))
    out.append("")
    if low:
        for f in low:
            path_bit = (" — %s" % md_code(f["path"])) if f["path"] else ""
            out.append("- **[LOW] %s**%s — %s (%s: %s; %s: %s; %s: %s)" % (
                md_text(f["title"]), path_bit, md_text(f["assessment"]),
                md_text(L["f_check"]), md_text(f["check"]), md_text(L["f_code"]), md_text(f["code"]),
                md_text(L["evidence"]), md_text(f["evidence"])))
    else:
        out.append(md_text(L["none"]))
    if view["findings_total"] > len(view["findings"]):
        out.append("")
        out.append(md_text(L["truncated_showing"].format(shown=len(view["findings"]), total=view["findings_total"])))
    out.append("")

    skills = view["skills"]
    out.append("## %s" % md_text(L["section_3"]))
    out.append("")
    if skills["mode"]:
        out.append("- **%s:** %s" % (md_text(L["skills_mode"]), md_text(skills["mode"])))
    for note in skills["coverage_notes"]:
        out.append("- %s" % md_text(note))
    if skills["errors"]:
        out.append("- **%s:** %s" % (md_text(L["skills_errors"]), md_text("; ".join(skills["errors"]))))
    if not skills["repos_present"]:
        out.append("")
        out.append(md_text(L["skills_skipped"]))
    skills_omitted = (not skills["repos_present"]) and (not skills["skills_list_present"]) and (not skills["items"])
    if skills["items"]:
        out.append("")
        out.append("| %s | %s | %s | %s | %s |" % (
            md_text(L["skills_name"]), md_text(L["skills_path"]), md_text(L["skills_repo"]),
            md_text(L["skills_trust"]), md_text(L["skills_verdict"])))
        out.append("| :--- | :--- | :--- | :--- | :--- |")
        for skill in skills["items"]:
            trust_bits = []
            if skill["stars"] is not None:
                trust_bits.append(L["skills_stars"].format(n=int(skill["stars"])))
            if skill["trust"]:
                trust_bits.append(skill["trust"])
            if skill["repo_status"]:
                trust_bits.append(skill["repo_status"])
            verdict_bits = [L["skills_flagged"] if skill["flagged"] else L["skills_clean"],
                            L["skills_signals"].format(findings=skill["findings_count"], scripts=skill["scripts"], binaries=skill["binaries"])]
            if skill["finding_codes"]:
                verdict_bits.append(", ".join(skill["finding_codes"][:12]))
            if skill["truncated"]:
                verdict_bits.append(L["skills_truncated"])
            out.append("| %s | %s | %s | %s | %s |" % (
                md_text(skill["name"]), md_code(skill["path_display"], table=True),
                md_text(skill["repo_text"]), md_text(", ".join(trust_bits) or L["not_applicable"]),
                md_text(" — ".join(verdict_bits))))
        if skills["total"] > len(skills["items"]):
            out.append("")
            out.append(md_text(L["truncated_showing"].format(shown=len(skills["items"]), total=skills["total"])))
    elif not skills_omitted:
        out.append("")
        out.append(md_text(L["skills_empty"]))
    out.append("")

    out.append("## %s" % md_text(L["section_4"]))
    out.append("")
    pkg = view["packages"]
    if pkg is None:
        out.append(md_text(L["pkg_skipped"]))
    else:
        st = pkg["stats"]
        out.append("| %s | %s |" % (md_text(L["pkg_metric"]), md_text(L["pkg_value"])))
        out.append("| :--- | :--- |")
        for k, v in (
            (L["pkg_mode"], pkg["mode"] or L["unknown"]),
            (L["pkg_installed"], str(st["total_installed"])),
            (L["pkg_vulns"], str(st["total_vulns"])),
            (L["pkg_outdated"], str(st["total_outdated"])),
            (L["pkg_deprecated"], str(st["total_deprecated"])),
            (L["pkg_disabled"], str(st["total_disabled"])),
            (L["pkg_macos_pending"], str(st["macos_updates_pending"])),
            (L["pkg_osv_truncated"], str(st["osv_detail_truncated"])),
        ):
            out.append("| %s | %s |" % (md_text(k), md_text(v)))
        out.append("")
        if pkg["ecosystems"]:
            out.append("### %s" % md_text(L["pkg_ecosystem"]))
            out.append("")
            out.append("| %s | %s | %s | %s | %s | %s | %s |" % (
                md_text(L["pkg_ecosystem"]), md_text(L["pkg_installed"]), md_text(L["pkg_outdated"]),
                md_text(L["pkg_vulns"]), md_text(L["pkg_deprecated"]), md_text(L["pkg_disabled"]), md_text(L["pkg_truncated"])))
            out.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
            for e in pkg["ecosystems"]:
                out.append("| %s | %d | %d | %d | %d | %d | %d |" % (
                    md_text(e["ecosystem"]), e["installed"], e["outdated"], e["vulns"],
                    e["deprecated"], e["disabled"], e["truncated"]))
            out.append("")
        if pkg["macos_updates"]:
            out.append("### %s" % md_text(L["pkg_macos_updates"]))
            out.append("")
            out.append("| %s | %s | %s | %s | %s |" % (
                md_text(L["pkg_label"]), md_text(L["pkg_title"]), md_text(L["pkg_version"]),
                md_text(L["pkg_recommended"]), md_text(L["pkg_action"])))
            out.append("| :--- | :--- | :--- | :--- | :--- |")
            for u in pkg["macos_updates"]:
                out.append("| %s | %s | %s | %s | %s |" % (
                    md_text(u["label"]), md_text(u["title"]), md_text(u["version"]),
                    md_text(u["recommended"]), md_text(u["action"])))
            out.append("")
            if pkg["macos_updates_total"] > len(pkg["macos_updates"]):
                out.append(md_text(L["truncated_showing"].format(shown=len(pkg["macos_updates"]), total=pkg["macos_updates_total"])))
                out.append("")
        if pkg["updates"]:
            out.append("### %s" % md_text(L["pkg_updates"]))
            out.append("")
            out.append("| %s | %s | %s | %s | %s |" % (
                md_text(L["pkg_ecosystem"]), md_text(L["pkg_name"]), md_text(L["pkg_version"]),
                md_text(L["pkg_latest"]), md_text(L["pkg_source"])))
            out.append("| :--- | :--- | :--- | :--- | :--- |")
            for u in pkg["updates"]:
                out.append("| %s | %s | %s | %s | %s |" % (
                    md_text(u["ecosystem"]), md_text(u["name"]), md_text(u["version"]),
                    md_text(u["latest_version"]), md_text(u["source"])))
            out.append("")
            if pkg["updates_total"] > len(pkg["updates"]):
                out.append(md_text(L["truncated_showing"].format(shown=len(pkg["updates"]), total=pkg["updates_total"])))
                out.append("")
        for note in pkg["coverage_notes"]:
            out.append("- **%s:** %s" % (md_text(L["pkg_coverage"]), md_text(note)))
        if pkg["errors"]:
            out.append("- **%s:** %s" % (md_text(L["pkg_errors"]), md_text("; ".join(pkg["errors"]))))
        if not pkg["ecosystems"] and not pkg["updates"] and not pkg["macos_updates"]:
            out.append(md_text(L["pkg_empty"]))
        out.append("")
        out.append(md_text(L["osv_homebrew_caveat"]))
    out.append("")

    tl = view["timeline"]
    ts = tl["toolchain_stats"]
    ris = tl["recent_installers_summary"]
    out.append("## %s" % md_text(L["section_5"]))
    out.append("")
    out.append("| %s | %s |" % (md_text(L["tl_summary_header"]), ""))
    out.append("| :--- | :--- |")
    summary_rows = [
        (L["tl_suspected"], view["suspected_time"]),
        (L["tl_new_persistence"].format(days=tl["since_days"]), str(tl["recent_persistence_total"])),
        (L["tl_installers"], str(ris["total_events"]) + (
            " — " + L["tl_url_less"].format(count=ris["url_less_count"], agents=ris["agents"] or L["none"])
            if ris["url_less_count"] else "")),
        (L["tl_quarantined_apps"], str(tl["recent_quarantined_total"])),
        (L["tl_dev_tools"], L["tl_dev_tools_value"].format(
            verified=ts["dev_tools_verified"], flagged=ts["dev_tools_flagged"],
            adhoc=ts["dev_tools_expected_adhoc"], managed=ts["dev_tools_managed_scripts"])),
        (L["tl_agent_config"], L["tl_agent_config_value"].format(
            files=ts["agent_config_files"], hooks=ts["agent_hooks"], mcp=ts["agent_mcp_servers"],
            unpinned=ts["agent_unpinned_packages"])),
    ]
    for k, v in summary_rows:
        out.append("| %s | %s |" % (md_text(k), md_text(v)))
    out.append("")
    if tl["recent_installers_error"]:
        out.append(md_text(L["tl_error"].format(error=tl["recent_installers_error"])))
        out.append("")
    if not (tl["recent_persistence"] or tl["recent_installers"] or tl["recent_quarantined"]):
        out.append(md_text(L["tl_no_recent"]))
        out.append("")
    if tl["recent_persistence"]:
        out.append("### %s" % md_text(L["tl_recent_persistence"]))
        out.append("")
        for r in tl["recent_persistence"]:
            out.append("- %s — %s — %s (%s)" % (md_code(r["path_display"]), md_text(r["btime"]), md_text(r["label"]), md_text(r["signer"])))
        out.append("")
    if tl["recent_installers"]:
        out.append("### %s" % md_text(L["tl_recent_installers"]))
        out.append("")
        out.append("| %s | %s | %s | %s |" % (md_text(L["tl_time"]), md_text(L["tl_agent"]), md_text(L["tl_origin"]), md_text(L["tl_data"])))
        out.append("| :--- | :--- | :--- | :--- |")
        for r in tl["recent_installers"]:
            out.append("| %s | %s | %s | %s |" % (md_text(r["time"]), md_text(r["agent"]), md_text(r["origin"]), md_text(r["data"])))
        out.append("")
    if tl["recent_quarantined"]:
        out.append("### %s" % md_text(L["tl_recent_quarantined"]))
        out.append("")
        out.append("| %s | %s | %s | %s | %s |" % (md_text(L["tl_name"]), md_text(L["tl_path"]), md_text(L["tl_time"]), md_text(L["tl_agent"]), md_text(L["tl_signer"])))
        out.append("| :--- | :--- | :--- | :--- | :--- |")
        for r in tl["recent_quarantined"]:
            out.append("| %s | %s | %s | %s | %s |" % (
                md_text(r["name"]), md_code(r["path_display"], table=True), md_text(r["quarantine_time"]),
                md_text(r["agent"]), md_text(r["signer"])))
        out.append("")
    if tl["anchors"]:
        for anchor in tl["anchors"]:
            out.append("### %s" % md_text(L["tl_timeline"].format(window=anchor["window_minutes"], reason=anchor["reason"])))
            out.append("")
            out.append("- **%s:** %s" % (md_text(L["tl_anchor"]), md_text(anchor["anchor_time"])))
            out.append("- **%s:** %s" % (md_text(L["tl_range"]), md_text(anchor["window_range"])))
            if anchor["quarantine_error"]:
                out.append("- %s" % md_text(L["tl_qerror"].format(error=anchor["quarantine_error"])))
            if anchor["filesystem_events"]:
                out.append("")
                out.append("**%s**" % md_text(L["tl_fs_events"]))
                out.append("")
                for e in anchor["filesystem_events"]:
                    out.append("- %s — %s — %s / %s%s" % (
                        md_code(e["path_display"]), md_text(e["type"]), md_text(e["btime"]), md_text(e["mtime"]),
                        (" — " + md_text(e["agent"])) if e["agent"] else ""))
            if anchor["history_commands"]:
                out.append("")
                out.append("**%s**" % md_text(L["tl_history_commands"]))
                out.append("")
                for c in anchor["history_commands"]:
                    out.append("- %s — %s" % (md_text(c["time"]), md_code(c["command"])))
            if anchor["quarantine_events"]:
                out.append("")
                out.append("**%s**" % md_text(L["tl_quarantine_events"]))
                out.append("")
                for q in anchor["quarantine_events"]:
                    out.append("- %s — %s — %s — %s" % (md_text(q["time"]), md_text(q["agent"]), md_text(q["origin"]), md_text(q["data"])))
            out.append("")
    else:
        out.append(md_text(L["tl_no_timeline"]))
        out.append("")

    out.append("## %s" % md_text(L["section_6"]))
    out.append("")
    out.append(_md_alert("IMPORTANT", [md_text(L["read_only_boundary"])]))
    out.append("")
    for idx, step in enumerate(view["next_steps"], 1):
        out.append("%d. **%s**" % (idx, md_text(step["title"])))
        if step["items"]:
            for item in step["items"]:
                out.append("   - %s" % md_text(item))
        else:
            out.append("   - %s" % md_text(L["none"]))
    out.append("")
    out.append(_md_alert("TIP", [md_text(L["tip_workflow"])]))
    out.append("")

    if view["verdict_key"] == "compromised":
        out.append("## %s" % md_text(L["section_7"]))
        out.append("")
        out.append(_md_alert("CAUTION", [md_text(L["ir_caution"])]))
        out.append("")
        out.append(md_text(L["ir_intro"]))
        out.append("")
        out.append("1. **%s** — %s" % (md_text(L["ir_step1_title"]), md_text(L["ir_step1_body"])))
        out.append("2. **%s** — %s" % (md_text(L["ir_step2_title"]), md_text(L["ir_step2_body"])))
        out.append("3. **%s**" % md_text(L["ir_step3_title"]))
        out.append("   - %s" % md_text(L["ir_step3_sub1"]))
        out.append("   - %s" % md_text(L["ir_step3_sub2"]))
        out.append("   - %s" % md_text(L["ir_step3_sub3"]))
        out.append("4. **%s** — %s" % (md_text(L["ir_step4_title"]), md_text(L["ir_step4_body"])))
        out.append("")

    doc = "\n".join(out)
    doc = scan.redact_known(doc)
    doc = doc.rstrip("\n") + "\n"
    return doc


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
class _RedactingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser whose error output is always redacted before touching stderr."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, scan.redact_known(_one_line(message))))
        raise SystemExit(2)


def build_parser() -> argparse.ArgumentParser:
    parser = _RedactingArgumentParser(
        description="Deterministic macOS security scan report renderer (HTML + GFM Markdown).",
    )
    parser.add_argument("--scan-json", default="-", metavar="PATH",
                        help="Scan JSON input path ('-' means stdin; default).")
    parser.add_argument("--triage-json", default=None, metavar="PATH",
                        help="Optional triage overlay JSON path ('-' is not accepted).")
    parser.add_argument("--format", choices=["html", "markdown"], default="html",
                        help="Output format (default html).")
    parser.add_argument("--lang", choices=["en", "zh-TW"], default="en",
                        help="Label language (default en).")
    parser.add_argument("--output", default="-", metavar="PATH",
                        help="Output path ('-' means stdout; default).")
    parser.add_argument("--title", default=None, metavar="TEXT",
                        help="Override the visible/document title (1-120 characters).")
    parser.add_argument("--version", action="store_true",
                        help="Print version and exit.")
    return parser


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    return build_parser().parse_args(argv)


def _validate_output_arg(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    if args.output != "-":
        expanded = os.path.expanduser(args.output)
        lower = expanded.lower()
        if args.format == "html" and not lower.endswith(".html"):
            raise ReportError(5, "HTML output filename must end in .html")
        if args.format == "markdown" and not (lower.endswith(".md") or lower.endswith(".markdown")):
            raise ReportError(5, "Markdown output filename must end in .md or .markdown")


def _same_file(a: str, b: str) -> bool:
    if not a or not b or a == "-" or b == "-":
        return False
    pa = os.path.abspath(os.path.expanduser(a))
    pb = os.path.abspath(os.path.expanduser(b))
    try:
        if os.path.exists(pa) and os.path.exists(pb) and os.path.samefile(pa, pb):
            return True
    except OSError:
        pass
    return os.path.realpath(pa) == os.path.realpath(pb)


def run(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        sys.stdout.write("%s\n" % VERSION)
        return 0
    if args.triage_json == "-":
        parser.error("--triage-json does not accept '-' (stdin belongs to --scan-json)")
    if args.title is not None:
        title = args.title.strip()
        if not (1 <= len(title) <= 120):
            parser.error("--title must be 1-120 code points after trimming")
    else:
        title = None
    scan_value = read_json_document(args.scan_json, kind="scan", max_bytes=MAX_SCAN_BYTES)
    validate_scan_document(scan_value)
    triage_value = None
    if args.triage_json is not None:
        triage_value = read_json_document(args.triage_json, kind="triage", max_bytes=MAX_TRIAGE_BYTES)
        validate_triage_document(triage_value, args.lang)
    if args.output != "-":
        if _same_file(args.output, args.scan_json) or _same_file(args.output, args.triage_json or ""):
            raise ReportError(5, "output path aliases an input path")
    _validate_output_arg(args, parser)
    view = normalize_report(scan_value, triage_value, args.lang, title)
    if view.get("stale_warning_stderr"):
        sys.stderr.write("render_report.py: %s\n" % scan.redact_known(_one_line(view["stale_warning_stderr"])))
    if args.format == "html":
        rendered = render_html(view)
    else:
        rendered = render_markdown(view)
    data = rendered.encode("utf-8")
    write_output(args.output, data)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    try:
        return run(argv)
    except ReportError as exc:
        sys.stderr.write("render_report.py: %s\n" % scan.redact_known(_one_line(exc.message)))
        return exc.code
    except SystemExit:
        raise
    except Exception as exc:  # pragma: no cover - defensive last resort
        sys.stderr.write("render_report.py: %s: %s\n" % (
            type(exc).__name__, scan.redact_known(_one_line(str(exc)))))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
