<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <img src="assets/wordmark.svg" alt="macOS Security Scan Skill" height="56">
  </picture>
</p>

<p align="center">
  專為 Intel 與 Apple Silicon Mac 設計的只讀、零機密外洩資安與開發工具鏈健檢 Skill。
</p>

<p align="center">
  <a href="README.md">English</a> · 繁體中文
</p>

---

一套只讀、嚴格防洩密的 AI Agent Skill 與獨立 CLI 初篩腳本（`v2.7.0`），適用於任何 Intel（`x86_64`）或 Apple Silicon（`arm64`）Mac（macOS 10.15+），用來快速稽核竊密木馬指標（AMOS / Atomic Stealer、Banshee、Poseidon、ClickFix 釣魚腳本）、開發者與 AI Agent 工具鏈的供應鏈竄改風險，以及已安裝的 AI Agent Skills（腳本、二進位檔、符號連結與 `SKILL.md`）。直接執行 `python3 scripts/scan.py` 即預設**一次完成完整掃描**：對執行中的 `/Applications` 進程執行嚴格 `codesign` 驗證（`--deep`）、本機套件盤點與 CVE／更新稽核（`--packages`），以及已安裝 Skill 的 GitHub 儲存庫來源與星數稽核（`--check-skill-repos`）皆預設啟用；可用 `--no-deep`、`--no-packages`、`--no-skill-repos` 個別停用，或以 `--offline`／`--strict-privacy` 維持全本機零對外連線。

> [!WARNING]
> **安裝任何 Skill 前，請務必確認來源受信任。** 在安裝或啟用任何第三方 Skill（包含本儲存庫）之前，請先確認其來源可靠；你也可以先請 AI 協助以唯讀方式預先檢視該 Skill 的 `SKILL.md` 與附帶腳本，確認其執行行為與權限邊界無異常後再安裝使用。

## 為什麼採用「腳本 + Skill」架構？

macOS 資安初篩中絕大多數步驟都是高度確定性的。先以平行化的 Python 3.8+ 標準函式庫腳本完成證據收集與分級，再交由 AI Agent 進行綜合研判，可以帶來三大優勢：

- **在程式碼層級保護用戶秘密** — 透過硬性檔案讀取閘門（`_guard()`）確保憑證檔絕不被開啟、在記憶體中直接剔除 `env`/`headers`/密鑰值，並在輸出進入 LLM Context 前完成多層遮罩。
- **掃描快速且節省 Token** — 核心本機檢查透過平行化 `codesign` 驗證與檔頭 magic-byte 辨識，約 2.5 秒即可完成初篩，僅輸出依嚴重度分級（`HIGH` / `MEDIUM` / `LOW`）的異常與精簡摘要；預設完整掃描會於同一平行批次重疊執行套件與 Skill 儲存庫查詢。
- **讓 AI 專注於安全研判** — 區分自動更新 App 的資源封存變動、具合法簽章的廠商啟動腳本、官方 CLI 安裝指令，與真正的竊密木馬常駐或 PATH／工具鏈劫持。

## 零機密外洩隱私架構

[`scripts/scan.py`](./scripts/scan.py)、[`scripts/packages.py`](./scripts/packages.py) 與 [`scripts/skill_repos.py`](./scripts/skill_repos.py) 中所有檔案讀取行為皆受 AST 靜態測試（`TestSourceAudit`）強制規範，僅允許透過五個受保護的讀取函式進行（且 AST 強制驗證 `scan.py` 零網路模組 import；`packages.py` 與 `skill_repos.py` 皆零直接檔案開啟）：

1. **Tier 1 — 憑證儲存區（永不開啟內容，防 Symlink 與 APFS 大小寫繞過）**
   `is_sensitive_path()` 會先解析符號連結並統一做大小寫正規化（防護 case-insensitive APFS 繞過），全面阻擋對以下路徑呼叫 `open()`：SSH、AWS、GPG、kube、Docker、Azure、gcloud、GitHub CLI、1Password/op、各類雲端 CLI（`doctl`、`fly`、`wrangler`、`vercel`、`netlify`、`supabase`、`stripe`、`ngrok`、`rclone`）、Keychains、Cookies、Safari/Chrome/Brave/Edge/Arc/Firefox 瀏覽器 Profile、密碼管理器、加密貨幣錢包、`.env*`、`.netrc`、`.npmrc`、`.pypirc`、`.git-credentials`、`.boto`、`.s3cfg`、`auth.json`、`*credentials*`、`*secret*`、`.pass`、`.username`、`*.pem`、`*.key`、`*.p12`、`*.kdbx` 與 `/etc/kcpassword`。一律僅檢視 `lstat` 檔案屬性（metadata）。
2. **Tier 2 — 可能夾帶機密的混合設定檔（記憶體結構化解析 + 多層遮罩）**
   針對 Shell 啟動檔、指令歷史紀錄、LaunchD plist／腳本、Git 設定、AI Agent / MCP 設定檔與進程參數，僅輸出白名單結構欄位（例如 `EnvironmentVariables` 只列鍵名、MCP 只列 `command`/`args`/脫敏後的 `url` 而不讀 `env` 或 `headers`、Shell rc 明文密鑰只報變數名稱）。所有自由文字皆經過多層 `redact()` 遮罩（常見 Token 前綴、`KEY=VALUE`、CLI 旗標、`dscl -authonly`／`security -w`／`curl -u` 等位置參數密碼、URL 認證資訊與 Query 參數、以及高熵隨機字串）。
3. **`--strict-privacy` 極致隱私模式**
   完全跳過所有 Tier-2 文字檔、進程參數與 `QuarantineEventsV2` 下載紀錄讀取，僅依據檔案系統 metadata、程式碼簽章與二進位檔頭執行掃描。
4. **絕不執行傾印機密的子指令或觸發互動提示**
   絕不呼叫 `env`、`printenv`、`security find-*`、`sfltool` 或大範圍 `defaults read`，對備援套件 CLI 強制注入 `/dev/null` 設定路徑以避免讀取 `~/.npmrc` / `~/.pypirc`，且所有子進程皆綁定 `stdin=/dev/null`。
5. **白名單 HTTPS 套件查詢邊界（`--packages`，預設啟用）**
   `scripts/scan.py` 本身維持**零網路模組 import**；預設完整掃描會延遲載入 `scripts/packages.py`，連線至受 AST 強制限制的 HTTPS 白名單主機（`api.osv.dev`、`formulae.brew.sh`、`pypi.org`、`registry.npmjs.org`、`crates.io`、`rubygems.org`、`proxy.golang.org`），且僅傳送 `(ecosystem, package_name, version)`，絕不外送路徑、帳號、主機名稱或設定檔。`--no-packages` 完全略過套件檢查；`--offline` 或 `--strict-privacy` 僅執行本機盤點（`offline`／`strict-privacy-offline` 模式）並保證 100% 零對外網路連線，`--no-packages --no-skill-repos` 亦可完全避免對外連線。
6. **GitHub 儲存庫來源查詢邊界（`--check-skill-repos`，預設啟用）**
   本機 Skill 來源資訊（`.git/config`、Skill lockfile、`package.json`、`SKILL.md` frontmatter）全程離線擷取且不碰任何機密。預設完整掃描（未加 `--offline` 或 `--strict-privacy` 時）會由 `scripts/skill_repos.py` 送出未認證的 `GET https://api.github.com/repos/{owner}/{repo}` 請求：受 AST 強制限制的精確主機白名單（僅 `api.github.com`，轉址亦同）、零 Token（絕不讀取 `GITHUB_TOKEN` 或 `~/.config/gh`）、不送 `Authorization` 標頭、8 秒逾時與 512 KiB 回應上限。`--no-skill-repos` 完全略過此檢查；`--offline` 或 `--strict-privacy` 則維持本機模式（`offline`／`strict-privacy-offline` 模式），零網路呼叫。

## 確定性報告渲染器（`v2.7.0`）

[`scripts/render_report.py`](./scripts/render_report.py) 是報告呈現的唯一擁有者。它讀取掃描 JSON（`scripts/scan.py --format json`）與可選、經 Schema 驗證的分診覆蓋層，並輸出確定性的內嵌 HTML 報告或鎖定版 GFM Markdown，支援英文（`en`）與繁體中文（`zh-TW`）。僅使用 Python 3.8+ 標準函式庫，零第三方套件、零網路 import、零子進程，且所有輸入輸出皆受保護（`scan.redact_known`、`scan.redact`、`scan.is_sensitive_path`）。

```bash
# 獨立 HTML（不含 AI 分診覆蓋層）
python3 scripts/scan.py --format json > /tmp/scan.json
python3 scripts/render_report.py --scan-json /tmp/scan.json \
  --format html --lang en --output /tmp/macos-report.html

# 透過 stdin/stdout 產生 Markdown 報告
python3 scripts/scan.py --format json | \
  python3 scripts/render_report.py --format markdown --lang zh-TW > /tmp/macos-report.md

# Orca 內嵌視覺（含分診）；每次執行都使用新的裸檔名
python3 scripts/render_report.py --scan-json "$RUN_DIR/scan.json" \
  --triage-json "$RUN_DIR/triage.json" --format html --lang zh-TW \
  --output "$ORCA_CHAT_SCRATCH_DIR/macos-security-scan-<unique>.html"
```

CLI 參數：`--scan-json PATH`（預設 `-` 表示 stdin）、`--triage-json PATH`（不接受 `-`）、`--format {html,markdown}`（預設 `html`）、`--lang {en,zh-TW}`（預設 `en`）、`--output PATH`（預設 `-`；HTML 檔名須以 `.html` 結尾，Markdown 須以 `.md`／`.markdown` 結尾；父目錄須存在）、`--title TEXT`（1–120 個字元）、`--version`（`2.7.0`）。結束碼：`2` 用法錯誤、`3` 輸入 I/O／大小／敏感路徑、`4` JSON 語法／Schema／契約錯誤、`5` 輸出 I/O／路徑別名／副檔名／敏感路徑／500 KiB 上限錯誤。

### 分診覆蓋層（`triage.json`）

AI Agent 僅可撰寫符合 Schema 的分診 JSON，絕不手寫 HTML／CSS。省略分診為正式支援模式：渲染器會採用確定性預設值（存在 HIGH 或 MEDIUM 時判定 `Needs Manual Review`，否則 `No Compromise Detected`；絕不自動判定 `Likely Compromised`）、確定性信心（嚴格隱私、未取得或未知 Full Disk Access、檢查／套件／Skill 儲存庫錯誤、或略過 Tier-2 項目時為 `Low`，否則 `Medium`），以及鎖定的多語摘要與後續步驟。分診僅改變研判與文字，絕不改變掃描證據、嚴重度、計數、涵蓋範圍或憑證 KPI。

```json
{
  "schema_version": 1,
  "language": "en",
  "verdict": "Needs Manual Review",
  "confidence": "Medium",
  "verdict_summary": "One or more findings require manual review.",
  "confidence_reason": "Full Disk Access was unavailable and two MEDIUM findings remain unresolved.",
  "suspected_compromise_time": "None identified",
  "finding_assessments": [
    {
      "finding_key": "f_<64 lowercase SHA-256 hex characters>",
      "disposition": "needs_review",
      "assessment": "Explain why this is malicious, suspicious, benign, or unresolved.",
      "recommended_action": "Read-only-first next action; never an automatically executed command."
    }
  ],
  "recommended_next_steps": {
    "immediate_remediation": ["Specific artifact or manual action requiring confirmation."],
    "credential_rotation": ["Specific credential class and safe rotation location."],
    "optional_hardening": ["Specific non-urgent hardening action."]
  }
}
```

`language` 必須與 `--lang` 完全相符。未知屬性、以 `null` 取代省略欄位、重複的評估鍵、錯誤型別與無效列舉皆為結束碼 4 的錯誤。`finding_key` 由 `scan.py` 產生（`finding_key()` 僅雜湊 `check`、`code`、`path`、`title`）；舊版掃描 JSON 會以相同演算法推導，若提供的鍵不符則拒絕。過期的評估鍵會忽略並產生確定性警告。

### 報告保證

- **固定章節**：標題與判定橫幅、四張 KPI 卡片（`HIGH`、`MEDIUM`、`LOW`、`已開啟憑證檔案` = 0）、掃描涵蓋範圍、緊接涵蓋範圍後的條件式基線差異、第 1–6 節永遠存在（包含空資料與停用選項狀態），第 7 節僅在內部判定為 `Likely Compromised` 時出現。
- **統一標記**：人類可見嚴重度標籤與指標一律使用大寫 `HIGH`、`MEDIUM`、`LOW`；標準指標字串為 `HIGH: X | MEDIUM: Y | LOW: Z`。計數由 findings 重新計算，絕不信任 `scan.summary`。
- **共用檢視模型**：HTML 與 Markdown 由同一正規化檢視渲染，因此計數、判定、鍵值、排序與空狀態絕不會分歧。排序不依賴輸入陣列順序、字典迭代順序、時鐘、語系、時區、`PYTHONHASHSEED` 或隨機值。
- **大小與截斷**：集合上限約束病理輸入；HTML 套用各章節 UTF-8 位元組預算與 500 KiB 硬上限，只保留完整列／卡片並明確標示省略數量。Markdown 使用相同集合上限但不套用 HTML 位元組預算。
- **語言**：`en` 與 `zh-TW` 標籤字典鍵集合完全相同；嚴重度標記與 GFM Alert 標記（`[!NOTE]`、`[!WARNING]`、`[!CAUTION]`、`[!IMPORTANT]`、`[!TIP]`）保持英文。
- **Orca 內嵌合規**：零外部資源、無 `100vh`、無 `:root` 覆寫、所有 Orca Token 皆有成對備援、`html`／`body`／最外層 `<main>` 無外圍 padding／max-width／置中／卡片／邊框、限制型內嵌 CSP，以及靜態內嵌 CSS／JS。
- **產生的範例**：[`report-example.html`](./report-example.html) 絕不手動編輯；請以以下指令重新產生：

```bash
python3 scripts/render_report.py \
  --scan-json tests/fixtures/report_example_scan.json \
  --triage-json tests/fixtures/report_example_triage.json \
  --format html --lang en \
  --title 'macOS Security Scan Report (Anonymized Example)' \
  --output /tmp/report-example.html
cmp report-example.html /tmp/report-example.html
```

CI 會編譯所有模組與測試、執行 `python3 -m unittest discover -s tests -v`、以兩種語言渲染兩種格式、以 `cmp` 驗證重複執行一致性、強制 HTML 大小上限，並確認 `report-example.html` 為最新版本。

## 跨 macOS 環境通用性

- **macOS 10.15+ 與 Python 3.8+ 零相依** — 僅使用 Python 標準函式庫；在 Python `<3.11` 缺少 `tomllib` 時自動啟用內建 TOML 解析備援，並自動偵測舊版 `codesign` 是否支援 `--check-notarization`。
- **完整支援 Apple Silicon（`arm64`）、Intel（`x86_64`）與 Rosetta 2** — 直接解析 Mach-O 標頭 CPU 架構切片，避免將 Intel Mac 或 Rosetta 環境下合法無簽章的套件管理器／編譯器執行檔誤判為異常。
- **免裝 Xcode Command Line Tools、零系統彈窗** — 呼叫 `/usr/bin/git` 前會先檢查 `xcode-select -p`（未安裝時改以純 Python 解析 `.gitconfig`，絕不觸發 `xcrun` GUI 安裝彈窗），並刻意避開直接掃描 `~/Downloads` 等 TCC 受保護資料夾（改由 `QuarantineEventsV2` 取得下載來源）。
- **多元套件與工具生態支援** — 同時支援 Apple Silicon 與 Intel Homebrew（`/opt/homebrew` 與 `/usr/local`，驗證 `INSTALL_RECEIPT.json`）、MacPorts（`/opt/local`，驗證 `macports.conf`）、Conda/Miniforge（驗證 `conda-meta`）、Nix、Setapp、`uv`、`cargo`、`go`、`nvm`/`fnm`/`mise`/`asdf`/`pyenv`。
- **支援 `sudo`、無頭 SSH 主機與多語系系統** — 在 `sudo` 下自動透過 `SUDO_USER` 鎖定真實使用者的家目錄與 `gui/<uid>`（不會誤掃 `/var/root`）；無 GUI 登入的 SSH 主機自動由 `gui/<uid>` 退回 `user/<uid>`；並以 `LC_MESSAGES=C` 確保非英文系統的指令輸出解析穩定，同時保留 UTF-8 路徑。

## 掃描範圍總覽

| 檢查模組 | 稽核內容 |
| :--- | :--- |
| **0. 系統基線、網路與覆蓋度** | SIP、Gatekeeper、FileVault、應用程式防火牆、XProtect 版本、Full Disk Access 權限偵測、自動登入狀態（僅檢查 `kcpassword` 是否存在）、`/Library/Managed Preferences` 瀏覽器強制策略、`/etc/hosts` 網域劫持、系統代理設定（`scutil --proxy`）、自訂系統受信任 Root CA、已啟用系統／網路擴充功能 |
| **1. 持久化常駐機制** | LaunchDaemons 與 LaunchAgents（隱藏 plist、非 root 可寫入權限、`DYLD_*` 注入、`ProgramArguments`、`open`/`nohup`/`arch` 跳板啟動器、無 shebang 腳本、冒充 Apple 名稱、啟動腳本 `exec` 目標簽章驗證、安全的 `launchctl` 狀態摘要與無對應 plist 執行中 job 交叉比對）、App 內建 `SMAppService` 簽章驗證與 LoginItems、`PrivilegedHelperTools`、`SecurityAgentPlugins`、系統級瀏覽器 External Extensions、LoginHook/LogoutHook、StartupItems、`crontab`、使用者與系統 Shell 啟動檔（含 `$ZDOTDIR`、Fish `conf.d` 與條件式 `source`） |
| **2. 植入物與暫存外傳區** | 家目錄 `~` 已知竊密木馬檔名（僅看 metadata）、隱藏可執行檔與可疑符號連結、`~/Library` 與 `~/Library/Application Support` 頂層執行檔與隱藏子目錄、遞迴掃描 `/private/tmp`、`/private/var/tmp`、`/Users/Shared` 與個人 `$TMPDIR`（含偵測被複製待外傳的 `Login Data`、`Cookies`、`key4.db`、`wallet.dat` 等檔案） |
| **3. 執行中進程（Runtime）** | 從暫存區、`/Users/Shared`、掛載 DMG（`/Volumes/*`）或隱藏目錄執行且無信任簽章的進程（含執行後已自磁碟刪除的無檔進程）、未受信任的 TCP 監聽進程（`lsof`）、執行中 `/Applications` App 的嚴格 `codesign --verify --strict` 驗證（預設啟用，可用 `--no-deep` 停用）；即時偵測 `osascript` 假密碼視窗或 Apple Notes／Shell 外傳、`dscl -authonly` 驗密、`curl` 壓縮檔／stdin 上傳、反向 Shell、Keychain 傾印指令 |
| **4. 開發工具與 AI Agent** | 含時間戳的 `zsh` / `bash` / `fish` 指令歷史（ClickFix `pbpaste \| sh`、`base64 -d \| sh`、反向 Shell、解除隔離屬性、`curl \| sh`）、`$PATH` 與 `/etc/paths.d/*` 衛生及關鍵指令劫持偵測（含非登入環境未載入的使用者 bin 目錄）、開發工具 `codesign` + 公證驗證 + Homebrew `INSTALL_RECEIPT.json` 驗證 + 未受管 Script Wrapper、Python `site-packages/*.pth` 啟動載入檢查、Git 全域 hooks / `fsmonitor` / credential helper、Claude / Codex / Cursor / Gemini / Antigravity / Zed / Continue / VS Code 的 hooks 與 MCP 設定（含直譯器腳本、本機 Mach-O 簽章、明文遠端 `http://` MCP 與未鎖定版本 `npx`/`uvx`），以及已安裝的 **AI Agent Skills**：自動掃描標準 Agent／Plugin 目錄與可重複指定的 `--skill-dir <path>`（以 `realpath` 去重）；靜態稽核 Skill 腳本（下載即執行、混淆執行、憑證／Keychain 存取、常駐／設定竄改、網路外傳、明文 HTTP）、未受信任 Mach-O 二進位檔、高風險符號連結、`SKILL.md` 隱藏 Unicode／bidi、危險指令與提示詞注入線索；並離線擷取 `.git/config`、lockfile、`package.json` 與 frontmatter 內的 GitHub 來源（掃描器自身儲存庫排除腳本／文件誤報） |
| **5. 時間軸與下載紀錄** | 預設整理近 14 天新增常駐項與安裝包下載來源（`QuarantineEventsV2`，含無 URL 瀏覽器隔離事件統計），並透過零 TCC 的 `/Applications` `com.apple.quarantine` 擴充屬性中繼資料辨識近期隔離的 App（標準模式附去識別化 `WhereFroms`）；發現 `HIGH` 異常時自動展開 `±30 分鐘` 檔案建立、指令紀錄與下載來源關聯時間軸（亦可手動指定 `--around` 或 `--file`） |
| **6. 本機套件漏洞與更新健檢（`--packages`，預設啟用；可用 `--no-packages` 停用）** | 唯讀盤點 Homebrew（Cellar 與 Caskroom，支援雙架構）、macOS `softwareupdate` 與 `/Applications` / `mas`、Python 全域（`pip`、`pipx`、`uv tool`）、Node 全域（`npm`、`pnpm`、`bun`）、Rust（`cargo`）、Go（`go version -m` 與 `stdlib`）、MacPorts、Conda 與 RubyGems；透過 OSV.dev 批次查詢已知 CVE（內建純標準庫 CVSS v3 計分）、檢查 Homebrew `deprecated`/`disabled` 狀態（誠實標註 OSV.dev 未完整收錄 Homebrew CVE）以及可更新版本。加上 `--offline` / `--strict-privacy` 時僅執行本機盤點（`offline`／`strict-privacy-offline` 模式），零網路呼叫 |
| **7. 已安裝 Agent Skills 與 GitHub 來源稽核（`--check-skill-repos`，預設啟用；可用 `--no-skill-repos` / `--no-check-skill-repos` 停用）** | 去重掃描 16 個標準 macOS 全域 Skill 目錄、Plugin 內嵌 Skill 目錄（`~/.claude/plugins`、`~/.gemini/config/plugins`、`~/.codex/plugins`）與可重複指定的 `--skill-dir`；離線來源優先序（`.git/config` → Skill lockfile → `package.json` → `SKILL.md` frontmatter → `builtin`/`local_only`）；透過未認證 `api.github.com` 查詢並回報星數信任分級（`>=500` 高、`50–499` 中、`10–49` 低、`<10` 極低）、`archived`、`disabled`、404 不存在、轉移、建立天數，以及低信任且有靜態腳本／`SKILL.md` 發現時升級警示。加上 `--offline` / `--strict-privacy` 時僅執行本機模式，零網路呼叫 |

## 報告呈現與可選 Host UI

報告呈現由 `scripts/render_report.py` 依據掃描 JSON 與可選分診覆蓋層確定性渲染；Agent 絕不撰寫 HTML／CSS，且在交付內嵌視覺時不在 Markdown 文字中重複報告內容：

- **Orca 內嵌 HTML 視覺** — 當 `ORCA_CHAT_SCRATCH_DIR` 可用時優先使用。將 `scan.json`、`triage.json` 與渲染後的 HTML 保存在該聊天暫存資料夾，每次執行使用新的裸 `.html` 檔名，輸出鎖定的兩句判定／計數前導文字，接著於獨立一行輸出 `::orca-visual{file="macos-security-scan-<unique>.html" title="<localized report title>"}`，最後列出 2–4 個精簡且唯讀優先的後續選項。
- **Markdown 備援** — 以 `--format markdown --lang <en|zh-TW>` 渲染並原樣輸出。非入侵報告固定含 3 個 GFM Alerts（`NOTE`/`WARNING`、`IMPORTANT`、`TIP`）；疑似入侵報告含 4 個（加上第 7 節 `CAUTION`）。Alerts 絕不連續或巢狀，且兩種語言皆保留英文標記。
- **不阻塞交付** — 不在產出或顯示報告的同一回合呼叫會阻塞回合的互動選單工具（如 `ask`、`ask_question`、`AskUserQuestion`）；阻塞式提示僅保留給掃描前隱私模式不明確、報告後續追問或明確的修復確認。
- **即時進度清單（Checklist）** — 若宿主提供進度清單工具，用於追蹤掃描、分診與報告交付步驟。

## 目錄結構

```text
macos-security-scan-skill/
├── .github/
│   └── workflows/
│       └── ci.yml            # macOS CI 工作流程（單元測試、AST 稽核與 Smoke Test）
├── assets/
│   ├── wordmark.svg          # 淺色模式標題圖示
│   └── wordmark-dark.svg     # 深色模式標題圖示
├── SKILL.md                  # AI Skill 操作指南、確定性掃描 → 分診 → 渲染流程、UI 互動規範與防洩密規則
├── report-example.html       # 由測試 Fixture 產生（絕不手動編輯）的匿名化 HTML 報告
├── scripts/
│   ├── scan.py               # 只讀 macOS 完整掃描主腳本（零網路 import；僅依賴 Python 3.8+ 標準庫）
│   ├── packages.py           # 延遲載入的套件盤點、OSV.dev 漏洞與更新檢查模組（預設啟用；--no-packages 停用）
│   ├── skill_repos.py        # 延遲載入的 GitHub 來源與星數稽核模組（預設啟用；--no-skill-repos 停用；僅 api.github.com）
│   └── render_report.py      # 確定性 HTML／GFM Markdown 渲染器（僅 Python 3.8+ 標準庫；零網路／子進程）
├── tests/
│   ├── fixtures/
│   │   ├── report_example_scan.json    # 匿名化掃描證據 Fixture
│   │   └── report_example_triage.json  # 對應的英文分診覆蓋層 Fixture
│   ├── test_scan.py          # 單元測試與 AST 檔案讀取／離線網路邊界隱私稽核（含 Agent Skills）
│   ├── test_packages.py      # 全離線 Mock 套件盤點、CVSS v3、OSV 與更新檢查單元測試
│   ├── test_skill_repos.py   # 全離線 Mock GitHub 白名單、星數分級、狀態與本機來源檢查單元測試
│   └── test_render_report.py # 渲染器 CLI、嚴格 JSON、分診、HTML／Markdown、XSS、多語、確定性、截斷與產物測試
├── LICENSE                   # MIT 授權條款
├── README.md                 # 英文版說明文件
└── README.zh-TW.md           # 繁體中文版說明文件
```

## 手動執行方式

```bash
# 預設完整掃描：深度 App 簽章驗證 + 套件盤點 + Skill 儲存庫查詢 + 14 天視窗
python3 scripts/scan.py

# 完整本機掃描（零對外網路連線；套件與 Skill 儲存庫僅本機模式）
python3 scripts/scan.py --offline

# 極致隱私模式（僅本機 metadata 與簽章，零對外網路連線）
python3 scripts/scan.py --strict-privacy

# 快速核心離線初篩（約 2.5 秒）
python3 scripts/scan.py --no-deep --no-packages --no-skill-repos

# 個別停用預設檢查
python3 scripts/scan.py --no-deep
python3 scripts/scan.py --no-packages
python3 scripts/scan.py --no-skill-repos

# 顯示完整乾淨清單與所有 LOW 項目
python3 scripts/scan.py --verbose

# 輸出結構化 JSON（亦可直接作為 --diff 基準快照）
python3 scripts/scan.py --format json > baseline.json

# 確定性 HTML／GFM Markdown 報告渲染（可加 --triage-json 提供 AI 分診）
python3 scripts/render_report.py --scan-json baseline.json --format html --lang en --output report.html
python3 scripts/scan.py --format json | python3 scripts/render_report.py --format markdown --lang zh-TW

# 與前次基準快照進行唯讀差異比對
python3 scripts/scan.py --diff baseline.json

# 加入額外的執行環境／工作區 Skill 目錄（可重複指定）
python3 scripts/scan.py --skill-dir ./workspace/.agents/skills
python3 scripts/scan.py --skill-dir ~/.claude/skills --strict-privacy

# 擴大近期常駐項與下載紀錄的檢視區間（預設 14 天）
python3 scripts/scan.py --since-days 30

# 關閉 HIGH 發現時的自動 ±30 分鐘時間軸展開
python3 scripts/scan.py --no-auto-timeline

# 針對特定時間點或檔案手動建立時間軸與 QuarantineEventsV2 關聯
python3 scripts/scan.py --around "2026-12-19 10:30:00" --window 30
python3 scripts/scan.py --file ~/.somefile

# 執行單元測試與隱私閘門稽核
python3 -m unittest discover -s tests -v
```

## 全域安裝

適用於任何支援 `SKILL.md` 規範的 AI 客戶端，將此 Repository 以符號連結方式掛載至對應的全域 Skills 目錄即可：

```bash
# 通用 Agent Skills 目錄
ln -s ~/SourceCodes/macos-security-scan-skill ~/.agents/skills/macos-security-scan

# Antigravity
ln -s ~/SourceCodes/macos-security-scan-skill ~/.gemini/config/skills/macos-security-scan
```
