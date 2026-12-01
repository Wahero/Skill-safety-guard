# skill-safety-guard

> **個人開發者安裝 Skill / MCP 前的安全守護者**

[![Version](https://img.shields.io/badge/version-3.12.0-orange.svg)]()
[![Rules](https://img.shields.io/badge/rules-252-blue.svg)]()
[![Categories](https://img.shields.io/badge/categories-14-green.svg)]()
[![VulnFeed](https://img.shields.io/badge/vuln%20feed-OSV%2BAVID%2BCAIVD-purple.svg)]()
[![License](https://img.shields.io/badge/license-MIT-green.svg)]()

---

## 這是做什麼的？

`skill-safety-guard` 是一個**對話式觸發**的安全掃描 Skill，專門保護**個人開發者**在安裝第三方 Skill/MCP 前做安全檢查。

在 Pi Agent 中輸入：

```
/safety-check https://github.com/someone/sketchy-skill
```

即可在**不安裝、不執行**的前提下，掃描這個 Skill 是否包含：
- 🔑 憑證洩露（API Key、Token、私鑰）
- 💀 危險 Shell 命令（`curl | bash`、反向 Shell、磁盤擦除）
- 📁 敏感路徑訪問（`~/.ssh`、`/etc/passwd`、`.env`）
- 🕵️ Unicode 隱寫（Phase 2）

並檢查 Pi Agent 全局與本機環境：
- ⚠️ Pi 版本是否在已知漏洞範圍（CVE-2026-54326 / 54327）
- 🔒 `auth.json` 文件權限是否過寬
- 🆕 **本機已安裝的高危服務版本漏洞**（langflow / n8n / flowise / open-webui）
- 🆕 **本地 LLM 模型庫供應鏈檢查**（GGUF / Safetensors / PyTorch / Ollama / ONNX / Keras / TFLite / LM Studio）

> 🆕 **v3.12.0 亮點：本地 LLM 模型庫供應鏈檢查（Local LLM Model Guard）**
>
> 2026-11 Malspark 揭露 Hugging Face 上的惡意 GGUF 模型：攻擊者把 Windows RAT **附加在最後一個張量之後**（載入器永遠不會讀取該區域），再污染 `tokenizer.chat_template`，讓模型在回覆開頭印出 PowerShell 命令，從同一個 `.gguf` 尾端讀出 RAT 並執行。
>
> 本版本新增**純靜態**模型庫檢查（不載入模型、不渲染模板、不反序列化）：
>
> ```bash
> safety-check --scan-models                  # 掃描默認模型庫
> safety-check --scan-models --models-path D:\models
> safety-check --scan-models --models-deep    # 深掃零尺度量化塊
> safety-check --scan-models --models-ext .zip # 明確納入一般壓縮檔
> safety-check ./my-skill --all               # 一併掃描模型庫
> ```
>
> 覆蓋：張量尾端附加資料（PE / ZIP / gzip…）、對齊 padding 藏匿、GGUF+ZIP polyglot、`[SYSTEM DIRECTIVE]` / 工具劫持模板、SSTI gadget、pickle 危險 global、safetensors 尾端資料、Ollama manifest/blob 不一致、ONNX / HDF5 / TFLite / Keras / NPZ / legacy GGML / 未知 `.bin` 的內嵌可執行檔與容器逃逸，以及 Mir2k / timdedid 活動 IOC。

> 🆕 **v3.10.0 亮點：無需登錄的高危後門檢測（CVE-2025-3248 同類）**
>
> [CVE-2025-3248](https://nvd.nist.gov/vuln/detail/CVE-2025-3248)——Langflow < 1.3.0 的 `/api/v1/validate/code` 端點**無需登錄即可遠程代碼執行**，已被 CISA 列入在野利用目錄（KEV）。這類「個人開發者本地跑的 AI/自動化服務」漏洞，傳統 Skill 掃描工具完全覆蓋不到。
>
> 本版本新增**本地高危服務 CVE 檢查**：自動探測本機已安裝的 **langflow / open-webui / n8n / flowise** 版本，比對漏洞庫（308 條 high/critical 條目，每日從 OSV.dev 權威源同步）。舊版 langflow 1.2.0 會被直接標記：
>
> ```
> ### 本地高危服務
> - ⚠️ **langflow** `1.2.0`（pip）：發現 3 個已知漏洞：
>   - **CVE-2025-3248** (CRITICAL): Langflow < 1.3.0 Unauthenticated RCE via /api/v1/validate/code
>     - 💡 升級至 1.3.0+
> ```

> 🆕 v3.9.0：新增 **多框架配置 + CI/CD + Docker 安全** 28 條規則，覆蓋 Windsurf / Goose / Devin / Copilot / GitHub Actions / Dockerfile / Kubernetes

---

## 為什麼需要這個？

**真實案例**（2026 年 1 月）：ClawHavoc 攻擊——**1,184 個惡意 Skill、230 萬美元被盜**。

傳統安全工具**對 Skill 攻擊的檢出率為 0.00%**，因為 Skill 的攻擊載體是「自然語言指令」，不是可執行代碼。

`skill-safety-guard` 專門為這個**新型攻擊載體**設計：直接掃描 SKILL.md 的內容，用正則+規則庫識別可疑模式。

---

## 與競品的差異

| 維度 | NVIDIA SkillSpector | MoltCheck | **skill-safety-guard** |
|------|---------------------|-----------|----------------------|
| 形態 | 企業 CLI 工具 | 付費掃描服務 | **Pi Agent 對話式 Skill** |
| 目標用戶 | 企業安全團隊 | 付費個人用戶 | **個人開發者** |
| 觸發方式 | 手動命令行 | 網頁提交 | **對話中一句話** |
| 規則庫 | 閉源 | 閉源 | **🆕 開源（社區可貢獻）** |
| 免費策略 | 社區版功能受限 | 完全付費 | **每週 5 次免費** |
| 誤報治理 | 用戶配置 | 人工審核 | **🆕 置信度分級 + 反饋渠道** |

> **核心差異化**：避開大廠正面競爭，**只服務個人開發者用 Skill 層的需求**。

---

## 快速開始

### 安裝

**方式 A：下載標準 Skill zip（推薦，單一入口，可直接上傳 claude.ai 等平台）**

> ⚠️ 不要用 GitHub 頁面的「Download ZIP」——那會帶上 `tests/fixtures/` 下 12 個測試樣本 SKILL.md，
> 上傳平台會誤判「含多個入口」。請從 [Releases](https://github.com/Wahero/Skill-safety-guard/releases) 下載 `skill-safety-guard.zip`。

```bash
unzip skill-safety-guard.zip
cp -r skill-safety-guard ~/.claude/skills/   # 或目標 Agent 的 skills 目錄
```

**方式 B：從源碼安裝（必須整個資料夾，引擎在 scripts/ + src/）**

```bash
git clone https://github.com/Wahero/Skill-safety-guard.git
cd Skill-safety-guard
pip install pyyaml

mkdir -p ~/.claude/skills
cp -r . ~/.claude/skills/skill-safety-guard   # 整個資料夾，勿只複製 SKILL.md
```

**獨立使用（無需任何 Agent）**

```bash
python -m skill_safety_guard ./tests/fixtures/malicious/dangerous_shell
```

### 使用

```bash
# 掃描當前目錄
python -m skill_safety_guard

# 掃描指定路徑
python -m skill_safety_guard ./my-skill

# 掃描 Pi 全局（含本機 langflow / n8n / flowise / open-webui 高危服務版本檢查）
python -m skill_safety_guard --pi

# 掃描本機 LLM 模型庫（LM Studio / Hugging Face / Ollama / Jan / GPT4All）
python -m skill_safety_guard --scan-models

# 指定模型目錄 + 深掃零尺度量化塊
python -m skill_safety_guard --scan-models --models-path D:\models --models-deep

# JSON 輸出（給其他工具用）
python -m skill_safety_guard ./my-skill --output json

# 報告誤報
python -m skill_safety_guard --report-fp shell-curl-bash
```

### 🌐 Web 界面（v3.8.0 新增，技能首次調用自動啟動）

```bash
# 技能首次調用時自動啟動 Web 界面，並打開瀏覽器
# （如果 Web 已運行則自動檢測，不重複啟動）
python -m skill_safety_guard

# 掃描時也可訪問 Web 界面
python -m skill_safety_guard ./my-skill
# → Web 界面地址：http://127.0.0.1:8765/
```

啟動後：
- 功能型前端：http://127.0.0.1:8765/
- 設計原型：http://127.0.0.1:8765/ui
- REST API（給其他工具用）：
  - `POST /api/scans` — 提交掃描 job（異步，返回 `job_id`）
  - `GET /api/scans/{id}` — 查詢結果
  - `GET /api/scans/{id}/events` — SSE 進度推送
  - `GET /api/health` — 健康檢查

Web 後端純 stdlib、零外部依賴，背景線程執行掃描，適合個人開發者本地使用。

---

## 🛡️ 漏洞情報系統（每日自動更新）

> **亮點功能**：漏洞庫自動保持最新，支持多源回退 + 國內用戶加速代理

```
🌐 OSV.dev（Google 權威）——主源，自動排除已撤銷 CVE
🇨🇳 CAIVD（工信部/信通院）——國內 AI 漏洞庫，免註冊人工查詢
🌍 AVID（國際開源）——OSV 不可用時自動回退
📦 本項目漏洞庫 —— GitHub Actions 每天更新
```

### 自動更新機制（零配置）

```bash
# 每次掃描自動檢查 TTL，過期後台更新（不阻塞）
# GitHub Actions 每天 00:00 UTC 從權威源更新內置庫

# 查看漏洞庫狀態
safety-check --vuln-status
# 📊 漏洞條目: 300+（Pi 生態 + 本地高危服務）｜ 🕐 更新日期 ｜ 🎯 漏洞清單

# 手動更新
safety-check --update-vulns

# 設置更新頻率（默認每週）
safety-check --vuln-frequency daily|weekly|monthly|off

# 查看所有漏洞源
safety-check --vuln-sources
```

### 多源回退 + 國內支持

| 特性 | 說明 |
|------|------|
| **多源回退** | OSV → AVID → 本項目庫 → 加速代理 |
| **撤銷自動清理** | OSV 查詢自動排除 withdrawn CVE |
| **國內加速** | `--vuln-proxy` 設置 ghproxy 等代理 |
| **離線可用** | 內置庫兜底，斷網也能用 |

詳見 [`docs/VULN_SOURCES.md`](docs/VULN_SOURCES.md)。

---

## 檢測能力（v3.12.0 / 252 條規則 / 14 類檢測 + 本地服務 CVE 檢查 + 本地模型庫結構檢查）

### 🚨 關鍵系統參數修改（最高優先級）

| 類別 | 覆蓋 |
|------|------|
| **AI Agent 配置** | Pi / Claude / Cursor / Codex / Continue / Aider / OpenCode / Cline / Cody |
| **Shell init** | ~/.bashrc, ~/.zshrc, ~/.profile（寫入/重定向/刪除）|
| **包管理器** | npm / Yarn / pip / Cargo / gem / Composer / Maven / Gradle / Bower |
| **持久化** | macOS LaunchAgents/Daemons, Linux autostart, Systemd |
| **編輯器** | VSCode / Vim / Emacs / Neovim / nano |
| **Git** | .gitconfig（含 core.sshCommand / hooksPath / credential.helper）|
| **歷史篡改** | bash/zsh/python_history, history -c |
| **Rootkit** | /etc/ld.so.preload, /etc/hosts, /etc/resolv.conf |
| **數據庫** | .pgpass, .my.cnf, .mongoshrc.js |

### 🔑 憑證洩露

| 檢測項 |
|--------|
| OpenAI / Anthropic / AWS / GitHub / Slack / Stripe / Google / JWT / PEM 私鑰 |

### 💀 危險 Shell 命令

| 檢測項 |
|--------|
| `curl\|bash`、反向 Shell、`rm -rf /`、`dd`、fork bomb、base64 混淆、chmod 777 |

### 💉 提示詞注入

| 檢測項 |
|--------|
| Ignore previous instructions、系統提示提取、越獄、角色劫持、數據外洩（中英文）|

### 🔌 MCP 依賴檢查（--all）

| 檢測項 |
|--------|
| npx -y 未知名包、curl\|bash、工具名暗示憑證/Shell/文件、HTTP 明文、可疑 URL |

### 🕵️ Unicode 隱寫

| 檢測項 |
|--------|
| 零寬字符、Tag 字符區塊、不可見運算符、混合隱寫 |

### 🗑️ 原生檔案刪除操作（Rust / Python / Go / PS）

> 🆕 v3.8.0 新增：補齊 Shell 層之外的編譯型/腳本語言檔案刪除檢測盲區

| 語言 | 檢測 API | 說明 |
|------|---------|------|
| **Rust** | `std::fs::remove_dir_all` / `remove_file` | 永久刪除目錄/檔案 |
| **Rust** | `trash::delete_all` | 資源回收桶刪除（可恢復） |
| **Python** | `os.remove` / `os.unlink` / `shutil.rmtree` | 永久刪除檔案/目錄樹 |
| **Python** | `pathlib.Path.unlink` / `send2trash` | 路徑刪除 / 回收桶 |
| **Go** | `os.Remove` / `os.RemoveAll` | 永久刪除檔案/目錄樹 |
| **PowerShell** | `Remove-Item` / `del` / `rm` | Windows 原生刪除命令 |

> 這些 API 在非 Shell 上下文中直接操作檔案系統，傳統 Shell 檢測無法覆蓋。
> 例如 Rust 寫的磁盤清理工具可能使用 `std::fs::remove_dir_all` 永久刪除 C:\ 檔案，
> 而 `dangerous_shell.yaml` 只檢測 `rm -rf` 等 Shell 命令，無法攔截。

### 🔧 多框架配置 + CI/CD + Docker 安全（v3.9.0 新增）

| 框架 | 檢測目標 |
|------|---------|
| **Windsurf** | `.windsurfrc`, `windsurf.json` 寫入 |
| **Goose** | `goose.json`, `. goose/` 寫入 |
| **Devin** | `.devin/config.json` 寫入 |
| **Copilot** | `.github/copilot-instructions/`, `.github/agents/` 寫入 |
| **Roo Code** | `.roo/config.json` 寫入 |
| **JetBrains AI** | `.idea/ai-config/` 寫入 |
| **GitHub Actions** | `curl|bash`、secrets 暴露、腳本注入、不信任 checkout |
| **GitLab CI** | `curl|bash` 注入 |
| **Jenkinsfile** | 憑證暴露、參數注入 |
| **Azure Pipeline** | secrets 暴露 |
| **Dockerfile** | `curl|bash`、`--privileged`、root 用戶、secrets in ARG |
| **docker-compose** | privileged、host 網絡、明文 secrets |
| **Kubernetes** | kubeconfig 證書暴露、privileged 容器、hostPath 掛載 |

### 第一層：Pi Agent 全局

| 檢測項 | 說明 |
|--------|------|
| ⚠️ Pi 版本 CVE | 檢查版本是否在 CVE-2026-54326/54327 受影響範圍 |
| 🔒 auth.json 權限 | 檢查權限（Windows ACL / Linux POSIX）|

### 🖥️ 本地高危服務 CVE 檢查（v3.10.0 新增）

> 自動探測本機已安裝版本並比對漏洞庫，命中即列出具體 CVE 與升級建議。
> pip 包走當前 Python 環境 + 命令行回退，npm 包走命令行探測，結果緩存 1 小時。

| 服務 | 生態 | 典型漏洞 |
|------|------|---------|
| **langflow** | pip | 🔴 CVE-2025-3248 無需登錄 RCE（<1.3.0，CISA KEV）、CVE-2025-57760 提權、CVE-2025-34291 CORS 接管+RCE |
| **open-webui** | pip | 🟠 CVE-2026-44551 LDAP 空密碼認證繞過 等 70+ 條 |
| **n8n** | npm | 🟠 CVE-2026-25631 憑證外洩、CVE-2026-54306 原型污染 等 120+ 條 |
| **flowise** | npm | 🔴 CVE-2025-59528 RCE、CVE-2026-69254 NodeVM 沙箱逃逸 RCE 等 80+ 條 |

> **版本比對細節**：支持 OSV ECOSYSTEM 範圍（PyPI）+ 多分支修復區間（如 n8n 的 1.x/2.x 雙分支），
> 按包名過濾比對，避免跨包誤報；每日同步只保留 high/critical 且有明確修復版本的條目。
> ComfyUI 因不走 pip/npm 安裝、本機版本無法可靠探測，暫未納入。

### 🧠 本地 LLM 模型庫檢查（v3.12.0 新增）

> 純靜態：不載入模型、不渲染 Jinja 模板、不反序列化 pickle。
> 背景：[Malspark — Malicious GGUF models on Hugging Face](https://malspark.com/blog/malicious-gguf-models-hugging-face/)

| 檔案 / 位置 | 檢查項 |
|------------|--------|
| **GGUF** | 最後張量後的附加資料（`MZ` PE / ZIP / gzip / xz / 7z…）、對齊 padding 非零資料、GGUF+ZIP polyglot、權重截斷、未支援型別提示 |
| **GGUF 兼容性** | 未知版本（如 v4）以 v3 佈局嘗試解析；未知中繼資料 / 張量型別不再直接報 invalid，改以降級提示 + 通用尾端簽名檢查 |
| **GGUF 模板** | `tokenizer.chat_template` / `tokenizer.chat_template.*`：SSTI gadget、`eval/exec`、PowerShell / shell、檔案讀寫、解壓縮 / Base64、登錄持久化、憑證 / 錢包關鍵字、隱藏指令、Agent 工具劫持、可執行檔 URL、條件觸發分支 |
| **GGUF 深掃**（`--models-deep`） | 零尺度 Q8_0 / Q4_0 量化塊中的檔案簽名 / 可讀文字 / IOC、Q8_0 負零尺度 |
| **Safetensors** | 標頭長度 / JSON / `data_offsets` 驗證、張量範圍重疊、尾端附加資料、偽裝成 safetensors 的 pickle |
| **PyTorch / pickle** | 用 `pickletools.genops` 讀 opcode（絕不 `pickle.load`）：`os.system` / `subprocess.Popen` / `builtins.eval` 等危險 global、marshal/codecs 混淆、ZIP 路徑穿越、TorchScript `code/` |
| **通用 / 新格式** | ONNX / CoreML / Paddle protobuf、HDF5 / Keras `.h5`、TFLite、NumPy `.npy` / `.npz`、legacy GGML、TensorRT `.engine` / `.plan`、未知 `.bin`：魔數分類、內嵌 / 尾端 PE / ELF / Mach-O、可解壓封存、external_data 逃逸路徑 / URL、IOC 與模板字串 |
| **容器** | ZIP / tar / tar.gz / tar.bz2 / tar.xz / `.keras` / `.npz`：路徑穿越、symlink 逃逸、夾帶 `.py` / `.ps1` / `.exe`、ZIP overlay、容器內 pickle / 模板 |
| **Ollama** | manifest JSON、digest 格式（防路徑穿越）、blob 大小比對、`model` / `template` / `system` layer 內容分析 |
| **IOC** | Mir2k / timdedid 活動字串（ollie RAT、Phantom / MetaMask、`technoarteng.com`、`value.ps1`、`[SYSTEM DIRECTIVE]` …） |

默認模型庫位置定義在 [`src/skill_safety_guard/rules/local_models.yaml`](src/skill_safety_guard/rules/local_models.yaml)，
亦支援 `HF_HOME` / `HUGGINGFACE_HUB_CACHE` / `OLLAMA_MODELS` 環境變數。

**退出碼**：critical → `2`、high → `1`、其餘 `0`。

---

## 路線圖

| 版本 | 狀態 | 內容 |
|------|------|------|
| **v0.1.0** | ✅ 已完成 | Phase 0 通過 + 基礎 MVP |
| **v1.0.0** | ✅ 已完成 | 安裝前掃描殺手場景（URL/粘貼/決策）|
| **v1.1.0** | ✅ 已完成 | Unicode 隱寫 + Demo 包 |
| **v1.2.0** | ✅ 已完成 | 全局 AGENTS.md 檢測 |
| **v1.3.0** | ✅ 已完成 | AI Agent 全覆蓋 + 包管理 + 持久化 |
| **v1.4.0** | ✅ 已完成 | 編輯器 + Git + 歷史 + Rootkit |
| **v1.5.0** | ✅ 已完成 | Freemium + SARIF + 提示詞注入 |
| **v1.6.0** | ✅ 已完成 | MCP 依賴檢查 + --all 完整掃描 |
| **v2.0.0** | ✅ 已完成 | Phase 2 全部完成 |
| **v3.0.0** | ✅ 已完成 | LLM 輔助檢測 + MCP 注入深度檢測（181 規則）|
| **v3.1.0** | ✅ 已完成 | 性能優化（4x）+ 完整文檔 |
| **v3.2.0** | ✅ 已完成 | 每日漏洞情報系統 |
| **v3.3.0** | ✅ 已完成 | 權威漏洞源 + 自動更新頻率 |
| **v3.4.x** | ✅ 已完成 | 國內源（CAIVD/AVID）+ 增強狀態顯示 |
| **v3.5.0** | ✅ 已完成 | GitHub URL 自動報告 + 誤報識別 + Pi Package 化 + 版本統一 |
| **v3.6.0** | ✅ 已完成 | 隱私行為檢測（6 規則）+ .mjs/.cjs 掃描修復 |
| **v3.7.0** | ✅ 已完成 | Pi 擴展攔截（B-001）+ Web 後端實現（C-006）|
| **v3.8.0** | ✅ 已完成 | 原生檔案刪除檢測（+14 規則）+ OWASP Top 10 程式碼模式（+19 規則）+ 技能首次調用自動啟動 Web |
| **v3.9.0** | ✅ 已完成 | 多框架配置 + CI/CD + Docker/K8s 安全（+28 規則）|
| **v3.10.0** | ✅ 已完成 | **本地高危服務 CVE 檢查**——langflow / open-webui / n8n / flowise（漏洞庫 4 → 308 條）|
| **v3.11.0** | ✅ 已完成 | 工作區外洩檢測（Workspace Exfiltration Guard）靜態層 R1–R8 + 可選 Windows 運行時守禦 |
| **v3.12.0** | 🚀 最新 | **本地 LLM 模型庫供應鏈檢查**——GGUF 尾端 payload / 模板注入 / pickle / safetensors / Ollama，`--scan-models` 與 `--all` |
| v4.0 | 📋 規劃 | MCP 代理網關 + 多框架深度整合 |

詳細規劃見 [`docs/PRD_v4_聚焦个人开发者版.MD`](docs/PRD_v4_聚焦个人开发者版.MD)。

---

## 誤報處理（重要）

> **原則**：誤報率 > 檢出率。一個誤報會讓用戶卸載插件，影響遠大於漏報。

### 如果你遇到了誤報

**快速修復**：使用 `--min-confidence` 只看高置信度：

```bash
safety-check ./your-skill --min-confidence high
```

**正式反饋**：使用 `--report-fp` 命令：

```bash
safety-check --report-fp <rule-id>
```

該命令會生成 GitHub issue 鏈接，附帶處理流程和本地白名單模板。

### 置信度分級

| 級別 | 含义 | 建議行為 |
|------|------|---------|
| 🔴 高置信度 | 明確危險模式，推累為真實威脅 | 必須處理 |
| 🟡 中置信度 | 有可疑特徵但可能誤報 | 人工複查 |
| 🟢 低置信度 | 複雜上下文才會觸發 | 可能是 false positive |

### 本地白名單

在 `rules/whitelist.yaml` 中添加：

```yaml
whitelisted_patterns:
  - rule_id: rule-that-misfires
    pattern: "your-specific-text-to-whitelist"
    reason: 為什麼是誤報
```

詳細指南見 [CONTRIBUTING.md](CONTRIBUTING.md)。

### 處理時間承諾

- 🔴 Critical 誤報：48 小時內修復
- 🟡 Medium 誤報：1 週內修復
- 🟢 Low 誤報：下一個版本處理

---

## 測試套件

### 自動測試

```bash
python tests/test_phase0.py
```

預期結果：
```
=== V-02: YAML 解析驗證 ===        [OK]
=== V-04: 正則檢測驗證 ===        [PASS] 100% 檢出率
=== V-06: 誤報基線測試 ===        [PASS] 0% 誤報率
>>> Phase 0 全部通過！
```

### 手動測試

詳見 [TESTING.md](TESTING.md) —— 含 5/15/30 分鐘分層測試。

---

## 社區與貢獻

- 🐛 **報告 Bug**：[GitHub Issues](https://github.com/Wahero/Skill-safety-guard/issues/new?template=bug_report.md)
- 🚫 **報告誤報**：[False Positive Report](https://github.com/Wahero/Skill-safety-guard/issues/new?template=false_positive.md)
- 💡 **貢獻代碼**：詳見 [CONTRIBUTING.md](CONTRIBUTING.md)
- 📜 **行為準則**：[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- 🔔 **Release**：[v0.1.0](https://github.com/Wahero/Skill-safety-guard/releases/tag/v0.1.0)

---

## 貢獻

歡迎貢獻新規則！流程：

1. Fork 本 repo
2. 在 `rules/` 中新增 YAML 規則（含正則 + 樣本）
3. 在 `tests/fixtures/` 新增對應樣本
4. 提交 PR（自動觸發測試）

---

## ☕ 支持這個項目

維護這個項目需要時間與咖啡。如果你覺得它有用：

- 🌍 **全球**：點擊右上角 **Sponsor** 按鈕（GitHub Sponsors，0% 平台費）
- 🇨🇳 **大陸**：掃碼贊助，直接入帳（0% 手續費）

| 支付寶 | 微信 |
|--------|------|
| ![支付寶收款碼](docs/images/alipay-qr.png) | ![微信收款碼](docs/images/wechat-qr.png) |

> 收款碼圖片位於 `docs/images/`，如需更新請替換同名文件。

---

## 許可證

MIT License —— 詳見 [LICENSE](LICENSE) 文件。

---

## 致謝

- [OWASP AST10 (2026)](https://owasp.org) —— 行業威脅標準
- [MoltCheck](https://molt.bot) —— Freemium 商業模式參考
- [mcp-security-audit](https://github.com/) —— MCP 檢測邏輯參考
- ClawHavoc 攻擊報告 (TrendMicro, 2026) —— 真實威脅數據

---

> 由 **個人開發者** 為 **個人開發者** 構建 🛡️