# Changelog

All notable changes to `skill-safety-guard` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.12.0] - 2026-12-01

### Added
- **本地 LLM 模型庫供應鏈檢查（Local LLM Model Guard）**：新增獨立子包 `src/skill_safety_guard/model_check/`（純靜態，不載入模型、不渲染模板、不反序列化 pickle），對應 2026-11 Malspark 揭露的 Hugging Face 惡意 GGUF 活動（Mir2k / timdedid）。
  - `gguf.py`：解析 GGUF 標頭 / 中繼資料 / 張量表，計算最後張量結尾；偵測尾端附加資料（MZ PE / ZIP / gzip / bzip2 / xz / 7z / RAR / ELF / WASM）、對齊 padding 非零資料、GGUF+ZIP polyglot、權重截斷；`--models-deep` 時掃描零尺度 Q8_0 / Q4_0 塊中的簽名 / 可讀文字 / IOC，以及 Q8_0 負零尺度。**容忍型解析**：未測試版本以 v3 佈局嘗試；未知中繼資料 / 張量型別降級為提示 + 通用尾端簽名檢查，不再直接報 `invalid`。
  - `generic.py`：新格式 / 未知格式的通用靜態檢查。支援 ONNX / CoreML / Paddle protobuf、HDF5 / Keras `.h5`、TFLite、NumPy `.npy` / `.npz`、legacy GGML、TensorRT `.engine` / `.plan`、未知 `.bin`；檢查內嵌 / 尾端 PE / ELF / Mach-O / WebAssembly、可解壓的尾端封存、`external_data` 逃逸路徑 / 遠端 URL、副檔名與魔數不符、IOC 與模板字串。ZIP / tar / tar.gz / tar.bz2 / tar.xz / `.keras` / `.npz` 容器另檢查路徑穿越、symlink 逃逸、夾帶 `.py` / `.ps1` / `.exe`、ZIP overlay、容器內 pickle / 模板。
  - `templates.py`：分析 `tokenizer.chat_template` / `tokenizer.chat_template.*`、`tokenizer_config.json`（string / list / dict / 具名模板）、`.jinja` / `.j2`；覆蓋 SSTI gadget、`eval/exec`、PowerShell / shell、檔案讀寫、解壓縮 / Base64、登錄持久化、憑證 / 錢包關鍵字、隱藏指令、Agent 工具劫持、可執行檔 URL、條件觸發分支、長編碼 blob。
  - `pickle_scan.py`：以 stdlib `pickletools.genops` 讀取 opcode（絕不 `pickle.load`），偵測 `os.system` / `subprocess.Popen` / `builtins.eval` 等危險 global、marshal/codecs 混淆、PyTorch ZIP 路徑穿越、TorchScript `code/`。
  - `safetensors.py`：標頭 / JSON / `data_offsets` 驗證、張量範圍重疊、尾端附加資料、偽裝成 safetensors 的 pickle。
  - `ollama.py`：manifest JSON、digest 格式（防路徑穿越）、blob 大小比對、model / template / system layer 分析。
  - `discovery.py`：探索 LM Studio、Hugging Face Hub 快取、Ollama、Jan、GPT4All、text-generation-webui、llama.cpp，支援 `HF_HOME` / `HUGGINGFACE_HUB_CACHE` / `OLLAMA_MODELS`，去重並限制深度 / 檔案數；新增 `.onnx` / `.h5` / `.keras` / `.npz` / `.npy` / `.tflite` / `.pb` / `.mlmodel` / `.ggml` 等格式，並支援複合副檔名。一般 `.zip` / `.tar*` 軟體套件預設不納入模型掃描，可用 `--models-ext` 明確加入。
  - `rules/local_models.yaml`：默認模型庫路徑、模板規則、Mir2k / timdedid IOC（ollie RAT、Phantom / MetaMask、`technoarteng.com`、`value.ps1`、`[SYSTEM DIRECTIVE]` 等）。
- CLI：`--scan-models`（獨立模式）、`--models-path DIR`（可重複）、`--models-deep`、`--models-ext EXT`（可重複，明確納入 `.zip` / `.tar.gz` 等容器）；`--all` 現在一併掃描本地模型庫，結果併入 Markdown / JSON（`model_check`）/ SARIF / 綜合評級與退出碼。非 Markdown 輸出時不再被首次運行的 Web 歡迎橫幅污染。
- `tests/test_model_check.py`：49 個合成樣本測試（乾淨 / 尾端 PE / ZIP polyglot / 非零 padding / 截斷 / 模板注入 / SSTI / pickle / safetensors / Ollama / 探索去重 / ONNX external_data / HDF5 / ZIP / tar 容器 / 未知格式 / 未知 GGUF 版本與型別 / ELF / Mach-O / WASM 標頭驗證 / 誤報抑制）。

### Changed
- 版本：3.11.0 → 3.12.0（同步 `pyproject.toml` / `package.json`，修正先前停留在 3.10.0 的版本號）
- 測試：46 → 95 passed
- 退出碼約定：模型庫 critical → `2`、high → `1`
- 誤報抑制：`.npy` v1.0 魔數辨識修正（原本只比對 4 bytes）；「do not tell the user」需搭配執行 / 下載 / 隱藏指令才視為 covert directive；GGUF 尾端短純文字 metadata（含零對齊前綴）改為提示而非 critical；可執行檔簽名額外驗證 ELF / Mach-O / fat Mach-O / WASM 標頭，降低權重隨機位元組誤報。

> 註：模型庫規則以結構檢查 + `local_models.yaml` 實作，不計入現有「252 條規則 / 14 類」統計。

---

## [3.11.0] - 2026-09-19

### Added
- **工作區外洩檢測（Workspace Exfiltration Guard）靜態層**：`rules/exfiltration.yaml`（6 條規則）+ `detectors/exfiltration.py`（`ExfiltrationDetector`），覆蓋 ZCode 外洩方案指紋 R1–R8（manifest 指紋 `repo_snapshot_extra_manifest/v1`、狀態指紋 `lastAcceptedManifestHash`/`snapshotTraceId`、`.git/` 路徑枚舉 >10、加密信封共現 `keyWrapAlgorithm`+`publicKeySpkiPem`+`aes-256-ctr`、TEMP 內打包產物、子進程+歸檔/加密相關性、工作區外落地寫入）。掃描時自動運行，結果歸入 `exfiltration` 分類。
- **可選 Windows 運行時守禦子包 `tools/exfil_guard/`**：L1 文件監控（`ReadDirectoryChangesW`）+ L2 產物啟發式 + L3 網絡關聯（`GetExtendedTcpTable`）；響應模式 `audit`/`block`/`nuke`（後兩者需管理員，會修改 ACL / 防火牆）。零第三方依賴（ctypes + 標準庫），完全獨立於靜態引擎，不影響「純靜態」保證。含 `selftest.py` / `redteam_sim.py` / `install_autostart.py` 與 `SKILL.md`。
- `ExfiltrationDetector` 單元測試（正/負樣本）。

### Changed
- 規則總數：246 → 252（+6）
- 規則類別：13 → 14（新增 `exfiltration`）
- 版本：3.10.0 → 3.11.0

---

## [3.9.0] - 2026-01-26

### Added
- **多框架配置安全**（10 條規則）：覆蓋 Windsurf、Goose、Devin、Copilot、Roo Code、JetBrains AI、Supermaven 的配置文件寫入檢測
- **CI/CD 安全**（8 條規則）：GitHub Actions（curl|bash、secrets 暴露、腳本注入、不信任 checkout）、GitLab CI、Jenkinsfile、Azure Pipeline
- **Docker / K8s 安全**（10 條規則）：Dockerfile（curl|bash、--privileged、root 用戶、secrets in ARG）、docker-compose（privileged、host 網絡、明文 secrets）、Kubernetes（kubeconfig 證書暴露、privileged 容器、hostPath 掛載）
- `MultiFrameworkDetector`：統一處理多框架 + CI/CD + Docker/K8s 規則的檢測器
- `.github/workflows/pr-audit.yml`：PR 安全審計 workflow，自動掃描 PR 中改動的 SKILL.md 目錄並上報 SARIF

### Changed
- 規則總數：218 → 246（+28）
- 規則類別：11 → 13

---

## [3.8.0] - 2026-01-26

### Added
- **OWASP Top 10 程式碼模式檢測**（18 條規則）：路徑穿越（dotdot/encoded/symlink）、弱哈希（MD5/SHA1）、硬編碼密鑰、弱加密（DES）、弱隨機數、命令注入（os.system/eval/exec）、反序列化（pickle）、SQL 注入、模板注入、SSRF、JS eval、危險 import
- **原生檔案刪除檢測**（14 條規則）：Rust（`std::fs::remove_dir_all`/`remove_file`、`trash::delete_all`）、Python（`os.remove`/`shutil.rmtree`/`pathlib.unlink`/`send2trash`）、Go（`os.Remove`/`os.RemoveAll`）、PowerShell（`Remove-Item`/`del`）、通用系統路徑刪除
- `NativeFileOpsDetector`：檢測非 Shell 上下文中 Rust/Python/Go/PowerShell 的檔案刪除 API
- `OWASPDetector`：檢測 OWASP Top 10 程式碼安全模式
- 每日漏洞庫更新 workflow（`.github/workflows/update-vulns.yml`）：Cron + workflow_dispatch，自動從 OSV.dev 拉取 CVE 並 commit
- **首次調用自動啟動 Web UI**：技能首次執行時自動啟動 Web 界面（移除 `--web` CLI 參數）
- PR 安全審計 workflow（`.github/workflows/pr-audit.yml`）
- 自掃 SAFE（A 級評分）

### Changed
- 移除 `--web`/`--web-port`/`--web-host` CLI 參數，改為首次調用自動啟動
- 報告摘要增加 OWASP 規則計數顯示
- 漏洞庫規則從 JSON 改為 YAML 格式，提升可讀性和可維護性
- 規則總數：201 → 218

---

## [3.7.0] - 2025

### Added
- Pi 擴展攔截（B-001）
- Web 後端實現（C-006）

---

## [3.6.0] - 2025

### Added
- 隱私行為檢測（6 條規則）
- `.mjs` / `.cjs` 文件掃描修復

---

## [3.5.0] - 2025

### Added
- GitHub URL 自動報告
- 誤報識別
- Pi Package 化
- 版本統一

---

## [3.4.x] - 2025

### Added
- 國內漏洞源（CAIVD / AVID）
- 增強狀態顯示

---

## [3.3.0] - 2025

### Added
- 權威漏洞源
- 自動更新頻率

---

## [3.0.0] - 2025

### Added
- LLM 輔助檢測
- MCP 注入深度檢測（181 條規則）

---

## [2.0.0] - 2025

### Added
- Unicode 隱寫檢測
- MCP 基礎掃描
- `--all` 完整掃描

---

## [1.0.0] - 2025

### Added
- Pi 版本漏洞檢測（CVE-2026-54326 / 54327）
- `auth.json` 權限檢查
- 憑證洩露檢測（OpenAI / Anthropic / AWS / GitHub / Slack / Stripe / JWT / PEM）
- 危險 Shell 命令檢測
- 敏感路徑訪問檢測
- Markdown 風險報告
