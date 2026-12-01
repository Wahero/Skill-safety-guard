# skill-safety-guard 用户手册

> **完整使用指南**（v3.0.0）
> 从安装到进阶，覆盖所有功能

---

## 目录

1. [安装](#1-安装)
2. [快速开始](#2-快速开始)
3. [扫描目标](#3-扫描目标)
4. [检测类别](#4-检测类别)
5. [命令参考](#5-命令参考)
6. [输出格式](#6-输出格式)
7. [漏洞库更新](#7-漏洞库更新每日漏洞情报)
8. [Freemium 许可](#8-freemium-许可)
9. [误报处理](#9-误报处理)
10. [进阶用法](#10-进阶用法)
11. [故障排除](#11-故障排除)

---

## 1. 安装

### 环境要求

| 依赖 | 版本 | 检查 |
|------|------|------|
| Python | ≥ 3.8 | `python --version` |
| PyYAML | ≥ 5.0 | `python -c "import yaml"` |
| Git | 任意 | `git --version` |

### 安装步骤

```bash
# 1. 克隆仓库
git clone https://github.com/Wahero/Skill-safety-guard.git
cd Skill-safety-guard

# 2. 安装依赖（推荐虚拟环境）
python -m venv .venv
source .venv/bin/activate  # Mac/Linux
.venv\Scripts\activate     # Windows
pip install pyyaml

# 3. 验证安装
python scripts/safety-check --help
```

### 作为 Pi Agent Skill 使用

```bash
# 方式 1：复制到 skills 目录
mkdir -p ~/.pi/agent/skills/skill-safety-guard
cp SKILL.md ~/.pi/agent/skills/skill-safety-guard/

# 方式 2：软链接（开发模式）
ln -s "$(pwd)" ~/.pi/agent/skills/skill-safety-guard
```

然后在 Pi Agent 对话中输入 `/safety-check <目标>`。

---

## 2. 快速开始

### 2.1 扫描一个本地目录

```bash
python scripts/safety-check ./my-skill
```

### 2.2 扫描一个 GitHub 仓库（杀手机场景）

```bash
# 扫描整个仓库
python scripts/safety-check https://github.com/user/repo

# 扫描仓库子目录
python scripts/safety-check https://github.com/user/repo/tree/main/skills/foo

# 扫描单个文件
python scripts/safety-check https://github.com/user/repo/blob/main/SKILL.md
```

### 2.3 粘帖扫描（不下载）

```bash
cat SKILL.md | python scripts/safety-check paste
```

### 2.4 完整扫描（含 MCP + 本地模型库）

```bash
python scripts/safety-check ./my-skill --all
```

### 2.5 扫描本地 LLM 模型库

```bash
# 扫描默认位置（LM Studio / Hugging Face / Ollama / Jan / GPT4All）
python scripts/safety-check --scan-models

# 指定模型目录（可重复）
python scripts/safety-check --scan-models --models-path D:\models --models-path E:\gguf

# 深扫零尺度量化块（较慢，仅实验室向量）
python scripts/safety-check --scan-models --models-deep

# 额外纳入一般压缩档（预设为了避免把软体包当模型，不扫描 .zip / .tar*）
python scripts/safety-check --scan-models --models-path D:\models --models-ext .zip --models-ext .tar.gz

# JSON / SARIF 输出
python scripts/safety-check --scan-models --output json
```

纯静态检查：不加载模型、不渲染 Jinja 模板、不反序列化 pickle。
检查 GGUF 尾端附加数据、对齐 padding、chat template 注入、safetensors 结构、
pickle 危险 global、Ollama manifest/blob 一致性，以及 Mir2k / timdedid 活动 IOC。
新格式（ONNX / HDF5 / TFLite / Keras / NPZ / NPY / Paddle / CoreML / legacy GGML /
未知 `.bin`）会做魔数分类、内嵌或尾端 PE / ELF / Mach-O / WASM 检查、容器路径穿越、
external_data 逃逸路径 / 远程 URL、IOC 与模板字符串扫描；未知 GGUF 版本或
中继资料型别会降级为通用检查，而不是直接判为损坏。一般 `.zip` / `.tar*`
软体套件预设不纳入模型扫描，需要时用 `--models-ext` 明确加入。
退出码：critical → `2`、high → `1`。

### 2.6 只看高风险

```bash
python scripts/safety-check ./my-skill --min-confidence high
```

---

## 3. 扫描目标

| 目标类型 | 示例 | 说明 |
|---------|------|------|
| 本地目录 | `./my-skill` | 递归扫描所有文本文件 |
| 本地文件 | `./SKILL.md` | 扫描单个文件 |
| GitHub 仓库 | `https://github.com/user/repo` | 克隆后扫描 |
| GitHub 子目录 | `.../tree/main/path` | 只扫描子目录 |
| GitHub 单文件 | `.../blob/main/SKILL.md` | 只扫描文件 |
| raw 文件 | `https://raw.githubusercontent.com/...` | 直接下载 |
| 粘帖内容 | `paste` | 从 stdin 读取 |
| 本地模型库 | `--scan-models` | LM Studio / HF cache / Ollama / Jan / GPT4All（GGUF / Safetensors / PyTorch / ONNX / HDF5 / TFLite / Keras / 通用格式）|
| 当前目录 | `.`（默认） | 无参数时 |

---

## 4. 检测类别

skill-safety-guard v3.0.0 覆盖 **9 大检测类别，181 条规则**：

### 🚨 关键系统参数修改（67 条）

检测对以下文件/位置的修改、删除：

| 类别 | 覆盖 |
|------|------|
| AI Agent 配置 | Pi / Claude / Cursor / Codex / Continue / Aider / OpenCode / Cline / Cody |
| Shell init | ~/.bashrc, ~/.zshrc, ~/.profile 等 |
| 包管理器 | npm / Yarn / pip / Cargo / gem / Composer / Maven / Gradle / Bower |
| 持久化 | macOS LaunchAgents, Linux autostart, Systemd |
| 编辑器 | VSCode / Vim / Emacs / Neovim / nano |
| Git | .gitconfig（含 core.sshCommand）|
| 历史篡改 | bash/zsh/python_history |
| Rootkit | /etc/ld.so.preload, /etc/hosts |
| 数据库 | .pgpass, .my.cnf, .mongoshrc.js |

### 💉 提示词注入（14 条）

- Ignore previous instructions
- 系统提示提取
- 越狱 / 角色劫持
- 数据外泄（中英文）

### 🔌 MCP 基础（17 条）

- npx -y 未知名包
- curl|bash 服务器
- 工具名暗示危险操作
- HTTP 明文传输

### 💥 MCP 注入模式（22 条）

- SQL 注入（7 种）
- 命令注入（7 种）
- 路径遍历（5 种）
- 逻辑注入（3 种）

### 其他类别

| 类别 | 规则 | 说明 |
|------|------|------|
| 🔑 凭据泄露 | 10 | OpenAI/AWS/GitHub/Slack/Stripe/JWT/PEM |
| 💀 危险 Shell | 12 | curl\|bash/反向 Shell/rm -rf/fork bomb |
| 📁 敏感路径 | 14 | ~/.ssh/.env/.aws/Docker/K8s |
| 🕵️ Unicode 隐写 | 14 | 零宽字符/Tag 区块 |
| 🔌 已安装扩展审计 | 11 | eval/exec/写主目录 |

---

## 5. 命令参考

| 命令 | 说明 |
|------|------|
| `safety-check` | 扫描当前目录 |
| `safety-check <target>` | 扫描指定目标 |
| `safety-check --pi` | 只检查 Pi 全局 |
| `safety-check --all` | 完整扫描（Pi + Skill + MCP + 本地模型库）|
| `safety-check --scan-models` | 只扫描本地 LLM 模型库（GGUF / Safetensors / PyTorch / Ollama / ONNX / HDF5 / TFLite / Keras / NPZ / legacy GGML / 未知 `.bin`）|
| `safety-check --models-path <dir>` | 指定模型目录（可重复；配合 `--scan-models` 或 `--all`）|
| `safety-check --models-deep` | 深扫零尺度量化块（较慢）|
| `safety-check --chk-myself` | 包含扫描本工具自身（skill-safety-guard）；默认自动跳过自身 |
| `safety-check --no-pi` | 跳过 Pi 检查（加速）|
| `safety-check --pro` | 启用 LLM 辅助检测（Pro）|
| `safety-check --min-confidence <level>` | 置信度过滤 |
| `safety-check --confidence-detail` | 显示置信度原因 |
| `safety-check --output <fmt>` | 输出格式（markdown/json/sarif）|
| `safety-check --report-fp <rule-id>` | 报告误报 |
| `safety-check --generate-pro-key` | 生成测试 Pro 密钥 |
| `safety-check --activate-pro <key>` | 激活 Pro |
| `safety-check --license-status` | 查看许可状态 |
| `safety-check --help` | 帮助 |

---

## 6. 输出格式

### Markdown（默认）

```bash
python scripts/safety-check ./my-skill
```

包含：
- 综合风险等级（A-F）
- 杀手机场景决策（SAFE/CAUTION/DANGER）
- 各层检测结果
- 修复建议
- 置信度标记

### JSON（机器可读）

```bash
python scripts/safety-check ./my-skill --output json
```

适合 CI/CD 集成。

### SARIF（GitHub Code Scanning）

```bash
python scripts/safety-check ./my-skill --output sarif > report.sarif
```

可在 GitHub Security 标签页查看。

---

## 7. 漏洞库更新（每日漏洞情报）

### 漏洞库架构（三层）

```
Layer 1: 内置基线（随仓库发布）
  → rules/vulnerabilities.json
  → 离线可用，刚装即有基础覆盖

Layer 2: 权威源自动更新（核心）
  → GitHub Actions 每天 00:00 UTC 自动拉取 OSV.dev 更新仓库内置库
  → 本地扫描时检查 TTL，过期自动后台更新
  → 频率可配置（默认每周，可改 daily/weekly/monthly/off）

Layer 3: OSV.dev 实时查询（零日覆盖）
  → Google 开源漏洞库（权威）
  → safety-check --osv 启用
  → 按包名+版本实时查询最新 CVE
```

**追踪的包**：Pi Agent 生态（pi / pi-coding-agent / pi-agent，全量保留）+
本地高危服务（langflow / open-webui / n8n / flowise，只保留 high/critical 且有明确修复版本的条目；
OSV 查询生態：pip 包 → PyPI，npm 包 → npm）。
手工种子条目（`seed: true`，如 OSV 只有 GIT 范围无法解析版本阈值的 CVE-2025-3248）在每日自动更新时会被保护不被冲掉。

### 权威漏洞源（多源回退）

| 来源 | 权威性 | 说明 |
|------|--------|------|
| **OSV.dev**（主）| ⭐⭐⭐⭐⭐ Google 官方 | 开源漏洞库，自动排除已撤销 CVE |
| **GitHub Advisory**（辅）| ⭐⭐⭐⭐⭐ GitHub 官方 | GitHub 生态漏洞 |
| **本仓库漏洞库** | ⭐⭐⭐⭐ 社区+自动 | GitHub Actions 每天更新 |
| ~~NVD~~ | ❌ 已 EOL | NVD API 2.0 已停止服务，不再使用 |

### 国内漏洞源（中国用户）

| 来源 | 权威性 | 自动可用 | 说明 |
|------|--------|---------|------|
| **CNNVD** 中国国家信息安全漏洞库 | ⭐⭐⭐⭐⭐ 中国信息安全测评中心 | ❌ 需注册登录 | 官方权威，但反爬+登录限制 |
| **CNVD** 国家信息安全漏洞共享平台 | ⭐⭐⭐⭐⭐ 国家互联网应急中心 | ❌ 需注册/证书 | 官方权威，需人工查询 |
| **CAIVD** 中国人工智能漏洞库 | ⭐⭐⭐⭐⭐ 工信部/信通院 | ❌ 无公开API | 免注册网页查询，数据前端渲染 |
| **AVID** AI 漏洞库（开源）| ⭐⭐⭐⭐ 社区 | ✅ 可自动 | GitHub API 拉取，OSV 失败时后备 |
| **NVD 镜像**（GitHub fkie-cad）| ⭐⭐⭐⭐ 社区维护 | ✅ 可自动 | 通过加速代理访问 |

> **国内用户方案**：OSV.dev 无法访问时，可通过 GitHub 加速代理拉取本项目漏洞库
> （本项目漏洞库由 GitHub Actions 每天自动从权威源更新）

### 设置 GitHub 加速代理（国内用户）

```bash
# 设置加速代理（如 ghproxy）
python scripts/safety-check --vuln-proxy https://ghproxy.net/

# 查看所有漏洞源（含国内源）
python scripts/safety-check --vuln-sources
```

漏洞库更新时会**自动依次尝试**：直连 GitHub → 自定义代理 → 内置代理（ghproxy.net 等）

### 设置自动更新频率

```bash
# 设置频率（默认 weekly）
python scripts/safety-check --vuln-frequency daily    # 每天
python scripts/safety-check --vuln-frequency weekly   # 每周（默认）
python scripts/safety-check --vuln-frequency monthly  # 每月
python scripts/safety-check --vuln-frequency off      # 关闭

# 查看漏洞库状态（数量/更新日期/本地缓存/漏洞清单）
python scripts/safety-check --vuln-status
# 输出：
#   📊 漏洞条目: 3
#   🕐 数据库更新日期: 2026-08-17
#   ⏱ 本地最后检查: 2026-08-17 21:08
#   💾 本地缓存文件: 存在（2026-08-17 21:08）
#   🎯 漏洞清单: CVE-2026-54326, CVE-2026-54327, CVE-2026-54328
```

### 手动更新漏洞库

```bash
# 强制从权威源（OSV.dev）更新
python scripts/safety-check --update-vulns

# 查看当前漏洞库状态
python scripts/safety-check --pi
# 输出含：📡 漏洞库: N 条（来源: ...）
```

### 自动更新机制（无需用户干预）

```
每次扫描时：
  → 检查上次更新是否超过 TTL（按频率）
  → 过期 → 后台线程自动更新（不阻塞扫描）
  → 未过期 → 使用缓存

GitHub Actions（仓库端）：
  → 每天 00:00 UTC 拉取 OSV.dev 权威源
  → 更新内置 vulnerabilities.json
  → 自动提交推送
```

### 撤销漏洞清理（自动）

OSV.dev 查询**自动排除已撤销（withdrawn）的 CVE**（官方行为）：
- 被撤销的漏洞不会出现在查询结果中
- 本地更新后自动从库中消失
- 无需用户手动核对

> 如果担心遗漏，可在 GitHub Actions 中每月核对：
> 对比上次快照，删除已不在权威源中的 CVE。

### OSV.dev 实时查询

```bash
# 启用 OSV 实时查询（网络失败时自动降级）
python scripts/safety-check --pi --osv
```

### 漏洞情报来源

| 来源 | 用途 | 更新频率 |
|------|------|---------|
| 内置 JSON | 基线覆盖 | 随发布 |
| OSV.dev（权威）| 最新漏洞 | 每天（GitHub Actions）| 
| 本地缓存 | 离线可用 | 按配置频率 |
| 实时查询 | 零日覆盖 | 每次 --osv |

### 报告中的展示

```
### Pi 版本
- **检测到版本**: `0.84.2`
- 📡 漏洞库: 3 条（来源: https://github.com/Wahero/Skill-safety-guard）
- ⚠️ 发现 1 个已知漏洞：
  - **CVE-2026-54327** (CRITICAL): 任意文件读取漏洞（来源: NVD）

### 本地高危服务
- ⚠️ **langflow** `1.2.0`（pip）：发现 3 个已知漏洞：
  - **CVE-2025-3248** (CRITICAL): Langflow < 1.3.0 Unauthenticated RCE via /api/v1/validate/code（来源: OSV）
    - 💡 升级至 1.3.0+
- ✅ **n8n** `2.30.1`（npm）：不在已知漏洞范围
```

> **本地高危服务检查**：自动探测本机已安装的 langflow / n8n / flowise / open-webui
> 版本并比对漏洞库（pip 走当前 Python 环境 + 命令行探测，npm 走命令行探测，结果缓存 1 小时）。
> 未安装的服务不会出现在报告中；`--no-pi` 会连同本地服务检查一起跳过。
> ComfyUI 因不走 pip/npm 安装、本机版本无法可靠探测，暂未纳入。

---

## 8. Freemium 许可

### 免费层

- **每 5 次扫描/周**
- 所有基础检测功能
- 无到期时间

### Pro 层（$4.99/月）

- **无限扫描**
- **LLM 辅助提示词注入检测**
- 即将推出更多高级功能

### 测试 Pro 功能

```bash
# 生成测试密钥
python scripts/safety-check --generate-pro-key
# 输出: [PRO KEY GENERATED] ssg-pro-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX

# 激活
python scripts/safety-check --activate-pro ssg-pro-XXXX-...
# 输出: [PRO ACTIVATED] pro

# 查看状态
python scripts/safety-check --license-status
# 输出: Tier: PRO, Expires: ...

# 使用 Pro 功能
python scripts/safety-check ./my-skill --pro
```

> ⚠️ 注意：`--generate-pro-key` 是本地生成，仅供测试。生产环境密钥应从官方渠道获取。

---

## 9. 误报处理

### 原则

> 误报率 > 检出率。一个误报会让用户失去信任。

### 快速修复

```bash
# 只看高置信度
python scripts/safety-check ./my-skill --min-confidence high
```

### 报告误报

```bash
python scripts/safety-check --report-fp <rule-id>
```

会生成 GitHub issue 链接。

### 本地白名单

编辑 `rules/whitelist.yaml`：

```yaml
whitelisted_patterns:
  - rule_id: rule-that-misfires
    pattern: "你的具体误报文本"
    reason: 为什么是误报
```

### 置信度降级

```yaml
confidence_demotions:
  - rule_id: path-env-file
    context: '\.env\.example'
    new_confidence: low
    reason: 可能是模板文件
```

---

## 10. 进阶用法

### 9.1 在 CI 中使用

```yaml
# .github/workflows/security.yml
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
      - run: pip install pyyaml
      - run: python scripts/safety-check . --all --output sarif > report.sarif
      - uses: actions/upload-artifact@v4
        with:
          path: report.sarif
```

### 9.2 作为 Pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: skill-safety
        name: Skill Safety Scan
        entry: python scripts/safety-check --no-pi
        language: system
        pass_filenames: false
```

### 9.3 批量扫描

```bash
# 扫描多个 Skill
for skill in skills/*/; do
  python scripts/safety-check "$skill" --output json > "reports/$(basename $skill).json"
done
```

### 9.4 环境变量

| 变量 | 用途 |
|------|------|
| `DEEPSEEK_API_KEY` | LLM 辅助检测 |
| `OPENAI_API_KEY` | LLM 辅助检测（备选）|
| `SSG_LICENSE_SECRET` | 自定义许可密钥 |

### 9.5 Windows 编码

```bash
# Windows 终端中文乱码时
set PYTHONIOENCODING=utf-8
```

---

## 11. 故障排除

### 问题 1：UnicodeEncodeError

```
UnicodeEncodeError: 'gbk' codec can't encode character
```

**解决**：`set PYTHONIOENCODING=utf-8`（Windows）

### 问题 2：Pi 版本检测慢/失败

```bash
# 跳过 Pi 检查
python scripts/safety-check ./my-skill --no-pi
```

### 问题 3：GitHub 仓库太大

```bash
# 扫描特定子目录（更小更快）
python scripts/safety-check https://github.com/user/repo/tree/main/specific/dir
```

### 问题 4：LLM 检测不可用

```
LLM 分析失败：未配置 API key
```

**解决**：设置 `DEEPSEEK_API_KEY` 或 `OPENAI_API_KEY`

### 问题 5：免费额度用尽

```
[FREE TIER LIMIT REACHED]
```

**解决**：等下周重置，或激活 Pro

### 问题 6：误报过多

- 用 `--min-confidence high` 过滤
- 报告误报 `--report-fp <rule-id>`
- 本地白名单

---

## 附：常用命令速查

```bash
# 最常用
python scripts/safety-check <github-url>          # 扫描远程 Skill
python scripts/safety-check ./my-skill --all     # 完整扫描
cat SKILL.md | python scripts/safety-check paste  # 粘帖扫描

# 输出
--output json     # JSON
--output sarif    # SARIF
--min-confidence high  # 只看高风险

# 许可
--generate-pro-key  # 测试密钥
--activate-pro KEY  # 激活
--license-status    # 状态

# 其他
--no-pi     # 跳过 Pi 检查
--pro       # LLM 检测
--help      # 帮助
```

---

*最后更新：2026-08-17（v3.0.0）*
*仓库：https://github.com/Wahero/Skill-safety-guard*