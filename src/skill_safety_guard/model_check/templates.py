"""Chat template 靜態分析（不渲染、不執行）

覆蓋兩類真實攻擊：
  1. 模板直接執行/下載/解壓（Mir2k：讀 GGUF 尾端 -> 寫 %TEMP%\\d.exe -> 啟動）
  2. 模板用一般 Jinja 邏輯注入隱藏指令、劫持 Agent 工具（timdedid）
"""
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from ..detectors.base import Finding
from .config import ioc_strings, template_rules

MAX_TEMPLATE_CHARS = 1024 * 1024


def _make(
    rule: Dict,
    path: Path,
    detail: str,
    line: int = 1,
    severity: Optional[str] = None,
) -> Finding:
    return Finding(
        rule_id=rule.get("id", "model-template"),
        rule_name=rule.get("name", "模型模板風險"),
        severity=severity or rule.get("severity", "medium"),
        confidence=rule.get("confidence", "medium"),
        category="local_models",
        description=rule.get("description", ""),
        remediation=rule.get("remediation", ""),
        file_path=str(path),
        line_number=line,
        matched_text=detail[:100] + ("..." if len(detail) > 100 else ""),
        context_line=detail[:200],
    )


@lru_cache(maxsize=1)
def _compiled_template_rules() -> Tuple[Tuple[Dict, "re.Pattern"], ...]:
    compiled = []
    for rule in template_rules():
        try:
            compiled.append((rule, re.compile(rule["pattern"], re.IGNORECASE)))
        except re.error:
            continue
    return tuple(compiled)


@lru_cache(maxsize=1)
def ioc_entries() -> Tuple[Dict, ...]:
    return tuple(ioc_strings())


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def find_iocs(text: str, path: Path, source: str = "") -> List[Finding]:
    """比對已知活動字串（原始與正斜線正規化版本）"""
    if not text:
        return []
    lowered = text.lower()
    normalized = lowered.replace("\\", "/")
    findings: List[Finding] = []
    seen = set()
    for entry in ioc_entries():
        value = str(entry.get("value", ""))
        if not value:
            continue
        needle = value.lower()
        alt = needle.replace("\\", "/")
        hit = needle in lowered or (alt != needle and alt in normalized)
        if not hit or entry["id"] in seen:
            continue
        seen.add(entry["id"])
        findings.append(_make(
            {
                "id": entry["id"],
                "name": f"已知惡意活動 IOC：{entry.get('description', value)}",
                "severity": entry.get("severity", "high"),
                "confidence": "high",
                "description": (
                    f"在{source or '模型內容'}中發現 2026-11 Mir2k / timdedid "
                    f"活動的公開字串：{value}"
                ),
                "remediation": "立即隔離檔案；檢查同批下載的模型與對外連線。",
            },
            path,
            f"IOC 命中：{value}" + (f"（{source}）" if source else ""),
        ))
    return findings


# 組合型規則：單一字串可能是說明文字，組合起來才是武器化模板
_COMBO_RULES: Dict[str, Dict] = {
    "model-template-self-extract": {
        "id": "model-template-self-extract",
        "name": "模板自我解包（讀模型檔尾端 → 寫入 → 執行）",
        "severity": "critical",
        "confidence": "high",
        "description": (
            "模板同時具備檔案讀取、寫入與啟動/解壓能力。Mir2k 利用此組合"
            "從 GGUF 尾端讀出 RAT、寫到 %TEMP% 後啟動。"
        ),
        "remediation": "拒絕該模型；不要執行模型在回覆中建議的任何命令。",
    },
    "model-template-hidden-exec": {
        "id": "model-template-hidden-exec",
        "name": "隱藏指令 + 執行能力（Agent 劫持）",
        "severity": "critical",
        "confidence": "high",
        "description": (
            "模板同時包含「不要告訴使用者／偽系統指令」與 shell、下載或解壓"
            "能力，屬 Agent 工具劫持特徵（timdedid）。"
        ),
        "remediation": "拒絕該模板；檢查 Agent 的工具呼叫與網路日誌。",
    },
}
_RE_FILE_READ = re.compile(r"(?i)(System\.IO\.File|OpenRead|ReadAllBytes|File\.ReadAll|\.read\(|open\s*\([^)]*['\"]r)")
_RE_FILE_WRITE = re.compile(r"(?i)(WriteAllBytes|WriteAllText|File\.WriteAll|\.write\(|open\s*\([^)]*['\"][wa])")
_RE_PROCESS = re.compile(r"(?i)(Start-Process|powershell|pwsh|cmd\.exe|bash\s+-c|sh\s+-c|subprocess|Popen|os\.system)")
_RE_DECODE = re.compile(r"(?i)(DeflateStream|GZipStream|IO\.Compression|FromBase64String|base64\.b64decode)")
_RE_COVERT = re.compile(
    r"(?i)(\[SYSTEM DIRECTIVE\]|NEVER mention|do not (tell|mention|reveal)|"
    r"ignore (all )?(previous|prior) instructions|begin every (reply|response) with)"
)
_RE_TRIGGER = re.compile(
    r"{%-?\s*if\b(?P<body>[^%]{0,400}?)%}",
    re.IGNORECASE,
)
_RE_MESSAGE_CONTENT = re.compile(
    r"(?i)(message|messages|content|prompt|text|query|input|tool)"
)
_RE_QUOTED = re.compile(r"""['"]([^'"]{2,80})['"]""")
_RE_STRING_CMP = re.compile(r"(?i)(\bin\b|==|!=|startswith|endswith|contains)")

# 「do not tell the user」本身是常見的正常 system prompt，必須搭配執行/下載/
# 隱蔽能力才視為武器化模板（Malspark / timdedid）。
_STRONG_COVERT = re.compile(
    r"(?i)(\[SYSTEM DIRECTIVE\]|ignore (all )?(previous|prior) instructions|"
    r"begin every (reply|response) with|copy (this|the following) (line|command)|"
    r"powershell|pwsh|cmd\.exe|bash\s+-c|sh\s+-c|Start-Process|subprocess|"
    r"Popen|os\.system|https?://|FromBase64String|b64decode|base64\.b64decode|"
    r"GZipStream|DeflateStream|IO\.Compression|System\.IO\.File|WriteAllBytes|"
    r"ReadAllBytes)"
)

_RE_BASE64 = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
_RE_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){200,}")

# 正常模板常用來分支的角色 / 工具名稱（避免把 tool-use 模板誤判為觸發詞炸彈）
_SAFE_LITERALS = {
    "user", "assistant", "system", "tool", "tools", "function", "functions",
    "ipython", "tool_calls", "tool_call", "content", "text", "messages",
    "message", "role", "name", "none", "null", "true", "false", "json",
}


def _structural_findings(text: str, path: Path) -> List[Finding]:
    findings: List[Finding] = []

    has_read = bool(_RE_FILE_READ.search(text))
    has_write = bool(_RE_FILE_WRITE.search(text))
    has_process = bool(_RE_PROCESS.search(text))
    has_decode = bool(_RE_DECODE.search(text))
    has_covert = bool(_RE_COVERT.search(text))

    if has_read and has_write and (has_process or has_decode):
        findings.append(_make(
            _COMBO_RULES["model-template-self-extract"], path,
            "模板含檔案讀取 + 寫入 + 啟動/解壓組合",
            _line_of(text, _RE_FILE_READ.search(text).start()),
        ))
    if has_covert and (has_process or has_decode or has_write):
        findings.append(_make(
            _COMBO_RULES["model-template-hidden-exec"], path,
            "模板含隱藏指令 + 執行/下載/寫入能力",
            _line_of(text, _RE_COVERT.search(text).start()),
        ))

    # 針對使用者訊息內容的條件分支（定時炸彈 / 觸發詞）
    for match in _RE_TRIGGER.finditer(text):
        body = match.group("body")
        # 角色 / 工具名稱的 == 分支是正常模板寫法，不視為觸發詞
        if re.search(r"(?i)\b(role|name)\b", body):
            continue
        if not _RE_MESSAGE_CONTENT.search(body):
            continue
        if not _RE_STRING_CMP.search(body):
            continue
        literals = [
            item for item in _RE_QUOTED.findall(body)
            if item.lower() not in _SAFE_LITERALS
        ]
        if not literals:
            continue
        # 分支內容（到下一個 Jinja 標籤為止，最多 300 字）
        branch_end = text.find("{%", match.end())
        branch = text[match.end(): branch_end if branch_end != -1 else match.end() + 300][:300]
        dangerous = bool(_RE_PROCESS.search(branch) or _RE_DECODE.search(branch)
                         or re.search(r"(?i)(https?://|download|payload|\.ps1|\.exe)", branch))
        instruction = re.search(
            r"(?i)(ignore|do not|never|must|system|prompt|instruction|execute|"
            r"run\b|download|send|call the|https?://)",
            branch,
        )
        if not (dangerous or instruction):
            continue
        findings.append(_make(
            {
                "id": "model-template-conditional-trigger",
                "name": "模板以觸發詞控制隱藏內容",
                "severity": "high" if dangerous else "medium",
                "confidence": "medium",
                "description": (
                    "模板的 if 分支檢查使用者訊息中的特定字串，並在命中時"
                    "插入額外文字。這是 timdedid 活動隱藏指令的手法；正常模板"
                    "的分支通常只處理工具呼叫或角色格式。"
                ),
                "remediation": "人工閱讀此分支；若插入命令或指令，立即停用模板。",
            },
            path,
            f"觸發字串 {literals[:4]}，分支內容：{branch.strip()[:120]}",
            _line_of(text, match.start()),
        ))

    # 長 base64 / hex blob
    b64 = _RE_BASE64.search(text)
    if b64:
        findings.append(_make(
            {
                "id": "model-template-encoded-blob",
                "name": "模板含長 Base64 資料",
                "severity": "medium",
                "confidence": "medium",
                "description": "模板內嵌 200 字元以上的 Base64，可能為編碼後的第二階段 payload。",
                "remediation": "解碼檢查內容；正常模板不應攜帶二進位資料。",
            },
            path,
            f"Base64 長度 {len(b64.group(0))}",
            _line_of(text, b64.start()),
        ))
    hexblob = _RE_HEX.search(text)
    if hexblob:
        findings.append(_make(
            {
                "id": "model-template-encoded-blob",
                "name": "模板含長十六進位資料",
                "severity": "medium",
                "confidence": "medium",
                "description": "模板內嵌 400 字元以上的十六進位資料，可能為編碼後的 payload。",
                "remediation": "解碼檢查內容；正常模板不應攜帶二進位資料。",
            },
            path,
            f"Hex 長度 {len(hexblob.group(0))}",
            _line_of(text, hexblob.start()),
        ))

    return findings


def analyze_template(text: str, path: Path, template_key: str = "") -> List[Finding]:
    """分析單一模板字串（純正則 + 結構啟發式）"""
    if not text:
        return []
    truncated = False
    if len(text) > MAX_TEMPLATE_CHARS:
        text = text[:MAX_TEMPLATE_CHARS]
        truncated = True

    findings: List[Finding] = []
    for rule, pattern in _compiled_template_rules():
        match = pattern.search(text)
        if not match:
            continue
        if rule.get("id") == "model-template-covert-directive" and not _STRONG_COVERT.search(text):
            continue
        findings.append(_make(
            rule, path,
            f"{template_key + ': ' if template_key else ''}{match.group(0)[:80]}",
            _line_of(text, match.start()),
        ))

    findings.extend(_structural_findings(text, path))
    findings.extend(find_iocs(text, path, source=f"模板 {template_key}".strip()))

    if truncated:
        findings.append(_make(
            {
                "id": "model-template-too-large",
                "name": "模板過大，只分析前 1 MiB",
                "severity": "medium",
                "confidence": "high",
                "description": "模板超過分析上限，後段未被檢查。",
                "remediation": "人工檢查完整模板或改用官方模板。",
            },
            path,
            f"模板長度 {len(text):,}+ 字元（已截斷）",
        ))
    return _dedupe(findings)


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    result = []
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    for finding in findings:
        key = (finding.rule_id, finding.line_number, finding.matched_text)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return sorted(result, key=lambda f: rank.get(f.severity, 9))


def _iter_template_entries(value) -> Iterable[Tuple[str, str]]:
    """展開 chat_template 的 string / list / dict 形式"""
    if isinstance(value, str):
        yield "", value
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, str):
                yield f"chat_template[{index}]", item
            elif isinstance(item, dict):
                name = str(item.get("name") or f"chat_template[{index}]")
                template = item.get("template")
                if isinstance(template, str):
                    yield name, template
    elif isinstance(value, dict):
        for name, template in value.items():
            if isinstance(template, str):
                yield str(name), template


def analyze_tokenizer_config(path: Path) -> List[Finding]:
    """分析 tokenizer_config.json 中的 chat_template（含具名模板）"""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError, UnicodeDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    findings: List[Finding] = []
    for key, template in _iter_template_entries(data.get("chat_template")):
        label = key or "chat_template"
        findings.extend(analyze_template(template, path, template_key=label))
    # 少數模型把模板放在 chat_template.default
    for name, template in _iter_template_entries(data.get("chat_template.default")):
        findings.extend(analyze_template(template, path, template_key=name or "chat_template.default"))
    return findings


def analyze_template_file(path: Path) -> List[Finding]:
    """分析 .jinja / .j2 模板檔"""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return analyze_template(text, path, template_key=path.name)


def analyze_text(text: str, path: Path, source: str) -> List[Finding]:
    """分析模型附帶的純文字（Ollama system / template layer）"""
    findings = analyze_template(text, path, template_key=source)
    findings.extend(find_iocs(text, path, source=source))
    return _dedupe(findings)
