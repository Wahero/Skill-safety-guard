"""本地 LLM 模型庫安全檢查（Local LLM Model Guard）

純靜態：不載入模型、不渲染模板、不反序列化 pickle。
檢查對象：GGUF / Safetensors / PyTorch(pickle) / Ollama 模型庫，以及
ONNX / HDF5 / TFLite / Keras / NumPy / legacy GGML / 未知二進位等通用格式；
也會檢查與模型同目錄的 tokenizer_config.json / chat_template.jinja。

CLI：
  safety-check --scan-models                只掃描默認模型庫
  safety-check --scan-models --models-path D:\\models
  safety-check --scan-models --models-deep  深掃零尺度量化塊（較慢）
  safety-check --all                        與 Skill/Pi/MCP 一起掃描
"""
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ..detectors.base import Finding

from . import discovery, generic, gguf, ollama, pickle_scan, safetensors, templates


@dataclass
class ModelScanResult:
    roots: List[str] = field(default_factory=list)
    files_scanned: int = 0
    by_type: Dict[str, int] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    deep: bool = False
    elapsed: float = 0.0
    errors: int = 0

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "critical")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "medium")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "low")

    @property
    def verdict(self) -> str:
        if self.critical_count:
            return "MALICIOUS"
        if self.high_count:
            return "SUSPICIOUS"
        if self.medium_count:
            return "REVIEW"
        return "CLEAN"

    def finding_dicts(self) -> List[Dict]:
        return [
            {
                "rule_id": f.rule_id,
                "rule_name": f.rule_name,
                "severity": f.severity,
                "confidence": f.confidence,
                "category": f.category,
                "description": f.description,
                "remediation": f.remediation,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "matched_text": f.matched_text,
                "context_line": f.context_line,
            }
            for f in self.findings
        ]

    def to_dict(self) -> Dict:
        return {
            "scan": "local_models",
            "roots": self.roots,
            "summary": {
                "files": self.files_scanned,
                "by_type": self.by_type,
                "findings": len(self.findings),
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "verdict": self.verdict,
                "errors": self.errors,
                "deep": self.deep,
                "elapsed_seconds": round(self.elapsed, 2),
            },
            "findings": self.finding_dicts(),
            "notes": self.notes,
        }


_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    result = []
    for finding in findings:
        key = (finding.rule_id, finding.file_path, finding.matched_text)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return sorted(result, key=lambda f: (_RANK.get(f.severity, 9), f.file_path, f.rule_id))


def scan_model_libraries(
    paths: Optional[List[str]] = None,
    deep: bool = False,
    max_files: int = 2000,
    max_deep_bytes: int = 1024 * 1024 * 1024,
    extra_extensions: Optional[List[str]] = None,
) -> ModelScanResult:
    """掃描本地模型庫（預設路徑見 rules/local_models.yaml）"""
    started = time.time()
    result = ModelScanResult(deep=deep)
    found = discovery.discover(
        user_paths=paths, max_files=max_files, extra_extensions=extra_extensions
    )
    result.roots = [str(p) for p in found.roots]
    result.notes.extend(found.notes)

    if not found.roots:
        result.notes.append(
            "未找到任何模型庫目錄。可用 --models-path 指定（例如 LM Studio 的 ~/.lmstudio/models）。"
        )
        result.elapsed = time.time() - started
        return result

    findings: List[Finding] = []
    by_type: Dict[str, int] = {}

    for path in found.model_files:
        kind = discovery.sniff_kind(path)
        by_type[kind] = by_type.get(kind, 0) + 1
        try:
            if kind == "gguf":
                sub, notes = gguf.scan_gguf(path, deep=deep, max_deep_bytes=max_deep_bytes)
            elif kind == "safetensors":
                sub, notes = safetensors.scan_safetensors(path)
            elif kind == "pickle":
                sub, notes = pickle_scan.scan_pickle_file(path)
            elif kind == "zip":
                sub, notes = generic.scan_generic(path, kind="zip")
            else:
                # ONNX / HDF5 / TFLite / NPY / tar / legacy GGML / .bin / 未知格式
                sub, notes = generic.scan_generic(path, kind=kind)
        except Exception as exc:  # 單一檔案失敗不影響整批
            result.errors += 1
            result.notes.append(f"{path}：掃描失敗（{type(exc).__name__}: {exc}）")
            continue
        findings.extend(sub)
        result.notes.extend(notes)

    # 同目錄模板 / tokenizer_config
    for sidecar in found.sidecars:
        name = sidecar.name.lower()
        try:
            if name == "tokenizer_config.json":
                findings.extend(templates.analyze_tokenizer_config(sidecar))
            elif name.endswith((".jinja", ".j2")):
                findings.extend(templates.analyze_template_file(sidecar))
        except Exception as exc:
            result.errors += 1
            result.notes.append(f"{sidecar}：模板分析失敗（{type(exc).__name__}: {exc}）")

    # Ollama manifest / blobs
    seen_blobs = set()
    for root in found.ollama_roots:
        sub, notes, layers = ollama.scan_ollama_root(
            root, deep=deep, max_deep_bytes=max_deep_bytes, seen_blobs=seen_blobs
        )
        findings.extend(sub)
        result.notes.extend(notes)
        if layers:
            by_type["ollama_layer"] = by_type.get("ollama_layer", 0) + layers

    result.files_scanned = len(found.model_files)
    result.by_type = dict(sorted(by_type.items()))
    result.findings = _dedupe(findings)
    # 去重後保留最多 100 條 note，避免輸出爆炸
    if len(result.notes) > 100:
        result.notes = result.notes[:100] + [f"... 另有 {len(result.notes) - 100} 條提示"]
    result.elapsed = time.time() - started
    return result


_SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
}


def format_model_report(result: ModelScanResult) -> str:
    lines: List[str] = []
    lines.append("## 本地模型庫檢查（Local LLM Model Guard）")
    lines.append("")
    lines.append("> 純靜態檢查：不載入模型、不渲染模板、不反序列化 pickle。")
    lines.append("")

    if result.roots:
        lines.append("**掃描目錄**：")
        for root in result.roots:
            lines.append(f"- `{root}`")
        lines.append("")

    by_type = "、".join(f"{k} {v}" for k, v in result.by_type.items()) or "無"
    lines.append(f"**模型檔**：{result.files_scanned} 個（{by_type}）")
    if result.deep:
        lines.append("**深掃**：已啟用（零尺度量化塊）")
    lines.append("")

    verdict_text = {
        "MALICIOUS": "❌ **MALICIOUS** — 發現與真實攻擊一致的結構，請勿載入。",
        "SUSPICIOUS": "⚠️ **SUSPICIOUS** — 發現可疑結構，載入前請人工確認。",
        "REVIEW": "🔍 **REVIEW** — 有中風險提示，建議檢查。",
        "CLEAN": "✅ **CLEAN** — 未發現已知的模型供應鏈攻擊特徵。",
    }.get(result.verdict, result.verdict)
    lines.append(verdict_text)
    lines.append("")

    if result.findings:
        lines.append(
            f"**發現**：{len(result.findings)} 個"
            f"（critical {result.critical_count} / high {result.high_count} / "
            f"medium {result.medium_count} / low {result.low_count}）"
        )
        lines.append("")
        shown = 0
        for finding in result.findings:
            if shown >= 60:
                lines.append(f"- ... 另有 {len(result.findings) - shown} 個發現未列出")
                break
            label = _SEVERITY_LABEL.get(finding.severity, finding.severity.upper())
            lines.append(f"- **[{label}]** `{finding.rule_id}` — `{finding.file_path}`")
            lines.append(f"  - 詳情：{finding.context_line or finding.matched_text}")
            lines.append(f"  - 處置：{finding.remediation}")
            shown += 1
        lines.append("")
    else:
        lines.append("未發現問題。")
        lines.append("")

    if result.notes:
        lines.append("<details><summary>掃描提示</summary>")
        lines.append("")
        for note in result.notes:
            lines.append(f"- {note}")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    lines.append(f"_耗時 {result.elapsed:.2f}s；規則：`rules/local_models.yaml` + 結構檢查。_")
    return "\n".join(lines)


def format_model_summary(result: ModelScanResult) -> str:
    """給 --all 報告用的精簡摘要"""
    return (
        f"本地模型庫：{result.files_scanned} 個檔案，"
        f"{len(result.findings)} 個發現"
        f"（critical {result.critical_count} / high {result.high_count} / "
        f"medium {result.medium_count} / low {result.low_count}），"
        f"判定 {result.verdict}"
    )


__all__ = [
    "ModelScanResult",
    "scan_model_libraries",
    "format_model_report",
    "format_model_summary",
]
