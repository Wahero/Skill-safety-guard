"""Ollama 模型庫掃描

Ollama 的本機模型庫結構：
  models/blobs/sha256-<hex>        內容尋址的層（含 GGUF 權重、模板、system prompt）
  models/manifests/<registry>/...  JSON manifest，列出每一層的 mediaType / digest / size

本模組讀取 manifest，只掃描 model / template / system 三種層，並驗證
digest 與 size，避免路徑穿越與被替換的 blob。
"""
import json
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from ..detectors.base import Finding
from . import gguf, templates

MODEL_TYPES = {
    "application/vnd.ollama.image.model",
    "application/vnd.ollama.image.adapter",
}
TEMPLATE_TYPES = {
    "application/vnd.ollama.image.template",
}
SYSTEM_TYPES = {
    "application/vnd.ollama.image.system",
}
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
MAX_LAYER_TEXT = 1024 * 1024

_RULE_MANIFEST = {
    "id": "model-ollama-manifest-invalid",
    "name": "Ollama manifest 結構異常",
    "severity": "medium",
    "confidence": "high",
    "description": "manifest 不是合法 JSON 或缺少 layers，可能損壞或被篡改。",
    "remediation": "重新 ollama pull；檢查 manifest 檔案權限。",
}
_RULE_DIGEST = {
    "id": "model-ollama-digest-invalid",
    "name": "Ollama layer digest 格式非法",
    "severity": "high",
    "confidence": "high",
    "description": (
        "digest 應為 sha256:<64 hex>。非法 digest 可能造成路徑穿越，"
        "讓 manifest 指向 blobs 目錄以外的檔案。"
    ),
    "remediation": "刪除該 manifest；只從官方 registry 拉取模型。",
}
_RULE_MISSING = {
    "id": "model-ollama-blob-missing",
    "name": "Ollama manifest 指向不存在的 blob",
    "severity": "medium",
    "confidence": "high",
    "description": "manifest 宣告的 layer 不存在，模型可能損壞或遭部分刪除。",
    "remediation": "重新 ollama pull 該模型。",
}
_RULE_SIZE = {
    "id": "model-ollama-size-mismatch",
    "name": "Ollama blob 大小與 manifest 不符",
    "severity": "high",
    "confidence": "high",
    "description": "blob 實際大小與 manifest 宣告不符，可能被替換或截斷。",
    "remediation": "重新下載；比對 registry 上的 digest。",
}


def _make(rule: Dict, path: Path, detail: str) -> Finding:
    return Finding(
        rule_id=rule["id"],
        rule_name=rule["name"],
        severity=rule["severity"],
        confidence=rule["confidence"],
        category="local_models",
        description=rule["description"],
        remediation=rule["remediation"],
        file_path=str(path),
        line_number=1,
        matched_text=detail[:100] + ("..." if len(detail) > 100 else ""),
        context_line=detail[:200],
    )


def is_ollama_root(root: Path) -> bool:
    return (root / "blobs").is_dir() and (root / "manifests").is_dir()


def _blob_path(root: Path, digest: str) -> Path:
    return root / "blobs" / digest.replace(":", "-", 1)


def _iter_manifests(root: Path):
    manifests = root / "manifests"
    for dirpath, dirnames, filenames in os.walk(manifests):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            yield Path(dirpath) / name


def scan_ollama_root(
    root: Path,
    deep: bool = False,
    max_deep_bytes: int = 1024 * 1024 * 1024,
    seen_blobs: Optional[Set[str]] = None,
) -> Tuple[List[Finding], List[str], int]:
    """掃描單一 Ollama 模型庫，返回 (findings, notes, 掃描的層數)"""
    findings: List[Finding] = []
    notes: List[str] = []
    seen = seen_blobs if seen_blobs is not None else set()
    scanned_layers = 0

    for manifest_path in _iter_manifests(root):
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            findings.append(_make(_RULE_MANIFEST, manifest_path, f"manifest 讀取失敗：{exc}"))
            continue
        if not isinstance(data, dict) or not isinstance(data.get("layers"), list):
            findings.append(_make(_RULE_MANIFEST, manifest_path, "缺少 layers 陣列"))
            continue

        for layer in data["layers"]:
            if not isinstance(layer, dict):
                continue
            media_type = str(layer.get("mediaType", ""))
            digest = str(layer.get("digest", ""))
            declared_size = layer.get("size")

            if not _DIGEST_RE.match(digest):
                findings.append(_make(
                    _RULE_DIGEST, manifest_path,
                    f"layer {media_type or '?'} digest={digest!r}",
                ))
                continue

            blob = _blob_path(root, digest)
            if not blob.exists():
                findings.append(_make(
                    _RULE_MISSING, manifest_path,
                    f"{media_type or '?'} -> {blob.name} 不存在",
                ))
                continue

            try:
                actual_size = blob.stat().st_size
            except OSError:
                continue
            if isinstance(declared_size, int) and declared_size > 0 and actual_size != declared_size:
                findings.append(_make(
                    _RULE_SIZE, manifest_path,
                    f"{blob.name}：manifest={declared_size:,}，實際={actual_size:,}",
                ))

            key = str(blob.resolve())
            if key in seen:
                continue
            seen.add(key)

            if media_type in MODEL_TYPES:
                scanned_layers += 1
                try:
                    with open(blob, "rb") as f:
                        magic = f.read(4)
                except OSError:
                    continue
                if magic != b"GGUF":
                    notes.append(
                        f"{blob.name} 不是 GGUF（前 4 bytes={magic!r}），略過權重檢查"
                    )
                    continue
                sub_findings, sub_notes = gguf.scan_gguf(
                    blob, deep=deep, max_deep_bytes=max_deep_bytes
                )
                findings.extend(sub_findings)
                notes.extend(sub_notes)
            elif media_type in TEMPLATE_TYPES or media_type in SYSTEM_TYPES:
                scanned_layers += 1
                try:
                    if actual_size > MAX_LAYER_TEXT:
                        notes.append(f"{blob.name} 超過 1 MiB，略過模板分析")
                        continue
                    text = blob.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                label = "Ollama 模板" if media_type in TEMPLATE_TYPES else "Ollama system prompt"
                findings.extend(templates.analyze_text(text, manifest_path, source=label))

    return findings, notes, scanned_layers
