"""Safetensors 結構驗證（純靜態）

Safetensors 本身不允許 pickle，但仍有兩個實務風險：
  - 偽造/截斷的 header 造成載入器崩潰（DoS）
  - 檔案尾端附加資料（雖然官方載入器會拒絕，但其他工具可能忽略）
  - header 的 __metadata__ 被塞入 IOC 或指令
"""
import json
import struct
from pathlib import Path
from typing import List, Tuple

from ..detectors.base import Finding
from . import templates

MAX_HEADER_BYTES = 100 * 1024 * 1024

_RULE_INVALID = {
    "id": "model-safetensors-invalid",
    "name": "Safetensors 標頭無效",
    "severity": "high",
    "confidence": "high",
    "description": (
        "Safetensors 前 8 bytes 應為 JSON 標頭長度，後接合法 JSON。"
        "無效標頭可能代表損壞、截斷或偽造格式。"
    ),
    "remediation": "重新下載；確認檔案雜湊與來源。",
}
_RULE_TRAILING = {
    "id": "model-safetensors-trailing-data",
    "name": "Safetensors 尾端有附加資料",
    "severity": "high",
    "confidence": "high",
    "description": (
        "Safetensors 規範要求張量資料精確填滿檔案；官方載入器會拒絕尾端"
        "多餘位元組，但部分第三方工具可能忽略，成為藏匿資料的位置。"
    ),
    "remediation": "以官方 safetensors 載入器驗證；拒絕來源不明的檔案。",
}
_RULE_OVERLAP = {
    "id": "model-safetensors-overlap",
    "name": "Safetensors 張量資料範圍重疊",
    "severity": "medium",
    "confidence": "medium",
    "description": "多個張量的 data_offsets 重疊，格式不符合規範，可能為構造檔。",
    "remediation": "重新下載；以官方載入器交叉檢查。",
}
_RULE_MISMATCH = {
    "id": "model-safetensors-pickle-mismatch",
    "name": "Safetensors 檔實為 pickle",
    "severity": "critical",
    "confidence": "high",
    "description": (
        "副檔名為 .safetensors，但內容是 pickle 串流。載入器可能誤判格式，"
        "或攻擊者企圖繞過「safetensors 無 pickle」的假設。"
    ),
    "remediation": "不要載入；以檔案魔數與官方載入器確認格式。",
}


def _make(rule, path: Path, detail: str) -> Finding:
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


def _read_at(path: Path, offset: int, size: int) -> bytes:
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            return f.read(size)
    except OSError:
        return b""


def scan_safetensors(path: Path) -> Tuple[List[Finding], List[str]]:
    findings: List[Finding] = []
    notes: List[str] = []
    size = path.stat().st_size

    try:
        with open(path, "rb") as f:
            prefix = f.read(8)
    except OSError as exc:
        return [_make(_RULE_INVALID, path, f"讀取失敗：{exc}")], notes

    if prefix[:1] == b"\x80":
        findings.append(_make(_RULE_MISMATCH, path, "檔案開頭為 pickle opcode 0x80"))
        return findings, notes

    if len(prefix) < 8:
        findings.append(_make(_RULE_INVALID, path, "檔案小於 8 bytes"))
        return findings, notes

    header_len = struct.unpack("<Q", prefix)[0]
    if header_len == 0 or header_len > MAX_HEADER_BYTES or header_len > size - 8:
        findings.append(_make(
            _RULE_INVALID, path,
            f"標頭長度異常：{header_len:,}（檔案 {size:,} bytes）",
        ))
        return findings, notes

    header = _read_at(path, 8, header_len)
    try:
        payload = json.loads(header.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        findings.append(_make(_RULE_INVALID, path, "標頭不是合法 UTF-8 JSON"))
        return findings, notes
    if not isinstance(payload, dict):
        findings.append(_make(_RULE_INVALID, path, "標頭 JSON 不是物件"))
        return findings, notes

    data_start = 8 + header_len
    data_size = size - data_start
    ranges = []
    for name, meta in payload.items():
        if name == "__metadata__":
            continue
        if not isinstance(meta, dict):
            findings.append(_make(_RULE_INVALID, path, f"張量 {name} 的描述不是物件"))
            continue
        offsets = meta.get("data_offsets")
        if (not isinstance(offsets, list) or len(offsets) != 2
                or not all(isinstance(x, int) for x in offsets)):
            findings.append(_make(_RULE_INVALID, path, f"張量 {name} 缺少合法 data_offsets"))
            continue
        begin, end = offsets
        if begin < 0 or end < begin or end > data_size:
            findings.append(_make(
                _RULE_INVALID, path,
                f"張量 {name} 範圍 [{begin}, {end}) 超出資料區 {data_size:,} bytes",
            ))
            continue
        ranges.append((begin, end, name))

    max_end = max((end for _, end, _ in ranges), default=0)
    trailing = data_size - max_end
    if trailing > 0:
        head = _read_at(path, data_start + max_end, min(trailing, 4096))
        if not any(head):
            notes.append(f"尾端有 {trailing:,} bytes 全零填充")
        else:
            findings.append(_make(
                _RULE_TRAILING, path,
                f"資料區應為 {max_end:,} bytes，實際 {data_size:,} bytes，"
                f"多出 {trailing:,} bytes",
            ))

    ranges.sort()
    for (prev_begin, prev_end, prev_name), (begin, end, name) in zip(ranges, ranges[1:]):
        if begin < prev_end:
            findings.append(_make(
                _RULE_OVERLAP, path,
                f"{prev_name} [{prev_begin}, {prev_end}) 與 {name} [{begin}, {end}) 重疊",
            ))
            break

    metadata = payload.get("__metadata__")
    if isinstance(metadata, dict) and metadata:
        try:
            text = json.dumps(metadata, ensure_ascii=False)
        except (TypeError, ValueError):
            text = str(metadata)
        findings.extend(templates.find_iocs(text, path, source="Safetensors metadata"))

    return findings, notes
