"""通用模型格式 / 未知格式靜態掃描（純 stdlib，不載入模型）

目的：在沒有專用 parser 的情況下，仍能對新格式做「容器 + 內容」層級檢查，
避免未知副檔名或未來格式被直接跳過。

覆蓋：
  - 容器：ZIP（.keras / .npz / PyTorch zip）、tar / tar.gz / tar.bz2 / tar.xz
  - 二進位：ONNX / CoreML / Paddle protobuf、HDF5、TFLite、legacy GGML、未知 .bin
  - 尾端簽名：PE / ELF / Mach-O / ZIP（appended payload 偵測）
  - 字串：已知 IOC、Jinja 模板、可執行檔 URL、protobuf external_data

限制：沒有 ONNX / HDF5 / TFLite 的語意 parser，只做結構與內容啟發式。
"""
import bz2
import io
import lzma
import re
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import List, Optional, Tuple

from ..detectors.base import Finding
from . import pickle_scan, templates

MAX_HEAD = 8 * 1024 * 1024
MAX_TAIL = 32 * 1024 * 1024
MAX_TAIL_TEXT = 8 * 1024 * 1024
MAX_MEMBERS = 2000
MAX_MEMBER_READ = 8 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 256 * 1024 * 1024
MAX_STRINGS_CHARS = 2 * 1024 * 1024

_TEXT_SUFFIXES = {
    ".json", ".jinja", ".j2", ".txt", ".md", ".yaml", ".yml", ".toml",
    ".cfg", ".ini", ".py", ".sh", ".ps1", ".bat", ".cmd",
}
_CODE_SUFFIXES = {
    ".py", ".sh", ".ps1", ".bat", ".cmd", ".exe", ".dll", ".so", ".dylib",
    ".com", ".scr", ".msi", ".vbs", ".js", ".jar",
}
_PICKLE_SUFFIXES = {".pkl", ".pickle", ".joblib"}

_RULE_EMBEDDED = {
    "id": "model-generic-embedded-executable",
    "name": "模型資料內嵌可執行檔",
    "severity": "critical",
    "confidence": "high",
    "description": (
        "模型檔（權重或中繼資料區）內出現有效的 Windows PE / ELF / Mach-O "
        "標頭。正常模型不應包含可執行檔；常見手法是把 payload 藏在載入器"
        "不會解析的區域。"
    ),
    "remediation": "立即隔離檔案，不要載入；檢查同批下載的模型與網路連線。",
}
_RULE_TRAILING = {
    "id": "model-generic-trailing-payload",
    "name": "模型檔尾端附加可執行 / 壓縮資料",
    "severity": "high",
    "confidence": "medium",
    "description": (
        "格式結尾之後仍有可辨識的可執行檔或壓縮檔簽名。對於沒有完整"
        "長度欄位的格式，這是藏匿 payload 的常見位置。"
    ),
    "remediation": "以官方工具重新匯出模型；拒絕來源不明的檔案。",
}
_RULE_EXTERNAL_PATH = {
    "id": "model-generic-external-data-path",
    "name": "模型引用模型目錄外的外部資料",
    "severity": "high",
    "confidence": "medium",
    "description": (
        "ONNX / Paddle 等格式可用 external_data 指向模型外的檔案。"
        "含 ../ 或絕對路徑的引用可在載入時讀取任意檔案。"
    ),
    "remediation": "拒絕此模型；只接受與模型同目錄的相對路徑。",
}
_RULE_EXTERNAL_URL = {
    "id": "model-generic-external-data-url",
    "name": "模型引用遠端外部資料",
    "severity": "high",
    "confidence": "medium",
    "description": (
        "模型宣告從 http(s) 下載外部權重，載入時可能觸發網路請求，"
        "讓攻擊者替換內容或追蹤使用者。"
    ),
    "remediation": "改用手動下載並驗證雜湊的本地模型。",
}
_RULE_ZIP_TRAVERSAL = {
    "id": "model-container-path-traversal",
    "name": "模型容器含路徑穿越項目",
    "severity": "high",
    "confidence": "high",
    "description": "ZIP / tar 成員名稱含 ../ 或絕對路徑，解壓時可覆寫模型目錄以外的檔案。",
    "remediation": "不要解壓此容器；以串流方式逐項檢查後再處理。",
}
_RULE_LINK_ESCAPE = {
    "id": "model-container-link-escape",
    "name": "模型容器含指向外部的連結",
    "severity": "medium",
    "confidence": "high",
    "description": "tar 成員的 symlink / hardlink 指向模型目錄外，解壓後可被用來讀寫任意路徑。",
    "remediation": "拒絕此容器；只從可信來源取得模型。",
}
_RULE_CONTAINER_CODE = {
    "id": "model-container-embedded-code",
    "name": "模型容器夾帶可執行程式碼",
    "severity": "high",
    "confidence": "high",
    "description": (
        "模型容器內含 .py / .sh / .ps1 / .exe / .dll 等可執行程式碼。"
        "部分載入器（例如 Keras Lambda layer、torch.load）會執行其中的內容。"
    ),
    "remediation": "不要載入此容器；只接受純權重的官方發佈格式。",
}
_RULE_ZIP_OVERLAY = {
    "id": "model-container-zip-overlay",
    "name": "ZIP 容器結尾有附加資料",
    "severity": "medium",
    "confidence": "medium",
    "description": (
        "ZIP 的 EOCD 之後仍有位元組，形成 ZIP + 其他格式的 polyglot。"
        "部分工具會忽略附加區，攻擊者可在此藏匿資料。"
    ),
    "remediation": "以官方工具重新打包；檢查附加區內容。",
}
_RULE_FORMAT_MISMATCH = {
    "id": "model-format-mismatch",
    "name": "模型副檔名與實際格式不符",
    "severity": "medium",
    "confidence": "medium",
    "description": (
        "檔案副檔名宣稱的格式與魔數不符，可能是重新命名、損壞，"
        "或企圖繞過以副檔名為準的載入器檢查。"
    ),
    "remediation": "以魔數與官方載入器確認格式；來源不明時不要載入。",
}


def _make(rule: dict, path: Path, detail: str, severity: Optional[str] = None) -> Finding:
    return Finding(
        rule_id=rule["id"],
        rule_name=rule["name"],
        severity=severity or rule["severity"],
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


def _has_pe_header(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    return 0 <= offset <= len(data) - 4 and data[offset:offset + 4] == b"PE\x00\x00"


def _has_elf_header(data: bytes) -> bool:
    """驗證 ELF 標頭，避免把權重中的 4 個隨機位元組誤判為執行檔"""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return False
    if data[4] not in (1, 2) or data[5] not in (1, 2) or data[6] != 1:
        return False
    header_len = 52 if data[4] == 1 else 64
    if len(data) < header_len:
        return False
    endian = "<" if data[5] == 1 else ">"
    e_type = struct.unpack_from(endian + "H", data, 16)[0]
    e_version = struct.unpack_from(endian + "I", data, 20)[0]
    return 1 <= e_type <= 4 and e_version == 1


def _has_macho_header(data: bytes) -> bool:
    """驗證 Mach-O 標頭（32/64 位、兩種位元組序）"""
    if len(data) < 28:
        return False
    magic = data[:4]
    if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        endian = "<"
    elif magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        endian = ">"
    else:
        return False
    filetype = struct.unpack_from(endian + "I", data, 12)[0]
    ncmds = struct.unpack_from(endian + "I", data, 16)[0]
    sizeofcmds = struct.unpack_from(endian + "I", data, 20)[0]
    return (
        1 <= filetype <= 12
        and 1 <= ncmds <= 10000
        and 0 < sizeofcmds <= 64 * 1024 * 1024
    )


def _has_fat_macho_header(data: bytes) -> bool:
    if len(data) < 8 or data[:4] not in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        return False
    nfat = struct.unpack_from(">I", data, 4)[0]
    return 1 <= nfat <= 64


def _has_wasm_header(data: bytes) -> bool:
    return len(data) >= 8 and data[:8] == b"\x00asm\x01\x00\x00\x00"


def _signature_is_valid(label: str, data: bytes) -> bool:
    if label == "Windows PE":
        return _has_pe_header(data)
    if label == "ELF":
        return _has_elf_header(data)
    if label == "Mach-O":
        return _has_macho_header(data)
    if label == "Mach-O universal":
        return _has_fat_macho_header(data)
    if label == "WebAssembly":
        return _has_wasm_header(data)
    return True


def _strings(data: bytes, limit: int = MAX_STRINGS_CHARS) -> str:
    """抽取可列印 ASCII / UTF-8 字串（給 IOC 與模板分析用）"""
    parts: List[str] = []
    total = 0
    for match in re.finditer(rb"[\x20-\x7e\t]{6,}", data):
        text = match.group().decode("latin-1", errors="ignore")
        parts.append(text)
        total += len(text) + 1
        if total >= limit:
            break
    return "\n".join(parts)


_EXECUTABLE_SIGNATURES = {
    "Windows PE", "ELF", "Mach-O", "Mach-O universal", "WebAssembly",
}
_ARCHIVE_SIGNATURES = {"ZIP", "gzip", "bzip2", "xz", "7z", "RAR"}


def _is_unsafe_member(name: str) -> bool:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        return True
    if re.match(r"^[A-Za-z]:", normalized):
        return True
    return ".." in normalized.split("/")


def _external_path_issue(text: str) -> str:
    """從字串中找 external_data 的逃逸路徑 / URL"""
    lowered = text.lower()
    if "external_data" not in lowered and "external data" not in lowered:
        return ""
    url = re.search(r"https?://[^\s\"'<>]{4,300}", text)
    if url:
        return f"遠端位置 {url.group()}"
    for match in re.finditer(r"[^\s\"'<>|=]{2,300}", text):
        token = match.group()
        normalized = token.replace("\\", "/")
        if not normalized or normalized in {"..", "."}:
            continue
        if (
            ".." in normalized.split("/")
            or re.match(r"^[A-Za-z]:/", normalized)
            or normalized.startswith("//")
        ):
            return f"逃逸路徑 {token[:160]}"
    return ""


def _scan_zip_members(
    path: Path,
    findings: List[Finding],
    notes: List[str],
) -> int:
    """掃描 ZIP 容器（.keras / .npz / PyTorch zip / 一般 zip）"""
    scanned = 0
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            if len(names) > MAX_MEMBERS:
                notes.append(f"ZIP 成員 {len(names)} 個，只檢查前 {MAX_MEMBERS} 個")
            total = 0
            for name in names[:MAX_MEMBERS]:
                if _is_unsafe_member(name):
                    findings.append(_make(_RULE_ZIP_TRAVERSAL, path, name))
                suffix = Path(name.replace("\\", "/")).suffix.lower()
                if suffix in _CODE_SUFFIXES:
                    findings.append(_make(
                        _RULE_CONTAINER_CODE, path, f"容器成員：{name}",
                    ))
                    continue
                is_pickle = suffix in _PICKLE_SUFFIXES or name.endswith(("data.pkl", ".pt"))
                is_text = suffix in _TEXT_SUFFIXES or suffix in {".jinja", ".j2", ".template", ".tmpl"}
                if not (is_pickle or is_text):
                    continue
                try:
                    info = archive.getinfo(name)
                except KeyError:
                    continue
                if info.file_size > MAX_MEMBER_READ:
                    notes.append(f"{name} 超過 {MAX_MEMBER_READ // (1024 * 1024)} MiB，略過")
                    continue
                if total + info.file_size > MAX_TOTAL_UNCOMPRESSED:
                    notes.append("ZIP 解壓總量達到上限，停止檢查剩餘成員")
                    break
                try:
                    data = archive.read(name)
                except (RuntimeError, OSError, zipfile.BadZipFile):
                    continue
                total += len(data)
                scanned += 1
                if is_pickle:
                    sub, sub_notes = pickle_scan.scan_pickle_bytes(
                        data, path, label=name
                    )
                    findings.extend(sub)
                    notes.extend(sub_notes)
                else:
                    text = data.decode("utf-8", errors="replace")
                    findings.extend(templates.analyze_text(text, path, name))
                    issue = _external_path_issue(text)
                    if issue:
                        rule = _RULE_EXTERNAL_URL if issue.startswith("遠端") else _RULE_EXTERNAL_PATH
                        findings.append(_make(rule, path, f"{name}：{issue}"))
            if any(n.startswith("code/") or "/code/" in n for n in names):
                findings.append(_make(
                    _RULE_CONTAINER_CODE, path, "ZIP 含 TorchScript code/ 目錄",
                ))
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        notes.append(f"ZIP 讀取失敗：{exc}")
    return scanned


def _check_zip_overlay(path: Path, findings: List[Finding]) -> None:
    """偵測 ZIP EOCD 之後的附加資料（polyglot / overlay）"""
    try:
        size = path.stat().st_size
    except OSError:
        return
    window = min(size, 65557)
    tail = _read_at(path, size - window, window)
    index = tail.rfind(b"PK\x05\x06")
    if index < 0 or len(tail) < index + 22:
        return
    comment_len = struct.unpack_from("<H", tail, index + 20)[0]
    expected_end = size - window + index + 22 + comment_len
    if expected_end < size:
        findings.append(_make(
            _RULE_ZIP_OVERLAY, path,
            f"ZIP 結束於 0x{expected_end:X}，尾端多出 {size - expected_end:,} bytes",
        ))
        overlay_hits = _find_signatures(
            path, [(expected_end, min(size - expected_end, MAX_TAIL))]
        )
        for offset, label in overlay_hits:
            if label in _EXECUTABLE_SIGNATURES:
                findings.append(_make(
                    _RULE_EMBEDDED, path,
                    f"ZIP 附加區位移 0x{offset:X} 發現 {label} 標頭",
                ))
                break


def _scan_tar_members(
    path: Path,
    findings: List[Finding],
    notes: List[str],
) -> int:
    """掃描 tar / tar.gz / tar.bz2 / tar.xz 容器"""
    scanned = 0
    try:
        with tarfile.open(path, mode="r:*") as archive:
            total = 0
            for index, member in enumerate(archive):
                if index >= MAX_MEMBERS:
                    notes.append(f"tar 成員超過 {MAX_MEMBERS} 個，停止檢查")
                    break
                if member.offset_data > MAX_TOTAL_UNCOMPRESSED:
                    notes.append("tar 解壓位移達到上限，停止檢查剩餘成員")
                    break
                if _is_unsafe_member(member.name):
                    findings.append(_make(_RULE_ZIP_TRAVERSAL, path, member.name))
                if member.issym() or member.islnk():
                    target = member.linkname or ""
                    if _is_unsafe_member(target) or target.startswith(("/", "\\")):
                        findings.append(_make(
                            _RULE_LINK_ESCAPE, path,
                            f"{member.name} -> {target}",
                        ))
                    continue
                if not member.isfile():
                    continue
                suffix = Path(member.name.replace("\\", "/")).suffix.lower()
                if suffix in _CODE_SUFFIXES:
                    findings.append(_make(
                        _RULE_CONTAINER_CODE, path, f"容器成員：{member.name}",
                    ))
                    continue
                is_pickle = suffix in _PICKLE_SUFFIXES
                is_text = suffix in _TEXT_SUFFIXES or suffix in {".jinja", ".j2", ".template", ".tmpl"}
                if not (is_pickle or is_text):
                    continue
                if member.size > MAX_MEMBER_READ:
                    notes.append(f"{member.name} 超過 {MAX_MEMBER_READ // (1024 * 1024)} MiB，略過")
                    continue
                if total + member.size > MAX_TOTAL_UNCOMPRESSED:
                    notes.append("tar 解壓總量達到上限，停止檢查剩餘成員")
                    break
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                data = handle.read(MAX_MEMBER_READ)
                total += len(data)
                scanned += 1
                if is_pickle:
                    sub, sub_notes = pickle_scan.scan_pickle_bytes(
                        data, path, label=member.name
                    )
                    findings.extend(sub)
                    notes.extend(sub_notes)
                else:
                    text = data.decode("utf-8", errors="replace")
                    findings.extend(templates.analyze_text(text, path, member.name))
                    issue = _external_path_issue(text)
                    if issue:
                        rule = _RULE_EXTERNAL_URL if issue.startswith("遠端") else _RULE_EXTERNAL_PATH
                        findings.append(_make(rule, path, f"{member.name}：{issue}"))
    except (tarfile.TarError, OSError, EOFError) as exc:
        notes.append(f"tar 讀取失敗：{exc}")
    return scanned


_HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
_NUMPY_MAGIC = b"\x93NUMPY"
_GGML_MAGICS = (b"ggml", b"ggmf", b"ggjt", b"ggla", b"gguf")

_EXT_FORMAT = {
    ".onnx": "protobuf",
    ".pb": "protobuf",
    ".pdmodel": "protobuf",
    ".pdiparams": "binary",
    ".mlmodel": "protobuf",
    ".h5": "hdf5",
    ".hdf5": "hdf5",
    ".keras": "zip",
    ".npz": "zip",
    ".npy": "npy",
    ".tflite": "tflite",
    ".msgpack": "binary",
    ".ggml": "ggml",
    ".ggmf": "ggml",
    ".ggjt": "ggml",
    ".ggla": "ggml",
    ".tar": "tar",
    ".tgz": "tar",
    ".tar.gz": "tar",
    ".tar.bz2": "tar",
    ".tar.xz": "tar",
    ".zip": "zip",
}


def detect_format(path: Path) -> Tuple[str, str]:
    """依魔數與副檔名判斷格式；回傳 (kind, 不符說明)"""
    suffix = path.suffix.lower()
    name = path.name.lower()
    try:
        with open(path, "rb") as f:
            head = f.read(560)
    except OSError:
        return "binary", ""

    if head[:4] == b"GGUF":
        return "gguf", ""
    if head[:8] == _HDF5_MAGIC:
        return "hdf5", ""
    if head[:6] == _NUMPY_MAGIC:
        return "npy", ""
    if head[:4] == b"TFL3" or head[4:8] == b"TFL3":
        return "tflite", ""
    if head[:2] == b"PK":
        return "zip", ""
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar", ""
    if any(head.startswith(magic) for magic in _GGML_MAGICS):
        return "ggml", ""

    compressed_tar = name.endswith((".tar.gz", ".tar.bz2", ".tar.xz", ".tgz"))
    if compressed_tar:
        if (head[:2] == b"\x1f\x8b" or head[:3] == b"BZh"
                or head[:6] == b"\xfd7zXZ\x00"):
            return "tar", ""
        return "binary", f"副檔名 {name} 應為壓縮 tar，實際開頭 {head[:8]!r}"

    if suffix in _EXT_FORMAT:
        expected = _EXT_FORMAT[suffix]
    else:
        return "binary", ""

    # 副檔名宣稱格式但魔數不符：可能是重新命名或蓄意偽裝
    if expected == "protobuf":
        # 頂層 protobuf 大多以 field 1（key 0x08 / 0x0A）開頭
        if head[:1] in (b"\x08", b"\x0a"):
            return "protobuf", ""
        return "binary", f"副檔名 {suffix or name} 應為 protobuf，實際開頭 {head[:8]!r}"
    if expected == "zip":
        return "binary", f"副檔名 {suffix or name} 應為 ZIP，實際開頭 {head[:8]!r}"
    if expected == "tar":
        return "binary", f"副檔名 {name} 應為 tar，找不到 ustar 標記"
    if expected == "hdf5":
        return "binary", f"副檔名 {suffix} 應為 HDF5，實際開頭 {head[:8]!r}"
    if expected == "npy":
        return "binary", f"副檔名 {suffix} 應為 NumPy，實際開頭 {head[:8]!r}"
    if expected == "tflite":
        return "binary", f"副檔名 {suffix} 應為 TFLite，實際開頭 {head[:8]!r}"
    return expected, ""


def _scan_ranges(size: int) -> List[Tuple[int, int]]:
    """回報要檢查的位移範圍：頭、尾、以及中間取樣"""
    ranges: List[Tuple[int, int]] = []
    if size <= 0:
        return ranges
    head = min(size, MAX_HEAD)
    ranges.append((0, head))
    if size > head:
        tail_start = max(head, size - MAX_TAIL)
        ranges.append((tail_start, size - tail_start))
    if size > MAX_HEAD + MAX_TAIL:
        middle = size - MAX_HEAD - MAX_TAIL
        for index in range(1, 9):
            start = MAX_HEAD + (middle * index) // 9
            if start + 1024 * 1024 >= size - MAX_TAIL:
                continue
            ranges.append((start, 1024 * 1024))
    return ranges


def _find_signatures(
    path: Path,
    ranges: List[Tuple[int, int]],
) -> List[Tuple[int, str]]:
    """在指定範圍尋找可執行檔 / 壓縮檔簽名（PE 需驗證標頭）"""
    hits: List[Tuple[int, str]] = []
    seen = set()
    for start, length in ranges:
        chunk = _read_at(path, start, length + 0x1100)
        limit = min(length, len(chunk))
        for magic, label in (
            (b"MZ", "Windows PE"),
            (b"\x7fELF", "ELF"),
            (b"\xfe\xed\xfa\xce", "Mach-O"),
            (b"\xfe\xed\xfa\xcf", "Mach-O"),
            (b"\xce\xfa\xed\xfe", "Mach-O"),
            (b"\xcf\xfa\xed\xfe", "Mach-O"),
            (b"\xca\xfe\xba\xbe", "Mach-O universal"),
            (b"\xca\xfe\xba\xbf", "Mach-O universal"),
            (b"\x00asm", "WebAssembly"),
            (b"PK\x03\x04", "ZIP"),
            (b"\x1f\x8b", "gzip"),
            (b"BZh", "bzip2"),
            (b"\xfd7zXZ\x00", "xz"),
            (b"7z\xbc\xaf\x27\x1c", "7z"),
            (b"Rar!", "RAR"),
        ):
            pos = chunk.find(magic)
            found = 0
            while pos != -1 and pos < limit and found < 8:
                if (label in _EXECUTABLE_SIGNATURES
                        and not _signature_is_valid(label, chunk[pos:pos + 0x1000])):
                    pos = chunk.find(magic, pos + 2)
                    continue
                key = (label, start + pos)
                if key not in seen:
                    seen.add(key)
                    hits.append((start + pos, label))
                found += 1
                pos = chunk.find(magic, pos + 2)
    return hits


def _valid_appended_archive(path: Path, offset: int, label: str, size: int) -> bool:
    """驗證尾端簽名確實是可解壓的封存，降低權重隨機位元組誤報"""
    remaining = size - offset
    if remaining <= 0:
        return False
    if label == "ZIP":
        data = _read_at(path, offset, min(remaining, 64 * 1024 * 1024))
        return zipfile.is_zipfile(io.BytesIO(data))
    # 壓縮串流只需驗證標頭與前段，限制輸出避免 decompression bomb
    data = _read_at(path, offset, min(remaining, 1024 * 1024))
    try:
        if label == "gzip":
            if len(data) < 10 or data[2] != 8 or (data[3] & 0xE0):
                return False
            decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            decoder.decompress(data, 64 * 1024)
            return True
        if label == "bzip2":
            if len(data) < 4 or data[3:4] not in b"123456789":
                return False
            bz2.BZ2Decompressor().decompress(data, max_length=64 * 1024)
            return True
        if label == "xz":
            lzma.LZMADecompressor().decompress(data, max_length=64 * 1024)
            return True
    except (OSError, EOFError, ValueError, zlib.error):
        return False
    return False


def _scan_binary_signatures(
    path: Path,
    kind: str,
    findings: List[Finding],
    notes: List[str],
) -> None:
    try:
        size = path.stat().st_size
    except OSError:
        return
    ranges = _scan_ranges(size)
    hits = _find_signatures(path, ranges)
    if len(ranges) > 2:
        notes.append("已對大檔中段取樣檢查可執行簽名")
    reported = set()
    for offset, label in hits:
        if offset == 0:
            if (label in _EXECUTABLE_SIGNATURES
                    and kind not in {"zip", "tar", "gguf", "hdf5", "tflite", "npy", "ggml"}):
                findings.append(_make(
                    _RULE_EMBEDDED, path,
                    f"檔案開頭即為 {label} 標頭（模型檔實為執行檔）",
                ))
            # 檔案本身就是容器 / 格式簽名，不是藏匿
            continue
        if label in _EXECUTABLE_SIGNATURES:
            key = ("exec", label)
            if key in reported:
                continue
            reported.add(key)
            findings.append(_make(
                _RULE_EMBEDDED, path,
                f"位移 0x{offset:X} 發現 {label} 標頭（檔案共 {size:,} bytes）",
            ))
        elif label in _ARCHIVE_SIGNATURES:
            if offset < max(0, size - MAX_TAIL):
                continue
            if not _valid_appended_archive(path, offset, label, size):
                continue
            key = ("archive", label)
            if key in reported:
                continue
            reported.add(key)
            findings.append(_make(
                _RULE_TRAILING, path,
                f"位移 0x{offset:X} 發現可解壓的 {label} 封存（可能為附加資料）",
            ))


def _scan_binary_text(
    path: Path,
    kind: str,
    findings: List[Finding],
    notes: List[str],
) -> None:
    try:
        size = path.stat().st_size
    except OSError:
        return
    chunks = [_read_at(path, 0, min(size, MAX_HEAD))]
    if size > MAX_HEAD:
        chunks.append(_read_at(path, max(0, size - MAX_TAIL_TEXT), MAX_TAIL_TEXT))
    text = "\n".join(_strings(chunk) for chunk in chunks if chunk)
    if not text:
        return
    findings.extend(templates.find_iocs(text, path, source=f"{kind} 內容"))
    issue = _external_path_issue(text)
    if issue:
        rule = _RULE_EXTERNAL_URL if issue.startswith("遠端") else _RULE_EXTERNAL_PATH
        findings.append(_make(rule, path, issue))
    if "{%" in text or "{{" in text:
        findings.extend(templates.analyze_template(
            text[:templates.MAX_TEMPLATE_CHARS], path, template_key=kind
        ))


def scan_generic(
    path: Path,
    kind: str = "",
    deep: bool = False,
) -> Tuple[List[Finding], List[str]]:
    """通用靜態掃描：容器解包檢查 + 二進位簽名 + 字串 IOC"""
    findings: List[Finding] = []
    notes: List[str] = []
    detected, mismatch = detect_format(path)
    if not kind or kind in {"unknown", "binary", "bin"}:
        kind = detected
    if mismatch:
        findings.append(_make(_RULE_FORMAT_MISMATCH, path, mismatch))
    notes.append(f"通用檢查（格式 {detected}）")

    if detected == "zip":
        _scan_zip_members(path, findings, notes)
        _check_zip_overlay(path, findings)
        return findings, notes
    if detected == "tar":
        _scan_tar_members(path, findings, notes)
        return findings, notes

    _scan_binary_signatures(path, detected, findings, notes)
    _scan_binary_text(path, detected, findings, notes)
    return findings, notes


def scan_embedded_executables(
    path: Path,
    start_offset: int,
    label: str = "",
) -> Tuple[List[Finding], List[str]]:
    """從指定位移开始尋找可執行簽名（給 GGUF 未知型別時的 fallback）"""
    findings: List[Finding] = []
    notes: List[str] = []
    try:
        size = path.stat().st_size
    except OSError:
        return findings, notes
    if start_offset >= size:
        return findings, notes
    length = min(size - start_offset, MAX_TAIL)
    hits = _find_signatures(path, [(start_offset, length)])
    for offset, sig in hits:
        if sig not in _EXECUTABLE_SIGNATURES:
            continue
        findings.append(_make(
            _RULE_EMBEDDED, path,
            f"{label or '模型資料'}：位移 0x{offset:X} 發現 {sig} 標頭",
        ))
    if not hits:
        notes.append(f"{label or '模型資料'}：尾端簽名檢查未發現可執行檔")
    return findings, notes

